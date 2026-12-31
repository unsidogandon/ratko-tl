import asyncio
import datetime
import gc
import logging
import struct
import unittest
from collections import defaultdict
from types import SimpleNamespace
from unittest import mock

from herokutl import errors, events
from herokutl._security import SecurityViolation
from herokutl._updates import (
    ChannelState,
    EntityCache,
    MessageBox,
    SessionState,
)
from herokutl._updates.messagebox import (
    ENTRY_ACCOUNT,
    PossibleGap,
)
from herokutl.client.downloads import _DirectDownloadIter
from herokutl.client.telegrambaseclient import TelegramBaseClient, _ExportState
from herokutl.client.updates import UpdateMethods
from herokutl.client.users import UserMethods, _flood_wait_key
from herokutl.crypto import AuthKey
from herokutl.extensions.messagepacker import MessagePacker
from herokutl.network.connection.connection import Connection, PacketCodec
from herokutl.network.mtprotosender import MTProtoSender
from herokutl.network.mtprotostate import MTProtoState
from herokutl.network.requeststate import RequestState
from herokutl.sessions import MemorySession
from herokutl.tl import functions as fn, types as tl
from herokutl.tl.core import MessageContainer, RpcResult, TLMessage


class _Loggers(dict):
    def __init__(self, base):
        super().__init__()
        self._base = base

    def __missing__(self, key):
        return self._base.getChild(key)


class _SimpleCodec(PacketCodec):
    tag = None

    def encode_packet(self, data):
        return struct.pack("<I", len(data)) + data

    async def read_packet(self, reader):
        header = await reader.readexactly(4)
        (length,) = struct.unpack("<I", header)
        return await reader.readexactly(length)


class _FakeWriter:
    def __init__(self, *, drain_coro=None, wait_closed_delay=0.0):
        self.written = []
        self.closed = False
        self.wait_closed_started = False
        self.wait_closed_completed = False
        self._drain_coro = drain_coro
        self._wait_closed_delay = wait_closed_delay

    def write(self, data):
        self.written.append(data)

    async def drain(self):
        if self._drain_coro is not None:
            await self._drain_coro()

    def close(self):
        self.closed = True

    async def wait_closed(self):
        self.wait_closed_started = True
        if self._wait_closed_delay:
            await asyncio.sleep(self._wait_closed_delay)
        else:
            await asyncio.sleep(0)
        self.wait_closed_completed = True


class _FakeReader:
    def __init__(self, *, read_fn=None):
        self._read_fn = read_fn
        self._buf = bytearray()
        self._event = asyncio.Event()
        self._error = None

    def feed_packet(self, payload: bytes):
        self._buf.extend(struct.pack("<I", len(payload)) + payload)
        self._event.set()

    def fail(self, exc: BaseException):
        self._error = exc
        self._event.set()

    async def readexactly(self, n):
        if self._read_fn is not None:
            return await self._read_fn(n)
        while len(self._buf) < n:
            if self._error is not None:
                raise self._error
            self._event.clear()
            await self._event.wait()
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out


class _ScriptedConnection(Connection):
    packet_codec = _SimpleCodec

    def __init__(self, factory, loggers):
        super().__init__("127.0.0.1", 443, 2, loggers=loggers)
        self._factory = factory

    async def _connect(self, timeout=None, ssl=None):
        self._reader, self._writer = self._factory()
        self._codec = self.packet_codec(self)
        self._init_conn()


# ---------------------------------------------------------------------------
# 1. Connection deadlock / stale queue tests + _keepalive_loop recovery
# ---------------------------------------------------------------------------


class ConnectionDeadlockAndReconnectTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.loggers = _Loggers(logging.getLogger("test.ratko_tl.connection"))

    async def test_send_loop_drain_failure_wakes_full_queue_send_and_recv_and_completes_wait_closed(
        self,
    ):
        drain_entered = asyncio.Event()
        release_drain = asyncio.Event()

        async def failing_drain():
            drain_entered.set()
            await release_drain.wait()
            raise BrokenPipeError("broken pipe on drain")

        writer = _FakeWriter(drain_coro=failing_drain)
        reader = _FakeReader()
        conn = _ScriptedConnection(lambda: (reader, writer), self.loggers)
        await conn.connect()

        # pkt1 is popped immediately by _send_loop and blocks inside drain()
        await conn.send(b"pkt1")
        await asyncio.wait_for(drain_entered.wait(), timeout=1.0)

        # pkt2 fills _send_queue (maxsize=1)
        await conn.send(b"pkt2")
        self.assertTrue(conn._send_queue.full())

        # pkt3 blocks in Connection.send() waiting on full _send_queue
        blocked_send = asyncio.create_task(conn.send(b"pkt3"))
        blocked_recv = asyncio.create_task(conn.recv())
        await asyncio.sleep(0)
        self.assertFalse(blocked_send.done())
        self.assertFalse(blocked_recv.done())

        # Trigger write/drain failure in _send_loop
        release_drain.set()

        with self.assertRaises(ConnectionError):
            await asyncio.wait_for(blocked_send, timeout=1.0)
        with self.assertRaises(ConnectionError):
            await asyncio.wait_for(blocked_recv, timeout=1.0)

        # Let _send_loop's disconnect() finish writer.wait_closed()
        await asyncio.sleep(0.02)
        self.assertFalse(conn._connected)
        self.assertTrue(writer.closed)
        self.assertTrue(writer.wait_closed_started)
        self.assertTrue(writer.wait_closed_completed)

        # Subsequent send()/recv() fail immediately with ConnectionError
        with self.assertRaises(ConnectionError):
            await conn.send(b"after-close")
        with self.assertRaises(ConnectionError):
            await conn.recv()

    async def test_recv_loop_error_delivers_original_error_and_completes_wait_closed(
        self,
    ):
        writer = _FakeWriter()
        reader = _FakeReader()
        conn = _ScriptedConnection(lambda: (reader, writer), self.loggers)
        await conn.connect()

        recv_task = asyncio.create_task(conn.recv())
        await asyncio.sleep(0)

        reader.fail(asyncio.IncompleteReadError(b"", 4))

        with self.assertRaises(asyncio.IncompleteReadError):
            await asyncio.wait_for(recv_task, timeout=1.0)

        await asyncio.sleep(0.02)
        self.assertFalse(conn._connected)
        self.assertTrue(writer.closed)
        self.assertTrue(writer.wait_closed_completed)

    async def test_reconnect_resets_stale_send_and_recv_queues(self):
        writers = []
        readers = []

        def make_pair():
            r = _FakeReader()
            w = _FakeWriter()
            readers.append(r)
            writers.append(w)
            return r, w

        conn = _ScriptedConnection(make_pair, self.loggers)
        await conn.connect()
        await conn.disconnect()

        # Inject stale items into old queues before second connect()
        conn._send_queue.put_nowait(b"stale-encrypted-packet")
        conn._recv_queue.put_nowait((None, ConnectionResetError("stale-error")))

        await conn.connect()
        try:
            # Stale error must NOT surface; fresh packet must be received
            readers[1].feed_packet(b"fresh-reply")
            got = await asyncio.wait_for(conn.recv(), timeout=1.0)
            self.assertEqual(got, b"fresh-reply")

            # Stale send packet must NEVER be written to new writer
            await conn.send(b"fresh-outgoing")
            await asyncio.sleep(0.02)
            self.assertEqual(len(writers[1].written), 1)
            self.assertIn(b"fresh-outgoing", writers[1].written[0])
            self.assertNotIn(b"stale-encrypted-packet", writers[1].written[0])
        finally:
            await conn.disconnect()

    async def test_send_coro_from_old_connection_does_not_leak_into_reconnected_socket(
        self,
    ):
        writers = []

        def make_pair():
            r = _FakeReader()
            w = _FakeWriter()
            writers.append(w)
            return r, w

        conn = _ScriptedConnection(make_pair, self.loggers)
        await conn.connect()

        # Create coroutine while connected to socket #1, do NOT await yet
        stale_coro = conn.send(b"old-session-packet")
        await conn.disconnect()
        await conn.connect()
        try:
            with self.assertRaises(ConnectionError):
                await stale_coro
            await asyncio.sleep(0.02)
            self.assertEqual(writers[1].written, [])
        finally:
            await conn.disconnect()

    async def test_mtprotosender_wakes_and_reconnects_after_connection_send_drain_error(
        self,
    ):
        reconnected = asyncio.Event()
        connect_count = 0
        writers = []

        def make_pair():
            nonlocal connect_count
            connect_count += 1
            r = _FakeReader()
            if connect_count == 1:
                async def fail_drain():
                    raise ConnectionResetError("peer reset on write")

                w = _FakeWriter(drain_coro=fail_drain)
            else:
                w = _FakeWriter()
            writers.append(w)
            return r, w

        async def on_reconnect():
            reconnected.set()

        conn = _ScriptedConnection(make_pair, self.loggers)
        sender = MTProtoSender(
            AuthKey(b"\x33" * 256),
            loggers=self.loggers,
            retries=2,
            delay=0,
            auto_reconnect=True,
            auto_reconnect_callback=on_reconnect,
        )
        await sender.connect(conn)
        try:
            # Send a request; Connection._send_loop fails inside drain().
            # MTProtoSender._recv_loop() MUST wake from Connection.recv() and
            # drive automatic reconnection without hanging!
            fut = sender.send(fn.PingRequest(42))
            await asyncio.wait_for(reconnected.wait(), timeout=2.0)

            self.assertEqual(connect_count, 2)
            self.assertTrue(writers[0].closed)
            self.assertTrue(writers[0].wait_closed_completed)
            self.assertTrue(sender._transport_connected())
            self.assertFalse(fut.done())
            # Wait briefly for re-enqueued PingRequest(42) to be written to socket #2
            await asyncio.sleep(0.02)
            self.assertGreaterEqual(len(writers[1].written), 1)
        finally:
            await sender.disconnect()

    async def test_gen1_slow_wait_closed_does_not_teardown_gen2_and_concurrent_disconnect_waits(
        self,
    ):
        gen1_wait_entered = asyncio.Event()
        release_gen1_wait = asyncio.Event()
        writers = []
        readers = []

        class SlowCloseWriter(_FakeWriter):
            async def wait_closed(self):
                self.wait_closed_started = True
                gen1_wait_entered.set()
                await release_gen1_wait.wait()
                self.wait_closed_completed = True

        def make_pair():
            r = _FakeReader()
            w = SlowCloseWriter() if not writers else _FakeWriter()
            readers.append(r)
            writers.append(w)
            return r, w

        conn = _ScriptedConnection(make_pair, self.loggers)
        await conn.connect()
        gen1_event = conn._disconnect_event

        # Trigger Gen-1 _recv_loop error -> enters finally -> pauses in SlowCloseWriter.wait_closed()
        recv_task = asyncio.create_task(conn.recv())
        await asyncio.sleep(0)
        readers[0].fail(asyncio.IncompleteReadError(b"", 4))
        with self.assertRaises(asyncio.IncompleteReadError):
            await asyncio.wait_for(recv_task, timeout=1.0)
        await asyncio.wait_for(gen1_wait_entered.wait(), timeout=1.0)

        # Concurrent external disconnect() MUST wait until Gen-1 wait_closed() finishes
        ext_disconnect = asyncio.create_task(conn.disconnect())
        await asyncio.sleep(0.02)
        self.assertFalse(ext_disconnect.done())
        self.assertFalse(writers[0].wait_closed_completed)

        # Releasing Gen-1 wait_closed() lets both teardown and external disconnect() complete
        release_gen1_wait.set()
        await asyncio.wait_for(ext_disconnect, timeout=1.0)
        self.assertTrue(writers[0].wait_closed_completed)

        # Connect Gen-2 and verify a late Gen-1 generation-scoped disconnect is ignored
        await conn.connect()
        try:
            self.assertIsNot(conn._disconnect_event, gen1_event)
            await conn._disconnect(expected_event=gen1_event)
            self.assertTrue(conn._connected)
            self.assertFalse(writers[1].closed)

            # Gen-2 still sends and receives cleanly
            readers[1].feed_packet(b"gen2-pong")
            self.assertEqual(
                await asyncio.wait_for(conn.recv(), timeout=1.0), b"gen2-pong"
            )
            await conn.send(b"gen2-ping")
            await asyncio.sleep(0.02)
            self.assertEqual(len(writers[1].written), 1)
            self.assertIn(b"gen2-ping", writers[1].written[0])
        finally:
            await conn.disconnect()

    async def test_connect_waits_for_inflight_gen1_send_loop_disconnect(self):
        gen1_wait_entered = asyncio.Event()
        release_gen1_wait = asyncio.Event()
        writers = []
        readers = []

        class SlowFailWriter(_FakeWriter):
            async def drain(self):
                raise BrokenPipeError("gen1 write failed")

            async def wait_closed(self):
                self.wait_closed_started = True
                gen1_wait_entered.set()
                await release_gen1_wait.wait()
                self.wait_closed_completed = True

        def make_pair():
            r = _FakeReader()
            w = SlowFailWriter() if not writers else _FakeWriter()
            readers.append(r)
            writers.append(w)
            return r, w

        conn = _ScriptedConnection(make_pair, self.loggers)
        await conn.connect()

        await conn.send(b"trigger-drain-error")
        await asyncio.wait_for(gen1_wait_entered.wait(), timeout=1.0)

        # Direct connect() without prior disconnect() must wait for Gen-1 teardown
        gen2_connect = asyncio.create_task(conn.connect())
        await asyncio.sleep(0.02)
        self.assertFalse(gen2_connect.done())
        self.assertEqual(len(writers), 1)

        release_gen1_wait.set()
        await asyncio.wait_for(gen2_connect, timeout=1.0)
        try:
            self.assertTrue(writers[0].wait_closed_completed)
            self.assertEqual(len(writers), 2)
            self.assertTrue(conn._connected)
            self.assertFalse(writers[1].closed)
        finally:
            await conn.disconnect()


class KeepaliveLoopRecoveryTests(unittest.IsolatedAsyncioTestCase):
    class _KeepaliveClient(UpdateMethods):
        def __init__(self, sender):
            self._sender = sender
            self._connected = True
            self._disconnected_fut = asyncio.get_running_loop().create_future()
            self.clean_hook = None
            self.saved = 0

        @property
        def disconnected(self):
            return asyncio.shield(self._disconnected_fut)

        def is_connected(self):
            return self._connected

        async def _clean_exported_senders(self):
            if self.clean_hook is not None:
                await self.clean_hook()

        def _save_states_and_entities(self):
            self.saved += 1

        @property
        def session(self):
            return SimpleNamespace(save=lambda: None)

    async def test_keepalive_loop_triggers_reconnect_when_transport_dropped(self):
        sender = SimpleNamespace(
            _reconnecting=False,
            _transport_connected=lambda: False,
            _start_reconnect=mock.Mock(),
            _keepalive_ping=mock.Mock(),
        )
        client = self._KeepaliveClient(sender)

        def stop_after_reconnect(err):
            client._connected = False

        sender._start_reconnect.side_effect = stop_after_reconnect

        async def fake_wait_for(fut, timeout):
            raise asyncio.TimeoutError()

        with mock.patch("herokutl.client.updates.asyncio.wait_for", side_effect=fake_wait_for):
            await client._keepalive_loop()

        sender._start_reconnect.assert_called_once_with(None)
        sender._keepalive_ping.assert_not_called()

    async def test_keepalive_loop_does_not_race_with_reconnecting_or_intentional_disconnect(
        self,
    ):
        # Subcase A: already reconnecting -> must NOT call _start_reconnect again
        sender_a = SimpleNamespace(
            _reconnecting=True,
            _transport_connected=lambda: False,
            _start_reconnect=mock.Mock(),
            _keepalive_ping=mock.Mock(),
        )
        client_a = self._KeepaliveClient(sender_a)

        ticks = 0

        async def fake_wait_for_a(fut, timeout):
            nonlocal ticks
            ticks += 1
            if ticks > 1:
                client_a._connected = False
                return None
            raise asyncio.TimeoutError()

        with mock.patch(
            "herokutl.client.updates.asyncio.wait_for", side_effect=fake_wait_for_a
        ):
            await client_a._keepalive_loop()
        sender_a._start_reconnect.assert_not_called()

        # Subcase B: intentional disconnect happens while awaiting _clean_exported_senders
        sender_b = SimpleNamespace(
            _reconnecting=False,
            _transport_connected=lambda: False,
            _start_reconnect=mock.Mock(),
            _keepalive_ping=mock.Mock(),
        )
        client_b = self._KeepaliveClient(sender_b)

        async def disconnect_during_clean():
            client_b._connected = False

        client_b.clean_hook = disconnect_during_clean

        async def fake_wait_for_b(fut, timeout):
            raise asyncio.TimeoutError()

        with mock.patch(
            "herokutl.client.updates.asyncio.wait_for", side_effect=fake_wait_for_b
        ):
            await client_b._keepalive_loop()
        sender_b._start_reconnect.assert_not_called()


# ---------------------------------------------------------------------------
# 2 & 3. MTProtoSender + MessagePacker fixes
# ---------------------------------------------------------------------------


class MTProtoSenderAndPackerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.loggers = _Loggers(logging.getLogger("test.ratko_tl.sender"))

    def _make_sender(self, **kwargs):
        return MTProtoSender(
            AuthKey(b"\x11" * 256),
            loggers=self.loggers,
            retries=kwargs.pop("retries", 2),
            delay=kwargs.pop("delay", 0),
            **kwargs,
        )

    async def test_disconnect_drains_send_queue_and_resets_flags_and_errors(self):
        sender = self._make_sender()
        sender._user_connected = True
        sender._reconnecting = True
        sender._ping = 999
        sender._pending_ack.add(12345)
        sender._connection = SimpleNamespace(disconnect=mock.AsyncMock())

        queued_live = RequestState(fn.PingRequest(1))
        queued_done = RequestState(fn.PingRequest(2))
        queued_done.future.set_result("already-done")
        pending_live = RequestState(fn.PingRequest(3))
        pending_cancelled = RequestState(fn.PingRequest(4))
        pending_cancelled.future.cancel()

        sender._send_queue.append(queued_live)
        sender._send_queue.append(queued_done)
        sender._pending_state[10] = pending_live
        sender._pending_state[20] = pending_cancelled

        boom = RuntimeError("fatal transport")
        await sender._disconnect(error=boom)

        self.assertFalse(sender._user_connected)
        self.assertFalse(sender._reconnecting)
        self.assertIsNone(sender._ping)
        self.assertEqual(sender._pending_ack, set())
        self.assertEqual(sender._pending_state, {})
        self.assertEqual(len(sender._send_queue._deque), 0)
        self.assertIs(queued_live.future.exception(), boom)
        self.assertIs(pending_live.future.exception(), boom)
        self.assertEqual(queued_done.future.result(), "already-done")
        self.assertTrue(pending_cancelled.future.cancelled())

        # Also test disconnect() without error cancels queued futures cleanly
        sender._user_connected = True
        sender._connection = SimpleNamespace(disconnect=mock.AsyncMock())
        queued_cancel = RequestState(fn.PingRequest(5))
        sender._send_queue.append(queued_cancel)
        await sender.disconnect()
        self.assertTrue(queued_cancel.future.cancelled())
        self.assertEqual(len(sender._send_queue._deque), 0)

    async def test_connect_clears_stale_reconnecting_and_ping(self):
        sender = self._make_sender()
        sender._reconnecting = True
        sender._ping = 4242
        conn = SimpleNamespace(_connected=True, disconnect=mock.AsyncMock())

        with mock.patch.object(sender, "_connect", new=mock.AsyncMock()):
            ok = await sender.connect(conn)

        self.assertTrue(ok)
        self.assertFalse(sender._reconnecting)
        self.assertIsNone(sender._ping)
        self.assertTrue(sender.is_connected())

    async def test_reconnect_keeps_reconnecting_true_during_retries_and_resets_on_cancel(
        self,
    ):
        sender = self._make_sender(retries=3, delay=0.05)
        sender._user_connected = True
        sender._ping = 777
        sender._connection = SimpleNamespace(_connected=True, disconnect=mock.AsyncMock())

        entered_second = asyncio.Event()
        hold_second = asyncio.Event()
        observed_flags = []
        attempts = 0

        async def fake_connect():
            nonlocal attempts
            attempts += 1
            observed_flags.append((sender._reconnecting, sender._transport_connected(), sender._ping))
            if attempts == 1:
                # Even if connection flipped _connected=True transiently during retry,
                # _transport_connected() must remain False because _reconnecting is True.
                sender._connection._connected = True
                self.assertFalse(sender._transport_connected())
                # Attempting a concurrent _start_reconnect must be ignored
                prev_task = sender._reconnect_task
                sender._start_reconnect(None)
                self.assertIs(sender._reconnect_task, prev_task)
                raise OSError("temporary failure")
            entered_second.set()
            await hold_second.wait()

        with mock.patch.object(sender, "_connect", side_effect=fake_connect):
            sender._start_reconnect(OSError("initial drop"))
            self.assertTrue(sender._reconnecting)
            await asyncio.wait_for(entered_second.wait(), timeout=1.0)
            self.assertTrue(sender._reconnecting)
            self.assertIsNone(sender._ping)

            # Cancel via public disconnect() while _reconnect is awaiting
            await sender.disconnect()

        self.assertFalse(sender._reconnecting)
        self.assertIsNone(sender._reconnect_task)
        self.assertEqual(observed_flags, [(True, False, None), (True, False, None)])

    async def test_reconnect_clears_reconnecting_right_before_starting_loops(self):
        sender = self._make_sender(retries=1, delay=0)
        conn = _ScriptedConnection(lambda: (_FakeReader(), _FakeWriter()), self.loggers)
        await sender.connect(conn)
        try:
            seen_in_try_connect = []
            orig_try_connect = sender._try_connect

            async def spy_try_connect(attempt):
                seen_in_try_connect.append(
                    (sender._reconnecting, sender._transport_connected())
                )
                return await orig_try_connect(attempt)

            with mock.patch.object(sender, "_try_connect", side_effect=spy_try_connect):
                await sender._reconnect(OSError("drop"))

            self.assertEqual(seen_in_try_connect, [(True, False)])
            self.assertFalse(sender._reconnecting)
            self.assertTrue(sender._transport_connected())
            await asyncio.sleep(0.01)
            # Loops must still be alive (not exited due to _reconnecting=True)
            self.assertFalse(sender._send_loop_handle.done())
            self.assertFalse(sender._recv_loop_handle.done())
        finally:
            await sender.disconnect()

    async def test_bad_notification_and_security_violation_clear_matching_ping(self):
        sender = self._make_sender()

        # BadMsgNotification matching _ping resets _ping to None
        sender._ping = 1234
        ping_state = RequestState(fn.PingRequest(1234))
        ping_state.msg_id = 100
        sender._pending_state[100] = ping_state
        await sender._handle_bad_notification(
            TLMessage(101, 0, tl.BadMsgNotification(100, 1, 64))
        )
        self.assertIsNone(sender._ping)
        self.assertIsInstance(ping_state.future.exception(), errors.BadMessageError)

        # Non-matching ping does NOT clear current _ping
        sender._ping = 5678
        other_ping = RequestState(fn.PingRequest(1111))
        other_ping.msg_id = 200
        sender._pending_state[200] = other_ping
        await sender._handle_bad_notification(
            TLMessage(201, 0, tl.BadMsgNotification(200, 1, 64))
        )
        self.assertEqual(sender._ping, 5678)
        self.assertIsInstance(other_ping.future.exception(), errors.BadMessageError)

        # _send_loop SecurityViolation clears matching _ping
        sender._user_connected = True
        sender._reconnecting = False
        sender._ping = 9001
        sec_ping = RequestState(fn.PingRequest(9001))
        sender._send_queue.append(sec_ping)

        async def wait_until_rejected():
            while not sec_ping.future.done():
                await asyncio.sleep(0.005)
            sender._user_connected = False

        fake_gate = SimpleNamespace(
            check_serialized_batch=mock.Mock(
                side_effect=SecurityViolation("blocked")
            )
        )
        with mock.patch("herokutl.network.mtprotosender.SecurityGate", fake_gate):
            loop_task = asyncio.create_task(sender._send_loop())
            await asyncio.wait_for(wait_until_rejected(), timeout=1.0)
            loop_task.cancel()
            try:
                await loop_task
            except asyncio.CancelledError:
                pass

        self.assertIsNone(sender._ping)
        self.assertIsInstance(sec_ping.future.exception(), SecurityViolation)

        # _keepalive_ping while disconnected does not poison _ping
        sender._user_connected = False
        sender._ping = None
        with self.assertRaises(ConnectionError):
            sender._keepalive_ping(4444)
        self.assertIsNone(sender._ping)

    async def test_message_packer_skips_done_states_and_guards_oversized_done_state(self):
        state = MTProtoState(AuthKey(b"\x22" * 256), loggers=self.loggers)
        packer = MessagePacker(state, loggers=self.loggers)

        cancelled_normal = RequestState(fn.PingRequest(1))
        cancelled_normal.future.cancel()

        cancelled_oversized = RequestState(fn.PingRequest(2))
        cancelled_oversized.data = b"x" * (MessageContainer.MAXIMUM_SIZE + 100)
        cancelled_oversized.future.cancel()

        live_oversized = RequestState(fn.PingRequest(3))
        live_oversized.data = b"y" * (MessageContainer.MAXIMUM_SIZE + 100)

        live_normal = RequestState(fn.PingRequest(4))

        packer.extend(
            [cancelled_normal, cancelled_oversized, live_oversized, live_normal]
        )

        batch, data = await packer.get()
        self.assertEqual(batch, [live_normal])
        self.assertIsNotNone(data)
        self.assertIsInstance(live_oversized.future.exception(), ValueError)
        self.assertIsNone(cancelled_normal.msg_id)
        self.assertIsNone(cancelled_oversized.msg_id)

        # Queue with ONLY cancelled states returns (None, None)
        only_cancelled = RequestState(fn.PingRequest(5))
        only_cancelled.future.cancel()
        packer.append(only_cancelled)
        batch2, data2 = await packer.get()
        self.assertIsNone(batch2)
        self.assertIsNone(data2)

        # drain() returns remaining states and clears deque + ready event
        s1 = RequestState(fn.PingRequest(6))
        s2 = RequestState(fn.PingRequest(7))
        packer.extend([s1, s2])
        self.assertTrue(packer._ready.is_set())
        drained = packer.drain()
        self.assertEqual(drained, [s1, s2])
        self.assertEqual(len(packer._deque), 0)
        self.assertFalse(packer._ready.is_set())

    async def test_reconnect_drops_done_pending_states_and_keeps_live_ones(self):
        sender = self._make_sender(retries=1, delay=0)
        sender._user_connected = True
        sender._connection = SimpleNamespace(disconnect=mock.AsyncMock())

        cancelled_state = RequestState(fn.PingRequest(1))
        cancelled_state.future.cancel()
        resolved_state = RequestState(fn.PingRequest(2))
        resolved_state.future.set_result("done")
        live_state = RequestState(fn.PingRequest(3))

        sender._pending_state[1] = cancelled_state
        sender._pending_state[2] = resolved_state
        sender._pending_state[3] = live_state

        with mock.patch.object(sender, "_connect", new=mock.AsyncMock()):
            await sender._reconnect(None)

        self.assertEqual(sender._pending_state, {})
        self.assertEqual(list(sender._send_queue._deque), [live_state])

    async def test_response_handlers_do_not_raise_on_already_done_futures(self):
        sender = self._make_sender()

        def make_done_state(req, msg_id, *, cancel=False):
            st = RequestState(req)
            st.msg_id = msg_id
            if cancel:
                st.future.cancel()
            else:
                st.future.set_result("preset")
            sender._pending_state[msg_id] = st
            return st

        # _handle_rpc_result: success, error, and read_result exception
        make_done_state(fn.updates.GetStateRequest(), 1, cancel=False)
        await sender._handle_rpc_result(
            TLMessage(
                10,
                0,
                RpcResult(
                    1,
                    bytes(
                        tl.updates.State(
                            pts=1,
                            qts=0,
                            date=datetime.datetime(
                                2025, 1, 1, tzinfo=datetime.timezone.utc
                            ),
                            seq=1,
                            unread_count=0,
                        )
                    ),
                    None,
                ),
            )
        )

        make_done_state(fn.updates.GetStateRequest(), 2, cancel=False)
        await sender._handle_rpc_result(
            TLMessage(
                11,
                0,
                RpcResult(2, None, tl.RpcError(400, "BAD_REQUEST")),
            )
        )

        make_done_state(fn.updates.GetStateRequest(), 3, cancel=False)
        await sender._handle_rpc_result(
            TLMessage(12, 0, RpcResult(3, b"\x00\x00", None))
        )

        # _handle_pong
        make_done_state(fn.PingRequest(55), 4, cancel=True)
        await sender._handle_pong(TLMessage(13, 0, tl.Pong(4, 55)))

        # _handle_bad_notification
        make_done_state(fn.PingRequest(56), 5, cancel=True)
        await sender._handle_bad_notification(
            TLMessage(14, 0, tl.BadMsgNotification(5, 1, 64))
        )

        # _handle_ack (LogOutRequest)
        make_done_state(fn.auth.LogOutRequest(), 6, cancel=False)
        await sender._handle_ack(TLMessage(15, 0, tl.MsgsAck([6])))

        # _handle_future_salts
        make_done_state(fn.GetFutureSaltsRequest(1), 7, cancel=True)
        await sender._handle_future_salts(
            TLMessage(16, 0, tl.FutureSalts(7, 100, []))
        )

        # _handle_destroy_session
        make_done_state(fn.DestroySessionRequest(99), 8, cancel=False)
        await sender._handle_destroy_session(
            TLMessage(17, 0, tl.DestroySessionOk(99))
        )

        # _handle_destroy_auth_key
        make_done_state(fn.DestroyAuthKeyRequest(), 9, cancel=False)
        await sender._handle_destroy_auth_key(
            TLMessage(18, 0, tl.DestroyAuthKeyNone())
        )

    async def test_handle_container_isolates_exceptions_and_propagates_cancelled_error(
        self,
    ):
        sender = self._make_sender()
        processed = []

        async def fake_process(msg):
            processed.append(msg.msg_id)
            if msg.msg_id == 2:
                raise RuntimeError("corrupt inner message")

        container = TLMessage(
            100,
            0,
            MessageContainer(
                [
                    TLMessage(1, 0, object()),
                    TLMessage(2, 0, object()),
                    TLMessage(3, 0, object()),
                ]
            ),
        )
        with mock.patch.object(sender, "_process_message", side_effect=fake_process):
            await sender._handle_container(container)
        self.assertEqual(processed, [1, 2, 3])

        # CancelledError must propagate immediately
        processed_cancel = []

        async def fake_process_cancel(msg):
            processed_cancel.append(msg.msg_id)
            if msg.msg_id == 2:
                raise asyncio.CancelledError()

        with mock.patch.object(
            sender, "_process_message", side_effect=fake_process_cancel
        ):
            with self.assertRaises(asyncio.CancelledError):
                await sender._handle_container(container)
        self.assertEqual(processed_cancel, [1, 2])

    async def test_reconnect_cancelled_mid_disconnect_still_completes_disconnected_future(
        self,
    ):
        # Case A: _reconnect() fails with auto_reconnect=False and is cancelled inside
        # _disconnect()'s `await self._connection.disconnect()`, then sender.disconnect() runs.
        sender = self._make_sender(auto_reconnect=False, retries=0, delay=0)
        disc_entered = asyncio.Event()
        hold_disc = asyncio.Event()
        disc_calls = 0

        async def slow_conn_disconnect():
            nonlocal disc_calls
            disc_calls += 1
            if disc_calls == 2:
                # 1st call is at top of _reconnect(); 2nd call is inside _disconnect()
                disc_entered.set()
                await hold_disc.wait()

        conn = SimpleNamespace(_connected=True, disconnect=slow_conn_disconnect)
        with mock.patch.object(sender, "_connect", new=mock.AsyncMock()):
            await sender.connect(conn)

        # Create a real pending __disconnected future just like real _connect() does
        sender._MTProtoSender__disconnected = asyncio.get_running_loop().create_future()
        disconnected_shield = sender.disconnected
        self.assertFalse(sender._disconnected.done())

        sender._start_reconnect(OSError("link lost"))
        await asyncio.wait_for(disc_entered.wait(), timeout=1.0)

        # Calling sender.disconnect() cancels _reconnect_task mid-_disconnect()
        await asyncio.wait_for(sender.disconnect(), timeout=1.0)
        self.assertTrue(sender._disconnected.done())
        with self.assertRaises(OSError):
            await asyncio.wait_for(disconnected_shield, timeout=0.5)

        # Case B: _connection is already None while __disconnected is still pending
        sender2 = self._make_sender()
        sender2._connection = None
        sender2._MTProtoSender__disconnected = asyncio.get_running_loop().create_future()
        await sender2._disconnect()
        self.assertTrue(sender2._disconnected.done())
        self.assertIsNone(await asyncio.wait_for(sender2.disconnected, timeout=0.5))

    async def test_disconnect_clears_user_connected_before_awaiting_reconnect_task(
        self,
    ):
        sender = self._make_sender(retries=3, delay=0.05)
        sender._user_connected = True
        sender._connection = SimpleNamespace(_connected=True, disconnect=mock.AsyncMock())

        connect_started = asyncio.Event()
        seen_user_connected_on_cancel = []
        second_start_called = False

        async def blocking_connect():
            connect_started.set()
            try:
                await asyncio.sleep(10)
            except asyncio.CancelledError:
                seen_user_connected_on_cancel.append(sender._user_connected)
                raise

        orig_reconnect = sender._reconnect

        async def spy_reconnect(err):
            nonlocal second_start_called
            try:
                await orig_reconnect(err)
            finally:
                # Right after _reconnect's finally sets _reconnecting = False,
                # simulate a concurrent loop calling _start_reconnect().
                second_start_called = True
                sender._start_reconnect(OSError("late race"))

        with mock.patch.object(sender, "_connect", side_effect=blocking_connect), mock.patch.object(
            sender, "_reconnect", side_effect=spy_reconnect
        ):
            sender._start_reconnect(OSError("initial"))
            await asyncio.wait_for(connect_started.wait(), timeout=1.0)
            await asyncio.wait_for(sender.disconnect(), timeout=1.0)

        self.assertEqual(seen_user_connected_on_cancel, [False])
        self.assertTrue(second_start_called)
        self.assertFalse(sender._user_connected)
        self.assertFalse(sender._reconnecting)
        self.assertIsNone(sender._reconnect_task)

    async def test_cancel_queued_and_pending_cancels_internal_and_keepalive_consumes_error(
        self,
    ):
        loop = asyncio.get_running_loop()
        loop_errors = []
        orig_handler = loop.get_exception_handler()
        loop.set_exception_handler(lambda l, ctx: loop_errors.append(ctx))
        self.addCleanup(loop.set_exception_handler, orig_handler)

        sender = self._make_sender()
        sender._user_connected = True
        sender._connection = SimpleNamespace(_connected=True, disconnect=mock.AsyncMock())

        rpc_state = RequestState(fn.PingRequest(10))
        ack_state = RequestState(tl.MsgsAck([100]))
        info_state = RequestState(tl.MsgsStateInfo(101, "\x01"))
        sender._send_queue.extend([rpc_state, ack_state, info_state])

        # Also enqueue an unawaited keepalive ping via _keepalive_ping()
        sender._keepalive_ping(777)
        self.assertEqual(sender._ping, 777)
        # Keep only a weakref or do NOT call .exception() on the keepalive future
        # so we genuinely prove _consume_future_exception suppresses unretrieved warnings.
        err = RuntimeError("fatal error")
        await sender._disconnect(error=err)

        # User TLRequest gets the error
        self.assertIs(rpc_state.future.exception(), err)
        # Internal service messages (non-TLRequest) are cancelled, not set_exception
        self.assertTrue(ack_state.future.cancelled())
        self.assertTrue(info_state.future.cancelled())

        # Drop local refs and force GC to verify zero "Future exception was never retrieved"
        del ack_state, info_state, rpc_state
        await asyncio.sleep(0)
        gc.collect()
        await asyncio.sleep(0)
        self.assertEqual(loop_errors, [])


# ---------------------------------------------------------------------------
# 4. _update_loop non-blocking FloodWaitError (flood_sleep_threshold=0)
# ---------------------------------------------------------------------------


class _UpdateAndUserClient(UpdateMethods, UserMethods):
    def __init__(self, sender, *, flood_sleep_threshold=60):
        self._sender = sender
        self._loop = None
        self._log = _Loggers(logging.getLogger("test.ratko_tl.update_flood"))
        self.flood_sleep_threshold = flood_sleep_threshold
        self._flood_waited_requests = {}
        self._no_updates = False
        self._request_retries = 5
        self._raise_last_call_error = False
        self._last_request = 0.0
        self._catch_up = False
        self._authorized = True
        self._updates_error = None
        self._sequential_updates = True
        self._event_handler_tasks = set()
        self._entity_cache_limit = 5000
        self._updates_queue = asyncio.Queue()
        self._message_box = MessageBox(self._log["messagebox"])
        self._mb_entity_cache = EntityCache()
        self.session = MemorySession()
        self._connected = True

    def is_connected(self):
        return self._connected

    async def disconnect(self):
        self._connected = False

    def _save_states_and_entities(self):
        pass


class _ScriptedSender:
    def __init__(self, handler):
        self._handler = handler
        self.sent = []

    def send(self, request, ordered=False):
        self.sent.append(request)
        fut = asyncio.get_running_loop().create_future()
        outcome = self._handler(request)
        if isinstance(outcome, BaseException):
            fut.set_exception(outcome)
        else:
            fut.set_result(outcome)
        return fut


class UpdateLoopNonBlockingFloodWaitTests(unittest.IsolatedAsyncioTestCase):
    async def test_update_loop_does_not_sleep_on_channel_or_account_flood_wait(self):
        epoch_dt = datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc)
        chan_flood = 1001
        chan_ok = 2002

        def handler(req):
            if len(sender.sent) >= 3:
                client._connected = False
            if isinstance(req, fn.updates.GetDifferenceRequest):
                return errors.FloodWaitError(req, capture=25)
            if isinstance(req, fn.updates.GetChannelDifferenceRequest):
                if req.channel.channel_id == chan_flood:
                    return errors.FloodWaitError(req, capture=30)
                if req.channel.channel_id == chan_ok:
                    return tl.updates.ChannelDifferenceEmpty(pts=10, final=True, timeout=60)
            raise AssertionError(f"Unexpected request: {req!r}")

        sender = _ScriptedSender(handler)
        # Client default threshold is 60s (> 25s and > 30s) — without
        # flood_sleep_threshold=0 this would synchronously sleep inside _update_loop!
        client = _UpdateAndUserClient(sender, flood_sleep_threshold=60)
        client._message_box.set_state(
            tl.updates.State(pts=5, qts=0, date=epoch_dt, seq=1, unread_count=0),
            reset=False,
        )
        client._message_box.try_set_channel_state(chan_flood, 5)
        client._message_box.try_set_channel_state(chan_ok, 5)
        client._mb_entity_cache.extend(
            [],
            [
                tl.Channel(
                    id=chan_flood,
                    title="F",
                    photo=tl.ChatPhotoEmpty(),
                    date=epoch_dt,
                    access_hash=111,
                ),
                tl.Channel(
                    id=chan_ok,
                    title="OK",
                    photo=tl.ChatPhotoEmpty(),
                    date=epoch_dt,
                    access_hash=222,
                ),
            ],
        )
        client._message_box.try_begin_get_diff(ENTRY_ACCOUNT, "test")
        client._message_box.try_begin_get_diff(chan_flood, "test")
        client._message_box.try_begin_get_diff(chan_ok, "test")

        with mock.patch(
            "herokutl.client.users.asyncio.sleep", new_callable=mock.AsyncMock
        ) as sleep_mock:
            await asyncio.wait_for(client._update_loop(), timeout=1.0)

        sleep_mock.assert_not_awaited()
        self.assertEqual(len(sender.sent), 3)
        self.assertNotIn(ENTRY_ACCOUNT, client._message_box.getting_diff_for)
        self.assertNotIn(chan_flood, client._message_box.getting_diff_for)
        self.assertNotIn(chan_ok, client._message_box.getting_diff_for)
        self.assertEqual(client._message_box.map[chan_ok].pts, 10)

    async def test_update_loop_early_cached_flood_wait_raises_immediately_without_sleep(
        self,
    ):
        epoch_dt = datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc)
        sender = _ScriptedSender(lambda req: (_ for _ in ()).throw(AssertionError("should not send")))
        client = _UpdateAndUserClient(sender, flood_sleep_threshold=60)
        client._message_box.set_state(
            tl.updates.State(pts=5, qts=0, date=epoch_dt, seq=1, unread_count=0),
            reset=False,
        )
        client._message_box.try_begin_get_diff(ENTRY_ACCOUNT, "test")

        # Pre-seed the early flood-wait cache with 25s remaining (< client's 60s threshold)
        sample_req = fn.updates.GetDifferenceRequest(pts=5, date=epoch_dt, qts=0)
        now = 50_000.0
        client._flood_waited_requests[_flood_wait_key(sample_req)] = now + 25.0

        orig_end_diff = MessageBox.end_difference
        recorded_retry = []

        def spy_end_diff(mb_self, *, retry_after=None):
            recorded_retry.append(retry_after)
            client._connected = False
            return orig_end_diff(mb_self, retry_after=retry_after)

        with mock.patch("herokutl.client.users.time.time", return_value=now), mock.patch(
            "herokutl.client.users.asyncio.sleep", new_callable=mock.AsyncMock
        ) as sleep_mock, mock.patch.object(
            MessageBox, "end_difference", autospec=True, side_effect=spy_end_diff
        ):
            await asyncio.wait_for(client._update_loop(), timeout=1.0)

        sleep_mock.assert_not_awaited()
        self.assertEqual(sender.sent, [])
        self.assertEqual(recorded_retry, [25])


# ---------------------------------------------------------------------------
# 5. _dispatch_update / _dispatch_event mutation & filter/resolve isolation
# ---------------------------------------------------------------------------


class _DispatchClient(UpdateMethods):
    def __init__(self):
        self._log = _Loggers(logging.getLogger("test.ratko_tl.dispatch"))
        self._mb_entity_cache = EntityCache()
        self._mb_entity_cache.set_self_user(1, False, 1)
        self._conversations = defaultdict(set)
        self._event_builders = []
        self._connected = True

    @property
    def _self_id(self):
        return self._mb_entity_cache.self_id

    def is_connected(self):
        return self._connected


class _DummyEvent:
    pass


class _DummyBuilder:
    Event = _DummyEvent

    def __init__(self, *, resolved=True, resolve_fn=None, filter_fn=None):
        self.resolved = resolved
        self._resolve_fn = resolve_fn
        self._filter_fn = filter_fn

    @classmethod
    def build(cls, update, others=None, self_id=None):
        return _DummyEvent()

    async def resolve(self, client):
        if self._resolve_fn is not None:
            await self._resolve_fn(client)
        self.resolved = True

    def filter(self, event):
        if self._filter_fn is not None:
            return self._filter_fn(event)
        return event


class DispatchSafetyTests(unittest.IsolatedAsyncioTestCase):
    async def test_dispatch_update_snapshots_conversations_and_event_builders(self):
        client = _DispatchClient()
        visited_convs = []

        class FakeConv:
            def __init__(self, name, chat_id, *, mutate=False):
                self.name = name
                self.chat_id = chat_id
                self._custom = True
                self._mutate = mutate

            def _on_new_message(self, ev):
                pass

            def _on_edit(self, ev):
                pass

            def _on_read(self, ev):
                pass

            async def _check_custom(self, built):
                visited_convs.append(self.name)
                await asyncio.sleep(0)
                if self._mutate:
                    client._conversations[self.chat_id].discard(self)
                    client._conversations[999].add(FakeConv("added", 999))
                    del client._conversations[self.chat_id]

        c1 = FakeConv("c1", 1, mutate=True)
        c2 = FakeConv("c2", 1, mutate=False)
        c3 = FakeConv("c3", 2, mutate=False)
        client._conversations[1].update({c1, c2})
        client._conversations[2].add(c3)

        called_handlers = []

        async def h1(ev):
            called_handlers.append("h1")
            # Live mutation of _event_builders during dispatch
            client.remove_event_handler(h1)
            client._event_builders.append((_DummyBuilder(), h3))

        async def h2(ev):
            called_handlers.append("h2")

        async def h3(ev):
            called_handlers.append("h3")

        client._event_builders = [
            (_DummyBuilder(), h1),
            (_DummyBuilder(), h2),
        ]

        await client._dispatch_update(SimpleNamespace(_entities={}))

        self.assertEqual(set(visited_convs), {"c1", "c2", "c3"})
        # h2 was NOT skipped when h1 removed itself, and h3 added mid-dispatch did not run for this update
        self.assertEqual(called_handlers, ["h1", "h2"])

        # Same live-mutation safety for _dispatch_event
        called_event = []

        async def e1(ev):
            called_event.append("e1")
            client.remove_event_handler(e1)

        async def e2(ev):
            called_event.append("e2")

        client._event_builders = [
            (_DummyBuilder(), e1),
            (_DummyBuilder(), e2),
        ]
        await client._dispatch_event(_DummyEvent())
        self.assertEqual(called_event, ["e1", "e2"])

    async def test_dispatch_isolates_resolve_and_filter_errors_and_preserves_stop_and_cancel(
        self,
    ):
        for dispatch_kind in ("update", "event"):
            with self.subTest(dispatch=dispatch_kind):
                client = _DispatchClient()
                called = []

                async def bad_resolve(c):
                    raise RuntimeError("resolve boom")

                def bad_sync_filter(ev):
                    raise ValueError("sync filter boom")

                async def bad_async_filter(ev):
                    raise KeyError("async filter boom")

                async def h_bad_resolve(ev):
                    called.append("bad_resolve")

                async def h_bad_sync(ev):
                    called.append("bad_sync")

                async def h_bad_async(ev):
                    called.append("bad_async")

                async def h_ok_stop(ev):
                    called.append("ok_stop")
                    raise events.StopPropagation()

                async def h_after_stop(ev):
                    called.append("after_stop")

                client._event_builders = [
                    (_DummyBuilder(resolved=False, resolve_fn=bad_resolve), h_bad_resolve),
                    (_DummyBuilder(filter_fn=bad_sync_filter), h_bad_sync),
                    (_DummyBuilder(filter_fn=bad_async_filter), h_bad_async),
                    (_DummyBuilder(), h_ok_stop),
                    (_DummyBuilder(), h_after_stop),
                ]

                if dispatch_kind == "update":
                    await client._dispatch_update(SimpleNamespace(_entities={}))
                else:
                    await client._dispatch_event(_DummyEvent())

                self.assertEqual(called, ["ok_stop"])

                # CancelledError inside filter/callback must propagate
                async def cancel_filter(ev):
                    raise asyncio.CancelledError()

                async def h_cancel(ev):
                    pass

                client._event_builders = [
                    (_DummyBuilder(filter_fn=cancel_filter), h_cancel),
                ]
                with self.assertRaises(asyncio.CancelledError):
                    if dispatch_kind == "update":
                        await client._dispatch_update(SimpleNamespace(_entities={}))
                    else:
                        await client._dispatch_event(_DummyEvent())


# ---------------------------------------------------------------------------
# 6. MessageBox.load() clearing possible_gaps & getting_diff_for
# ---------------------------------------------------------------------------


class MessageBoxLoadResetTests(unittest.TestCase):
    def test_load_clears_possible_gaps_and_getting_diff_for(self):
        fake_loop = SimpleNamespace(time=lambda: 1000.0)
        with mock.patch(
            "herokutl._updates.messagebox.get_running_loop", return_value=fake_loop
        ):
            mb = MessageBox(logging.getLogger("test.ratko_tl.mb_load"))
            mb.possible_gaps[ENTRY_ACCOUNT] = PossibleGap(deadline=1000.5, updates=[])
            mb.possible_gaps[999] = PossibleGap(deadline=1000.5, updates=[])
            mb.getting_diff_for.add(ENTRY_ACCOUNT)
            mb.getting_diff_for.add(999)

            mb.load(
                SessionState(0, 0, False, 10, 0, 1700000000, 1, None),
                [ChannelState(123, 5)],
            )

            self.assertEqual(mb.possible_gaps, {})
            self.assertEqual(mb.getting_diff_for, set())
            self.assertIsNone(mb.get_difference())
            self.assertIsNone(mb.get_channel_difference(EntityCache()))
            self.assertGreater(mb.check_deadlines(), 1000.0)


# ---------------------------------------------------------------------------
# 7. Exported senders & CDN lifecycle
# ---------------------------------------------------------------------------


class _ExportTestClient(TelegramBaseClient):
    def __init__(self):
        self._log = _Loggers(logging.getLogger("test.ratko_tl.export"))
        self.session = MemorySession()
        self.session.set_dc(2, "149.154.167.51", 443)
        self.api_id = 12345
        self.api_hash = "0123456789abcdef0123456789abcdef"
        self._use_ipv6 = False
        self._proxy = None
        self._local_addr = None
        self._timeout = 5
        self._connection = mock.Mock(return_value="mock-conn")
        self._init_request = fn.InitConnectionRequest(
            api_id=self.api_id,
            device_model="PC",
            system_version="1.0",
            app_version="1.0",
            lang_code="en",
            system_lang_code="en",
            lang_pack="",
            query=None,
        )
        self._borrowed_senders = {}
        self._borrow_sender_lock = asyncio.Lock()
        self._exported_sessions = {}
        self._sender = SimpleNamespace(auth_key=AuthKey(b"M" * 256))
        self.rpc_handler = None

    async def __call__(self, request, ordered=False, flood_sleep_threshold=None):
        return await self.rpc_handler(request)

    async def _update_loop(self):
        pass

    async def _handle_auto_reconnect(self):
        pass

    async def _get_dc(self, dc_id, cdn=False):
        return SimpleNamespace(id=dc_id, ip_address=f"10.0.0.{dc_id}", port=443)


class ExportedSendersAndCdnTests(unittest.IsolatedAsyncioTestCase):
    async def test_create_exported_sender_disconnects_on_export_or_import_error(self):
        # Case A: ExportAuthorizationRequest fails (e.g. DcIdInvalidError)
        client = _ExportTestClient()
        created = []

        class FakeSender:
            def __init__(self, auth_key, *, loggers):
                self.connect = mock.AsyncMock()
                self.disconnect = mock.AsyncMock()
                self.send = mock.AsyncMock()
                created.append(self)

        async def fail_export(req):
            raise errors.DcIdInvalidError(req)

        client.rpc_handler = fail_export
        with mock.patch(
            "herokutl.client.telegrambaseclient.MTProtoSender", side_effect=FakeSender
        ):
            with self.assertRaises(errors.DcIdInvalidError):
                await client._create_exported_sender(4)

        self.assertEqual(len(created), 1)
        created[0].connect.assert_awaited_once()
        created[0].disconnect.assert_awaited_once()

        # Case B: ImportAuthorizationRequest via sender.send() fails
        created.clear()

        class FakeSenderImportFail(FakeSender):
            def __init__(self, auth_key, *, loggers):
                super().__init__(auth_key, loggers=loggers)
                self.send = mock.AsyncMock(side_effect=RuntimeError("import failed"))

        async def ok_export(req):
            return SimpleNamespace(id=1, bytes=b"auth-bytes")

        client.rpc_handler = ok_export
        with mock.patch(
            "herokutl.client.telegrambaseclient.MTProtoSender",
            side_effect=FakeSenderImportFail,
        ):
            with self.assertRaises(RuntimeError):
                await client._create_exported_sender(4)

        self.assertEqual(len(created), 1)
        created[0].disconnect.assert_awaited_once()

    async def test_borrow_exported_sender_reconnects_or_recreates_on_dead_auth_key(self):
        client = _ExportTestClient()

        # Case A: cached sender disconnected in background with valid auth_key -> reconnects
        valid_sender = SimpleNamespace(
            dc_id=4,
            auth_key=AuthKey(b"A" * 256),
            _connected_flag=False,
            _disconnected=asyncio.get_running_loop().create_future(),
            connect=mock.AsyncMock(),
            disconnect=mock.AsyncMock(),
        )
        valid_sender._disconnected.set_result(None)
        valid_sender.is_connected = lambda: valid_sender._connected_flag

        async def mark_connected(conn):
            valid_sender._connected_flag = True

        valid_sender.connect.side_effect = mark_connected

        state_a = _ExportState()
        state_a._connected = True  # stale flag despite background disconnect!
        client._borrowed_senders[4] = (state_a, valid_sender)

        borrowed = await client._borrow_exported_sender(4)
        self.assertIs(borrowed, valid_sender)
        valid_sender.connect.assert_awaited_once()
        self.assertEqual(state_a._n, 1)
        self.assertTrue(state_a._connected)
        await client._return_exported_sender(valid_sender)
        self.assertEqual(state_a._n, 0)

        # Case B: cached sender failed with AuthKeyNotFound -> recreated cleanly
        broken_fut = asyncio.get_running_loop().create_future()
        broken_fut.set_exception(errors.AuthKeyNotFound())
        broken_sender = SimpleNamespace(
            dc_id=4,
            auth_key=AuthKey(b"B" * 256),
            is_connected=lambda: False,
            _disconnected=broken_fut,
            disconnect=mock.AsyncMock(),
            connect=mock.AsyncMock(),
        )
        old_state = _ExportState()
        old_state.add_borrow()  # simulate active caller still holding broken_sender
        client._borrowed_senders[4] = (old_state, broken_sender)

        fresh_sender = SimpleNamespace(
            dc_id=4,
            auth_key=AuthKey(b"N" * 256),
            is_connected=lambda: True,
            disconnect=mock.AsyncMock(),
        )
        with mock.patch.object(
            client, "_create_exported_sender", new=mock.AsyncMock(return_value=fresh_sender)
        ) as create_mock:
            got = await client._borrow_exported_sender(4)

        self.assertIs(got, fresh_sender)
        broken_sender.disconnect.assert_awaited_once()
        create_mock.assert_awaited_once_with(4)
        new_state, stored = client._borrowed_senders[4]
        self.assertIs(stored, fresh_sender)
        self.assertEqual(new_state._n, 1)

        # Returning the old replaced sender must NOT corrupt new_state's borrow count
        await client._return_exported_sender(broken_sender)
        self.assertEqual(new_state._n, 1)
        await client._return_exported_sender(fresh_sender)
        self.assertEqual(new_state._n, 0)

        # Case C: cached sender has empty/cleared auth_key -> recreated cleanly
        no_key_sender = SimpleNamespace(
            dc_id=5,
            auth_key=AuthKey(None),
            is_connected=lambda: False,
            _disconnected=None,
            disconnect=mock.AsyncMock(),
        )
        client._borrowed_senders[5] = (_ExportState(), no_key_sender)
        fresh_5 = SimpleNamespace(
            dc_id=5,
            auth_key=AuthKey(b"5" * 256),
            is_connected=lambda: True,
            disconnect=mock.AsyncMock(),
        )
        with mock.patch.object(
            client, "_create_exported_sender", new=mock.AsyncMock(return_value=fresh_5)
        ) as create_5:
            got5 = await client._borrow_exported_sender(5)
        self.assertIs(got5, fresh_5)
        no_key_sender.disconnect.assert_awaited_once()
        create_5.assert_awaited_once_with(5)

        # Case D: reconnect failure leaves state._connected = False and _n unchanged
        fail_sender = SimpleNamespace(
            dc_id=6,
            auth_key=AuthKey(b"6" * 256),
            is_connected=lambda: False,
            _disconnected=None,
            disconnect=mock.AsyncMock(),
            connect=mock.AsyncMock(side_effect=OSError("connect failed")),
        )
        state_6 = _ExportState()
        state_6._connected = True
        client._borrowed_senders[6] = (state_6, fail_sender)
        with self.assertRaises(OSError):
            await client._borrow_exported_sender(6)
        self.assertFalse(state_6._connected)
        self.assertEqual(state_6._n, 0)

    async def test_download_file_migrate_returns_previous_exported_sender_and_guards_failure(
        self,
    ):
        # Case A: previously borrowed DC 2 -> FileMigrateError(4) -> returns DC 2, borrows DC 4, then returns DC 4 on close
        returned = []
        borrowed_dcs = []
        sender_dc2 = SimpleNamespace(dc_id=2)
        sender_dc4 = SimpleNamespace(dc_id=4)
        senders = {2: sender_dc2, 4: sender_dc4}

        class FakeDownloadClient:
            def __init__(self):
                self._log = _Loggers(logging.getLogger("test.ratko_tl.dl"))
                self._sender = SimpleNamespace(dc_id=1)
                self.session = SimpleNamespace(dc_id=1)
                self._mb_entity_cache = EntityCache()
                self.calls = 0

            async def _borrow_exported_sender(self, dc_id):
                borrowed_dcs.append(dc_id)
                return senders[dc_id]

            async def _return_exported_sender(self, sender):
                returned.append(sender.dc_id)

            async def _call(self, sender, request):
                self.calls += 1
                if sender is sender_dc2:
                    raise errors.FileMigrateError(request, capture=4)
                return types_file(b"ok-bytes")

        def types_file(data):
            return SimpleNamespace(bytes=data)

        dl_client = FakeDownloadClient()
        it = _DirectDownloadIter(
            dl_client,
            1,
            file=tl.InputFileLocation(1, 2, 3, b"ref"),
            dc_id=2,
            offset=0,
            stride=4096,
            chunk_size=4096,
            request_size=4096,
            file_size=8,
            msg_data=None,
        )
        await it._init(
            file=tl.InputFileLocation(1, 2, 3, b"ref"),
            dc_id=2,
            offset=0,
            stride=4096,
            chunk_size=4096,
            request_size=4096,
            file_size=8,
            msg_data=None,
        )
        data = await it._request()
        self.assertEqual(data, b"ok-bytes")
        self.assertEqual(borrowed_dcs, [2, 4])
        self.assertEqual(returned, [2])
        await it.close()
        self.assertEqual(returned, [2, 4])

        # Case B: borrowing e.new_dc fails after returning DC 2 -> close() must NOT double-return DC 2
        returned_b = []

        class FailingMigrateClient(FakeDownloadClient):
            async def _borrow_exported_sender(self, dc_id):
                if dc_id == 4:
                    raise ConnectionError("dc4 unreachable")
                return senders[dc_id]

            async def _return_exported_sender(self, sender):
                returned_b.append(sender.dc_id)

        dl_client_b = FailingMigrateClient()
        it_b = _DirectDownloadIter(
            dl_client_b,
            1,
            file=tl.InputFileLocation(1, 2, 3, b"ref"),
            dc_id=2,
            offset=0,
            stride=4096,
            chunk_size=4096,
            request_size=4096,
            file_size=8,
            msg_data=None,
        )
        await it_b._init(
            file=tl.InputFileLocation(1, 2, 3, b"ref"),
            dc_id=2,
            offset=0,
            stride=4096,
            chunk_size=4096,
            request_size=4096,
            file_size=8,
            msg_data=None,
        )
        with self.assertRaises(ConnectionError):
            await it_b._request()
        self.assertEqual(returned_b, [2])
        self.assertFalse(it_b._exported)
        self.assertIsNone(it_b._sender)
        await it_b.close()
        self.assertEqual(returned_b, [2])

    async def test_download_file_migrate_cancel_while_waiting_lock_still_returns_old_sender_on_close(
        self,
    ):
        client = _ExportTestClient()
        client.session.set_dc(1, "10.0.0.1", 443)
        client._mb_entity_cache = EntityCache()

        sender_dc2 = SimpleNamespace(
            dc_id=2,
            auth_key=AuthKey(b"2" * 256),
            is_connected=lambda: True,
            disconnect=mock.AsyncMock(),
        )
        state_dc2 = _ExportState()
        state_dc2.add_borrow()
        client._borrowed_senders[2] = (state_dc2, sender_dc2)

        return_blocked = asyncio.Event()
        orig_return = client._return_exported_sender

        async def spy_return(sender):
            return_blocked.set()
            return await orig_return(sender)

        async def fake_call(sender, request):
            raise errors.FileMigrateError(request, capture=4)

        client._return_exported_sender = spy_return
        client._call = fake_call

        it = _DirectDownloadIter(
            client,
            1,
            file=tl.InputFileLocation(1, 2, 3, b"ref"),
            dc_id=2,
            offset=0,
            stride=4096,
            chunk_size=4096,
            request_size=4096,
            file_size=8,
            msg_data=None,
        )
        it.request = fn.upload.GetFileRequest(
            tl.InputFileLocation(1, 2, 3, b"ref"), offset=0, limit=4096
        )
        it._client = client
        it._sender = sender_dc2
        it._exported = True
        it._timed_out = False
        it._msg_data = None
        it._cdn_redirect = None

        # Hold _borrow_sender_lock so _return_exported_sender(sender_dc2) blocks on lock
        async with client._borrow_sender_lock:
            req_task = asyncio.create_task(it._request())
            await asyncio.wait_for(return_blocked.wait(), timeout=1.0)
            await asyncio.sleep(0)
            req_task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await req_task

        # Because cancellation happened before _return_exported_sender completed,
        # _sender/_exported remain intact and state_dc2._n is still 1.
        self.assertIs(it._sender, sender_dc2)
        self.assertTrue(it._exported)
        self.assertEqual(state_dc2._n, 1)

        # close() returns sender_dc2 cleanly with zero borrow leak!
        await it.close()
        self.assertEqual(state_dc2._n, 0)
        self.assertIsNone(it._sender)

    async def test_get_cdn_client_does_not_overwrite_cdn_auth_key_with_main_dc_key(self):
        main_key = AuthKey(b"M" * 256)
        cdn_key = AuthKey(b"C" * 256)
        created_clients = []

        class FakeCdnSubClient(_ExportTestClient):
            def __init__(self, session, api_id, api_hash, **kwargs):
                self.session = session
                self.api_id = api_id
                self.api_hash = api_hash
                self._sender = SimpleNamespace(
                    auth_key=session.auth_key,
                    connect=mock.AsyncMock(),
                )
                created_clients.append(self)

        client = FakeCdnSubClient.__new__(FakeCdnSubClient)
        _ExportTestClient.__init__(client)
        client._sender = SimpleNamespace(auth_key=main_key)

        cdn_redirect = SimpleNamespace(dc_id=203)

        # First call: fresh CDN session must start with auth_key=None, NOT main_key
        cdn_client_1 = await client._get_cdn_client(cdn_redirect)
        session = client._exported_sessions[203]
        self.assertIsNone(session.auth_key)
        self.assertNotEqual(session.auth_key, main_key)
        cdn_client_1._sender.connect.assert_awaited_once()

        # Simulate CDN auth key persisted on first connect
        session.auth_key = cdn_key

        # Second call: cached CDN auth_key must be preserved and passed to new CDN client
        cdn_client_2 = await client._get_cdn_client(cdn_redirect)
        self.assertEqual(session.auth_key, cdn_key)
        self.assertEqual(cdn_client_2._sender.auth_key, cdn_key)
        self.assertNotEqual(session.auth_key, main_key)


if __name__ == "__main__":
    unittest.main()
