import asyncio
import logging
import unittest
from unittest import mock

from herokutl import errors
from herokutl.client.users import (
    UserMethods,
    _FLOOD_WAIT_MAX_ENTRIES,
    _FLOOD_WAIT_PRUNE_THRESHOLD,
    _flood_wait_key,
    _record_flood_wait,
)
from herokutl.tl import functions as fn, types as tl


class _Loggers(dict):
    def __init__(self, base):
        super().__init__()
        self._base = base

    def __missing__(self, key):
        return self._base.getChild(key)


class _DummySession:
    def process_entities(self, result):
        pass


class _ScriptedSender:
    """Returns pre-programmed futures (results or exceptions) for each send()."""

    def __init__(self, handler):
        self._handler = handler
        self.sent = []

    def send(self, request, ordered=False):
        self.sent.append(request)
        loop = asyncio.get_running_loop()
        fut = loop.create_future()
        try:
            outcome = self._handler(request)
        except BaseException as exc:
            fut.set_exception(exc)
        else:
            if isinstance(outcome, BaseException):
                fut.set_exception(outcome)
            else:
                fut.set_result(outcome)
        return fut


class _DummyClient(UserMethods):
    def __init__(
        self,
        sender,
        *,
        flood_sleep_threshold=60,
        request_retries=5,
        no_updates=False,
    ):
        self._sender = sender
        self._loop = None
        self.flood_sleep_threshold = flood_sleep_threshold
        self._flood_waited_requests = {}
        self._no_updates = no_updates
        self._request_retries = request_retries
        self._raise_last_call_error = False
        self._last_request = 0.0
        self._log = _Loggers(logging.getLogger("test.ratko_tl.flood_wait"))
        self.session = _DummySession()

    async def get_input_entity(self, peer):
        return peer


class FloodWaitKeyTests(unittest.TestCase):
    def test_flood_wait_key_across_peer_channel_to_peer_chat_id_self_and_global(self):
        # peer attribute: EditMessageRequest & SendMessageRequest
        edit_chan = fn.messages.EditMessageRequest(
            peer=tl.InputPeerChannel(channel_id=101, access_hash=11),
            id=1,
            message="hi",
        )
        self.assertEqual(
            _flood_wait_key(edit_chan),
            (edit_chan.CONSTRUCTOR_ID, ("channel", 101)),
        )

        send_user = fn.messages.SendMessageRequest(
            peer=tl.InputPeerUser(user_id=202, access_hash=22),
            message="hi",
            random_id=1,
        )
        self.assertEqual(
            _flood_wait_key(send_user),
            (send_user.CONSTRUCTOR_ID, ("user", 202)),
        )

        send_chat = fn.messages.SendMessageRequest(
            peer=tl.InputPeerChat(chat_id=303),
            message="hi",
            random_id=2,
        )
        self.assertEqual(
            _flood_wait_key(send_chat),
            (send_chat.CONSTRUCTOR_ID, ("chat", 303)),
        )

        send_self = fn.messages.SendMessageRequest(
            peer=tl.InputPeerSelf(),
            message="note",
            random_id=3,
        )
        self.assertEqual(
            _flood_wait_key(send_self),
            (send_self.CONSTRUCTOR_ID, ("self",)),
        )

        # channel attribute: GetChannelDifferenceRequest & GetAdminLogRequest
        chan_diff = fn.updates.GetChannelDifferenceRequest(
            channel=tl.InputChannel(channel_id=404, access_hash=44),
            filter=tl.ChannelMessagesFilterEmpty(),
            pts=1,
            limit=10,
        )
        self.assertEqual(
            _flood_wait_key(chan_diff),
            (chan_diff.CONSTRUCTOR_ID, ("channel", 404)),
        )

        admin_log = fn.channels.GetAdminLogRequest(
            channel=tl.InputChannel(channel_id=505, access_hash=55),
            q="",
            max_id=0,
            min_id=0,
            limit=10,
        )
        self.assertEqual(
            _flood_wait_key(admin_log),
            (admin_log.CONSTRUCTOR_ID, ("channel", 505)),
        )

        # to_peer attribute: ForwardMessagesRequest (prefers destination to_peer over from_peer)
        fwd = fn.messages.ForwardMessagesRequest(
            from_peer=tl.InputPeerChannel(channel_id=600, access_hash=60),
            id=[1],
            to_peer=tl.InputPeerChannel(channel_id=601, access_hash=61),
            random_id=[99],
        )
        self.assertEqual(
            _flood_wait_key(fwd),
            (fwd.CONSTRUCTOR_ID, ("channel", 601)),
        )

        # chat_id attribute (int): GetFullChatRequest
        full_chat = fn.messages.GetFullChatRequest(chat_id=707)
        self.assertEqual(
            _flood_wait_key(full_chat),
            (full_chat.CONSTRUCTOR_ID, ("chat_id", 707)),
        )

        # Global request without peer/channel/to_peer/chat_id: bare CONSTRUCTOR_ID
        get_state = fn.updates.GetStateRequest()
        self.assertEqual(_flood_wait_key(get_state), get_state.CONSTRUCTOR_ID)
        self.assertIsInstance(_flood_wait_key(get_state), int)

        # Invoke* wrappers unwrap to underlying request key (including nested wrappers)
        wrapped = fn.InvokeWithoutUpdatesRequest(edit_chan)
        self.assertEqual(_flood_wait_key(wrapped), _flood_wait_key(edit_chan))

        takeout_wrapped = fn.InvokeWithTakeoutRequest(takeout_id=42, query=edit_chan)
        self.assertEqual(_flood_wait_key(takeout_wrapped), _flood_wait_key(edit_chan))

        nested_wrapped = fn.InvokeWithTakeoutRequest(
            takeout_id=42,
            query=fn.InvokeWithoutUpdatesRequest(edit_chan),
        )
        self.assertEqual(_flood_wait_key(nested_wrapped), _flood_wait_key(edit_chan))

        # Non-wrapper request with string .query is NOT unwrapped
        inline_req = fn.messages.GetInlineBotResultsRequest(
            bot=tl.InputUser(user_id=900, access_hash=9),
            peer=tl.InputPeerChannel(channel_id=901, access_hash=91),
            query="hello",
            offset="",
        )
        self.assertEqual(
            _flood_wait_key(inline_req),
            (inline_req.CONSTRUCTOR_ID, ("channel", 901)),
        )


class FloodWaitScopingAsyncTests(unittest.IsolatedAsyncioTestCase):
    async def test_channel_flood_wait_does_not_block_other_peers_but_caches_same_channel(
        self,
    ):
        chan_a = tl.InputPeerChannel(channel_id=1001, access_hash=1)
        user_b = tl.InputPeerUser(user_id=2002, access_hash=2)
        chan_c = tl.InputPeerChannel(channel_id=3003, access_hash=3)

        def handler(req):
            if getattr(req, "peer", None) == chan_a:
                return errors.FloodWaitError(request=req, capture=120)
            return "ok"

        sender = _ScriptedSender(handler)
        client = _DummyClient(sender, flood_sleep_threshold=60)
        now = 10_000.0

        with mock.patch("herokutl.client.users.time.time", return_value=now), mock.patch(
            "herokutl.client.users.asyncio.sleep", new_callable=mock.AsyncMock
        ) as sleep_mock:
            # 1. EditMessageRequest on Channel A triggers FloodWaitError(120) > 60 -> raises
            req_a1 = fn.messages.EditMessageRequest(peer=chan_a, id=1, message="a1")
            with self.assertRaises(errors.FloodWaitError) as ctx:
                await client(req_a1)
            self.assertEqual(ctx.exception.seconds, 120)
            sleep_mock.assert_not_awaited()

            expected_key_a = (req_a1.CONSTRUCTOR_ID, ("channel", 1001))
            self.assertIn(expected_key_a, client._flood_waited_requests)
            self.assertNotIn(req_a1.CONSTRUCTOR_ID, client._flood_waited_requests)

            # 2. EditMessageRequest on PM User B succeeds without sleeping or raising
            req_b = fn.messages.EditMessageRequest(peer=user_b, id=2, message="b")
            self.assertEqual(await client(req_b), "ok")
            sleep_mock.assert_not_awaited()

            # 3. EditMessageRequest on Channel C succeeds without sleeping or raising
            req_c = fn.messages.EditMessageRequest(peer=chan_c, id=3, message="c")
            self.assertEqual(await client(req_c), "ok")
            sleep_mock.assert_not_awaited()
            self.assertEqual(len(sender.sent), 3)

            # 4. Second EditMessageRequest on Channel A hits the cached flood wait BEFORE send()
            req_a2 = fn.messages.EditMessageRequest(peer=chan_a, id=4, message="a2")
            with self.assertRaises(errors.FloodWaitError) as ctx2:
                await client(req_a2)
            self.assertEqual(ctx2.exception.seconds, 120)
            sleep_mock.assert_not_awaited()
            # Must not have sent req_a2 over the network
            self.assertEqual(len(sender.sent), 3)

            # 5. Same Channel A with flood_sleep_threshold=150 sleeps early and sends
            sender._handler = lambda req: "recovered"
            req_a3 = fn.messages.EditMessageRequest(peer=chan_a, id=5, message="a3")
            self.assertEqual(
                await client(req_a3, flood_sleep_threshold=150), "recovered"
            )
            sleep_mock.assert_awaited_once_with(120)
            self.assertNotIn(expected_key_a, client._flood_waited_requests)
            self.assertEqual(len(sender.sent), 4)

    async def test_no_updates_wrapper_preserves_per_peer_flood_wait_key(self):
        chan_a = tl.InputPeerChannel(channel_id=1111, access_hash=1)
        chan_b = tl.InputPeerChannel(channel_id=2222, access_hash=2)

        def handler(req):
            inner = (
                req.query
                if isinstance(req, fn.InvokeWithoutUpdatesRequest)
                else req
            )
            if inner.peer == chan_a:
                return errors.FloodWaitError(request=req, capture=90)
            return "ok"

        sender = _ScriptedSender(handler)
        client = _DummyClient(sender, flood_sleep_threshold=60, no_updates=True)

        with mock.patch(
            "herokutl.client.users.time.time", return_value=20_000.0
        ), mock.patch(
            "herokutl.client.users.asyncio.sleep", new_callable=mock.AsyncMock
        ) as sleep_mock:
            req_a = fn.messages.EditMessageRequest(peer=chan_a, id=1, message="a")
            with self.assertRaises(errors.FloodWaitError):
                await client(req_a)

            # Stored under unwrapped per-channel key
            self.assertIn(
                (req_a.CONSTRUCTOR_ID, ("channel", 1111)),
                client._flood_waited_requests,
            )
            # Channel B is unaffected
            req_b = fn.messages.EditMessageRequest(peer=chan_b, id=2, message="b")
            self.assertEqual(await client(req_b), "ok")
            # Second call to Channel A hits cache without sending
            with self.assertRaises(errors.FloodWaitError):
                await client(req_a)
            self.assertEqual(len(sender.sent), 2)
            sleep_mock.assert_not_awaited()

    async def test_global_request_still_scoped_by_constructor_id(self):
        calls = 0

        def handler(req):
            nonlocal calls
            calls += 1
            return errors.FloodWaitError(request=req, capture=80)

        sender = _ScriptedSender(handler)
        client = _DummyClient(sender, flood_sleep_threshold=60)

        with mock.patch(
            "herokutl.client.users.time.time", return_value=30_000.0
        ), mock.patch(
            "herokutl.client.users.asyncio.sleep", new_callable=mock.AsyncMock
        ):
            req = fn.updates.GetStateRequest()
            with self.assertRaises(errors.FloodWaitError):
                await client(req)
            self.assertIn(req.CONSTRUCTOR_ID, client._flood_waited_requests)

            # Second global call hits cached CONSTRUCTOR_ID without sending again
            with self.assertRaises(errors.FloodWaitError):
                await client(fn.updates.GetStateRequest())
            self.assertEqual(calls, 1)

    async def test_per_call_flood_sleep_threshold_zero_raises_immediately(self):
        chan = tl.InputPeerChannel(channel_id=4001, access_hash=1)
        sender = _ScriptedSender(
            lambda req: errors.FloodWaitError(request=req, capture=10)
        )
        client = _DummyClient(sender, flood_sleep_threshold=60)

        with mock.patch(
            "herokutl.client.users.time.time", return_value=40_000.0
        ), mock.patch(
            "herokutl.client.users.asyncio.sleep", new_callable=mock.AsyncMock
        ) as sleep_mock:
            req = fn.messages.EditMessageRequest(peer=chan, id=1, message="x")
            with self.assertRaises(errors.FloodWaitError) as ctx:
                await client(req, flood_sleep_threshold=0)
            self.assertEqual(ctx.exception.seconds, 10)
            sleep_mock.assert_not_awaited()
            self.assertEqual(len(sender.sent), 1)

    async def test_per_call_flood_sleep_threshold_sleeps_when_client_threshold_zero(
        self,
    ):
        chan = tl.InputPeerChannel(channel_id=4002, access_hash=2)
        attempts = 0

        def handler(req):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                return errors.FloodWaitError(request=req, capture=10)
            return "sent_after_sleep"

        sender = _ScriptedSender(handler)
        client = _DummyClient(sender, flood_sleep_threshold=0)

        with mock.patch(
            "herokutl.client.users.time.time", return_value=50_000.0
        ), mock.patch(
            "herokutl.client.users.asyncio.sleep", new_callable=mock.AsyncMock
        ) as sleep_mock:
            req = fn.messages.EditMessageRequest(peer=chan, id=1, message="y")
            result = await client(req, flood_sleep_threshold=10)
            self.assertEqual(result, "sent_after_sleep")
            sleep_mock.assert_awaited_once_with(10)
            self.assertEqual(attempts, 2)

    async def test_slow_mode_wait_not_cached_and_respects_per_call_threshold(self):
        chan = tl.InputPeerChannel(channel_id=4003, access_hash=3)
        sender = _ScriptedSender(
            lambda req: errors.SlowModeWaitError(request=req, capture=15)
        )
        client = _DummyClient(sender, flood_sleep_threshold=60)

        with mock.patch(
            "herokutl.client.users.asyncio.sleep", new_callable=mock.AsyncMock
        ) as sleep_mock:
            req = fn.messages.SendMessageRequest(
                peer=chan, message="slow", random_id=1
            )
            with self.assertRaises(errors.SlowModeWaitError) as ctx:
                await client(req, flood_sleep_threshold=0)
            self.assertEqual(ctx.exception.seconds, 15)
            sleep_mock.assert_not_awaited()
            self.assertEqual(client._flood_waited_requests, {})

    async def test_expired_entries_popped_on_read_and_pruned_and_capped_on_insert(self):
        chan = tl.InputPeerChannel(channel_id=5001, access_hash=1)
        sender = _ScriptedSender(lambda req: "ok")
        client = _DummyClient(sender, flood_sleep_threshold=60)
        req = fn.messages.EditMessageRequest(peer=chan, id=1, message="z")
        key = _flood_wait_key(req)

        # 1. Expired entry is popped on read without sleeping
        client._flood_waited_requests[key] = 900.0
        with mock.patch(
            "herokutl.client.users.time.time", return_value=1000.0
        ), mock.patch(
            "herokutl.client.users.asyncio.sleep", new_callable=mock.AsyncMock
        ) as sleep_mock:
            self.assertEqual(await client(req), "ok")
            self.assertNotIn(key, client._flood_waited_requests)
            sleep_mock.assert_not_awaited()

        # 2. Inserting after >= _FLOOD_WAIT_PRUNE_THRESHOLD expired entries prunes them
        table = {}
        now = 2000.0
        for cid in range(1, _FLOOD_WAIT_PRUNE_THRESHOLD + 20):
            table[(req.CONSTRUCTOR_ID, ("channel", cid))] = now - 10.0  # expired
        # Also add one still-active entry
        active_key = (req.CONSTRUCTOR_ID, ("channel", 999_999))
        table[active_key] = now + 500.0

        fresh_req = fn.messages.EditMessageRequest(
            peer=tl.InputPeerChannel(channel_id=888_888, access_hash=1),
            id=1,
            message="fresh",
        )
        _record_flood_wait(table, fresh_req, 30, now=now)
        self.assertEqual(len(table), 2)
        self.assertIn(active_key, table)
        self.assertIn(_flood_wait_key(fresh_req), table)

        # 3. Non-expired entries are capped at _FLOOD_WAIT_MAX_ENTRIES, evicting oldest
        capped = {}
        total = _FLOOD_WAIT_MAX_ENTRIES + 50
        for cid in range(total):
            r = fn.messages.EditMessageRequest(
                peer=tl.InputPeerChannel(channel_id=cid, access_hash=1),
                id=1,
                message="cap",
            )
            _record_flood_wait(capped, r, 3600, now=now)

        self.assertEqual(len(capped), _FLOOD_WAIT_MAX_ENTRIES)
        # Oldest 50 entries (0..49) evicted; newest 512 entries (50..total-1) retained
        for cid in range(50):
            self.assertNotIn((req.CONSTRUCTOR_ID, ("channel", cid)), capped)
        for cid in range(50, total):
            self.assertIn((req.CONSTRUCTOR_ID, ("channel", cid)), capped)

        # 4. Recording seconds <= 0 does not insert or evict live entries at cap
        snapshot = dict(capped)
        zero_req = fn.messages.EditMessageRequest(
            peer=tl.InputPeerChannel(channel_id=9_999_999, access_hash=1),
            id=1,
            message="zero",
        )
        _record_flood_wait(capped, zero_req, 0, now=now)
        _record_flood_wait(capped, zero_req, -5, now=now)
        self.assertEqual(capped, snapshot)
        self.assertNotIn(_flood_wait_key(zero_req), capped)

    async def test_pre_call_diff_boundary_and_conditional_pop_preserves_newer_due(self):
        chan = tl.InputPeerChannel(channel_id=6001, access_hash=1)
        sender = _ScriptedSender(lambda req: "ok")
        client = _DummyClient(sender, flood_sleep_threshold=60)
        req = fn.messages.EditMessageRequest(peer=chan, id=1, message="b")
        key = _flood_wait_key(req)
        now = 10_000.0

        # diff == 3 is ignored (popped without sleeping)
        client._flood_waited_requests[key] = now + 3.0
        with mock.patch(
            "herokutl.client.users.time.time", return_value=now
        ), mock.patch(
            "herokutl.client.users.asyncio.sleep", new_callable=mock.AsyncMock
        ) as sleep_mock:
            self.assertEqual(await client(req), "ok")
            sleep_mock.assert_not_awaited()
            self.assertNotIn(key, client._flood_waited_requests)

        # diff == 4 sleeps for 4s and pops when due is unchanged
        client._flood_waited_requests[key] = now + 4.0
        with mock.patch(
            "herokutl.client.users.time.time", return_value=now
        ), mock.patch(
            "herokutl.client.users.asyncio.sleep", new_callable=mock.AsyncMock
        ) as sleep_mock:
            self.assertEqual(await client(req), "ok")
            sleep_mock.assert_awaited_once_with(4)
            self.assertNotIn(key, client._flood_waited_requests)

        # Conditional pop preserves a newer due written concurrently during sleep
        original_due = now + 10.0
        newer_due = now + 120.0
        client._flood_waited_requests[key] = original_due

        async def sleep_and_bump(delay):
            client._flood_waited_requests[key] = newer_due

        with mock.patch(
            "herokutl.client.users.time.time", return_value=now
        ), mock.patch(
            "herokutl.client.users.asyncio.sleep", side_effect=sleep_and_bump
        ) as sleep_mock:
            self.assertEqual(await client(req), "ok")
            sleep_mock.assert_awaited_once_with(10)
            self.assertEqual(client._flood_waited_requests.get(key), newer_due)

    async def test_flood_wait_zero_with_threshold_zero_raises_without_caching(self):
        chan = tl.InputPeerChannel(channel_id=6002, access_hash=2)
        sender = _ScriptedSender(
            lambda req: errors.FloodWaitError(request=req, capture=0)
        )
        client = _DummyClient(sender, flood_sleep_threshold=60)

        with mock.patch(
            "herokutl.client.users.time.time", return_value=60_000.0
        ), mock.patch(
            "herokutl.client.users.asyncio.sleep", new_callable=mock.AsyncMock
        ) as sleep_mock:
            req = fn.messages.EditMessageRequest(peer=chan, id=1, message="fw0")
            with self.assertRaises(errors.FloodWaitError) as ctx:
                await client(req, flood_sleep_threshold=0)
            self.assertEqual(ctx.exception.seconds, 1)
            sleep_mock.assert_not_awaited()
            self.assertEqual(client._flood_waited_requests, {})


if __name__ == "__main__":
    unittest.main()
