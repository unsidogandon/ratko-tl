import datetime
import logging
import os
import sqlite3
import tempfile
import unittest
from types import SimpleNamespace

from herokutl import utils
from herokutl._updates import Entity, EntityCache, EntityType, MessageBox
from herokutl.sessions import MemorySession, SQLiteSession
from herokutl.tl import functions as fn, types as tl
from herokutl.tl.custom.chatgetter import ChatGetter
from herokutl.tl.custom.sendergetter import SenderGetter


_EPOCH_DT = datetime.datetime(2025, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)


def _make_user(user_id, access_hash=123456789):
    return tl.User(id=user_id, access_hash=access_hash, first_name=f"User{user_id}")


def _make_channel(channel_id, access_hash=987654321):
    return tl.Channel(
        id=channel_id,
        title=f"Channel{channel_id}",
        photo=tl.ChatPhotoEmpty(),
        date=_EPOCH_DT,
        access_hash=access_hash,
    )


def _make_chat(chat_id):
    return tl.Chat(
        id=chat_id,
        title=f"Chat{chat_id}",
        photo=tl.ChatPhotoEmpty(),
        participants_count=3,
        date=_EPOCH_DT,
        version=1,
    )


class _DummyChat(ChatGetter):
    def __init__(self, client, chat_peer):
        super().__init__(chat_peer=chat_peer)
        self._client = client


class _DummySender(SenderGetter):
    def __init__(self, client, sender_id, *, refetch_result=None):
        super().__init__(sender_id=sender_id)
        self._client = client
        self.refetch_calls = 0
        self._refetch_result = refetch_result

    async def _refetch_sender(self):
        self.refetch_calls += 1
        if self._refetch_result is not None:
            self._input_sender = self._refetch_result


class _DummyClient:
    def __init__(self, session, dialogs=None):
        self.session = session
        self._mb_entity_cache = EntityCache()
        self.iter_dialogs_calls = []
        self._dialogs = list(dialogs or [])

    async def iter_dialogs(self, limit=None):
        self.iter_dialogs_calls.append(limit)
        for dialog in self._dialogs:
            yield dialog


def _seed_session(session, *, users=(), chats=()):
    session.process_entities(SimpleNamespace(users=list(users), chats=list(chats)))


class EntitySessionFallbackTests(unittest.IsolatedAsyncioTestCase):
    def _make_sessions(self):
        mem = MemorySession()
        sql_mem = SQLiteSession()
        self.addCleanup(sql_mem.close)
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        sql_disk = SQLiteSession(os.path.join(tmpdir.name, "fallback_test"))
        self.addCleanup(sql_disk.close)
        return [
            ("MemorySession", mem),
            ("SQLiteSession(:memory:)", sql_mem),
            ("SQLiteSession(disk)", sql_disk),
        ]

    # --- ChatGetter ---

    async def test_chatgetter_resolves_channel_user_and_chat_from_session_and_populates_cache(
        self,
    ):
        for label, session in self._make_sessions():
            with self.subTest(session=label):
                channel = _make_channel(10042, access_hash=-5544332211)
                user = _make_user(20042, access_hash=1122334455)
                chat = _make_chat(30042)
                _seed_session(session, users=[user], chats=[channel, chat])
                session.save()

                client = _DummyClient(session)

                # PeerChannel via input_chat & get_input_chat
                cg_chan = _DummyChat(client, tl.PeerChannel(10042))
                self.assertEqual(
                    cg_chan.input_chat, tl.InputPeerChannel(10042, -5544332211)
                )
                self.assertEqual(
                    await cg_chan.get_input_chat(),
                    tl.InputPeerChannel(10042, -5544332211),
                )
                self.assertEqual(client.iter_dialogs_calls, [])
                cached_chan = client._mb_entity_cache.get(10042)
                self.assertIsInstance(cached_chan, Entity)
                self.assertEqual(cached_chan.ty, EntityType.CHANNEL)
                self.assertEqual(cached_chan.id, 10042)
                self.assertEqual(cached_chan.hash, -5544332211)

                # MessageBox.get_channel_difference immediately hits the populated RAM cache
                mb = MessageBox(logging.getLogger("test.entity_fallback.mb"))
                mb.try_set_channel_state(10042, 10)
                mb.try_begin_get_diff(10042, "test")
                diff_req = mb.get_channel_difference(client._mb_entity_cache)
                self.assertIsInstance(diff_req, fn.updates.GetChannelDifferenceRequest)
                self.assertEqual(diff_req.channel.channel_id, 10042)
                self.assertEqual(diff_req.channel.access_hash, -5544332211)

                # PeerUser via get_input_chat directly (without touching input_chat first)
                cg_user = _DummyChat(client, tl.PeerUser(20042))
                resolved_user = await cg_user.get_input_chat()
                self.assertEqual(resolved_user, tl.InputPeerUser(20042, 1122334455))
                self.assertEqual(cg_user.input_chat, tl.InputPeerUser(20042, 1122334455))
                self.assertEqual(client.iter_dialogs_calls, [])
                cached_user = client._mb_entity_cache.get(20042)
                self.assertIsInstance(cached_user, Entity)
                self.assertEqual(cached_user.ty, EntityType.USER)
                self.assertEqual(cached_user.id, 20042)
                self.assertEqual(cached_user.hash, 1122334455)

                # PeerChat (basic group; no access_hash needed)
                cg_chat = _DummyChat(client, tl.PeerChat(30042))
                self.assertEqual(cg_chat.input_chat, tl.InputPeerChat(30042))
                self.assertEqual(await cg_chat.get_input_chat(), tl.InputPeerChat(30042))
                self.assertEqual(client.iter_dialogs_calls, [])
                self.assertIsNone(client._mb_entity_cache.get(30042))

    async def test_chatgetter_missing_entity_falls_back_to_iter_dialogs(self):
        for label, session in self._make_sessions():
            with self.subTest(session=label):
                channel = _make_channel(77701, access_hash=777111)
                user = _make_user(77702, access_hash=777222)
                dialogs = [
                    SimpleNamespace(
                        id=utils.get_peer_id(tl.PeerChannel(77701)),
                        entity=channel,
                        input_entity=tl.InputPeerChannel(77701, 777111),
                    ),
                    SimpleNamespace(
                        id=utils.get_peer_id(tl.PeerUser(77702)),
                        entity=user,
                        input_entity=tl.InputPeerUser(77702, 777222),
                    ),
                ]
                client = _DummyClient(session, dialogs=dialogs)

                cg_chan = _DummyChat(client, tl.PeerChannel(77701))
                self.assertIsNone(cg_chan.input_chat)
                self.assertEqual(
                    await cg_chan.get_input_chat(), tl.InputPeerChannel(77701, 777111)
                )
                self.assertEqual(cg_chan.chat, channel)
                self.assertEqual(client.iter_dialogs_calls, [100])

                cg_user = _DummyChat(client, tl.PeerUser(77702))
                self.assertIsNone(cg_user.input_chat)
                self.assertEqual(
                    await cg_user.get_input_chat(), tl.InputPeerUser(77702, 777222)
                )
                self.assertEqual(cg_user.chat, user)
                self.assertEqual(client.iter_dialogs_calls, [100, 100])

    async def test_chatgetter_session_none_and_invalid_access_hash_and_sqlite_error(self):
        # session is None
        client_no_sess = _DummyClient(session=None)
        cg_chan = _DummyChat(client_no_sess, tl.PeerChannel(88001))
        self.assertIsNone(cg_chan.input_chat)
        self.assertIsNone(await cg_chan.get_input_chat())
        self.assertEqual(client_no_sess.iter_dialogs_calls, [100])

        cg_user = _DummyChat(client_no_sess, tl.PeerUser(88002))
        self.assertIsNone(cg_user.input_chat)
        self.assertIsNone(await cg_user.get_input_chat())
        self.assertEqual(client_no_sess.iter_dialogs_calls, [100, 100])

        cg_chat = _DummyChat(client_no_sess, tl.PeerChat(88003))
        self.assertEqual(cg_chat.input_chat, tl.InputPeerChat(88003))
        self.assertEqual(await cg_chat.get_input_chat(), tl.InputPeerChat(88003))
        self.assertEqual(client_no_sess.iter_dialogs_calls, [100, 100])

        # Invalid/missing access_hash (0, None, bool) must be rejected & not cached
        for bad_hash in (0, None, True):
            with self.subTest(bad_hash=bad_hash):
                bad_session = SimpleNamespace(
                    get_input_entity=lambda peer, h=bad_hash: (
                        tl.InputPeerChannel(peer.channel_id, h)
                        if isinstance(peer, tl.PeerChannel)
                        else tl.InputPeerUser(peer.user_id, h)
                    )
                )
                client = _DummyClient(bad_session)
                cg_c = _DummyChat(client, tl.PeerChannel(88101))
                self.assertIsNone(cg_c.input_chat)
                self.assertIsNone(client._mb_entity_cache.get(88101))
                self.assertIsNone(await cg_c.get_input_chat())
                self.assertEqual(client.iter_dialogs_calls, [100])

                cg_u = _DummyChat(client, tl.PeerUser(88102))
                self.assertIsNone(cg_u.input_chat)
                self.assertIsNone(client._mb_entity_cache.get(88102))

        # SQLite OperationalError and ProgrammingError (closed DB) are handled gracefully
        for exc in (
            sqlite3.OperationalError("database is locked"),
            sqlite3.ProgrammingError("Cannot operate on a closed database."),
        ):
            with self.subTest(sqlite_error=type(exc).__name__):
                def _raise_sqlite_err(_peer, _exc=exc):
                    raise _exc

                client_err = _DummyClient(
                    SimpleNamespace(get_input_entity=_raise_sqlite_err)
                )
                cg_err = _DummyChat(client_err, tl.PeerChannel(88201))
                self.assertIsNone(cg_err.input_chat)
                self.assertIsNone(await cg_err.get_input_chat())
                self.assertEqual(client_err.iter_dialogs_calls, [100])

        # Closed real SQLiteSession connection (ProgrammingError) also falls back cleanly
        closed_sess = SQLiteSession()
        closed_sess._conn.close()
        client_closed = _DummyClient(closed_sess)
        cg_closed = _DummyChat(client_closed, tl.PeerChannel(88202))
        self.assertIsNone(cg_closed.input_chat)
        self.assertIsNone(await cg_closed.get_input_chat())
        self.assertEqual(client_closed.iter_dialogs_calls, [100])

        # PeerUser(0) must NOT read Telethon's internal (id=0, hash=self_id) sentinel row;
        # PeerChat(0) and bool peers must also be rejected cleanly.
        sentinel_sess = SQLiteSession()
        self.addCleanup(sentinel_sess.close)
        sentinel_sess.process_entities(
            SimpleNamespace(users=[tl.InputPeerUser(0, 999888777)], chats=[])
        )
        sentinel_sess.process_entities(
            SimpleNamespace(users=[_make_user(1, access_hash=111222333)], chats=[])
        )
        client_sentinel = _DummyClient(sentinel_sess)

        cg_zero_user = _DummyChat(client_sentinel, tl.PeerUser(0))
        self.assertIsNone(cg_zero_user.input_chat)
        self.assertIsNone(client_sentinel._mb_entity_cache.get(0))

        cg_zero_chat = _DummyChat(client_sentinel, tl.PeerChat(0))
        self.assertIsNone(cg_zero_chat.input_chat)
        self.assertIsNone(client_sentinel._mb_entity_cache.get(0))

        cg_bool_peer = _DummyChat(client_sentinel, True)
        self.assertIsNone(cg_bool_peer.input_chat)
        self.assertIsNone(client_sentinel._mb_entity_cache.get(1))

        sg_bool_sender = _DummySender(client_sentinel, True)
        self.assertIsNone(sg_bool_sender.input_sender)
        self.assertIsNone(client_sentinel._mb_entity_cache.get(1))

    async def test_chatgetter_bare_id_type_mismatch_falls_back_to_session_without_clobbering(
        self,
    ):
        session = SQLiteSession()
        self.addCleanup(session.close)
        shared_id = 42424
        _seed_session(
            session,
            users=[_make_user(shared_id, access_hash=111111)],
            chats=[_make_channel(shared_id, access_hash=222222)],
        )
        client = _DummyClient(session)
        # Pre-populate RAM cache with User at shared_id
        client._mb_entity_cache.put(Entity(EntityType.USER, shared_id, 111111))

        # PeerChannel(shared_id) must NOT receive InputPeerUser; must resolve Channel from SQLite
        cg_chan = _DummyChat(client, tl.PeerChannel(shared_id))
        self.assertEqual(cg_chan.input_chat, tl.InputPeerChannel(shared_id, 222222))
        self.assertEqual(client.iter_dialogs_calls, [])
        # Existing valid USER entry in RAM cache is preserved
        cached = client._mb_entity_cache.get(shared_id)
        self.assertEqual(cached.ty, EntityType.USER)
        self.assertEqual(cached.hash, 111111)

        # PeerChat(shared_id) also must NOT receive InputPeerUser or clobber RAM cache
        cg_chat = _DummyChat(client, tl.PeerChat(shared_id))
        self.assertEqual(cg_chat.input_chat, tl.InputPeerChat(shared_id))
        self.assertEqual(client._mb_entity_cache.get(shared_id).ty, EntityType.USER)

    # --- SenderGetter ---

    async def test_sendergetter_resolves_user_channel_and_chat_from_session_and_populates_cache(
        self,
    ):
        for label, session in self._make_sessions():
            with self.subTest(session=label):
                user = _make_user(50042, access_hash=555666777)
                channel = _make_channel(60042, access_hash=888999000)
                chat = _make_chat(70042)
                _seed_session(session, users=[user], chats=[channel, chat])
                session.save()

                client = _DummyClient(session)

                # User sender
                sg_user = _DummySender(client, utils.get_peer_id(tl.PeerUser(50042)))
                self.assertEqual(
                    sg_user.input_sender, tl.InputPeerUser(50042, 555666777)
                )
                self.assertEqual(
                    await sg_user.get_input_sender(), tl.InputPeerUser(50042, 555666777)
                )
                self.assertEqual(sg_user.refetch_calls, 0)
                cached_user = client._mb_entity_cache.get(50042)
                self.assertIsInstance(cached_user, Entity)
                self.assertEqual(cached_user.ty, EntityType.USER)
                self.assertEqual(cached_user.hash, 555666777)

                # Channel sender (e.g., anonymous group admin / channel post)
                sg_chan = _DummySender(client, utils.get_peer_id(tl.PeerChannel(60042)))
                resolved_chan = await sg_chan.get_input_sender()
                self.assertEqual(resolved_chan, tl.InputPeerChannel(60042, 888999000))
                self.assertEqual(sg_chan.refetch_calls, 0)
                cached_chan = client._mb_entity_cache.get(60042)
                self.assertIsInstance(cached_chan, Entity)
                self.assertEqual(cached_chan.ty, EntityType.CHANNEL)
                self.assertEqual(cached_chan.hash, 888999000)

                # Basic group chat sender
                sg_chat = _DummySender(client, utils.get_peer_id(tl.PeerChat(70042)))
                self.assertEqual(sg_chat.input_sender, tl.InputPeerChat(70042))
                self.assertEqual(
                    await sg_chat.get_input_sender(), tl.InputPeerChat(70042)
                )
                self.assertEqual(sg_chat.refetch_calls, 0)
                self.assertIsNone(client._mb_entity_cache.get(70042))

    async def test_sendergetter_missing_entity_refetches_and_uses_exact_peer_match(self):
        for label, session in self._make_sessions():
            with self.subTest(session=label):
                # Put ONLY a Channel with bare ID 91000 in session, NOT a User with ID 91000.
                # Positive sender_id=91000 represents PeerUser(91000) and must NOT match PeerChannel(91000).
                _seed_session(
                    session,
                    chats=[_make_channel(91000, access_hash=919191)],
                )
                client = _DummyClient(session)

                refetched = tl.InputPeerUser(91000, 123123)
                sg_user = _DummySender(client, 91000, refetch_result=refetched)
                self.assertIsNone(sg_user.input_sender)
                self.assertIsNone(client._mb_entity_cache.get(91000))
                self.assertEqual(await sg_user.get_input_sender(), refetched)
                self.assertEqual(sg_user.refetch_calls, 1)

    async def test_sendergetter_session_none_and_invalid_hash_do_not_crash(self):
        client_no_sess = _DummyClient(session=None)
        sg_user = _DummySender(client_no_sess, 92001)
        self.assertIsNone(sg_user.input_sender)
        self.assertIsNone(await sg_user.get_input_sender())
        self.assertEqual(sg_user.refetch_calls, 1)

        sg_chan = _DummySender(
            client_no_sess, utils.get_peer_id(tl.PeerChannel(92002))
        )
        self.assertIsNone(sg_chan.input_sender)
        self.assertIsNone(await sg_chan.get_input_sender())
        self.assertEqual(sg_chan.refetch_calls, 1)

        bad_session = SimpleNamespace(
            get_input_entity=lambda peer: tl.InputPeerUser(peer.user_id, 0)
        )
        client_bad = _DummyClient(bad_session)
        sg_bad = _DummySender(client_bad, 92003)
        self.assertIsNone(sg_bad.input_sender)
        self.assertIsNone(client_bad._mb_entity_cache.get(92003))
        self.assertIsNone(await sg_bad.get_input_sender())
        self.assertEqual(sg_bad.refetch_calls, 1)


if __name__ == "__main__":
    unittest.main()
