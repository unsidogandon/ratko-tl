import asyncio
import datetime
import logging
import unittest
from types import SimpleNamespace
from unittest import mock

from herokutl import TelegramClient, errors, utils
from herokutl._updates import Entity, EntityCache, EntityType, MessageBox
from herokutl.client.users import UserMethods
from herokutl.crypto import AuthKey
from herokutl.events import CallbackQuery, ChatAction
from herokutl.network.connection.tcpmtproxy import (
    ConnectionTcpMTProxyAbridged,
    ConnectionTcpMTProxyRandomizedIntermediate,
    MTProxyFakeTLS,
)
from herokutl.sessions import MemorySession, SQLiteSession
from herokutl.tl import functions as fn, types as tl
from herokutl.tl.custom.chatgetter import ChatGetter
from herokutl.tl.custom.draft import Draft
from herokutl.tl.custom.sendergetter import SenderGetter


_EPOCH_DT = datetime.datetime(2025, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)


def _make_user(
    user_id,
    access_hash=111111,
    *,
    bot=False,
    first_name=None,
    username=None,
    phone=None,
):
    return tl.User(
        id=user_id,
        access_hash=access_hash,
        bot=bot,
        first_name=first_name or f"User{user_id}",
        username=username,
        phone=phone,
    )


def _make_channel(
    channel_id,
    access_hash=222222,
    *,
    megagroup=False,
    gigagroup=False,
    title=None,
    username=None,
):
    return tl.Channel(
        id=channel_id,
        title=title or f"Channel{channel_id}",
        photo=tl.ChatPhotoEmpty(),
        date=_EPOCH_DT,
        access_hash=access_hash,
        megagroup=megagroup,
        gigagroup=gigagroup,
        username=username,
    )


def _make_chat(chat_id, title=None):
    return tl.Chat(
        id=chat_id,
        title=title or f"Chat{chat_id}",
        photo=tl.ChatPhotoEmpty(),
        participants_count=5,
        date=_EPOCH_DT,
        version=1,
    )


class _Loggers:
    def __init__(self, logger):
        self._logger = logger

    def __getitem__(self, _name):
        return self._logger


class _UserClientHarness(UserMethods):
    def __init__(self, *, session=None, sender=None):
        self.session = session if session is not None else MemorySession()
        self._mb_entity_cache = EntityCache()
        self._sender = sender
        self._loop = None
        self._no_updates = False
        self._request_retries = 1
        self._raise_last_call_error = False
        self._last_request = 0.0
        self._flood_waited_requests = {}
        self.flood_sleep_threshold = 0
        self._log = _Loggers(logging.getLogger("test.batch2.users"))
        self.rpc_calls = []
        self.rpc_handler = None

    async def __call__(self, request, ordered=False, flood_sleep_threshold=None):
        if self.rpc_handler is not None:
            self.rpc_calls.append(request)
            return await self.rpc_handler(request)
        return await super().__call__(
            request, ordered=ordered, flood_sleep_threshold=flood_sleep_threshold
        )


class _DummyChat(ChatGetter):
    def __init__(self, client, chat_peer):
        super().__init__(chat_peer=chat_peer)
        self._client = client


class _DummySender(SenderGetter):
    def __init__(self, client, sender_id):
        super().__init__(sender_id=sender_id)
        self._client = client


# ---------------------------------------------------------------------------
# 1. EntityCache bare-ID collision isolation & typed API
# ---------------------------------------------------------------------------


class EntityCacheCollisionTests(unittest.TestCase):
    def test_extend_and_put_isolate_user_group_and_channel_with_same_bare_id(self):
        cache = EntityCache()
        shared_id = 500000

        cache.extend(
            [_make_user(shared_id, access_hash=111111, bot=False)],
            [_make_channel(shared_id, access_hash=222222, megagroup=True)],
        )
        cache.put(Entity(EntityType.GROUP, shared_id, 0))

        self.assertEqual(len(cache), 3)

        u = cache.get_user(shared_id)
        g = cache.get_chat(shared_id)
        c = cache.get_channel(shared_id)

        self.assertEqual((u.ty, u.id, u.hash), (EntityType.USER, shared_id, 111111))
        self.assertEqual((g.ty, g.id, g.hash), (EntityType.GROUP, shared_id, 0))
        self.assertEqual(
            (c.ty, c.id, c.hash), (EntityType.MEGAGROUP, shared_id, 222222)
        )

        # Typed lookups via EntityType and Peer classes
        self.assertEqual(cache.get(shared_id, EntityType.USER).hash, 111111)
        self.assertEqual(cache.get(shared_id, tl.PeerUser).hash, 111111)
        self.assertEqual(cache.get(shared_id, EntityType.GROUP).ty, EntityType.GROUP)
        self.assertEqual(cache.get(shared_id, tl.PeerChat).ty, EntityType.GROUP)
        self.assertEqual(cache.get(shared_id, EntityType.CHANNEL).hash, 222222)
        self.assertEqual(cache.get(shared_id, tl.PeerChannel).hash, 222222)

        # get_by_peer for Peer objects and marked ints
        self.assertEqual(cache.get_by_peer(tl.PeerUser(shared_id)).hash, 111111)
        self.assertEqual(cache.get_by_peer(shared_id).hash, 111111)
        self.assertEqual(
            cache.get_by_peer(tl.PeerChat(shared_id)).ty, EntityType.GROUP
        )
        self.assertEqual(cache.get_by_peer(-shared_id).ty, EntityType.GROUP)
        self.assertEqual(cache.get_by_peer(tl.PeerChannel(shared_id)).hash, 222222)
        self.assertEqual(
            cache.get_by_peer(-(1000000000000 + shared_id)).hash, 222222
        )

        # Untyped get(bare_id) follows User > Group > Channel precedence
        self.assertEqual(cache.get(shared_id).ty, EntityType.USER)

    def test_set_self_user_and_channel_with_same_id_do_not_overwrite_each_other(self):
        cache = EntityCache()
        shared_id = 777777
        cache.set_self_user(shared_id, False, 101010)
        cache.extend([], [_make_channel(shared_id, access_hash=202020)])

        self.assertEqual(cache.get_user(shared_id).hash, 101010)
        self.assertEqual(cache.get_channel(shared_id).hash, 202020)

        # Updating self_user to bot preserves the channel entry
        cache.set_self_user(shared_id, True, 303030)
        self.assertEqual(cache.get_user(shared_id).ty, EntityType.BOT)
        self.assertEqual(cache.get_user(shared_id).hash, 303030)
        self.assertEqual(cache.get_channel(shared_id).hash, 202020)

    def test_retain_passes_bare_id_and_preserves_self_and_active_channels(self):
        cache = EntityCache()
        cache.set_self_user(100, False, 111)
        cache.extend(
            [_make_user(200, 222), _make_user(300, 333)],
            [_make_channel(400, 444), _make_channel(500, 555)],
        )
        active_channels = {400}
        cache.retain(lambda id: id == cache.self_id or id in active_channels)

        self.assertEqual(cache.get_user(100).hash, 111)
        self.assertEqual(cache.get_channel(400).hash, 444)
        self.assertIsNone(cache.get_user(200))
        self.assertIsNone(cache.get_user(300))
        self.assertIsNone(cache.get_channel(500))

    def test_legacy_hash_map_normalization(self):
        cache = EntityCache(
            hash_map={
                10: (1001, EntityType.USER),
                20: (2002, EntityType.CHANNEL),
            }
        )
        self.assertEqual(cache.get_user(10).hash, 1001)
        self.assertIsNone(cache.get_channel(10))
        self.assertEqual(cache.get_channel(20).hash, 2002)
        self.assertIsNone(cache.get_user(20))

    def test_get_entity_pair_respects_marked_peer_types(self):
        shared_id = 500000
        chat_marked = utils.get_peer_id(tl.PeerChat(shared_id))
        chan_marked = utils.get_peer_id(tl.PeerChannel(shared_id))

        # PeerChat must NEVER return a cached User or Channel
        cache_uc = EntityCache()
        cache_uc.put(Entity(EntityType.USER, shared_id, 111111))
        cache_uc.put(Entity(EntityType.CHANNEL, shared_id, 222222))

        ent, inp = utils._get_entity_pair(chat_marked, {}, cache_uc)
        self.assertIsNone(ent)
        self.assertEqual(inp, tl.InputPeerChat(shared_id))

        chat_obj = _make_chat(shared_id)
        ent2, inp2 = utils._get_entity_pair(
            chat_marked, {chat_marked: chat_obj}, cache_uc
        )
        self.assertIs(ent2, chat_obj)
        self.assertEqual(inp2, tl.InputPeerChat(shared_id))

        # PeerUser: colliding Channel in cache must NOT override entities[entity_id] or return InputPeerChannel
        cache_only_chan = EntityCache()
        cache_only_chan.put(Entity(EntityType.CHANNEL, shared_id, 222222))

        ent3, inp3 = utils._get_entity_pair(shared_id, {}, cache_only_chan)
        self.assertIsNone(ent3)
        self.assertIsNone(inp3)

        user_obj = _make_user(shared_id, access_hash=111111)
        ent4, inp4 = utils._get_entity_pair(
            shared_id, {shared_id: user_obj}, cache_only_chan
        )
        self.assertIs(ent4, user_obj)
        self.assertEqual(inp4, tl.InputPeerUser(shared_id, 111111))

        # PeerChannel: colliding User in cache must NOT override entities[chan_marked] or return InputPeerUser
        cache_only_user = EntityCache()
        cache_only_user.put(Entity(EntityType.USER, shared_id, 111111))

        ent5, inp5 = utils._get_entity_pair(chan_marked, {}, cache_only_user)
        self.assertIsNone(ent5)
        self.assertIsNone(inp5)

        chan_obj = _make_channel(shared_id, access_hash=222222)
        ent6, inp6 = utils._get_entity_pair(
            chan_marked, {chan_marked: chan_obj}, cache_only_user
        )
        self.assertIs(ent6, chan_obj)
        self.assertEqual(inp6, tl.InputPeerChannel(shared_id, 222222))

        # Legacy 1-arg mock cache returning wrong entity type is also rejected
        class _LegacyOneArgCache:
            def get(self, _id):
                return Entity(EntityType.CHANNEL, shared_id, 222222)

        ent7, inp7 = utils._get_entity_pair(
            shared_id, {shared_id: user_obj}, _LegacyOneArgCache()
        )
        self.assertEqual(inp7, tl.InputPeerUser(shared_id, 111111))

    def test_messagebox_get_channel_difference_ignores_colliding_user(self):
        shared_id = 424242
        log = logging.getLogger("test.batch2.mb")
        mb = MessageBox(log)
        mb.try_set_channel_state(shared_id, 10)
        mb.try_begin_get_diff(shared_id, "test")

        cache = EntityCache()
        cache.put(Entity(EntityType.USER, shared_id, 111111))

        resolver_calls = []

        def resolve_chan(cid):
            resolver_calls.append(cid)
            return Entity(EntityType.CHANNEL, cid, 999888)

        req = mb.get_channel_difference(cache, resolve_channel_hash=resolve_chan)
        self.assertEqual(resolver_calls, [shared_id])
        self.assertIsInstance(req, fn.updates.GetChannelDifferenceRequest)
        self.assertEqual(req.channel, tl.InputChannel(shared_id, 999888))
        # Both User and Channel now coexist in cache
        self.assertEqual(cache.get_user(shared_id).hash, 111111)
        self.assertEqual(cache.get_channel(shared_id).hash, 999888)

        # Resolver returning a USER Entity must be rejected and channel dropped cleanly
        bad_id = 424243
        mb.end_get_diff(shared_id)
        mb.try_set_channel_state(bad_id, 5)
        mb.try_begin_get_diff(bad_id, "test")
        cache.put(Entity(EntityType.USER, bad_id, 555555))

        with self.assertLogs(log, level="WARNING"):
            req2 = mb.get_channel_difference(
                cache,
                resolve_channel_hash=lambda cid: Entity(
                    EntityType.USER, cid, 555555
                ),
            )
        self.assertIsNone(req2)
        self.assertNotIn(bad_id, mb.map)
        self.assertEqual(cache.get_user(bad_id).hash, 555555)
        self.assertIsNone(cache.get_channel(bad_id))

    def test_chat_action_input_users_respects_marked_peer_channel(self):
        shared_id = 500000
        chan_marked = utils.get_peer_id(tl.PeerChannel(shared_id))
        chat_marked = utils.get_peer_id(tl.PeerChat(shared_id))

        # Only colliding User is cached -> marked PeerChannel must NOT resolve to InputPeerUser
        cache_user_only = EntityCache()
        cache_user_only.put(Entity(EntityType.USER, shared_id, 111111))

        ev_miss = ChatAction.Event(
            tl.MessageService(
                id=1,
                peer_id=tl.PeerChannel(shared_id),
                from_id=tl.PeerChannel(shared_id),
                date=_EPOCH_DT,
                action=tl.MessageActionChatEditTitle(title="New"),
            ),
            users=tl.PeerChannel(shared_id),
            new_title="New",
        )
        ev_miss._entities = {}
        ev_miss._client = SimpleNamespace(_mb_entity_cache=cache_user_only)
        self.assertEqual(ev_miss.input_users, [])

        # Both User and Channel cached -> resolves to InputPeerChannel, PeerChat -> InputPeerChat
        cache_both = EntityCache()
        cache_both.put(Entity(EntityType.USER, shared_id, 111111))
        cache_both.put(Entity(EntityType.CHANNEL, shared_id, 222222))

        ev_hit = ChatAction.Event(
            tl.MessageService(
                id=2,
                peer_id=tl.PeerChannel(shared_id),
                from_id=tl.PeerChannel(shared_id),
                date=_EPOCH_DT,
                action=tl.MessageActionChatEditTitle(title="New"),
            ),
            users=[chan_marked, chat_marked, shared_id],
            new_title="New",
        )
        ev_hit._entities = {}
        ev_hit._client = SimpleNamespace(_mb_entity_cache=cache_both)
        self.assertEqual(
            ev_hit.input_users,
            [
                tl.InputPeerChannel(shared_id, 222222),
                tl.InputPeerChat(shared_id),
                tl.InputPeerUser(shared_id, 111111),
            ],
        )

    def test_draft_and_chataction_and_chatgetter_and_sendergetter_with_collisions(
        self,
    ):
        shared_id = 610000
        session = SQLiteSession()
        self.addCleanup(session.close)
        session.process_entities(
            SimpleNamespace(
                users=[_make_user(shared_id, access_hash=1111)],
                chats=[_make_channel(shared_id, access_hash=2222)],
            )
        )
        client = SimpleNamespace(
            session=session,
            _mb_entity_cache=EntityCache(),
        )
        client._mb_entity_cache.put(Entity(EntityType.USER, shared_id, 1111))

        # ChatGetter resolves PeerChannel from SQLite and caches it without clobbering User
        cg = _DummyChat(client, tl.PeerChannel(shared_id))
        self.assertEqual(cg.input_chat, tl.InputPeerChannel(shared_id, 2222))
        self.assertEqual(client._mb_entity_cache.get_user(shared_id).hash, 1111)
        self.assertEqual(client._mb_entity_cache.get_channel(shared_id).hash, 2222)

        # SenderGetter resolves PeerUser vs PeerChannel independently
        sg_user = _DummySender(client, shared_id)
        sg_chan = _DummySender(
            client, utils.get_peer_id(tl.PeerChannel(shared_id))
        )
        self.assertEqual(sg_user.input_sender, tl.InputPeerUser(shared_id, 1111))
        self.assertEqual(
            sg_chan.input_sender, tl.InputPeerChannel(shared_id, 2222)
        )

        # Draft.input_entity respects PeerChat / PeerUser / PeerChannel
        def _make_draft(peer):
            d = object.__new__(Draft)
            d._client = client
            d._peer = peer
            d._entity = None
            d._input_entity = None
            return d

        draft_chat = _make_draft(tl.PeerChat(shared_id))
        self.assertEqual(draft_chat.input_entity, tl.InputPeerChat(shared_id))
        draft_chan = _make_draft(tl.PeerChannel(shared_id))
        self.assertEqual(
            draft_chan.input_entity, tl.InputPeerChannel(shared_id, 2222)
        )
        draft_user = _make_draft(tl.PeerUser(shared_id))
        self.assertEqual(
            draft_user.input_entity, tl.InputPeerUser(shared_id, 1111)
        )

        # ChatAction.Event.input_users only accepts users, never a colliding channel
        only_chan_client = SimpleNamespace(_mb_entity_cache=EntityCache())
        only_chan_client._mb_entity_cache.put(
            Entity(EntityType.CHANNEL, shared_id, 2222)
        )
        ev = ChatAction.Event(
            tl.PeerChannel(999),
            users=[shared_id],
        )
        ev._client = only_chan_client
        ev._entities = {}
        self.assertEqual(ev.input_users, [])

        # Message._finish_init preserves chat/sender/via_bot types under bare-ID collisions
        msg_client = SimpleNamespace(_self_id=1, _mb_entity_cache=EntityCache())
        msg_client._mb_entity_cache.put(Entity(EntityType.USER, shared_id, 1111))
        msg_client._mb_entity_cache.put(Entity(EntityType.CHANNEL, shared_id, 2222))
        msg = tl.Message(
            id=10,
            peer_id=tl.PeerChat(shared_id),
            from_id=tl.PeerUser(shared_id),
            via_bot_id=shared_id,
            date=_EPOCH_DT,
            message="hi",
        )
        msg._finish_init(msg_client, {}, None)
        self.assertEqual(msg._input_chat, tl.InputPeerChat(shared_id))
        self.assertEqual(msg._input_sender, tl.InputPeerUser(shared_id, 1111))
        self.assertEqual(msg._via_input_bot, tl.InputPeerUser(shared_id, 1111))

        # Community lives in the channel peer namespace without colliding with User
        comm_cache = EntityCache()
        comm_cache.put(Entity(EntityType.USER, shared_id, 1111))
        comm_cache.put(Entity(EntityType.COMMUNITY, shared_id, 3333))
        self.assertEqual(comm_cache.get_user(shared_id).hash, 1111)
        self.assertEqual(comm_cache.get_channel(shared_id).ty, EntityType.COMMUNITY)
        self.assertEqual(comm_cache.get_channel(shared_id).hash, 3333)


class UserMethodsAndCollisionAsyncTests(unittest.IsolatedAsyncioTestCase):
    async def test_get_input_entity_respects_peer_types_and_marked_ids(self):
        shared_id = 500000
        client = _UserClientHarness()
        client._mb_entity_cache.put(Entity(EntityType.USER, shared_id, 111111))
        client._mb_entity_cache.put(Entity(EntityType.CHANNEL, shared_id, 222222))

        self.assertEqual(
            await client.get_input_entity(tl.PeerUser(shared_id)),
            tl.InputPeerUser(shared_id, 111111),
        )
        self.assertEqual(
            await client.get_input_entity(tl.PeerChat(shared_id)),
            tl.InputPeerChat(shared_id),
        )
        self.assertEqual(
            await client.get_input_entity(-shared_id),
            tl.InputPeerChat(shared_id),
        )
        self.assertEqual(
            await client.get_input_entity(tl.PeerChannel(shared_id)),
            tl.InputPeerChannel(shared_id, 222222),
        )
        self.assertEqual(
            await client.get_input_entity(-(1000000000000 + shared_id)),
            tl.InputPeerChannel(shared_id, 222222),
        )
        self.assertEqual(
            await client.get_input_entity(shared_id),
            tl.InputPeerUser(shared_id, 111111),
        )

        # PeerUser with ONLY colliding Channel in RAM cache must NOT return InputPeerChannel
        client2 = _UserClientHarness()
        client2._mb_entity_cache.put(Entity(EntityType.CHANNEL, shared_id, 222222))
        client2.rpc_handler = mock.AsyncMock(
            return_value=[_make_user(shared_id, access_hash=333333)]
        )
        res_user = await client2.get_input_entity(tl.PeerUser(shared_id))
        self.assertEqual(res_user, tl.InputPeerUser(shared_id, 333333))
        self.assertIsInstance(client2.rpc_calls[-1], fn.users.GetUsersRequest)

        # Marked channel ID with ONLY colliding User in RAM cache must NOT return InputPeerUser
        client3 = _UserClientHarness()
        client3._mb_entity_cache.put(Entity(EntityType.USER, shared_id, 111111))
        client3.rpc_handler = mock.AsyncMock(
            return_value=SimpleNamespace(
                chats=[_make_channel(shared_id, access_hash=444444)]
            )
        )
        res_chan = await client3.get_input_entity(-(1000000000000 + shared_id))
        self.assertEqual(res_chan, tl.InputPeerChannel(shared_id, 444444))
        self.assertIsInstance(
            client3.rpc_calls[-1], fn.channels.GetChannelsRequest
        )

        # Bare positive int prefers User in session over colliding Channel in RAM cache
        client4 = _UserClientHarness()
        client4._mb_entity_cache.put(Entity(EntityType.CHANNEL, shared_id, 222222))
        client4.session.process_entities(
            [_make_user(shared_id, access_hash=555555)]
        )
        self.assertEqual(
            await client4.get_input_entity(shared_id),
            tl.InputPeerUser(shared_id, 555555),
        )

    async def test_get_me_input_peer_ignores_colliding_channel_and_fetches_if_missing(
        self,
    ):
        self_id = 888888
        client = _UserClientHarness()
        client._mb_entity_cache.set_self_user(self_id, False, 111222)
        client._mb_entity_cache.extend(
            [], [_make_channel(self_id, access_hash=999888)]
        )
        client.rpc_handler = mock.AsyncMock(
            side_effect=AssertionError("should not hit network")
        )

        me_peer = await client.get_me(input_peer=True)
        self.assertEqual(me_peer, tl.InputPeerUser(self_id, 111222))

        # If self_id is set without a cached user entry (only a colliding channel),
        # get_me(input_peer=True) must NOT return InputPeerChannel or crash
        client2 = _UserClientHarness()
        client2._mb_entity_cache = EntityCache(self_id=self_id)
        client2._mb_entity_cache.put(Entity(EntityType.CHANNEL, self_id, 999888))
        client2.rpc_handler = mock.AsyncMock(
            return_value=[_make_user(self_id, access_hash=777666, bot=False)]
        )

        me_peer2 = await client2.get_me(input_peer=True)
        self.assertEqual(me_peer2, tl.InputPeerUser(self_id, 777666))
        self.assertEqual(client2._mb_entity_cache.get_user(self_id).hash, 777666)
        self.assertEqual(client2._mb_entity_cache.get_channel(self_id).hash, 999888)

    async def test_is_bot_fetches_real_user_on_warm_loaded_session(self):
        for bot_flag in (False, True):
            with self.subTest(bot_flag=bot_flag):
                client = _UserClientHarness()
                # Simulate connect() warm-loading self_id & access_hash with bot=None
                client._mb_entity_cache.set_self_user(12345, None, 987654)
                client.rpc_handler = mock.AsyncMock(
                    return_value=[
                        _make_user(
                            12345,
                            access_hash=987654,
                            bot=bot_flag,
                            phone="+79990001122",
                        )
                    ]
                )

                self.assertIs(await client.is_bot(), bot_flag)
                self.assertEqual(len(client.rpc_calls), 1)
                self.assertIs(client._mb_entity_cache.self_bot, bot_flag)
                self.assertEqual(
                    client._mb_entity_cache.get_user(12345).ty,
                    EntityType.BOT if bot_flag else EntityType.USER,
                )

                # Subsequent is_bot() call uses the cache with zero RPC calls
                self.assertIs(await client.is_bot(), bot_flag)
                self.assertEqual(len(client.rpc_calls), 1)

        # Calling get_me(input_peer=False) directly also populates self_bot
        client2 = _UserClientHarness()
        client2._mb_entity_cache.set_self_user(54321, None, 111222)
        client2.rpc_handler = mock.AsyncMock(
            return_value=[_make_user(54321, access_hash=111222, bot=True)]
        )
        me = await client2.get_me(input_peer=False)
        self.assertTrue(me.bot)
        self.assertIs(client2._mb_entity_cache.self_bot, True)
        self.assertIs(await client2.is_bot(), True)
        self.assertEqual(len(client2.rpc_calls), 1)

    async def test_batch_call_does_not_skew_request_index_on_partial_rpc_error(self):
        loop = asyncio.get_running_loop()

        req_fail = fn.users.GetUsersRequest([tl.InputUser(10, 100)])
        req_self = fn.users.GetUsersRequest([tl.InputUserSelf()])
        req_other = fn.users.GetUsersRequest([tl.InputUser(20, 200)])

        self_user = _make_user(1, access_hash=111, phone="+79991112233")
        other_user = _make_user(20, access_hash=200, phone="+79994445566")

        class _FakeSender:
            def send(self, reqs, ordered=False):
                f0 = loop.create_future()
                f0.set_exception(
                    errors.UserIdInvalidError(request=req_fail)
                )
                f1 = loop.create_future()
                f1.set_result([self_user])
                f2 = loop.create_future()
                f2.set_result([other_user])
                return [f0, f1, f2]

        client = _UserClientHarness(sender=_FakeSender())
        with self.assertRaises(errors.MultiError) as ctx:
            await client([req_fail, req_self, req_other])

        multi = ctx.exception
        self.assertIsInstance(multi.exceptions[0], errors.UserIdInvalidError)
        self.assertIsNone(multi.exceptions[1])
        self.assertIsNone(multi.exceptions[2])
        self.assertIsNone(multi.results[0])
        # Self user phone MUST be masked even though req_fail came before req_self!
        self.assertEqual(multi.results[1][0].phone, "phone?")
        # Non-self user phone must NOT be masked by request_index skew!
        self.assertEqual(multi.results[2][0].phone, "+79994445566")

        # Reverse case: failed GetUsersRequest([InputUserSelf()]) before normal GetUsersRequest
        other_user2 = _make_user(30, access_hash=300, phone="+79997778899")
        req_other2 = fn.users.GetUsersRequest([tl.InputUser(30, 300)])

        class _FakeSender2:
            def send(self, reqs, ordered=False):
                f0 = loop.create_future()
                f0.set_exception(errors.UserIdInvalidError(request=req_self))
                f1 = loop.create_future()
                f1.set_result([other_user2])
                return [f0, f1]

        client2 = _UserClientHarness(sender=_FakeSender2())
        with self.assertRaises(errors.MultiError) as ctx2:
            await client2([req_self, req_other2])

        self.assertEqual(ctx2.exception.results[1][0].phone, "+79997778899")

    async def test_callback_query_refetch_sender_respects_peer_type(self):
        shared_id = 515151
        cache = EntityCache()
        cache.put(Entity(EntityType.CHANNEL, shared_id, 222222))

        client = SimpleNamespace(_mb_entity_cache=cache)
        query = tl.UpdateBotCallbackQuery(
            query_id=1,
            user_id=shared_id,
            peer=tl.PeerChat(999),
            msg_id=10,
            chat_instance=1,
            data=b"ok",
        )
        ev = CallbackQuery.build(query)
        ev._client = client
        ev._entities = {
            shared_id: _make_user(shared_id, access_hash=0),
            -999: _make_chat(999),
        }
        ev._chat = _make_chat(999)
        ev._message = SimpleNamespace(
            _sender=_make_user(shared_id, access_hash=111111),
            _input_sender=tl.InputPeerUser(shared_id, 111111),
        )
        # Ensure colliding Channel(shared_id) is NOT used as sender; falls back to message
        ev._chat = tl.User(id=shared_id, access_hash=0)
        await ev._refetch_sender()
        self.assertEqual(ev._input_sender, tl.InputPeerUser(shared_id, 111111))


# ---------------------------------------------------------------------------
# 2. TelegramBaseClient.connect() bare-ID lookups & SQLite precedence
# ---------------------------------------------------------------------------


class ConnectAndSQLitePrecedenceTests(unittest.IsolatedAsyncioTestCase):
    def test_sqlite_get_entity_rows_by_id_non_exact_prefers_user_then_chat_then_channel(
        self,
    ):
        shared_id = 444444
        session = SQLiteSession()
        self.addCleanup(session.close)

        # Insert Channel, Chat, and User sharing the same bare ID
        session.process_entities(
            SimpleNamespace(
                users=[_make_user(shared_id, access_hash=111111)],
                chats=[
                    _make_chat(shared_id),
                    _make_channel(shared_id, access_hash=222222),
                ],
            )
        )
        self.assertEqual(
            session.get_entity_rows_by_id(shared_id, exact=False),
            (shared_id, 111111),
        )

        # Without User -> Chat beats Channel
        session2 = SQLiteSession()
        self.addCleanup(session2.close)
        session2.process_entities(
            SimpleNamespace(
                users=[],
                chats=[
                    _make_chat(shared_id),
                    _make_channel(shared_id, access_hash=222222),
                ],
            )
        )
        self.assertEqual(
            session2.get_entity_rows_by_id(shared_id, exact=False),
            (-shared_id, 0),
        )

        # Only Channel -> returns Channel
        session3 = SQLiteSession()
        self.addCleanup(session3.close)
        session3.process_entities(
            SimpleNamespace(
                users=[],
                chats=[_make_channel(shared_id, access_hash=222222)],
            )
        )
        self.assertEqual(
            session3.get_entity_rows_by_id(shared_id, exact=False),
            (-(1000000000000 + shared_id), 222222),
        )

    def _make_connectable_client(self, session, *, catch_up=True):
        client = object.__new__(TelegramClient)
        client._loop = asyncio.get_running_loop()
        client.session = session
        client._connection = lambda *a, **kw: object()
        client._log = _Loggers(logging.getLogger("test.batch2.connect"))
        client._proxy = None
        client._local_addr = None
        client._catch_up = catch_up
        client._no_updates = False
        client._authorized = True
        client._mb_entity_cache = EntityCache()
        client._message_box = MessageBox(logging.getLogger("test.batch2.connect.mb"))
        client._init_request = fn.InitConnectionRequest(
            api_id=1,
            device_model="test",
            system_version="1",
            app_version="1",
            system_lang_code="en",
            lang_pack="",
            lang_code="en",
            query=None,
        )
        client._updates_handle = None
        client._keepalive_handle = None
        client._appconfig_handle = None
        client.appconfig = SimpleNamespace(
            _refresh_loop=mock.AsyncMock(return_value=None)
        )

        class _StubSender:
            def __init__(self):
                self.auth_key = AuthKey(b"\xaa" * 256)

            async def connect(self, _conn):
                return True

            async def send(self, _req):
                return None

        client._sender = _StubSender()
        client._update_loop = mock.AsyncMock(return_value=None)
        client._keepalive_loop = mock.AsyncMock(return_value=None)
        client.get_me = mock.AsyncMock(return_value=None)
        client._on_login = mock.AsyncMock(return_value=None)
        return client

    async def test_connect_handles_self_id_and_channel_state_bare_id_collisions(self):
        for label, make_session in (
            ("MemorySession", MemorySession),
            ("SQLiteSession", SQLiteSession),
        ):
            with self.subTest(session=label):
                session = make_session()
                self.addCleanup(session.close)
                session.set_dc(2, "149.154.167.51", 443)

                self_id = 555555
                chan_collision_id = 666666
                chan_valid_id = 777777

                # Store sentinel (id=0 -> self_id)
                session.process_entities(
                    tl.contacts.ResolvedPeer(
                        None, [tl.InputPeerUser(0, self_id)], []
                    )
                )
                # Store colliding Chat & Channel for self_id, PLUS real User(self_id)
                # Store ONLY colliding User & Chat for chan_collision_id (no Channel!)
                # Store colliding User PLUS real Channel for chan_valid_id
                session.process_entities(
                    SimpleNamespace(
                        users=[
                            _make_user(self_id, access_hash=101010),
                            _make_user(chan_collision_id, access_hash=202020),
                            _make_user(chan_valid_id, access_hash=303030),
                        ],
                        chats=[
                            _make_chat(self_id),
                            _make_channel(self_id, access_hash=999001),
                            _make_chat(chan_collision_id),
                            _make_channel(chan_valid_id, access_hash=404040),
                        ],
                    )
                )
                session.set_update_state(
                    0, tl.updates.State(1, 0, _EPOCH_DT, 1, unread_count=0)
                )
                session.set_update_state(
                    chan_collision_id,
                    tl.updates.State(10, 0, _EPOCH_DT, 0, unread_count=0),
                )
                session.set_update_state(
                    chan_valid_id,
                    tl.updates.State(20, 0, _EPOCH_DT, 0, unread_count=0),
                )

                client = self._make_connectable_client(session, catch_up=True)
                await client.connect()
                for task in (
                    client._updates_handle,
                    client._keepalive_handle,
                    client._appconfig_handle,
                ):
                    if task is not None:
                        await task

                # self_user gets User's access_hash (101010), NOT Channel's (999001)
                self.assertEqual(client._mb_entity_cache.self_id, self_id)
                self.assertEqual(
                    client._mb_entity_cache.get_user(self_id).hash, 101010
                )
                # chan_collision_id had only User/Chat -> did NOT crash and did NOT cache User as Channel
                self.assertIsNone(
                    client._mb_entity_cache.get_channel(chan_collision_id)
                )
                # chan_valid_id gets Channel's access_hash (404040), NOT User's (303030)
                self.assertEqual(
                    client._mb_entity_cache.get_channel(chan_valid_id).hash,
                    404040,
                )

    async def test_connect_does_not_crash_when_self_id_only_collides_with_chat_or_channel(
        self,
    ):
        for collide_entity in (_make_chat(555555), _make_channel(555555, 888888)):
            with self.subTest(collider=type(collide_entity).__name__):
                session = SQLiteSession()
                self.addCleanup(session.close)
                session.set_dc(2, "149.154.167.51", 443)
                session.process_entities(
                    tl.contacts.ResolvedPeer(
                        None, [tl.InputPeerUser(0, 555555)], []
                    )
                )
                session.process_entities(
                    SimpleNamespace(users=[], chats=[collide_entity])
                )
                session.set_update_state(
                    0, tl.updates.State(1, 0, _EPOCH_DT, 1, unread_count=0)
                )

                client = self._make_connectable_client(session, catch_up=True)
                await client.connect()
                for task in (
                    client._updates_handle,
                    client._keepalive_handle,
                    client._appconfig_handle,
                ):
                    if task is not None:
                        await task

                # Must neither crash on InputPeerChat.access_hash nor adopt Channel's access_hash
                self.assertIsNone(client._mb_entity_cache.self_id)
                self.assertIsNone(client._mb_entity_cache.get_user(555555))


# ---------------------------------------------------------------------------
# 3. MemorySession entity index drift fix
# ---------------------------------------------------------------------------


class MemorySessionIndexDriftTests(unittest.TestCase):
    def test_entity_update_replaces_row_evicts_old_indices_and_rebuild_never_resurrects_stale(
        self,
    ):
        session = MemorySession()
        u_v1 = _make_user(
            101,
            access_hash=1111,
            first_name="OldName",
            username="OldUser",
            phone="79001112233",
        )
        session.process_entities([u_v1])
        self.assertEqual(len(session._entities), 1)
        self.assertEqual(session.get_entity_rows_by_id(101), (101, 1111))
        self.assertEqual(session.get_entity_rows_by_username("olduser"), (101, 1111))
        self.assertEqual(session.get_entity_rows_by_phone("79001112233"), (101, 1111))
        self.assertEqual(session.get_entity_rows_by_name("OldName"), (101, 1111))

        # Update access_hash, username, phone, and name
        u_v2 = _make_user(
            101,
            access_hash=2222,
            first_name="NewName",
            username="NewUser",
            phone="79009998877",
        )
        session.process_entities([u_v2])

        # Must replace in-place (no duplicate rows in _entities!)
        self.assertEqual(len(session._entities), 1)
        self.assertEqual(session.get_entity_rows_by_id(101), (101, 2222))
        self.assertIsNone(session.get_entity_rows_by_username("olduser"))
        self.assertIsNone(session.get_entity_rows_by_phone("79001112233"))
        self.assertIsNone(session.get_entity_rows_by_name("OldName"))
        self.assertEqual(session.get_entity_rows_by_username("newuser"), (101, 2222))
        self.assertEqual(session.get_entity_rows_by_phone("79009998877"), (101, 2222))
        self.assertEqual(session.get_entity_rows_by_name("NewName"), (101, 2222))

        # Clearing username/phone evicts those indices too
        u_v3 = _make_user(
            101,
            access_hash=3333,
            first_name="NewName",
            username=None,
            phone=None,
        )
        session.process_entities([u_v3])
        self.assertEqual(len(session._entities), 1)
        self.assertEqual(session.get_entity_rows_by_id(101), (101, 3333))
        self.assertIsNone(session.get_entity_rows_by_username("newuser"))
        self.assertIsNone(session.get_entity_rows_by_phone("79009998877"))
        self.assertEqual(session.get_entity_rows_by_name("NewName"), (101, 3333))

        # Triggering _rebuild_entity_indices() must NEVER resurrect stale access_hash or old username
        session._entities.add((777, 7777, "direct_u", "79005554433", "Direct"))
        self.assertEqual(session.get_entity_rows_by_id(777), (777, 7777))
        self.assertEqual(session.get_entity_rows_by_id(101), (101, 3333))
        self.assertIsNone(session.get_entity_rows_by_username("olduser"))
        self.assertIsNone(session.get_entity_rows_by_username("newuser"))
        self.assertEqual(session.get_entity_rows_by_name("NewName"), (101, 3333))

    def test_secondary_index_eviction_preserves_other_entity_sharing_name(self):
        session = MemorySession()
        u1 = _make_user(1, access_hash=111, first_name="Alex")
        u2 = _make_user(2, access_hash=222, first_name="Alex")
        session.process_entities([u1, u2])
        self.assertEqual(session.get_entity_rows_by_name("Alex"), (2, 222))

        # When u2 renames away from "Alex", u1 must still be resolvable as "Alex"
        session.process_entities([_make_user(2, access_hash=222, first_name="Bob")])
        self.assertEqual(session.get_entity_rows_by_name("Alex"), (1, 111))
        self.assertEqual(session.get_entity_rows_by_name("Bob"), (2, 222))


# ---------------------------------------------------------------------------
# 4. TcpMTProxy set_proxy() & handshake socket leak fixes
# ---------------------------------------------------------------------------


class _FakeWriter:
    def __init__(self, *, wait_closed_error=None):
        self.written = bytearray()
        self.closed = False
        self.wait_closed_called = False
        self._wait_closed_error = wait_closed_error

    def write(self, data):
        self.written.extend(data)

    async def drain(self):
        return None

    def close(self):
        self.closed = True

    async def wait_closed(self):
        self.wait_closed_called = True
        if self._wait_closed_error is not None:
            raise self._wait_closed_error


class _FakeEOFReader:
    def __init__(self, *, eof=True):
        self._eof = eof

    async def _wait_for_data(self, _name):
        return None

    def at_eof(self):
        return self._eof


class _FakeBadServerHelloReader:
    def __init__(self, data):
        self._buf = bytearray(data)

    async def readexactly(self, n):
        if len(self._buf) < n:
            raise asyncio.IncompleteReadError(bytes(self._buf), n)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def _wait_for_data(self, _name):
        return None

    def at_eof(self):
        return True


class TcpMTProxyFixesTests(unittest.IsolatedAsyncioTestCase):
    def test_set_proxy_updates_mtproxy_secret_and_fake_tls_state(self):
        plain_secret_1 = "11" * 16
        plain_secret_2 = "22" * 16
        dd_secret = "dd" + "33" * 16
        ee_secret_1 = "ee" + "44" * 16 + b"example.com".hex()
        ee_secret_2 = "ee" + "55" * 16 + b"cdn.example.org".hex()

        loggers = _Loggers(logging.getLogger("test.batch2.mtproxy"))
        conn = ConnectionTcpMTProxyRandomizedIntermediate(
            "149.154.167.51",
            443,
            2,
            loggers=loggers,
            proxy=("proxy1.test", 8443, plain_secret_1),
        )

        client = object.__new__(TelegramClient)
        client._connection = ConnectionTcpMTProxyRandomizedIntermediate
        client._init_request = fn.InitConnectionRequest(
            api_id=1,
            device_model="test",
            system_version="1",
            app_version="1",
            system_lang_code="en",
            lang_pack="",
            lang_code="en",
            query=None,
        )
        client._proxy = ("proxy1.test", 8443, plain_secret_1)
        client._sender = SimpleNamespace(_connection=conn)

        # Plain -> Plain
        client.set_proxy(("proxy2.test", 9443, plain_secret_2))
        self.assertEqual(conn._ip, "proxy2.test")
        self.assertEqual(conn._port, 9443)
        self.assertEqual(conn._secret, bytes.fromhex(plain_secret_2))
        self.assertIsNone(conn._fake_tls)
        self.assertEqual(
            client._init_request.proxy, tl.InputClientProxy("proxy2.test", 9443)
        )

        # Plain -> Fake-TLS (ee-secret)
        client.set_proxy(("proxy3.test", 443, ee_secret_1))
        self.assertEqual(conn._ip, "proxy3.test")
        self.assertEqual(conn._port, 443)
        self.assertEqual(conn._secret, bytes.fromhex("44" * 16))
        self.assertIsInstance(conn._fake_tls, MTProxyFakeTLS)
        self.assertEqual(conn._fake_tls.secret, bytes.fromhex("44" * 16))
        self.assertEqual(conn._fake_tls.domain, b"example.com")

        # Fake-TLS -> Fake-TLS with different secret & domain
        client.set_proxy(("proxy4.test", 443, ee_secret_2))
        self.assertEqual(conn._secret, bytes.fromhex("55" * 16))
        self.assertIsInstance(conn._fake_tls, MTProxyFakeTLS)
        self.assertEqual(conn._fake_tls.secret, bytes.fromhex("55" * 16))
        self.assertEqual(conn._fake_tls.domain, b"cdn.example.org")

        # Fake-TLS -> dd-secret clears _fake_tls
        client.set_proxy(("proxy5.test", 1443, dd_secret))
        self.assertEqual(conn._secret, bytes.fromhex(dd_secret))
        self.assertIsNone(conn._fake_tls)

        # Invalid secret raises ValueError without mutating existing connection or client state
        with self.assertRaises(ValueError):
            client.set_proxy(("bad.test", 443, "deadbeef"))
        self.assertEqual(conn._ip, "proxy5.test")
        self.assertEqual(conn._port, 1443)
        self.assertEqual(conn._secret, bytes.fromhex(dd_secret))
        self.assertEqual(client._proxy, ("proxy5.test", 1443, dd_secret))

    async def test_mtproxy_connect_closes_writer_on_eof_before_connected(self):
        loggers = _Loggers(logging.getLogger("test.batch2.mtproxy.eof"))
        conn = ConnectionTcpMTProxyAbridged(
            "149.154.167.51",
            443,
            2,
            loggers=loggers,
            proxy=("proxy.test", 443, "11" * 16),
        )
        fake_reader = _FakeEOFReader(eof=True)
        fake_writer = _FakeWriter()

        with mock.patch(
            "herokutl.network.connection.connection.asyncio.open_connection",
            new=mock.AsyncMock(return_value=(fake_reader, fake_writer)),
        ):
            self.assertFalse(conn._connected)
            with self.assertRaises(ConnectionError):
                await conn.connect(timeout=5)

        self.assertFalse(conn._connected)
        self.assertTrue(fake_writer.closed)
        self.assertTrue(fake_writer.wait_closed_called)
        self.assertIsNone(conn._writer)
        self.assertIsNone(conn._reader)

    async def test_mtproxy_fake_tls_closes_writer_on_bad_server_hello(self):
        loggers = _Loggers(logging.getLogger("test.batch2.mtproxy.faketls"))
        ee_secret = "ee" + "44" * 16 + b"example.com".hex()
        conn = ConnectionTcpMTProxyRandomizedIntermediate(
            "149.154.167.51",
            443,
            2,
            loggers=loggers,
            proxy=("proxy.test", 443, ee_secret),
        )
        # 138-byte header with trailing 2-byte length = 0 -> fails verify_server_hello
        bad_server_hello = b"\x00" * 138
        fake_reader = _FakeBadServerHelloReader(bad_server_hello)
        fake_writer = _FakeWriter(wait_closed_error=OSError("broken pipe"))

        with mock.patch(
            "herokutl.network.connection.tcpmtproxy.asyncio.open_connection",
            new=mock.AsyncMock(return_value=(fake_reader, fake_writer)),
        ):
            self.assertFalse(conn._connected)
            with self.assertRaises(ConnectionError):
                await conn.connect(timeout=5)

        self.assertFalse(conn._connected)
        self.assertTrue(fake_writer.closed)
        self.assertTrue(fake_writer.wait_closed_called)
        self.assertIsNone(conn._writer)
        self.assertIsNone(conn._reader)

    async def test_mtproxy_fake_tls_closes_writer_on_eof_after_server_hello(self):
        loggers = _Loggers(logging.getLogger("test.batch2.mtproxy.faketls.eof"))
        ee_secret = "ee" + "44" * 16 + b"example.com".hex()
        conn = ConnectionTcpMTProxyRandomizedIntermediate(
            "149.154.167.51",
            443,
            2,
            loggers=loggers,
            proxy=("proxy.test", 443, ee_secret),
        )
        fake_reader = _FakeBadServerHelloReader(b"\x00" * 138)
        fake_writer = _FakeWriter()

        with mock.patch(
            "herokutl.network.connection.tcpmtproxy.asyncio.open_connection",
            new=mock.AsyncMock(return_value=(fake_reader, fake_writer)),
        ), mock.patch.object(
            conn._fake_tls, "verify_server_hello", return_value=True
        ):
            with self.assertRaises(ConnectionError):
                await conn.connect(timeout=5)

        self.assertFalse(conn._connected)
        self.assertTrue(fake_writer.closed)
        self.assertTrue(fake_writer.wait_closed_called)
        self.assertIsNone(conn._writer)
        self.assertIsNone(conn._reader)


if __name__ == "__main__":
    unittest.main()
