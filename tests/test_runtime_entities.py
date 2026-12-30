import datetime
import sqlite3
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from herokutl._updates import EntityCache
from herokutl import TelegramClient
from herokutl.client.updates import EventBuilderDict
from herokutl.extensions import BinaryReader
from herokutl.sessions import SQLiteSession
from herokutl.tl import types as tl
from herokutl.tl.functions.messages import SendMediaRequest, SendMultiMediaRequest


class OfflineClient(TelegramClient):
    def __init__(self):
        self.requests = []

    async def get_input_entity(self, entity):
        return entity

    async def _file_to_media(self, file, **kwargs):
        return None, tl.InputMediaPhoto(tl.InputPhoto(1, 2, b"")), True

    async def _parse_message_text(self, text, parse_mode):
        return text, []

    async def __call__(self, request):
        self.requests.append(request)
        return None

    def _get_response_message(self, *args):
        return []


class MediaFlagsTest(unittest.IsolatedAsyncioTestCase):
    async def test_album_rejects_single_file_options_before_sending(self):
        client = OfflineClient()
        for options in ({"schedule_repeat_period": 60}, {"suggested_post": object()}):
            with self.assertRaises(ValueError):
                await client.send_file(tl.InputPeerSelf(), [b"one", b"two"], **options)
        self.assertFalse(client.requests)

    async def test_protected_media_and_albums_keep_reply_context(self):
        client = OfflineClient()
        peer = tl.InputPeerSelf()
        reply = tl.InputReplyToMessage(10, top_msg_id=5)
        for file in (b"file", [b"one", b"two"]):
            await client.send_message(
                peer, "caption", file=file, noforwards=True, reply_to=reply,
                invert_media=True, update_stickersets_order=True,
            )
        original = tl.Message(id=2, peer_id=tl.PeerUser(7), message="caption",
                              media=tl.MessageMediaPhoto())
        await client.send_message(peer, original, noforwards=True, reply_to=reply,
                                  invert_media=True, update_stickersets_order=True)
        self.assertEqual([type(r) for r in client.requests],
                         [SendMediaRequest, SendMultiMediaRequest, SendMediaRequest])
        for request in client.requests:
            self.assertTrue(request.noforwards)
            self.assertTrue(request.invert_media)
            self.assertTrue(request.update_stickersets_order)
            self.assertIs(request.reply_to, reply)
            self.assertFalse(request.allow_paid_floodskip)
            self.assertIsNone(request.allow_paid_stars)
            with BinaryReader(bytes(request)) as reader:
                decoded = reader.tgread_object()
            self.assertTrue(decoded.noforwards)
            self.assertTrue(decoded.invert_media)
            self.assertEqual(decoded.reply_to.top_msg_id, 5)
            self.assertFalse(decoded.allow_paid_floodskip)
            self.assertIsNone(decoded.allow_paid_stars)


class RuntimeEntitiesTest(unittest.TestCase):
    def test_event_builder_caches_matches_and_misses(self):
        client = SimpleNamespace(_self_id=7)
        update = object()
        events = EventBuilderDict(client, update, None)
        for value in (None, SimpleNamespace()):
            builder = Mock()
            builder.build.return_value = value
            self.assertIs(events[builder], value)
            self.assertIs(events[builder], value)
            builder.build.assert_called_once_with(update, None, 7)
            if value is not None:
                self.assertIs(value._client, client)

    def test_saved_messages_preserve_forward_and_peer_type(self):
        client = SimpleNamespace(_self_id=7, _mb_entity_cache=EntityCache())
        now = datetime.datetime.now(datetime.timezone.utc)
        fwd = tl.MessageFwdHeader(date=now, from_id=tl.PeerUser(9))
        for peer, header, expected in (
            (tl.PeerUser(7), None, True),
            (tl.PeerUser(7), fwd, False),
            (tl.PeerUser(8), None, False),
            (tl.PeerChat(7), None, False),
            (tl.PeerChannel(7), None, False),
        ):
            msg = tl.Message(id=1, peer_id=peer, date=now, out=False, fwd_from=header)
            msg._finish_init(client, {}, None)
            self.assertEqual(msg.out, expected)

    def test_repeated_entity_preserves_changes_and_username_freshness(self):
        session = SQLiteSession()
        self.addCleanup(session._conn.close)
        first = tl.User(id=1, access_hash=111, first_name="A", username="name")
        second = tl.User(id=2, access_hash=222, first_name="B", username="name")
        with patch("herokutl.sessions.sqlite.time.time", return_value=10) as clock:
            session.process_entities([first])
            writes = session._conn.total_changes
            session.process_entities([first])
            if sqlite3.sqlite_version_info >= (3, 24, 0):
                self.assertEqual(session._conn.total_changes, writes)
            first.username = None
            first.access_hash = 333
            session.process_entities([first])
            self.assertIsNone(session.get_entity_rows_by_username("name"))
            self.assertEqual(session.get_entity_rows_by_id(1), (1, 333))
            first.username = "name"
            session.process_entities([first])
            clock.return_value = 11
            session.process_entities([second])
            clock.return_value = 12
            session.process_entities([first])
            self.assertEqual(session.get_entity_rows_by_username("name"), (1, 333))
