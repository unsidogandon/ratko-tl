import datetime
import io
import logging
import unittest
from types import SimpleNamespace
from unittest import mock

from herokutl import helpers, utils
from herokutl.client.messageparse import MessageParseMethods
from herokutl.client.messages import MessageMethods
from herokutl.client.uploads import UploadMethods, _SessionFileRefusedError
from herokutl.crypto.factorization import Factorization
from herokutl.extensions import html, markdown
from herokutl.tl import functions as fn, types as tl
from herokutl.tl.custom.inputsizedfile import InputSizedFile


class _Loggers(dict):
    def __init__(self, base):
        super().__init__()
        self._base = base

    def __missing__(self, key):
        return self._base.getChild(key)


def _reference_html_parse(raw: str):
    parser = html.HTMLToTelegramParser()
    parser.feed(helpers.add_surrogate(raw))
    parser.close()
    text = helpers.strip_text(parser.text, parser.entities)
    parser.entities.reverse()
    parser.entities.sort(key=lambda ent: ent.offset)
    return helpers.del_surrogate(text), parser.entities


# ---------------------------------------------------------------------------
# 1. HTML parser & unparser fixes
# ---------------------------------------------------------------------------


class HtmlParserAndUnparserFixesTests(unittest.TestCase):
    def test_fallback_calls_close_and_does_not_truncate_trailing_lt_or_entities(self):
        cases = [
            ("1 < 2 and Q&A", "1 < 2 and Q&A", []),
            (
                "<b>Note:</b> x < y and R&D",
                "Note: x < y and R&D",
                [tl.MessageEntityBold(0, 5)],
            ),
            ("<br/>hello &amp", "hello &", []),
            ("trailing <", "trailing <", []),
            ("<br/><b>hi</b> &lt", "hi <", [tl.MessageEntityBold(0, 2)]),
        ]
        for raw, expected_text, expected_entities in cases:
            with self.subTest(raw=raw):
                self.assertIsNone(html._fast_parse_html(helpers.add_surrogate(raw)))
                text, entities = html.parse(raw)
                self.assertEqual(text, expected_text)
                self.assertEqual(entities, expected_entities)

    def test_astral_charrefs_and_literal_emojis_utf16_offsets_fast_and_fallback(self):
        cases = [
            ("&#x1F680;<b>hi</b>", "🚀hi", [tl.MessageEntityBold(2, 2)]),
            ("&#128640;<b>hi</b>", "🚀hi", [tl.MessageEntityBold(2, 2)]),
            ("&Aopf;<b>hi</b>", "\U0001d538hi", [tl.MessageEntityBold(2, 2)]),
            ("<b>&#x1F680;</b>", "🚀", [tl.MessageEntityBold(0, 2)]),
            ("<b>&#128640;</b>", "🚀", [tl.MessageEntityBold(0, 2)]),
            ("<b>&Aopf;</b>", "\U0001d538", [tl.MessageEntityBold(0, 2)]),
            (
                "🚀&#x1F680;&#128640;&Aopf;<b>end</b>",
                "🚀🚀🚀\U0001d538end",
                [tl.MessageEntityBold(8, 3)],
            ),
            ("<b>a</b>&#x1F680;", "a🚀", [tl.MessageEntityBold(0, 1)]),
            (
                '<a href="mailto:&#x1F680;@x.io">ignored</a><b>z</b>',
                "🚀@x.ioz",
                [tl.MessageEntityEmail(0, 7), tl.MessageEntityBold(7, 1)],
            ),
        ]
        for raw, expected_text, expected_entities in cases:
            with self.subTest(mode="fast", raw=raw):
                # Ensure fast path handles it
                self.assertIsNotNone(html._fast_parse_html(helpers.add_surrogate(raw)))
                text, entities = html.parse(raw)
                self.assertEqual(text, expected_text)
                self.assertEqual(entities, expected_entities)
                # Must match fallback HTMLToTelegramParser exactly
                self.assertEqual((text, entities), _reference_html_parse(raw))
                # Round-trip through unparse -> parse preserves exact text & UTF-16 offsets
                unparsed = html.unparse(text, entities)
                self.assertEqual(html.parse(unparsed), (text, entities))

            # Force HTMLToTelegramParser fallback via leading <br/>
            fallback_raw = "<br/>" + raw
            with self.subTest(mode="fallback", raw=fallback_raw):
                self.assertIsNone(
                    html._fast_parse_html(helpers.add_surrogate(fallback_raw))
                )
                text, entities = html.parse(fallback_raw)
                self.assertEqual(text, expected_text)
                self.assertEqual(entities, expected_entities)

        # Direct HTMLToTelegramParser without pre-surrogating input also works
        p_raw = html.HTMLToTelegramParser()
        p_raw.feed("🚀&#x1F680;<b>ok</b>")
        p_raw.close()
        self.assertEqual(helpers.del_surrogate(p_raw.text), "🚀🚀ok")
        self.assertEqual(p_raw.entities, [tl.MessageEntityBold(4, 2)])

    def test_valueless_date_attribute_does_not_crash(self):
        for raw in (
            "<date date>soon</date>",
            "<br/><date date>soon</date>",
            '<date date="2026-12-25T10:00:00" date>soon</date>',
            '<br/><date date="2026-12-25T10:00:00" date>soon</date>',
        ):
            with self.subTest(raw=raw):
                self.assertEqual(html.parse(raw), ("soon", []))
                self.assertEqual(_reference_html_parse(raw), ("soon", []))

    def test_unparse_escapes_href_for_url_and_email_entities(self):
        url_text = "https://example.com/?a=1&copy=2&reg=3"
        url_ent = tl.MessageEntityUrl(0, len(url_text))
        rendered_url = html.unparse(url_text, [url_ent])
        self.assertEqual(
            rendered_url,
            '<a href="https://example.com/?a=1&amp;copy=2&amp;reg=3">'
            "https://example.com/?a=1&amp;copy=2&amp;reg=3</a>",
        )
        reparsed_text, reparsed_ents = html.parse(rendered_url)
        self.assertEqual(reparsed_text, url_text)
        self.assertEqual(len(reparsed_ents), 1)
        self.assertEqual(reparsed_ents[0].url, url_text)

        email_text = "a&copy=1@example.com"
        email_ent = tl.MessageEntityEmail(0, len(email_text))
        rendered_email = html.unparse(email_text, [email_ent])
        self.assertEqual(
            rendered_email,
            '<a href="mailto:a&amp;copy=1@example.com">a&amp;copy=1@example.com</a>',
        )
        self.assertEqual(html.parse(rendered_email), (email_text, [email_ent]))

    def test_fast_tag_regex_matches_multiple_double_quoted_attributes(self):
        cases = [
            '<a href="https://example.com" title="hello">click</a>',
            '<a href="https://example.com" title="hello" rel="noopener">click</a>',
            '<a href="https://a.com" href="https://b.com">dup</a>',
            '<a href=\'https://a.com\' title="hello" data-x=\'y\'>mixed</a>',
        ]
        for raw in cases:
            with self.subTest(raw=raw):
                self.assertIsNotNone(html._fast_parse_html(helpers.add_surrogate(raw)))
                self.assertEqual(html.parse(raw), _reference_html_parse(raw))

    def test_special_html_elements_fall_back_to_htmlparser(self):
        for tag in ("xmp", "iframe", "noembed", "noframes", "plaintext"):
            raw = f"<{tag}><b>not bold</b></{tag}>"
            with self.subTest(tag=tag):
                self.assertIsNone(html._fast_parse_html(helpers.add_surrogate(raw)))
                self.assertEqual(html.parse(raw), _reference_html_parse(raw))
                # Inside CDATA/plaintext elements, <b> must NOT become an entity
                _, entities = html.parse(raw)
                self.assertEqual(entities, [])

    def test_code_class_requires_language_prefix(self):
        cases = [
            ('<pre><code class="language-python">x = 1</code></pre>', "python"),
            ('<pre><code class="highlight-python">x = 1</code></pre>', ""),
            ('<pre><code class="foo">x = 1</code></pre>', ""),
            ('<pre><code class="python">x = 1</code></pre>', ""),
            ('<pre><code class="language-">x = 1</code></pre>', ""),
            ("<pre><code class>x = 1</code></pre>", ""),
        ]
        for raw, expected_lang in cases:
            for variant in (raw, "<br/>" + raw):
                with self.subTest(variant=variant):
                    text, entities = html.parse(variant)
                    self.assertEqual(text, "x = 1")
                    self.assertEqual(
                        entities, [tl.MessageEntityPre(0, 5, language=expected_lang)]
                    )


# ---------------------------------------------------------------------------
# 2. helpers.within_surrogate() off-by-one & low-surrogate bounds
# ---------------------------------------------------------------------------


class WithinSurrogateFixesTests(unittest.TestCase):
    def test_within_surrogate_index_1_and_low_surrogate_bounds(self):
        surr = helpers.add_surrogate("🚀abc")
        self.assertFalse(helpers.within_surrogate(surr, 0))
        self.assertTrue(helpers.within_surrogate(surr, 1))
        self.assertFalse(helpers.within_surrogate(surr, 2))
        self.assertFalse(helpers.within_surrogate(surr, 1, length=1))

        # High+high is NOT a valid surrogate pair; high+low IS
        self.assertFalse(helpers.within_surrogate("\ud800\ud800", 1))
        self.assertFalse(helpers.within_surrogate("\ud83d\udbff", 1))
        self.assertTrue(helpers.within_surrogate("\ud800\udc00", 1))
        self.assertTrue(helpers.within_surrogate("\udbff\udfff", 1))

    def test_html_and_markdown_unparse_entity_ending_at_index_1_of_leading_emoji(self):
        # Previously raised UnicodeDecodeError splitting leading surrogate pair
        self.assertEqual(
            html.unparse("🚀abc", [tl.MessageEntityBold(0, 1)]),
            "<strong>🚀</strong>abc",
        )
        self.assertEqual(
            markdown.unparse("🚀abc", [tl.MessageEntityBold(0, 1)]),
            "**🚀**abc",
        )
        self.assertEqual(
            html.unparse("🚀", [tl.MessageEntityBold(0, 1)]),
            "<strong>🚀</strong>",
        )
        self.assertEqual(
            markdown.unparse("🚀", [tl.MessageEntityBold(0, 1)]),
            "**🚀**",
        )
        self.assertEqual(
            html.unparse("🚀abc", [tl.MessageEntityBold(1, 2)]),
            "🚀<strong>a</strong>bc",
        )
        self.assertEqual(
            markdown.unparse("🚀abc", [tl.MessageEntityBold(1, 2)]),
            "🚀**a**bc",
        )

    def test_html_unparse_url_and_email_entities_snap_mid_surrogate_slices(self):
        self.assertEqual(
            html.unparse("🚀abc", [tl.MessageEntityUrl(0, 1)]),
            '<a href="🚀">🚀</a>abc',
        )
        self.assertEqual(
            html.unparse("🚀abc", [tl.MessageEntityEmail(0, 1)]),
            '<a href="mailto:🚀">🚀</a>abc',
        )
        self.assertEqual(
            html.unparse("🏆https://example.com🏆.", [tl.MessageEntityUrl(1, 20)]),
            '🏆<a href="https://example.com">https://example.com</a>🏆.',
        )
        self.assertEqual(
            html.unparse("🏆https://example.com🏆.", [tl.MessageEntityUrl(2, 20)]),
            '🏆<a href="https://example.com🏆">https://example.com🏆</a>.',
        )
        self.assertEqual(
            html.unparse("🏆a@b.c🏆.", [tl.MessageEntityEmail(1, 6)]),
            '🏆<a href="mailto:a@b.c">a@b.c</a>🏆.',
        )
        self.assertEqual(
            html.unparse("🏆a@b.c🏆.", [tl.MessageEntityEmail(2, 6)]),
            '🏆<a href="mailto:a@b.c🏆">a@b.c🏆</a>.',
        )


# ---------------------------------------------------------------------------
# 3. Message.respond() on story replies & Message.get_reply_message()
# ---------------------------------------------------------------------------


class MessageReplyAndRespondFixesTests(unittest.IsolatedAsyncioTestCase):
    async def test_respond_on_story_reply_does_not_crash_and_forum_topic_preserved(self):
        client = SimpleNamespace(send_message=mock.AsyncMock(return_value="sent"))
        peer = tl.PeerUser(10)
        input_peer = tl.InputPeerUser(10, 123)

        story_msg = tl.Message(
            id=1,
            peer_id=peer,
            message="replied to story",
            reply_to=tl.MessageReplyStoryHeader(peer=peer, story_id=77),
        )
        story_msg._client = client
        story_msg._input_chat = input_peer

        res = await story_msg.respond("hello")
        self.assertEqual(res, "sent")
        client.send_message.assert_awaited_once_with(input_peer, "hello")

        # Forum topic MessageReplyHeader still auto-populates reply_to
        client.send_message.reset_mock()
        topic_msg = tl.Message(
            id=2,
            peer_id=tl.PeerChannel(999),
            message="in topic",
            reply_to=tl.MessageReplyHeader(
                forum_topic=True, reply_to_msg_id=50, reply_to_top_id=10
            ),
        )
        topic_msg._client = client
        topic_msg._input_chat = tl.InputPeerChannel(999, 555)

        await topic_msg.respond("topic reply")
        client.send_message.assert_awaited_once_with(
            tl.InputPeerChannel(999, 555), "topic reply", reply_to=10
        )

    async def test_get_reply_message_skips_fallback_when_reply_to_msg_id_is_none(self):
        calls = []

        async def fake_get_messages(entity, **kwargs):
            calls.append((entity, kwargs))
            if kwargs.get("ids") is None:
                # Would return a TotalList of unrelated chat history if called!
                return helpers.TotalList(["unrelated"])
            return None

        client = SimpleNamespace(get_messages=fake_get_messages)
        msg = tl.Message(
            id=10,
            peer_id=tl.PeerUser(5),
            message="quote only",
            reply_to=tl.MessageReplyHeader(
                reply_to_msg_id=None,
                quote=True,
                quote_text="quoted snippet",
            ),
        )
        msg._client = client
        msg._input_chat = tl.InputPeerUser(5, 111)

        replied = await msg.get_reply_message()
        self.assertIsNone(replied)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1]["ids"], tl.InputMessageReplyTo(10))

        # Story reply returns None immediately with zero get_messages calls
        calls.clear()
        story_msg = tl.Message(
            id=11,
            peer_id=tl.PeerUser(5),
            message="story reply",
            reply_to=tl.MessageReplyStoryHeader(peer=tl.PeerUser(5), story_id=3),
        )
        story_msg._client = client
        self.assertIsNone(await story_msg.get_reply_message())
        self.assertEqual(calls, [])

        # Regular reply with reply_to_msg_id DOES fall back by ID when first call returns None
        calls.clear()
        fallback_msg = tl.Message(id=42, peer_id=tl.PeerUser(5), message="target")

        async def fake_get_messages_fallback(entity, **kwargs):
            calls.append((entity, kwargs))
            if kwargs.get("ids") == 42:
                return fallback_msg
            return None

        client2 = SimpleNamespace(get_messages=fake_get_messages_fallback)
        normal_reply = tl.Message(
            id=12,
            peer_id=tl.PeerUser(5),
            message="normal reply",
            reply_to=tl.MessageReplyHeader(reply_to_msg_id=42),
        )
        normal_reply._client = client2
        normal_reply._input_chat = tl.InputPeerUser(5, 111)

        self.assertIs(await normal_reply.get_reply_message(), fallback_msg)
        self.assertEqual(
            [c[1]["ids"] for c in calls], [tl.InputMessageReplyTo(12), 42]
        )


# ---------------------------------------------------------------------------
# 4. markdown.parse() negative lengths, strip_text(), _parse_message_text()
# ---------------------------------------------------------------------------


class MarkdownAndNegativeEntityFixesTests(unittest.IsolatedAsyncioTestCase):
    def test_markdown_url_overlap_computes_exact_lengths_and_roundtrips(self):
        t1, e1 = markdown.parse("hello world **[link]**(https://x.io)")
        self.assertEqual(t1, "hello world link")
        self.assertEqual(
            e1,
            [
                tl.MessageEntityBold(12, 4),
                tl.MessageEntityTextUrl(12, 4, url="https://x.io"),
            ],
        )
        un1 = markdown.unparse(t1, e1)
        self.assertEqual(un1, "hello world **[link](https://x.io)**")
        self.assertEqual(markdown.parse(un1), (t1, e1))

        t2, e2 = markdown.parse("hello **[link](https://example.com** extra)")
        self.assertEqual(t2, "hello link")
        self.assertEqual(
            e2,
            [
                tl.MessageEntityBold(6, 4),
                tl.MessageEntityTextUrl(6, 4, url="https://example.com extra"),
            ],
        )
        un2 = markdown.unparse(t2, e2)
        self.assertEqual(un2, "hello **[link](https://example.com extra)**")
        self.assertEqual(markdown.parse(un2), (t2, e2))

        # Additional tricky partial overlaps: zero negative or out-of-bounds lengths
        tricky_cases = [
            "**[link]**(https://example.org)",
            "**a [**b](https://x.io)",
            "**a [li**nk](https://x.io)",
            "hello **[](https://x.io)**",
            "hello **a`**``b```",
            "**a __b_**_",
            "**[a]**(u1) [b](u2)",
            "**[a](u1) [b](u2)**",
        ]
        for src in tricky_cases:
            with self.subTest(src=src):
                text, ents = markdown.parse(src)
                utf16_len = len(helpers.add_surrogate(text))
                for ent in ents:
                    self.assertGreater(ent.length, 0)
                    self.assertGreaterEqual(ent.offset, 0)
                    self.assertLessEqual(ent.offset + ent.length, utf16_len)
                # unparse must never crash
                self.assertIsInstance(markdown.unparse(text, ents), str)

    def test_strip_text_drops_negative_length_entities(self):
        ents = [
            tl.MessageEntityBold(5, -3),
            tl.MessageEntityItalic(0, 0),
            tl.MessageEntityCode(0, 5),
        ]
        out = helpers.strip_text("hello world", ents)
        self.assertEqual(out, "hello world")
        self.assertEqual(ents, [tl.MessageEntityCode(0, 5)])

    async def test_parse_message_text_strips_negative_and_zero_length_entities(self):
        class _DummyParseClient(MessageParseMethods):
            _parse_mode = None

        class _BadParser:
            def parse(self, msg):
                return msg, [
                    tl.MessageEntityBold(0, -2),
                    tl.MessageEntityItalic(1, 0),
                    tl.MessageEntityCode(0, 3),
                ]

            def unparse(self, msg, entities):
                return msg

        client = _DummyParseClient()
        text, ents = await client._parse_message_text("abc", _BadParser())
        self.assertEqual(text, "abc")
        self.assertEqual(ents, [tl.MessageEntityCode(0, 3)])


# ---------------------------------------------------------------------------
# 5. Uploads (_send_album, _file_to_media) & helpers._FileStream
# ---------------------------------------------------------------------------


class _NonSeekableBytesStream:
    """Minimal file-like object with seekable() == False (e.g. pipe/network stream)."""

    def __init__(self, data: bytes, name: str = "blob.bin"):
        self._buf = io.BytesIO(data)
        self.name = name

    def seekable(self):
        return False

    def read(self, n=-1):
        return self._buf.read(n)


class _UploadClientHarness(UploadMethods):
    def __init__(self):
        self._log = _Loggers(logging.getLogger("test.batch3.uploads"))
        self.requests = []
        self.upload_calls = []

    async def get_input_entity(self, entity):
        return entity

    async def _parse_message_text(self, text, parse_mode):
        return text, []

    async def __call__(self, request):
        self.requests.append(request)
        if isinstance(request, fn.upload.SaveFilePartRequest):
            return True
        if isinstance(request, fn.upload.SaveBigFilePartRequest):
            return True
        if isinstance(request, fn.messages.UploadMediaRequest):
            return tl.MessageMediaPhoto(photo=tl.PhotoEmpty(id=1))
        return None

    def _get_response_message(self, request, result, entity):
        return []


class UploadsAndFileStreamFixesTests(unittest.IsolatedAsyncioTestCase):
    async def test_file_stream_computes_remaining_size_from_nonzero_position(self):
        bio = io.BytesIO(b"0123456789")
        bio.seek(4)
        async with helpers._FileStream(bio) as stream:
            self.assertEqual(stream.file_size, 6)
            self.assertEqual(bio.tell(), 4)
            self.assertEqual(stream.read(), b"456789")

        bio0 = io.BytesIO(b"0123456789")
        async with helpers._FileStream(bio0) as stream0:
            self.assertEqual(stream0.file_size, 10)

        bio_past = io.BytesIO(b"0123456789")
        bio_past.seek(15)
        async with helpers._FileStream(bio_past) as stream_past:
            self.assertEqual(stream_past.file_size, 0)
            self.assertEqual(bio_past.tell(), 15)

    async def test_send_album_handles_none_entities_and_aligns_mismatched_lengths(self):
        peer = tl.InputPeerSelf()
        e1 = tl.MessageEntityBold(0, 5)
        e2 = tl.MessageEntityItalic(0, 6)

        class _AlbumHarness(_UploadClientHarness):
            async def _file_to_media(self, file, **kwargs):
                return None, tl.InputMediaPhoto(tl.InputPhoto(1, 2, b"")), True

        # Case 1: direct _send_album() with formatting_entities=None
        c1 = _AlbumHarness()
        await c1._send_album(peer, [b"a", b"b"], caption=["c1", "c2"])
        req1 = c1.requests[-1]
        self.assertIsInstance(req1, fn.messages.SendMultiMediaRequest)
        self.assertEqual([m.message for m in req1.multi_media], ["c1", "c2"])
        self.assertIsInstance(bytes(req1), bytes)

        # Case 2: more captions than formatting_entities -> align from index 0!
        c2 = _AlbumHarness()
        await c2._send_album(
            peer,
            [b"a", b"b"],
            caption=["first", "second"],
            formatting_entities=[[e1]],
        )
        req2 = c2.requests[-1]
        self.assertEqual(
            [(m.message, m.entities) for m in req2.multi_media],
            [("first", [e1]), ("second", None)],
        )
        self.assertIsInstance(bytes(req2), bytes)

        # Case 3: more formatting_entities than captions -> None caption coerced to ""!
        c3 = _AlbumHarness()
        await c3._send_album(
            peer,
            [b"a", b"b"],
            caption=["first"],
            formatting_entities=[[e1], [e2]],
        )
        req3 = c3.requests[-1]
        self.assertEqual(
            [(m.message, m.entities) for m in req3.multi_media],
            [("first", [e1]), ("", [e2])],
        )
        self.assertIsInstance(bytes(req3), bytes)

        # Case 4: None entry inside caption list coerced to ""!
        c4 = _AlbumHarness()
        await c4._send_album(
            peer,
            [b"a", b"b"],
            caption=[None, "second"],
            formatting_entities=[[e1], [e2]],
        )
        req4 = c4.requests[-1]
        self.assertEqual(
            [(m.message, m.entities) for m in req4.multi_media],
            [("", [e1]), ("second", [e2])],
        )
        self.assertIsInstance(bytes(req4), bytes)

        # Case 5: generator of entity lists must not be exhausted by all(...)
        c5 = _AlbumHarness()
        await c5._send_album(
            peer,
            [b"a", b"b"],
            caption=["first", "second"],
            formatting_entities=(ents for ents in [[e1], [e2]]),
        )
        req5 = c5.requests[-1]
        self.assertEqual(
            [(m.message, m.entities) for m in req5.multi_media],
            [("first", [e1]), ("second", [e2])],
        )
        self.assertIsInstance(bytes(req5), bytes)

        # Case 6: flat generator of entities wraps cleanly for item 0
        c6 = _AlbumHarness()
        await c6._send_album(
            peer,
            [b"a", b"b"],
            caption=["first", "second"],
            formatting_entities=(e for e in [e1, e2]),
        )
        req6 = c6.requests[-1]
        self.assertEqual(
            [(m.message, m.entities) for m in req6.multi_media],
            [("first", [e1, e2]), ("second", None)],
        )
        self.assertIsInstance(bytes(req6), bytes)

        # Case 7: scalar MessageEntity wraps as a sequence of entities, not a bare entity
        c7 = _AlbumHarness()
        scalar_ent = tl.MessageEntityBold(0, 2)
        await c7._send_album(
            peer,
            [b"a", b"b"],
            caption=["first", "second"],
            formatting_entities=scalar_ent,
        )
        req7 = c7.requests[-1]
        self.assertEqual(
            [(m.message, m.entities) for m in req7.multi_media],
            [("first", [scalar_ent]), ("second", None)],
        )
        self.assertIsInstance(bytes(req7), bytes)

    async def test_file_to_media_does_not_pass_main_file_size_to_thumb_or_resized_photo(
        self,
    ):
        client = _UploadClientHarness()
        recorded = []

        async def fake_upload(file, **kwargs):
            recorded.append((file, kwargs))
            return tl.InputFile(id=1, parts=1, name="f.bin", md5_checksum="00")

        client.upload_file = fake_upload

        # Document with explicit main file_size + thumb: thumb is validated/uploaded
        # BEFORE the main file and must NOT receive main file_size
        main_bio = io.BytesIO(b"A" * 5000)
        main_bio.name = "video.mp4"
        thumb_bio = io.BytesIO(b"JFIF-thumb")
        thumb_bio.name = "thumb.jpg"

        _, media, _ = await client._file_to_media(
            main_bio,
            force_document=True,
            file_size=5000,
            thumb=thumb_bio,
        )
        self.assertIsInstance(media, tl.InputMediaUploadedDocument)
        self.assertEqual(len(recorded), 2)
        self.assertIs(recorded[0][0], thumb_bio)
        self.assertNotIn("file_size", recorded[0][1])
        self.assertIs(recorded[1][0], main_bio)
        self.assertEqual(recorded[1][1]["file_size"], 5000)

        # Resized photo: when _resize_photo_if_needed returns a new buffer, file_size must be None
        recorded.clear()
        orig_photo = io.BytesIO(b"original-large-photo")
        orig_photo.name = "photo.jpg"
        resized_buf = io.BytesIO(b"small-jpeg")
        resized_buf.name = "a.jpg"

        with mock.patch(
            "herokutl.client.uploads._resize_photo_if_needed",
            return_value=resized_buf,
        ):
            _, photo_media, _ = await client._file_to_media(
                orig_photo, file_size=999999, as_image=True
            )

        self.assertIsInstance(photo_media, tl.InputMediaUploadedPhoto)
        self.assertEqual(len(recorded), 1)
        self.assertIs(recorded[0][0], resized_buf)
        self.assertIsNone(recorded[0][1]["file_size"])

        # Un-resized photo: original file_size IS preserved
        recorded.clear()
        with mock.patch(
            "herokutl.client.uploads._resize_photo_if_needed",
            return_value=orig_photo,
        ):
            await client._file_to_media(orig_photo, file_size=1234, as_image=True)
        self.assertEqual(recorded[0][1]["file_size"], 1234)

    async def test_file_to_media_and_send_file_never_stuff_session_refusal_str_into_media(
        self,
    ):
        session_bytes = b"SQLite format 3\x00" + b"create table sessions (dc_id integer primary key, auth_key blob)"
        config_bytes = b'{"authKey": "secret", "mainDcId": 2}'

        # 1. Non-seekable stream with session or config-<id>.json content
        class _NonSeekableIOBase(io.RawIOBase):
            def __init__(self, data: bytes, name: str):
                self._buf = io.BytesIO(data)
                self.name = name

            def readable(self):
                return True

            def seekable(self):
                return False

            def read(self, n=-1):
                return self._buf.read(n)

        for label, payload in (("session", session_bytes), ("config_json", config_bytes)):
            for stream_cls in (_NonSeekableBytesStream, _NonSeekableIOBase):
                for as_image in (False, True):
                    with self.subTest(
                        kind=label, cls=stream_cls.__name__, as_image=as_image
                    ):
                        client = _UploadClientHarness()
                        stream = stream_cls(
                            payload, name="photo.jpg" if as_image else "doc.bin"
                        )
                        with self.assertRaises(_SessionFileRefusedError):
                            await client._file_to_media(stream, as_image=as_image)
                        self.assertEqual(client.requests, [])

                        # End-to-end send_file() catches refusal and returns the standard string
                        client_sf = _UploadClientHarness()
                        stream_sf = stream_cls(
                            payload, name="photo.jpg" if as_image else "doc.bin"
                        )
                        res = await client_sf.send_file(
                            tl.InputPeerSelf(),
                            stream_sf,
                            force_document=not as_image,
                        )
                        self.assertEqual(res, "Session detected! Refused.")
                        self.assertEqual(client_sf.requests, [])

        # 2. Non-seekable session stream passed as thumb for a benign document:
        #    MUST reject thumb BEFORE sending ANY SaveFilePartRequest for the benign main file!
        client_thumb = _UploadClientHarness()
        benign = io.BytesIO(b"hello world" * 100)
        benign.name = "hello.txt"
        evil_thumb = _NonSeekableBytesStream(session_bytes, name="thumb.jpg")
        with self.assertRaises(_SessionFileRefusedError):
            await client_thumb._file_to_media(
                benign, force_document=True, thumb=evil_thumb
            )
        self.assertEqual(client_thumb.requests, [])

        # End-to-end send_file() with non-seekable session thumb: 0 SaveFilePartRequest calls!
        client_thumb_sf = _UploadClientHarness()
        benign_sf = io.BytesIO(b"hello world" * 100)
        benign_sf.name = "hello.txt"
        evil_thumb_sf = _NonSeekableBytesStream(session_bytes, name="thumb.jpg")
        self.assertEqual(
            await client_thumb_sf.send_file(
                tl.InputPeerSelf(),
                benign_sf,
                force_document=True,
                thumb=evil_thumb_sf,
            ),
            "Session detected! Refused.",
        )
        self.assertEqual(client_thumb_sf.requests, [])

        # 3. Filename-matched session thumb in _file_to_media and send_file
        client_name = _UploadClientHarness()
        benign2 = io.BytesIO(b"hello world")
        benign2.name = "hello.txt"
        with self.assertRaises(_SessionFileRefusedError):
            await client_name._file_to_media(
                benign2, force_document=True, thumb="account.session"
            )
        self.assertEqual(client_name.requests, [])
        self.assertEqual(
            await client_name.send_file(
                tl.InputPeerSelf(), benign2, thumb="account.session"
            ),
            "Session detected! Refused.",
        )
        self.assertEqual(client_name.requests, [])

        # 4. Album with non-seekable session stream:
        #    _send_album raises _SessionFileRefusedError (ValueError); send_file returns refusal string!
        client_album = _UploadClientHarness()
        evil_stream = _NonSeekableBytesStream(session_bytes, name="a.bin")
        with self.assertRaises(_SessionFileRefusedError):
            await client_album._send_album(tl.InputPeerSelf(), [evil_stream])
        self.assertEqual(client_album.requests, [])

        client_album_sf = _UploadClientHarness()
        evil_stream_sf = _NonSeekableBytesStream(session_bytes, name="a.bin")
        self.assertEqual(
            await client_album_sf.send_file(tl.InputPeerSelf(), [evil_stream_sf]),
            "Session detected! Refused.",
        )
        self.assertEqual(client_album_sf.requests, [])

        # 5. Genuine unconvertible media still returns (None, None, ...) and raises TypeError in send_file
        client_unconv = _UploadClientHarness()
        webpage = tl.MessageMediaWebPage(webpage=tl.WebPageEmpty(id=1))
        self.assertEqual(
            await client_unconv._file_to_media(webpage),
            (None, None, False),
        )
        with self.assertRaises(TypeError):
            await client_unconv.send_file(tl.InputPeerSelf(), webpage)

        # 6. Legitimate upload returns real InputSizedFile + serializable InputMediaUploadedDocument
        client_ok = _UploadClientHarness()
        ok_doc = io.BytesIO(b"normal document payload")
        ok_doc.name = "readme.txt"
        fh_ok, media_ok, _ = await client_ok._file_to_media(ok_doc, force_document=True)
        self.assertIsInstance(fh_ok, InputSizedFile)
        self.assertIsInstance(media_ok, tl.InputMediaUploadedDocument)
        self.assertIsInstance(bytes(media_ok), bytes)


# ---------------------------------------------------------------------------
# 6. Reactions & translate() fixes
# ---------------------------------------------------------------------------


class _ReactionsAndTranslateClient(MessageMethods):
    def __init__(self, *, me=None, heroku_me=None, appconfig=None, fetched=None):
        if heroku_me is not None:
            self.heroku_me = heroku_me
        self._me = me
        self._appconfig = appconfig if appconfig is not None else {}
        self._fetched = fetched
        self.get_me_calls = 0
        self.requests = []
        self.rpc_result = tl.Updates(
            updates=[], users=[], chats=[], date=datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc), seq=0
        )

    @property
    async def appconfig(self):
        return self._appconfig

    async def get_me(self):
        self.get_me_calls += 1
        return self._me

    async def get_messages(self, peer, ids=None):
        return self._fetched

    async def __call__(self, request):
        self.requests.append(request)
        return self.rpc_result


class ReactionsAndTranslateFixesTests(unittest.IsolatedAsyncioTestCase):
    def test_convert_reaction_does_not_mutate_and_supports_all_inputs(self):
        orig_list = ["👍", 12345, tl.ReactionEmoji("🔥")]
        converted = utils.convert_reaction(orig_list)
        self.assertIsNot(converted, orig_list)
        self.assertEqual(orig_list, ["👍", 12345, tl.ReactionEmoji("🔥")])
        self.assertEqual(
            converted,
            [
                tl.ReactionEmoji("👍"),
                tl.ReactionCustomEmoji(12345),
                tl.ReactionEmoji("🔥"),
            ],
        )

        # Tuple and set inputs do not raise TypeError/AttributeError
        self.assertEqual(
            utils.convert_reaction(("👍", 99)),
            [tl.ReactionEmoji("👍"), tl.ReactionCustomEmoji(99)],
        )
        self.assertEqual(
            utils.convert_reaction({"❤️"}),
            [tl.ReactionEmoji("❤️")],
        )

        # Single scalars and TL TypeReaction instances
        self.assertEqual(utils.convert_reaction("👍"), [tl.ReactionEmoji("👍")])
        self.assertEqual(utils.convert_reaction(777), [tl.ReactionCustomEmoji(777)])
        self.assertEqual(
            utils.convert_reaction(tl.ReactionEmpty()), [tl.ReactionEmpty()]
        )
        self.assertEqual(
            utils.convert_reaction(tl.ReactionPaid()), [tl.ReactionPaid()]
        )
        self.assertIsNone(utils.convert_reaction(None))
        self.assertIsNone(utils.convert_reaction([]))
        self.assertIsNone(utils.convert_reaction(""))
        self.assertIsNone(utils.convert_reaction(True))
        self.assertIsNone(utils.convert_reaction(False))
        # Bools inside iterables are skipped cleanly
        self.assertEqual(
            utils.convert_reaction([True, "👍", False]),
            [tl.ReactionEmoji("👍")],
        )
        self.assertEqual(utils.convert_reaction([True, False]), [])

    async def test_set_quick_reaction_passes_single_type_reaction_and_serializes(self):
        client = _ReactionsAndTranslateClient()

        for arg, expected in (
            ("👍", tl.ReactionEmoji("👍")),
            (54321, tl.ReactionCustomEmoji(54321)),
            (["🔥", "👍"], tl.ReactionEmoji("🔥")),
            (tl.ReactionEmoji("🎉"), tl.ReactionEmoji("🎉")),
            (None, tl.ReactionEmpty()),
            ([], tl.ReactionEmpty()),
            ("", tl.ReactionEmpty()),
        ):
            with self.subTest(arg=arg):
                client.requests.clear()
                await client.set_quick_reaction(arg)
                self.assertEqual(len(client.requests), 1)
                req = client.requests[0]
                self.assertIsInstance(req, fn.messages.SetDefaultReactionRequest)
                self.assertEqual(req.reaction, expected)
                # Must serialize to valid TL wire bytes without crashing
                self.assertIsInstance(bytes(req), bytes)

    async def test_send_reaction_falls_back_to_get_me_without_heroku_me(self):
        me_premium = tl.User(id=1, access_hash=1, premium=True, bot=False)
        client = _ReactionsAndTranslateClient(
            me=me_premium,
            appconfig={"reactions_user_max_premium": 3, "reactions_user_max_default": 1},
        )
        await client.send_reaction(tl.InputPeerSelf(), 10, ["👍", "🔥"])
        self.assertEqual(client.get_me_calls, 1)
        req = client.requests[-1]
        self.assertIsInstance(req, fn.messages.SendReactionRequest)
        self.assertEqual(
            req.reaction, [tl.ReactionEmoji("👍"), tl.ReactionEmoji("🔥")]
        )

        # When heroku_me IS set, get_me() is NOT called
        me_regular = tl.User(id=2, access_hash=2, premium=False, bot=False)
        client2 = _ReactionsAndTranslateClient(
            heroku_me=me_regular,
            appconfig={"reactions_user_max_premium": 3, "reactions_user_max_default": 1},
        )
        await client2.send_reaction(tl.InputPeerSelf(), 10, ["👍", "🔥"])
        self.assertEqual(client2.get_me_calls, 0)
        self.assertEqual(client2.requests[-1].reaction, [tl.ReactionEmoji("🔥")])

    async def test_translate_handles_empty_none_and_missing_raw_text(self):
        # Empty list from get_messages
        c_empty = _ReactionsAndTranslateClient(fetched=[])
        self.assertEqual(await c_empty.translate(tl.InputPeerSelf(), 5, "en"), "")
        self.assertEqual(c_empty.requests, [])

        # [None] from get_messages (deleted message)
        c_none = _ReactionsAndTranslateClient(fetched=[None])
        self.assertEqual(await c_none.translate(tl.InputPeerSelf(), 5, "en"), "")
        self.assertEqual(c_none.requests, [])

        # Message with raw_text=None (e.g. MessageService / empty message)
        c_notext = _ReactionsAndTranslateClient()
        msg_none = tl.Message(id=5, peer_id=tl.PeerUser(1), message=None)
        self.assertEqual(await c_notext.translate(tl.InputPeerSelf(), msg_none, "en"), "")
        self.assertEqual(c_notext.requests, [])

        # Valid translation succeeds
        c_ok = _ReactionsAndTranslateClient()
        c_ok.rpc_result = tl.messages.TranslateResult(
            result=[tl.TextWithEntities(text="Hello", entities=[tl.MessageEntityBold(0, 5)])]
        )
        msg_ok = tl.Message(id=6, peer_id=tl.PeerUser(1), message="Привет")
        self.assertEqual(
            await c_ok.translate(tl.InputPeerSelf(), msg_ok, "en"),
            "<strong>Hello</strong>",
        )
        self.assertEqual(len(c_ok.requests), 1)


# ---------------------------------------------------------------------------
# 7. Factorization.factorize() pure-Python Pollard-Brent retry & primes
# ---------------------------------------------------------------------------


class FactorizationRetryFixesTests(unittest.TestCase):
    def test_retries_when_first_seed_yields_g_equal_pq(self):
        # For pq=9:
        #   Seed 1: y=3, c=3, m=1 -> x=3, y=(9+3)%9=3 -> |x-y|=0 -> q=0 -> g=gcd(0,9)=9 (g == pq!),
        #           backtrack: ys=3 -> ys=(9+3)%9=3 -> g=gcd(0,9)=9 (still g == pq!)
        #   Seed 2: y=2, c=1, m=1 -> x=2, y=5 -> |x-y|=3 -> g=gcd(3,9)=3 -> returns (3, 3)!
        seeds = iter([3, 3, 1, 2, 1, 1])
        with mock.patch(
            "herokutl.crypto.factorization.randint", side_effect=lambda a, b: next(seeds)
        ):
            self.assertEqual(Factorization.factorize(9), (3, 3))

    def test_small_composites_and_prime_squares_never_return_trivial_factors(self):
        for pq in (4, 9, 15, 21, 25, 49, 77, 91, 121, 169):
            with self.subTest(pq=pq):
                for _ in range(25):
                    p, q = Factorization.factorize(pq)
                    self.assertEqual(p * q, pq)
                    self.assertGreater(p, 1)
                    self.assertLessEqual(p, q)

    def test_primes_raise_value_error_pq_must_be_composite(self):
        for prime in (2, 3, 5, 7, 11, 13, 17, 97, 104729, 13801249596628616299):
            with self.subTest(prime=prime):
                with self.assertRaisesRegex(ValueError, "pq must be composite"):
                    Factorization.factorize(prime)

    def test_retry_shares_max_steps_budget(self):
        # Always pick the degenerate seed (y=3, c=3, m=1) for pq=9 so every attempt hits g == pq
        with mock.patch(
            "herokutl.crypto.factorization.randint", side_effect=lambda a, b: 3 if b > 1 else 1
        ):
            with self.assertRaises(ValueError):
                Factorization.factorize(9, max_steps=20)

    def test_cryptg_fast_path_accepts_prime_square_p_equal_q(self):
        p = 4294967291
        pq = p * p
        fake_cryptg = SimpleNamespace(factorize_pq_pair=mock.Mock(return_value=(p, p)))
        with mock.patch.dict("sys.modules", {"cryptg": fake_cryptg}), mock.patch(
            "herokutl.crypto.factorization.randint",
            side_effect=AssertionError("should not fall back to pure-Python Pollard-Brent"),
        ):
            self.assertEqual(Factorization.factorize(pq), (p, p))
        fake_cryptg.factorize_pq_pair.assert_called_once_with(pq)

        # Also exercise real cryptg when installed in the environment
        try:
            import cryptg  # noqa: F401
        except ImportError:
            pass
        else:
            with mock.patch(
                "herokutl.crypto.factorization.randint",
                side_effect=AssertionError("should not fall back to pure-Python Pollard-Brent"),
            ):
                self.assertEqual(Factorization.factorize(pq), (p, p))


if __name__ == "__main__":
    unittest.main()
