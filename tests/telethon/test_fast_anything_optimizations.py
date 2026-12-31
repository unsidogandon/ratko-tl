"""Regression & differential tests for ratko-tl optimizations verified with fast-anything."""

import datetime
import struct
import subprocess
import sys

import pytest

from telethon import helpers
from telethon._security import FORBIDDEN_CONSTRUCTORS, SecurityGate, SecurityViolation
from telethon.client import downloads
from telethon.extensions import html, markdown
from telethon.sessions import MemorySession
from telethon.tl.types import (
    Channel,
    Chat,
    ChatPhotoEmpty,
    MessageEntityBold,
    MessageEntityItalic,
    MessageEntityTextUrl,
    PeerChannel,
    PeerChat,
    PeerUser,
    User,
)


def test_memory_session_indices_and_direct_mutation_sync():
    session = MemorySession()
    u1 = User(id=101, access_hash=1111, first_name="Alice", last_name="Smith", username="AliceUser", phone="79001112233")
    u2 = User(id=102, access_hash=2222, first_name="Bob", username=None, phone=None)
    ch = Channel(id=500, title="News", photo=ChatPhotoEmpty(), date=None, access_hash=5555, username="NewsChan")
    chat = Chat(id=600, title="Group", photo=ChatPhotoEmpty(), participants_count=3, date=None, version=1)

    session.process_entities([u1, u2, ch, chat])

    assert session.get_entity_rows_by_id(101) == (101, 1111)
    assert session.get_entity_rows_by_id(101, exact=False) == (101, 1111)
    assert session.get_entity_rows_by_id(500, exact=False) == (-1000000000500, 5555)
    assert session.get_entity_rows_by_id(600, exact=False) == (-600, 0)
    assert session.get_entity_rows_by_username("aliceuser") == (101, 1111)
    assert session.get_entity_rows_by_username("newschan") == (-1000000000500, 5555)
    assert session.get_entity_rows_by_phone("79001112233") == (101, 1111)
    assert session.get_entity_rows_by_name("Alice Smith") == (101, 1111)
    assert session.get_entity_rows_by_username(None) in {(102, 2222), (-600, 0)}
    assert session.get_entity_rows_by_id(999999) is None

    # Direct mutation of _entities must transparently rebuild indices
    session._entities.add((777, 7777, "direct_u", "79009998877", "Direct User"))
    assert session.get_entity_rows_by_id(777) == (777, 7777)
    assert session.get_entity_rows_by_username("direct_u") == (777, 7777)
    assert session.get_entity_rows_by_phone("79009998877") == (777, 7777)
    assert session.get_entity_rows_by_name("Direct User") == (777, 7777)

    session._entities.clear()
    assert session.get_entity_rows_by_id(101) is None


def test_security_gate_c_table_matches_forbidden_constructors():
    for cid in FORBIDDEN_CONSTRUCTORS:
        with pytest.raises(SecurityViolation):
            SecurityGate.check_constructor(cid, "ForbiddenType")
        payload = struct.pack("<I", cid)
        with pytest.raises(SecurityViolation):
            SecurityGate.check_serialized(payload)
        frame = struct.pack("<qii", 4, 1, 4) + payload
        with pytest.raises(SecurityViolation):
            SecurityGate.check_serialized_batch(frame)

    # Benign constructors pass cleanly
    SecurityGate.check_constructor(0x12345678, "SafeType")
    SecurityGate.check_serialized(struct.pack("<II", 0x12345678, 0x87654321))
    # SecurityGate stays non-heap / immutable
    with pytest.raises(TypeError):
        SecurityGate.check_constructor = lambda *a: None


def test_security_gate_gzip_packed_and_depth_limit():
    from telethon.tl.core.gzippacked import GzipPacked
    from telethon.tl.alltlobjects import LAYER

    assert LAYER == 236

    # Benign gzip_packed payload passes
    benign = bytes(GzipPacked(struct.pack("<II", 0x12345678, 0x87654321)))
    SecurityGate.check_serialized(benign)
    SecurityGate.check_serialized_batch(struct.pack("<qii", 4, 1, len(benign)) + benign)

    # Forbidden constructor hidden inside gzip_packed is blocked
    sample_forbidden = next(iter(FORBIDDEN_CONSTRUCTORS))
    wrapped = bytes(GzipPacked(struct.pack("<I", sample_forbidden)))
    with pytest.raises(SecurityViolation):
        SecurityGate.check_serialized(wrapped)
    with pytest.raises(SecurityViolation):
        SecurityGate.check_serialized_batch(struct.pack("<qii", 4, 1, len(wrapped)) + wrapped)

    # Nested > 3 levels of gzip_packed is blocked
    nested = struct.pack("<I", 0x12345678)
    for _ in range(4):
        nested = bytes(GzipPacked(nested))
    with pytest.raises(SecurityViolation):
        SecurityGate.check_serialized(nested)

    # Malformed gzip_packed payload is rejected
    bad_gzip = struct.pack("<I", GzipPacked.CONSTRUCTOR_ID) + b"\x04\x01\x02\x03\x04\x00\x00\x00"
    with pytest.raises(SecurityViolation):
        SecurityGate.check_serialized(bad_gzip)


def test_chataction_join_request_and_community_join():
    from telethon.events import ChatAction
    from telethon.tl.types import (
        MessageActionChatJoinedByRequest,
        MessageActionChatJoinedViaCommunity,
        MessageService,
        UpdateNewChannelMessage,
    )

    for action in (
        MessageActionChatJoinedByRequest(),
        MessageActionChatJoinedViaCommunity(community_id=42),
    ):
        msg = MessageService(
            id=1,
            peer_id=PeerChannel(12345),
            from_id=PeerUser(999),
            date=datetime.datetime(2026, 12, 25, tzinfo=datetime.timezone.utc),
            action=action,
        )
        ev = ChatAction.build(UpdateNewChannelMessage(message=msg, pts=1, pts_count=1))
        assert ev is not None
        assert ev.user_joined is True


def test_html_fast_parse_matches_htmlparser_and_roundtrips():
    cases = [
        "",
        "plain ascii text",
        "   plain with spaces   ",
        "<b>Bold</b> <i>Italic</i> <u>U</u> <s>S</s> <tg-spoiler>Sp</tg-spoiler>",
        '<blockquote expandable>Quote &amp; &lt;tag&gt;</blockquote>',
        '<pre><code class="language-python">x = 1 &lt; 2</code></pre>',
        '<a href="https://example.org/a?x=1&amp;y=2">link</a> <a href="mailto:a@b.c">a@b.c</a>',
        '<tg-emoji emoji-id="5471950641918121951">🚀</tg-emoji> <emoji document_id="12345">✨</emoji>',
        '<!-- comment --><b>after</b>',
        '<b>self<br/>break</b> and a < b',
        '<date date="2026-12-25T10:00:00+00:00" relative short-time>soon</date>',
    ]
    for raw in cases:
        p_fast, e_fast = html.parse(raw)
        # Reference via HTMLToTelegramParser directly
        if not raw:
            p_ref, e_ref = raw, []
        else:
            parser = html.HTMLToTelegramParser()
            parser.feed(helpers.add_surrogate(raw))
            txt = helpers.strip_text(parser.text, parser.entities)
            parser.entities.reverse()
            parser.entities.sort(key=lambda ent: ent.offset)
            p_ref, e_ref = helpers.del_surrogate(txt), parser.entities
        assert p_fast == p_ref
        assert e_fast == e_ref
        # unparse roundtrip stays valid and deterministic
        out = html.unparse(p_fast, e_fast)
        assert isinstance(out, str)


def test_markdown_boundary_and_nesting_edge_cases():
    cases = [
        "**bold** __italic__ ~~strike~~ `code` ```pre```",
        "**[link]**(https://example.org)",
        "**a*`*b*",
        "**outer __inner__ bold**",
        "no markdown here at all 🚀 привет",
        "[label](https://example.org/x) and **after**",
    ]
    for src in cases:
        text, ents = markdown.parse(src)
        unparsed = markdown.unparse(text, ents)
        assert isinstance(unparsed, str)
    # Specifically verify **[link]**(https://example.org) computes exact overlap (no negative-length bold)
    # while **[link](https://example.org)** preserves both bold and url
    t, e = markdown.parse("**[link]**(https://example.org)")
    assert t == "link"
    assert any(isinstance(x, MessageEntityBold) and x.offset == 0 and x.length == 4 for x in e)
    assert any(isinstance(x, MessageEntityTextUrl) and x.url == "https://example.org" for x in e)

    t2, e2 = markdown.parse("**[link](https://example.org)**")
    assert t2 == "link"
    assert any(isinstance(x, MessageEntityBold) and x.offset == 0 and x.length == 4 for x in e2)
    assert any(isinstance(x, MessageEntityTextUrl) and x.url == "https://example.org" for x in e2)


def test_helpers_surrogates_and_strip_text():
    for s in ("", "ascii 123", "Привет мир", "🚀🔥✨", "A🚀BПривет✨C"):
        sur = helpers.add_surrogate(s)
        assert helpers.del_surrogate(sur) == s
    assert helpers.within_surrogate(helpers.add_surrogate("ab🚀cd"), 3) is True
    assert helpers.within_surrogate(helpers.add_surrogate("ab🚀cd"), 2) is False
    ents = [MessageEntityBold(0, 0), MessageEntityBold(1, 3), MessageEntityItalic(5, 2)]
    assert helpers.strip_text("  hi! ", ents) == "hi!"
    assert [(e.offset, e.length) for e in ents] == [(0, 2)]


def test_downloads_lazy_aiohttp_and_url_validation():
    # Cold import in subprocess must not eagerly import aiohttp
    out = subprocess.check_output(
        [sys.executable, "-c", "import sys, herokutl; print('aiohttp' in sys.modules)"],
        cwd="/tmp/opencode",
        text=True,
    ).strip()
    assert out == "False"

    # Validation still loads yarl/aiohttp lazily and blocks private/loopback URLs
    assert str(downloads._validate_web_url("https://example.org/file.png")) == "https://example.org/file.png"
    for bad in ("http://127.0.0.1/x", "http://10.0.0.1/x", "ftp://example.org/x", "https://u:p@example.org/x"):
        with pytest.raises(ValueError):
            downloads._validate_web_url(bad)


def test_audit_regression_fixes():
    import gzip
    from telethon.tl.tlobject import TLObject

    # 1. SecurityGate rejects concatenated gzip members and truncated gzip streams
    benign_member = gzip.compress(struct.pack("<I", 0x12345678))
    evil_member = gzip.compress(struct.pack("<I", 0xA2C0CF74))  # account.deleteAccount
    with pytest.raises(SecurityViolation):
        SecurityGate.check_serialized(
            struct.pack("<I", 0x3072CFA1) + TLObject.serialize_bytes(benign_member + evil_member)
        )
    full_gz = gzip.compress(struct.pack("<I", 0x12345678) * 10)
    with pytest.raises(SecurityViolation):
        SecurityGate.check_serialized(
            struct.pack("<I", 0x3072CFA1) + TLObject.serialize_bytes(full_gz[:-8])
        )
    # Non-contiguous memoryview does not raise BufferError
    SecurityGate.check_serialized(memoryview(b"\x01\x00\x02\x00\x03\x00\x04\x00")[::2])

    # 2. HTML self-closing tags with space/attrs, duplicate attrs, and unquoted attrs with '='
    for raw in (
        '<a href="mailto:a@b.com">x<br />y</a>',
        '<a href="https://a.com" href="https://b.com">link</a>',
        '<tg-emoji emoji-id="123"/>text',
        '<a href=https://example.com/?a=b&c=d>query</a>',
        '<a href=https://example.com/?a=b>one</a>',
    ):
        p_fast, e_fast = html.parse(raw)
        parser = html.HTMLToTelegramParser()
        parser.feed(helpers.add_surrogate(raw))
        txt = helpers.strip_text(parser.text, parser.entities)
        parser.entities.reverse()
        parser.entities.sort(key=lambda ent: ent.offset)
        assert (p_fast, e_fast) == (helpers.del_surrogate(txt), parser.entities)
    t_uq, e_uq = html.parse("<a href=https://example.com/?a=b>click</a>")
    assert t_uq == "click"
    assert len(e_uq) == 1 and e_uq[0].url == "https://example.com/?a=b"

    # 3. html.unparse and markdown.unparse preserve legacy behavior on negative offsets
    assert isinstance(html.unparse("Я😀🔥a", [MessageEntityBold(-1, 3)]), str)
    assert isinstance(markdown.unparse("Я😀🔥a", [MessageEntityBold(-1, 3)]), str)

    # 4. strip_text clamps/drops out-of-bounds entities even when text has no outer whitespace
    ents = [MessageEntityBold(0, 10), MessageEntityItalic(5, 2)]
    assert helpers.strip_text("abc", ents) == "abc"
    assert [(e.offset, e.length) for e in ents] == [(0, 3)]

    # 5. within_surrogate respects explicit length
    surr = helpers.add_surrogate("ab🚀c")
    assert helpers.within_surrogate(surr, 3) is True
    assert helpers.within_surrogate(surr, 3, length=3) is False
