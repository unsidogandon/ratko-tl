"""
Simple HTML -> Telegram entity parser.
"""
from collections import deque
from html import escape, unescape
from html.parser import HTMLParser
import datetime
import re
from typing import Iterable, Tuple, List

from ..helpers import add_surrogate, del_surrogate, within_surrogate, strip_text
from ..tl import TLObject
from ..tl.types import (
    MessageEntityBold, MessageEntityItalic, MessageEntityCode,
    MessageEntityPre, MessageEntityEmail, MessageEntityUrl,
    MessageEntityTextUrl, MessageEntityMentionName,
    MessageEntityUnderline, MessageEntityStrike, MessageEntityBlockquote,
    MessageEntityCustomEmoji, MessageEntitySpoiler, MessageEntityFormattedDate,
    TypeMessageEntity
)

CUSTOM_EMOJIS = True  # Can be disabled externally

_SIMPLE_TAG_ENTITIES = {
    'strong': MessageEntityBold,
    'b': MessageEntityBold,
    'em': MessageEntityItalic,
    'i': MessageEntityItalic,
    'tg-spoiler': MessageEntitySpoiler,
    'u': MessageEntityUnderline,
    'del': MessageEntityStrike,
    's': MessageEntityStrike,
}
_DATE_FLAGS = (
    ('relative', 'relative'),
    ('short_time', 'short-time'),
    ('long_time', 'long-time'),
    ('short_date', 'short-date'),
    ('long_date', 'long-date'),
    ('day_of_week', 'day-of-week'),
)


class HTMLToTelegramParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self._text_parts = []
        self._text_len = 0
        self.entities = []
        self._building_entities = {}
        self._open_tags = []
        self._open_tags_meta = []

    @property
    def text(self):
        return ''.join(self._text_parts)

    @text.setter
    def text(self, value):
        self._text_parts = [value] if value else []
        self._text_len = len(value)

    def handle_starttag(self, tag, attrs):
        self._open_tags.append(tag)
        self._open_tags_meta.append(None)

        EntityType = _SIMPLE_TAG_ENTITIES.get(tag)
        if EntityType is not None:
            if tag not in self._building_entities:
                self._building_entities[tag] = EntityType(
                    offset=self._text_len,
                    length=0,
                )
            return

        args = None
        if tag == 'blockquote':
            EntityType = MessageEntityBlockquote
            if attrs:
                for k, _ in attrs:
                    if k == 'expandable':
                        args = {'collapsed': True}
                        break
        elif tag == 'code':
            pre = self._building_entities.get('pre')
            if pre is not None:
                if attrs:
                    for k, v in reversed(attrs):
                        if k == 'class':
                            if v is not None and v.startswith('language-'):
                                pre.language = del_surrogate(v[len('language-'):])
                            break
                return
            EntityType = MessageEntityCode
        elif tag == 'pre':
            EntityType = MessageEntityPre
            args = {'language': ''}
        elif tag == 'a':
            url = None
            if attrs:
                for k, v in reversed(attrs):
                    if k == 'href':
                        url = v
                        break
            if url is None:
                return
            if url.startswith('mailto:'):
                url = url[len('mailto:'):]
                EntityType = MessageEntityEmail
            else:
                if self.get_starttag_text() == url:
                    EntityType = MessageEntityUrl
                else:
                    EntityType = MessageEntityTextUrl
                    args = {'url': del_surrogate(url)}
                    url = None
            self._open_tags_meta[-1] = url
        elif tag == 'tg-emoji':
            raw_id = None
            if attrs:
                for k, v in reversed(attrs):
                    if k == 'emoji-id':
                        raw_id = v
                        break
            if raw_id is None:
                return
            try:
                emoji_id = int(raw_id)
            except ValueError:
                return
            EntityType = MessageEntityCustomEmoji
            args = {'document_id': emoji_id}
        elif tag == 'emoji' and CUSTOM_EMOJIS:
            raw_id = None
            if attrs:
                for k, v in reversed(attrs):
                    if k == 'document_id':
                        raw_id = v
                        break
            if raw_id is None:
                return
            try:
                emoji_id = int(raw_id)
            except ValueError:
                return
            EntityType = MessageEntityCustomEmoji
            args = {'document_id': emoji_id}
        elif tag == 'date':
            attrs_dict = dict(attrs)
            raw_dt = attrs_dict.get('date')
            if not isinstance(raw_dt, str):
                return
            try:
                dt = datetime.datetime.fromisoformat(raw_dt)
            except (ValueError, TypeError):
                return
            EntityType = MessageEntityFormattedDate
            args = {'date': dt}
            for flag, attr_name in _DATE_FLAGS:
                args[flag] = attr_name in attrs_dict

        if EntityType and tag not in self._building_entities:
            if args:
                self._building_entities[tag] = EntityType(
                    offset=self._text_len,
                    length=0,
                    **args)
            else:
                self._building_entities[tag] = EntityType(
                    offset=self._text_len,
                    length=0)

    def handle_data(self, text):
        if self._open_tags and self._open_tags[-1] == 'a':
            url = self._open_tags_meta[-1]
            if url:
                text = url

        text = add_surrogate(text)
        n = len(text)
        if self._building_entities:
            for entity in self._building_entities.values():
                entity.length += n

        self._text_parts.append(text)
        self._text_len += n

    def handle_endtag(self, tag):
        if self._open_tags:
            self._open_tags.pop()
            self._open_tags_meta.pop()
        entity = self._building_entities.pop(tag, None)
        if entity:
            self.entities.append(entity)


_SPECIAL_HTML_RE = re.compile(
    r"<(?:!|\?|(?:script|style|textarea|title|xmp|iframe|noembed|noframes|plaintext)\b)",
    re.IGNORECASE,
)
_FAST_TAG_RE = re.compile(
    r"<(/?)([a-zA-Z][a-zA-Z0-9:-]*)(?:\s+([^\s<>\"'][^<>\"']*(?:(?:\"[^\"]*\"|'[^']*')[^<>\"']*)*))?(/?)\s*>"
)
_ATTR_RE = re.compile(
    r"\s*([a-zA-Z_:][a-zA-Z0-9_.:-]*)(?:\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\"'<>`]+)))?"
)


def _parse_attrs_fast(raw: str):
    if not raw:
        return {}
    out = {}
    pos = 0
    n = len(raw)
    match = _ATTR_RE.match
    while pos < n:
        if raw[pos].isspace():
            pos += 1
            continue
        m = match(raw, pos)
        if m is None:
            return None
        val = m.group(2)
        if val is None:
            val = m.group(3)
        if val is None:
            val = m.group(4)
            if val is not None and val.startswith("="):
                return None
        if val is not None and "&" in val:
            val = add_surrogate(unescape(val))
        out[m.group(1).lower()] = val
        pos = m.end()
    return out


def _fast_parse_html(src: str):
    if _SPECIAL_HTML_RE.search(src):
        return None

    text_parts = []
    text_len = 0
    entities = []
    building = {}
    open_tags = []
    open_meta = []
    simple_map = _SIMPLE_TAG_ENTITIES
    custom_emojis = CUSTOM_EMOJIS
    last = 0

    for m in _FAST_TAG_RE.finditer(src):
        start = m.start()
        if start > last:
            data = src[last:start]
            if "<" in data:
                return None
            if "&" in data:
                data = add_surrogate(unescape(data))
            if open_tags and open_tags[-1] == "a":
                url = open_meta[-1]
                if url:
                    data = url
            n = len(data)
            if building:
                for ent in building.values():
                    ent.length += n
            text_parts.append(data)
            text_len += n

        raw_attrs = m.group(3)
        if m.group(4) or (raw_attrs is not None and raw_attrs.rstrip().endswith("/")):
            # self-closing <tag/> or <tag attr/>: let HTMLParser handle start+end
            return None

        tag = m.group(2).lower()
        if m.group(1):  # closing tag
            if open_tags:
                open_tags.pop()
                open_meta.pop()
            ent = building.pop(tag, None)
            if ent is not None:
                entities.append(ent)
        else:
            open_tags.append(tag)
            open_meta.append(None)

            EntityType = simple_map.get(tag)
            if EntityType is not None:
                if tag not in building:
                    building[tag] = EntityType(offset=text_len, length=0)
            else:
                args = None
                if tag == "blockquote":
                    EntityType = MessageEntityBlockquote
                    if raw_attrs:
                        attrs = _parse_attrs_fast(raw_attrs)
                        if attrs is None:
                            return None
                        if "expandable" in attrs:
                            args = {"collapsed": True}
                elif tag == "code":
                    pre = building.get("pre")
                    if pre is not None:
                        if raw_attrs:
                            attrs = _parse_attrs_fast(raw_attrs)
                            if attrs is None:
                                return None
                            cls_val = attrs.get("class")
                            if cls_val is not None and cls_val.startswith("language-"):
                                pre.language = del_surrogate(cls_val[len("language-"):])
                        EntityType = None
                    else:
                        EntityType = MessageEntityCode
                elif tag == "pre":
                    EntityType = MessageEntityPre
                    args = {"language": ""}
                elif tag == "a":
                    attrs = _parse_attrs_fast(raw_attrs) if raw_attrs else {}
                    if attrs is None:
                        return None
                    url = attrs.get("href")
                    if url is not None:
                        if url.startswith("mailto:"):
                            url = url[len("mailto:"):]
                            EntityType = MessageEntityEmail
                        else:
                            if m.group(0) == url:
                                EntityType = MessageEntityUrl
                            else:
                                EntityType = MessageEntityTextUrl
                                args = {"url": del_surrogate(url)}
                                url = None
                        open_meta[-1] = url
                elif tag == "tg-emoji":
                    if raw_attrs:
                        attrs = _parse_attrs_fast(raw_attrs)
                        if attrs is None:
                            return None
                        raw_id = attrs.get("emoji-id")
                        if raw_id is not None:
                            try:
                                EntityType = MessageEntityCustomEmoji
                                args = {"document_id": int(raw_id)}
                            except ValueError:
                                EntityType = None
                elif tag == "emoji" and custom_emojis:
                    if raw_attrs:
                        attrs = _parse_attrs_fast(raw_attrs)
                        if attrs is None:
                            return None
                        raw_id = attrs.get("document_id")
                        if raw_id is not None:
                            try:
                                EntityType = MessageEntityCustomEmoji
                                args = {"document_id": int(raw_id)}
                            except ValueError:
                                EntityType = None
                elif tag == "date":
                    attrs = _parse_attrs_fast(raw_attrs) if raw_attrs else {}
                    if attrs is None:
                        return None
                    raw_dt = attrs.get("date")
                    if isinstance(raw_dt, str):
                        try:
                            dt = datetime.datetime.fromisoformat(raw_dt)
                            EntityType = MessageEntityFormattedDate
                            args = {"date": dt}
                            for flag, attr_name in _DATE_FLAGS:
                                args[flag] = attr_name in attrs
                        except (ValueError, TypeError):
                            EntityType = None

                if EntityType is not None and tag not in building:
                    if args:
                        building[tag] = EntityType(offset=text_len, length=0, **args)
                    else:
                        building[tag] = EntityType(offset=text_len, length=0)

        last = m.end()

    if last < len(src):
        data = src[last:]
        if "<" in data:
            return None
        if "&" in data:
            data = add_surrogate(unescape(data))
        if open_tags and open_tags[-1] == "a":
            url = open_meta[-1]
            if url:
                data = url
        n = len(data)
        if building:
            for ent in building.values():
                ent.length += n
        text_parts.append(data)

    return "".join(text_parts), entities


def parse(html: str) -> Tuple[str, List[TypeMessageEntity]]:
    """
    Parses the given HTML message and returns its stripped representation
    plus a list of the MessageEntity's that were found.

    :param html: the message with HTML to be parsed.
    :return: a tuple consisting of (clean message, [message entities]).
    """
    if not html:
        return html, []
    if '<' not in html and '&' not in html:
        return html.strip(), []

    surrogated = add_surrogate(html)
    fast = _fast_parse_html(surrogated)
    if fast is not None:
        raw_text, entities = fast
    else:
        parser = HTMLToTelegramParser()
        parser.feed(surrogated)
        parser.close()
        raw_text, entities = parser.text, parser.entities

    text = strip_text(raw_text, entities)
    entities.reverse()
    entities.sort(key=lambda entity: entity.offset)
    return del_surrogate(text), entities


ENTITY_TO_FORMATTER = {
    MessageEntityBold: ('<strong>', '</strong>'),
    MessageEntityItalic: ('<em>', '</em>'),
    MessageEntityCode: ('<code>', '</code>'),
    MessageEntitySpoiler: ('<tg-spoiler>', '</tg-spoiler>'),
    MessageEntityUnderline: ('<u>', '</u>'),
    MessageEntityStrike: ('<del>', '</del>'),
    MessageEntityBlockquote: lambda e, _: (
        '<blockquote expandable>' if e.collapsed else '<blockquote>',
        '</blockquote>'
    ),
    MessageEntityPre: lambda e, _: (
        '<pre><code class="language-{}">'.format(escape(e.language)), '</code></pre>'
    ) if e.language else ('<pre>', '</pre>'),
    MessageEntityEmail: lambda _, t: ('<a href="mailto:{}">'.format(escape(t)), '</a>'),
    MessageEntityUrl: lambda _, t: ('<a href="{}">'.format(escape(t)), '</a>'),
    MessageEntityTextUrl: lambda e, _: ('<a href="{}">'.format(escape(e.url)), '</a>'),
    MessageEntityMentionName: lambda e, _: ('<a href="tg://user?id={}">'.format(e.user_id), '</a>'),
    MessageEntityCustomEmoji: lambda e, _: ('<tg-emoji emoji-id="{}">'.format(e.document_id), '</tg-emoji>'),
    MessageEntityFormattedDate: lambda e, _: (
        '<date date="{}"{}>'.format(e.date.isoformat(), ''.join(
            ' ' + f.replace('_', '-') for f in (
                'relative', 'short_time', 'long_time', 'short_date',
                'long_date', 'day_of_week'
            ) if getattr(e, f, False)
        )),
        '</date>'
    ),
}


def unparse(text: str, entities: Iterable[TypeMessageEntity]) -> str:
    """
    Performs the reverse operation to .parse(), effectively returning HTML
    given a normal text and its MessageEntity's.

    :param text: the text to be reconverted into HTML.
    :param entities: the MessageEntity's applied to the text.
    :return: a HTML representation of the combination of both inputs.
    """
    if not text:
        return text
    elif not entities:
        return escape(text)

    if isinstance(entities, TLObject):
        entities = (entities,)

    text = add_surrogate(text)
    text_len = len(text)
    insert_at = []
    for i, entity in enumerate(entities):
        s = entity.offset
        e = entity.offset + entity.length
        delimiter = ENTITY_TO_FORMATTER.get(type(entity), None)
        if delimiter:
            if callable(delimiter):
                s_snap = s
                while within_surrogate(text, s_snap, length=text_len):
                    s_snap += 1
                e_snap = e
                while within_surrogate(text, e_snap, length=text_len):
                    e_snap += 1
                delimiter = delimiter(entity, text[s_snap:e_snap])
            insert_at.append((s, i, delimiter[0]))
            insert_at.append((e, -i, delimiter[1]))

    insert_at.sort(key=lambda t: (t[0], t[1]))
    if insert_at and (insert_at[0][0] < 0 or insert_at[-1][0] > text_len):
        # Malformed out-of-bounds offset: preserve legacy concatenation semantics
        next_escape_bound = text_len
        while insert_at:
            at, _, what = insert_at.pop()
            while within_surrogate(text, at):
                at += 1

            text = text[:at] + what + escape(text[at:next_escape_bound]) + text[next_escape_bound:]
            next_escape_bound = at

        text = escape(text[:next_escape_bound]) + text[next_escape_bound:]
        return del_surrogate(text)

    parts = []
    next_escape_bound = text_len
    for at, _, what in reversed(insert_at):
        while within_surrogate(text, at, length=text_len):
            at += 1
        if at < next_escape_bound:
            parts.append(escape(text[at:next_escape_bound]))
        parts.append(what)
        next_escape_bound = at

    if next_escape_bound > 0:
        parts.append(escape(text[:next_escape_bound]))
    parts.reverse()
    return del_surrogate(''.join(parts))
