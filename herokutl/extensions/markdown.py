"""
Simple markdown parser which does not support nesting. Intended primarily
for use within the library, which attempts to handle emojies correctly,
since they seem to count as two characters and it's a bit strange.
"""

import re
import warnings

from ..helpers import add_surrogate, del_surrogate, within_surrogate, strip_text
from ..tl import TLObject
from ..tl.types import (
    MessageEntityBold,
    MessageEntityItalic,
    MessageEntityCode,
    MessageEntityPre,
    MessageEntityTextUrl,
    MessageEntityMentionName,
    MessageEntityStrike,
)

DEFAULT_DELIMITERS = {
    "**": MessageEntityBold,
    "__": MessageEntityItalic,
    "~~": MessageEntityStrike,
    "`": MessageEntityCode,
    "```": MessageEntityPre,
}

DEFAULT_URL_RE = re.compile(r"\[([^]]*?)\]\(([\s\S]*?)\)")
DEFAULT_URL_FORMAT = "[{0}]({1})"

# Compiled delimiter regexes, keyed by the delimiter set content: parse()
# runs on every outgoing message, and re-compiling the pattern each time
# was pure per-message overhead
_DELIM_RE_CACHE = {}


def _get_delim_info(delimiters):
    key = frozenset(delimiters.items())
    cached = _DELIM_RE_CACHE.get(key)
    if cached is None:
        delim_re = re.compile(
            "|".join(
                "({})".format(re.escape(k))
                for k in sorted(delimiters, key=len, reverse=True)
            )
        )
        delim_chars = frozenset(ch for k in delimiters for ch in k)
        cached = (delim_re, delim_chars)
        _DELIM_RE_CACHE[key] = cached
    return cached


def _get_delim_re(delimiters):
    return _get_delim_info(delimiters)[0]


def overlap(a, b, x, y):
    return max(a, x) < min(b, y)


def parse(message, delimiters=None, url_re=None):
    """
    Parses the given markdown message and returns its stripped representation
    plus a list of the MessageEntity's that were found.

    :param message: the message with markdown-like syntax to be parsed.
    :param delimiters: the delimiters to be used, {delimiter: type}.
    :param url_re: the URL bytes regex to be used. Must have two groups.
    :return: a tuple consisting of (clean message, [message entities]).
    """
    if not message:
        return message, []

    if url_re is None:
        url_re = DEFAULT_URL_RE
    elif isinstance(url_re, str):
        url_re = re.compile(url_re)

    if not delimiters:
        if delimiters is not None:
            return message, []
        delimiters = DEFAULT_DELIMITERS

    delim_re, delim_chars = _get_delim_info(delimiters)

    message = add_surrogate(message)
    msg_len = len(message)
    out_parts = []
    out_len = 0
    cursor = 0
    i = 0
    result = []
    active = []  # entities in `result` with offset + length > current output pos
    is_default_url_re = url_re is DEFAULT_URL_RE

    # Cached regex searches valid while `message` is unchanged
    delim_m = None
    delim_searched_from = -1
    url_m = None
    url_searched_from = -1
    url_exhausted = not url_re

    while i < msg_len:
        if delim_searched_from == -1 or (delim_m is not None and delim_m.start() < i):
            delim_m = delim_re.search(message, i)
            delim_searched_from = i

        if not url_exhausted and (
            url_searched_from == -1 or (url_m is not None and url_m.start() < i)
        ):
            url_m = url_re.search(message, i)
            url_searched_from = i
            if url_m is None:
                url_exhausted = True

        if delim_m is None and url_m is None:
            break

        # Ties are resolved in favour of the delimiter, mirroring the
        # original per-position check order
        if delim_m is not None and (url_m is None or delim_m.start() <= url_m.start()):
            i = delim_m.start()
            delim = delim_m.group(0)
            dlen = len(delim)

            # +1 to avoid matching right after (e.g. "****")
            end = message.find(delim, i + dlen + 1)

            if end != -1:
                inner = message[i + dlen : end]
                inner_len = end - i - dlen
                ent_cls = delimiters[delim]
                after_pos = end + dlen
                is_code = ent_cls is MessageEntityCode or ent_cls is MessageEntityPre

                # Check if any active enclosing entity covers past `i`
                cur_out_pos = out_len + (i - cursor)
                if active:
                    active = [e for e in active if e.offset + e.length > cur_out_pos]

                # Safe zero-copy fast path: no active enclosing entity and nothing
                # inside or at the boundary of `inner` can trigger a nested/merged match
                can_fast_advance = not active and (
                    is_code
                    or (
                        delim_re.search(inner) is None
                        and (
                            not url_re
                            or (
                                (url_m is None or url_m.start() >= end)
                                and (not is_default_url_re or "[" not in inner)
                            )
                        )
                        and (
                            after_pos >= msg_len
                            or (
                                inner[-1] not in delim_chars
                                and message[after_pos] not in delim_chars
                                and not (
                                    url_re
                                    and (
                                        not is_default_url_re
                                        or (
                                            inner[-1] == "]"
                                            and message[after_pos] == "("
                                        )
                                    )
                                )
                            )
                        )
                    )
                )

                if can_fast_advance:
                    if i > cursor:
                        out_parts.append(message[cursor:i])
                        out_len += i - cursor
                    ent_offset = out_len
                    out_parts.append(inner)
                    out_len += inner_len
                    if ent_cls is MessageEntityPre:
                        result.append(ent_cls(ent_offset, inner_len, ""))
                    else:
                        result.append(ent_cls(ent_offset, inner_len))
                    cursor = after_pos
                    i = after_pos
                    continue

                # General path (nested formatting or boundary interaction):
                # commit finalized prefix before `i` and rewrite only the tail
                if i > cursor:
                    out_parts.append(message[cursor:i])
                    out_len += i - cursor

                rel_end_old = end - i
                open_end = out_len + dlen
                close_start = out_len + rel_end_old
                close_end = close_start + dlen
                # Adjust active enclosing entities (stored in global output coords)
                for prev in active:
                    prev_start = prev.offset
                    prev_end = prev_start + prev.length
                    removed = (
                        max(0, min(prev_end, open_end) - max(prev_start, out_len))
                        + max(0, min(prev_end, close_end) - max(prev_start, close_start))
                    )
                    prev.length -= removed

                if ent_cls is MessageEntityPre:
                    new_ent = ent_cls(out_len, inner_len, "")
                else:
                    new_ent = ent_cls(out_len, inner_len)
                result.append(new_ent)

                if is_code:
                    out_parts.append(inner)
                    out_len += inner_len
                    message = message[after_pos:]
                    msg_len = len(message)
                    cursor = 0
                    i = 0
                else:
                    active.append(new_ent)
                    message = inner + message[after_pos:]
                    msg_len = len(message)
                    cursor = 0
                    i = 0

                delim_m = None
                delim_searched_from = -1
                url_m = None
                url_searched_from = -1
                url_exhausted = not url_re
                continue

            # Unclosed delimiter: skip this position entirely
            i += 1
            continue

        # URL match at url_m.start()
        m = url_m
        m_start = m.start()
        m_end = m.end()
        link_text = m.group(1)
        link_len = len(link_text)
        cur_out_pos = out_len + (m_start - cursor)

        if active:
            active = [e for e in active if e.offset + e.length > cur_out_pos]
            g1_start = cur_out_pos + (m.start(1) - m_start)
            g1_end = cur_out_pos + (m.end(1) - m_start)
            m_end_out = cur_out_pos + (m_end - m_start)
            for prev in active:
                prev_start = prev.offset
                prev_end = prev_start + prev.length
                removed = (
                    max(0, min(prev_end, g1_start) - max(prev_start, cur_out_pos))
                    + max(0, min(prev_end, m_end_out) - max(prev_start, g1_end))
                )
                prev.length -= removed

        if m_start > cursor:
            out_parts.append(message[cursor:m_start])
            out_len += m_start - cursor
        ent_offset = out_len
        out_parts.append(link_text)
        out_len += link_len

        result.append(
            MessageEntityTextUrl(
                offset=ent_offset,
                length=link_len,
                url=del_surrogate(m.group(2)),
            )
        )
        cursor = m_end
        i = m_end

    if cursor < msg_len:
        out_parts.append(message[cursor:])
    final_msg = "".join(out_parts) if len(out_parts) != 1 else out_parts[0]
    final_msg = strip_text(final_msg, result)
    return del_surrogate(final_msg), result


def unparse(text, entities, delimiters=None, url_fmt=None):
    """
    Performs the reverse operation to .parse(), effectively returning
    markdown-like syntax given a normal text and its MessageEntity's.

    :param text: the text to be reconverted into markdown.
    :param entities: the MessageEntity's applied to the text.
    :return: a markdown-like text representing the combination of both inputs.
    """
    if not text or not entities:
        return text

    if not delimiters:
        if delimiters is not None:
            return text
        delimiters = DEFAULT_DELIMITERS

    if url_fmt is not None:
        warnings.warn(
            "url_fmt is deprecated"
        )  # since it complicates everything *a lot*

    if isinstance(entities, TLObject):
        entities = (entities,)

    text = add_surrogate(text)
    delimiters = {v: k for k, v in delimiters.items()}
    insert_at = []
    for i, entity in enumerate(entities):
        s = entity.offset
        e = entity.offset + entity.length
        delimiter = delimiters.get(type(entity), None)
        if delimiter:
            insert_at.append((s, i, delimiter))
            insert_at.append((e, -i, delimiter))
        else:
            url = None
            if isinstance(entity, MessageEntityTextUrl):
                url = entity.url
            elif isinstance(entity, MessageEntityMentionName):
                url = "tg://user?id={}".format(entity.user_id)
            if url:
                insert_at.append((s, i, "["))
                insert_at.append((e, -i, "]({})".format(url)))

    insert_at.sort(key=lambda t: (t[0], t[1]))
    text_len = len(text)
    if insert_at and (insert_at[0][0] < 0 or insert_at[-1][0] > text_len):
        while insert_at:
            at, _, what = insert_at.pop()
            while within_surrogate(text, at):
                at += 1
            text = text[:at] + what + text[at:]
        return del_surrogate(text)

    parts = []
    bound = text_len
    for at, _, what in reversed(insert_at):
        while within_surrogate(text, at, length=text_len):
            at += 1
        if at < bound:
            parts.append(text[at:bound])
        parts.append(what)
        bound = at
    if bound > 0:
        parts.append(text[:bound])
    parts.reverse()
    return del_surrogate("".join(parts))
