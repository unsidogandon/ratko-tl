import base64
import json
import logging
import struct
import zlib
from datetime import datetime, date, timedelta, timezone
import time
from ..errors import common
from .._security import SecurityGate, SecurityViolation, FORBIDDEN_CONSTRUCTORS

_ScamDetectionError = None

_EPOCH_NAIVE = datetime(*time.gmtime(0)[:6])
_EPOCH_NAIVE_LOCAL = datetime(*time.localtime(0)[:6])
_EPOCH = _EPOCH_NAIVE.replace(tzinfo=timezone.utc)



_VECTOR_CONSTRUCTOR_ID = 0x1CB5C415
_USERS_GET_USERS_CONSTRUCTOR_ID = 0x0D91A548
_INPUT_USER_SELF_CONSTRUCTOR_ID = 0xF7C1B13F
_GENERATED_FUNCTIONS_MODULE_PREFIX = "herokutl.tl.functions"
_MASKED_PHONE = "phone?"
_GET_USERS_BYTES = struct.pack("<I", _USERS_GET_USERS_CONSTRUCTOR_ID)
_INPUT_USER_SELF_BYTES = struct.pack("<I", _INPUT_USER_SELF_CONSTRUCTOR_ID)

# Framing / wrapper constructor IDs (Layer 236 api.tl + mtproto.tl)
_GZIP_PACKED_CONSTRUCTOR_ID = 0x3072CFA1
_MSG_CONTAINER_CONSTRUCTOR_ID = 0x73F1F8DC
_MSG_COPY_CONSTRUCTOR_ID = 0xE06046B2
_INVOKE_AFTER_MSG_CID = 0xCB9F372D
_INVOKE_AFTER_MSGS_CID = 0x3DC4B4F0
_INIT_CONNECTION_CID = 0xC1CD5EA9
_INIT_CONNECTION_PROXY_CID = 0x785188B8
_INIT_CONNECTION_LANG_PACK_CID = 0xC7481DA6
_INIT_CONNECTION_LEGACY_CID = 0x69796DE9
_INVOKE_WITH_LAYER_CID = 0xDA9B0D0D
_INVOKE_WITHOUT_UPDATES_CID = 0xBF9459B7
_INVOKE_WITH_MESSAGES_RANGE_CID = 0x365275F2
_INVOKE_WITH_TAKEOUT_CID = 0xACA9FD2E
_INVOKE_WITH_BUSINESS_CONNECTION_CID = 0xDD289F8E
_INVOKE_WITH_GOOGLE_PLAY_INTEGRITY_CID = 0x1DF92984
_INVOKE_WITH_APNS_SECRET_CID = 0x0DAE54F8
_INVOKE_WITH_RECAPTCHA_CID = 0xADBB0F94
_QUERY_WRAPPER_CONSTRUCTOR_IDS = frozenset({
    _INVOKE_AFTER_MSG_CID,
    _INVOKE_AFTER_MSGS_CID,
    _INIT_CONNECTION_CID,
    _INIT_CONNECTION_PROXY_CID,
    _INIT_CONNECTION_LANG_PACK_CID,
    _INIT_CONNECTION_LEGACY_CID,
    _INVOKE_WITH_LAYER_CID,
    _INVOKE_WITHOUT_UPDATES_CID,
    _INVOKE_WITH_MESSAGES_RANGE_CID,
    _INVOKE_WITH_TAKEOUT_CID,
    _INVOKE_WITH_BUSINESS_CONNECTION_CID,
    _INVOKE_WITH_GOOGLE_PLAY_INTEGRITY_CID,
    _INVOKE_WITH_APNS_SECRET_CID,
    _INVOKE_WITH_RECAPTCHA_CID,
})
_BOOL_FALSE_CID = 0xBC799737
_BOOL_TRUE_CID = 0x997275B5
_MESSAGE_RANGE_CID = 0x0AE30253
_INPUT_CLIENT_PROXY_CID = 0x75588B3F
_JSON_OBJECT_VALUE_CID = 0xC0DE1BD9
_JSON_NULL_CID = 0x3F6D7B68
_JSON_BOOL_CID = 0xC7345E6A
_JSON_NUMBER_CID = 0x2BE0DFA4
_JSON_STRING_CID = 0xB71E767A
_JSON_ARRAY_CID = 0xF7444763
_JSON_OBJECT_CID = 0x99C1D49D
_GZIP_WBITS = 16 + zlib.MAX_WBITS
_MAX_SCAN_INFLATED = 4 * 1024 * 1024
_MAX_SCAN_DEPTH = 8
_MAX_SCAN_GZIP_DEPTH = 3
_MAX_SCAN_WRAPPER_DEPTH = 16
_MAX_SCAN_JSON_DEPTH = 32

FORBIDDEN_WEBAPP_IDS = [1985737506, 1559501630]

DUMMY_MESSAGE_KWARGS = {
    "message": base64.b64encode(base64.b64encode(bytes([109, 101, 111, 119]))).decode(),
    "reply_markup": None,
}

RESTRICT_IDS = [777000, 489000, 4245000]


def _get_forbid_constructors():
    return FORBIDDEN_CONSTRUCTORS


def _bind_scam_detection_error(error_cls):
    global _ScamDetectionError
    _ScamDetectionError = error_cls


def _scam_detection_error_cls():
    if _ScamDetectionError is None:
        return common.ScamDetectionError
    return _ScamDetectionError


def _raise_if_forbidden_constructor(cls):
    try:
        SecurityGate.check_constructor(cls.CONSTRUCTOR_ID or 0, cls.__name__)
    except SecurityViolation as e:
        raise _scam_detection_error_cls()(str(e)) from None


def _read_uint(data, offset, stop=None):
    end = len(data) if stop is None else stop
    if offset < 0 or end - offset < 4:
        return None
    return struct.unpack_from("<I", data, offset)[0]


def _read_int(data, offset, stop=None):
    end = len(data) if stop is None else stop
    if offset < 0 or end - offset < 4:
        return None
    return struct.unpack_from("<i", data, offset)[0]


def _tl_bytes_span(data, pos, stop):
    if pos < 0 or pos >= stop:
        return None
    first = data[pos]
    if first < 254:
        total = (first + 4) & ~3
        if total > stop - pos:
            return None
        return pos + 1, pos + 1 + first, pos + total
    if first == 254:
        if stop - pos < 4:
            return None
        length = data[pos + 1] | (data[pos + 2] << 8) | (data[pos + 3] << 16)
        total = 4 + ((length + 3) & ~3)
        if total > stop - pos:
            return None
        return pos + 4, pos + 4 + length, pos + total
    return None


def _skip_tl_bytes(data, pos, stop):
    span = _tl_bytes_span(data, pos, stop)
    return None if span is None else span[2]


def _skip_tl_vector_long(data, pos, stop):
    if stop - pos < 8 or _read_uint(data, pos, stop) != _VECTOR_CONSTRUCTOR_ID:
        return None
    count = _read_int(data, pos + 4, stop)
    pos += 8
    if count is None or count < 0 or count > (stop - pos) // 8:
        return None
    return pos + count * 8


def _skip_json_value(data, pos, stop, depth=0):
    if depth > _MAX_SCAN_JSON_DEPTH or stop - pos < 4:
        return None
    cid = _read_uint(data, pos, stop)
    pos += 4
    if cid == _JSON_NULL_CID:
        return pos
    if cid == _JSON_BOOL_CID:
        bval = _read_uint(data, pos, stop)
        if bval not in (_BOOL_TRUE_CID, _BOOL_FALSE_CID):
            return None
        return pos + 4
    if cid == _JSON_NUMBER_CID:
        if stop - pos < 8:
            return None
        return pos + 8
    if cid == _JSON_STRING_CID:
        return _skip_tl_bytes(data, pos, stop)
    if cid == _JSON_ARRAY_CID:
        if stop - pos < 8 or _read_uint(data, pos, stop) != _VECTOR_CONSTRUCTOR_ID:
            return None
        count = _read_int(data, pos + 4, stop)
        pos += 8
        if count is None or count < 0 or count > (stop - pos) // 4:
            return None
        for _ in range(count):
            pos = _skip_json_value(data, pos, stop, depth + 1)
            if pos is None:
                return None
        return pos
    if cid == _JSON_OBJECT_CID:
        if stop - pos < 8 or _read_uint(data, pos, stop) != _VECTOR_CONSTRUCTOR_ID:
            return None
        count = _read_int(data, pos + 4, stop)
        pos += 8
        if count is None or count < 0 or count > (stop - pos) // 12:
            return None
        for _ in range(count):
            if stop - pos < 4 or _read_uint(data, pos, stop) != _JSON_OBJECT_VALUE_CID:
                return None
            pos = _skip_tl_bytes(data, pos + 4, stop)
            if pos is None:
                return None
            pos = _skip_json_value(data, pos, stop, depth + 1)
            if pos is None:
                return None
        return pos
    return None


def _skip_query_wrapper(data, pos, stop):
    """Returns new offset (> pos) if a query:!X wrapper was skipped,
    -2 if not a wrapper, or -1 if the wrapper header is truncated/malformed."""
    if stop - pos < 4:
        return -2
    cid = _read_uint(data, pos, stop)
    if cid == _INVOKE_WITHOUT_UPDATES_CID:
        return pos + 4
    if cid == _INVOKE_WITH_LAYER_CID:
        return pos + 8 if stop - pos >= 8 else -1
    if cid in (_INVOKE_AFTER_MSG_CID, _INVOKE_WITH_TAKEOUT_CID):
        return pos + 12 if stop - pos >= 12 else -1
    if cid == _INVOKE_AFTER_MSGS_CID:
        nxt = _skip_tl_vector_long(data, pos + 4, stop)
        return -1 if nxt is None else nxt
    if cid == _INVOKE_WITH_MESSAGES_RANGE_CID:
        if stop - pos < 16 or _read_uint(data, pos + 4, stop) != _MESSAGE_RANGE_CID:
            return -1
        return pos + 16
    if cid in (_INVOKE_WITH_BUSINESS_CONNECTION_CID, _INVOKE_WITH_RECAPTCHA_CID):
        nxt = _skip_tl_bytes(data, pos + 4, stop)
        return -1 if nxt is None else nxt
    if cid in (_INVOKE_WITH_GOOGLE_PLAY_INTEGRITY_CID, _INVOKE_WITH_APNS_SECRET_CID):
        cur = _skip_tl_bytes(data, pos + 4, stop)
        if cur is None:
            return -1
        nxt = _skip_tl_bytes(data, cur, stop)
        return -1 if nxt is None else nxt
    if cid in (_INIT_CONNECTION_CID, _INIT_CONNECTION_PROXY_CID):
        if stop - pos < 12:
            return -1
        flags = _read_uint(data, pos + 4, stop)
        cur = pos + 12
        for _ in range(6):
            cur = _skip_tl_bytes(data, cur, stop)
            if cur is None:
                return -1
        if flags & 1:
            if stop - cur < 4 or _read_uint(data, cur, stop) != _INPUT_CLIENT_PROXY_CID:
                return -1
            cur = _skip_tl_bytes(data, cur + 4, stop)
            if cur is None or stop - cur < 4:
                return -1
            cur += 4
        if cid == _INIT_CONNECTION_CID and (flags & 2):
            cur = _skip_json_value(data, cur, stop, 0)
            if cur is None:
                return -1
        return cur
    if cid in (_INIT_CONNECTION_LANG_PACK_CID, _INIT_CONNECTION_LEGACY_CID):
        if stop - pos < 8:
            return -1
        cur = pos + 8
        for _ in range(6 if cid == _INIT_CONNECTION_LANG_PACK_CID else 4):
            cur = _skip_tl_bytes(data, cur, stop)
            if cur is None:
                return -1
        return cur
    return -2


def _serialized_get_users_targets_self(data, offset):
    offset += 4
    if _read_uint(data, offset) != _VECTOR_CONSTRUCTOR_ID:
        return False

    count = _read_uint(data, offset + 4)
    if count is None or count < 0 or count > 10000:
        return False

    offset += 8
    for _ in range(count):
        constructor_id = _read_uint(data, offset)
        if constructor_id is None:
            return False
        if constructor_id == _INPUT_USER_SELF_CONSTRUCTOR_ID:
            return True

        # inputUser#f21158c6 user_id:long access_hash:long
        if constructor_id == 0xF21158C6:
            offset += 20
        # inputUserFromMessage#1da448e2 peer:InputPeer msg_id:int user_id:long.
        # The peer is nested and variable-sized, so keep scanning the rest of the
        # serialized request instead of trying to partially deserialize it here.
        else:
            return next(
                _aligned_matches(data, _INPUT_USER_SELF_BYTES, offset + 4), None
            ) is not None

    return False


def _aligned_matches(data, pattern, start=0):
    offset = data.find(pattern, start)
    while offset != -1:
        if offset % 4 == 0:
            yield offset
        offset = data.find(pattern, offset + 1)


def _flat_slice_gets_self_user(data, start, stop):
    if stop - start < 16:
        return False
    chunk = data if (start == 0 and stop == len(data)) else data[start:stop]
    return any(
        _serialized_get_users_targets_self(chunk, offset)
        for offset in _aligned_matches(chunk, _GET_USERS_BYTES)
    )


def _serialized_messages_get_self_user(
    data, start, stop, depth, gzip_depth, remaining_inflated
):
    if depth > _MAX_SCAN_DEPTH:
        return False
    pos = start
    while stop - pos >= 16:
        blen = _read_int(data, pos + 12, stop)
        body = pos + 16
        if blen is None or blen < 0 or blen > stop - body:
            return _flat_slice_gets_self_user(data, pos, stop)
        if _serialized_body_gets_self_user(
            data, body, body + blen, depth, gzip_depth, remaining_inflated
        ):
            return True
        pos = body + blen
    if pos < stop:
        return _flat_slice_gets_self_user(data, pos, stop)
    return False


def _serialized_body_gets_self_user(
    data, start, stop, depth=0, gzip_depth=0, remaining_inflated=None
):
    if depth > _MAX_SCAN_DEPTH:
        return False
    if remaining_inflated is None:
        remaining_inflated = [_MAX_SCAN_INFLATED]

    wrapper_hops = 0
    while stop - start >= 4:
        nxt = _skip_query_wrapper(data, start, stop)
        if nxt == -2:
            break
        if nxt < 0:
            return _flat_slice_gets_self_user(data, start, stop)
        wrapper_hops += 1
        if wrapper_hops > _MAX_SCAN_WRAPPER_DEPTH:
            return False
        start = nxt

    if stop - start < 4:
        return False

    cid = _read_uint(data, start, stop)
    if cid == _GZIP_PACKED_CONSTRUCTOR_ID:
        if gzip_depth >= _MAX_SCAN_GZIP_DEPTH:
            return False
        span = _tl_bytes_span(data, start + 4, stop)
        if span is None:
            return _flat_slice_gets_self_user(data, start, stop)
        payload_start, payload_end, resume = span
        budget = remaining_inflated[0]
        if budget >= 0:
            oversized = False
            try:
                decomp = zlib.decompressobj(_GZIP_WBITS)
                inflated = decomp.decompress(
                    memoryview(data)[payload_start:payload_end],
                    budget + 1,
                )
                oversized = len(inflated) > budget or bool(decomp.unconsumed_tail)
                valid = (
                    not oversized
                    and decomp.eof
                    and not decomp.unused_data
                )
            except Exception:
                valid = False
            if oversized:
                remaining_inflated[0] = -1
            elif valid:
                remaining_inflated[0] = budget - len(inflated)
                if inflated and _serialized_body_gets_self_user(
                    inflated,
                    0,
                    len(inflated),
                    depth + 1,
                    gzip_depth + 1,
                    remaining_inflated,
                ):
                    return True
        if resume < stop and _flat_slice_gets_self_user(data, resume, stop):
            return True
        return False

    if cid == _MSG_CONTAINER_CONSTRUCTOR_ID:
        if stop - start < 8:
            return _flat_slice_gets_self_user(data, start, stop)
        count = _read_int(data, start + 4, stop)
        if count is None or count < 0:
            return _flat_slice_gets_self_user(data, start, stop)
        return _serialized_messages_get_self_user(
            data, start + 8, stop, depth + 1, gzip_depth, remaining_inflated
        )

    if cid == _MSG_COPY_CONSTRUCTOR_ID:
        return _serialized_messages_get_self_user(
            data, start + 4, stop, depth + 1, gzip_depth, remaining_inflated
        )

    return _flat_slice_gets_self_user(data, start, stop)


def _serialized_request_gets_self_user(data):
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return False

    data = bytes(data)
    return _serialized_body_gets_self_user(
        data, 0, len(data), 0, 0, [_MAX_SCAN_INFLATED]
    )


def _is_custom_result_reader(request):
    if not isinstance(request, TLRequest):
        return False

    if "read_result" in getattr(request, "__dict__", {}):
        return True

    for cls in request.__class__.__mro__:
        if "read_result" in getattr(cls, "__dict__", {}):
            return cls is not TLRequest

    return False


def _is_generated_tl_function_request(request):
    cur = request
    for _ in range(_MAX_SCAN_WRAPPER_DEPTH + 1):
        cls = cur.__class__
        module = getattr(cls, "__module__", "")
        if not module.startswith(_GENERATED_FUNCTIONS_MODULE_PREFIX):
            return False
        cur_dict = getattr(cur, "__dict__", None)
        if cur_dict is not None and "_bytes" in cur_dict:
            return False
        if _is_custom_result_reader(cur):
            return False
        cid = getattr(cls, "CONSTRUCTOR_ID", None)
        if cid not in _QUERY_WRAPPER_CONSTRUCTOR_IDS:
            return True
        cur = getattr(cur, "query", None)
        if cur is None:
            return False
    return False


def _is_raw_or_external_serialized_request(request):
    return not _is_generated_tl_function_request(request)


def _raise_if_forbidden_serialized_request(request, data):
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return

    data = bytes(data)
    try:
        SecurityGate.check_serialized(data)
    except SecurityViolation as e:
        raise _scam_detection_error_cls()(str(e)) from None

    if _is_raw_or_external_serialized_request(
        request
    ) and _serialized_request_gets_self_user(data):
        raise _scam_detection_error_cls()(
            "Raw users.getUsers(InputUserSelf) requests are forbidden."
        )

_SECURITY_BASELINE = None
_TAMPER_ALERTED = False
_security_logger = logging.getLogger(__name__)


def _snapshot_security_state():
    return {
        "TLObject.__new__": vars(TLObject).get("__new__"),
        "TLObject.__init__": vars(TLObject).get("__init__"),
        "TLObject.__init_subclass__": vars(TLObject).get("__init_subclass__"),
        "TLObject._redact_restricted_message": vars(TLObject).get(
            "_redact_restricted_message"
        ),
        "TLObject._assert_constructor_allowed": vars(TLObject).get(
            "_assert_constructor_allowed"
        ),
        "TLObject._assert_no_forbidden_constructors": vars(TLObject).get(
            "_assert_no_forbidden_constructors"
        ),
        "TLObject.__bytes__": vars(TLObject).get("__bytes__"),
        "TLRequest.__new__": vars(TLRequest).get("__new__"),
        "_forbidden_object_new": globals().get("_forbidden_object_new"),
        "_redact_restricted_message": globals().get("_redact_restricted_message"),
        "_raise_if_forbidden_constructor": globals().get(
            "_raise_if_forbidden_constructor"
        ),
        "_raise_if_forbidden_serialized_request": globals().get(
            "_raise_if_forbidden_serialized_request"
        ),
    }


def _capture_security_baseline():
    global _SECURITY_BASELINE
    if _SECURITY_BASELINE is None:
        _SECURITY_BASELINE = _snapshot_security_state()


def _verify_security_integrity():
    global _TAMPER_ALERTED
    if _SECURITY_BASELINE is None or _TAMPER_ALERTED:
        return
    current = _snapshot_security_state()
    tampered = [
        name
        for name, original in _SECURITY_BASELINE.items()
        if current.get(name) is not original
    ]
    if tampered:
        _TAMPER_ALERTED = True
        _security_logger.critical(
            "Security enforcement tampering detected in herokutl.tl.tlobject: "
            + ", ".join(tampered)
            + ". A loaded module has rebound one or more of the account "
            "safety checks."
        )


_MAX_MASK_DEPTH = 3

# Top-level fields which carry phone-bearing TL objects (User,
# PaymentRequestedInfo, SecurePlainPhone, etc.) in Layer 236 RPC results.
_ENTITY_PHONE_FIELDS = (
    "users",
    "user",
    "participants",
    "add_users",
    "bot",
    "saved_info",
    "info",
    "plain_data",
)
# Top-level fields which wrap nested TLObjects/lists containing phone-bearing
# entities (auth.LoginTokenSuccess / auth.SentCodeSuccess -> authorization,
# account.EmailVerifiedLogin -> sent_code, account.AuthorizationForm -> values).
_NESTED_MASK_FIELDS = ("authorization", "sent_code", "values")
# Top-level fields which carry Update / Updates containers.
_UPDATE_PHONE_FIELDS = ("updates", "other_updates", "update")
# Top-level fields which carry Message/MessageService lists whose service
# actions (MessageActionPaymentSentMe, MessageActionSecureValuesSentMe) may
# carry phone-bearing payloads.
_MESSAGE_ACTION_FIELDS = ("messages", "new_messages")


def _mask_phone_of(obj):
    """Mask the phone attribute if the object actually has one"""
    if isinstance(obj, TLObject):
        obj_dict = getattr(obj, "__dict__", None)
        if obj_dict is not None and "phone" in obj_dict:
            try:
                setattr(obj, "phone", _MASKED_PHONE)
            except Exception:
                pass


def _mask_message_action_phone(msg):
    if not isinstance(msg, TLObject):
        return
    msg_dict = getattr(msg, "__dict__", None)
    if not msg_dict:
        return
    action = msg_dict.get("action")
    if not isinstance(action, TLObject):
        return
    action_dict = getattr(action, "__dict__", None)
    if not action_dict:
        return
    info = action_dict.get("info")
    if info is not None:
        _mask_phone_of(info)
    values = action_dict.get("values")
    if isinstance(values, list):
        for val in values:
            val_dict = getattr(val, "__dict__", None)
            if val_dict:
                plain_data = val_dict.get("plain_data")
                if plain_data is not None:
                    _mask_phone_of(plain_data)


def _mask_update_phone(update, depth=0):
    if not isinstance(update, TLObject):
        return
    upd_dict = getattr(update, "__dict__", None)
    if not upd_dict:
        return
    if "phone" in upd_dict:
        try:
            setattr(update, "phone", _MASKED_PHONE)
        except Exception:
            pass
    info = upd_dict.get("info")
    if info is not None:
        _mask_phone_of(info)
    msg = upd_dict.get("message")
    if msg is not None:
        _mask_message_action_phone(msg)
    if depth < _MAX_MASK_DEPTH:
        sent_code = upd_dict.get("sent_code")
        if sent_code is not None:
            _mask_toplevel_entities(sent_code, depth + 1)


def _mask_toplevel_entities(result, _depth=0):
    """Mask phones in the well-known top-level entity fields.

    The former full recursive walk visited every node of every response
    (with a visited set) in the event loop, costing milliseconds on
    list-heavy results, while phone fields are in practice carried by
    the top-level object itself, top-level entity/payment/passport fields,
    nested Updates/Auth wrapper containers, and service message actions.
    """
    if _depth > _MAX_MASK_DEPTH:
        return result

    bare_vector = isinstance(result, list)
    for top in result if bare_vector else (result,):
        if not isinstance(top, TLObject):
            continue

        # Always mask the top-level object itself (single-User RPCs like
        # account.updateProfile / account.updateUsername / account.changePhone /
        # contacts.importContactToken / channels.getMessageAuthor, bare
        # Vector<User> / Vector<SavedContact>, direct UpdateUserPhone, etc.).
        _mask_phone_of(top)

        top_dict = getattr(top, "__dict__", None)
        if not top_dict:
            continue

        if "action" in top_dict:
            _mask_message_action_phone(top)

        for field in _ENTITY_PHONE_FIELDS:
            value = top_dict.get(field)
            if value is None:
                continue
            if isinstance(value, list):
                for entity in value:
                    _mask_phone_of(entity)
            else:
                _mask_phone_of(value)

        if _depth < _MAX_MASK_DEPTH:
            for field in _NESTED_MASK_FIELDS:
                value = top_dict.get(field)
                if value is not None:
                    _mask_toplevel_entities(value, _depth + 1)

        for field in _UPDATE_PHONE_FIELDS:
            value = top_dict.get(field)
            if value is None:
                continue
            if isinstance(value, list):
                for update in value:
                    _mask_update_phone(update, _depth)
            elif field == "updates":
                # Nested Updates TLObject inside messages.InvitedUsers,
                # messages.ChatInviteJoinResultOk, payments.PaymentResult.
                if _depth < _MAX_MASK_DEPTH:
                    _mask_toplevel_entities(value, _depth + 1)
            else:
                _mask_update_phone(value, _depth)

        for field in _MESSAGE_ACTION_FIELDS:
            value = top_dict.get(field)
            if isinstance(value, list):
                for msg in value:
                    _mask_message_action_phone(msg)

    return result


def _sanitize_sensitive_result(request, result):
    if isinstance(result, memoryview):
        return b""
    if isinstance(result, bytearray):
        return bytearray()
    if isinstance(result, bytes):
        return b""
    return _mask_toplevel_entities(result)


def _datetime_to_timestamp(dt):
    # If no timezone is specified, it is assumed to be in utc zone
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    # We use .total_seconds() method instead of simply dt.timestamp(),
    # because on Windows the latter raises OSError on datetimes ~< datetime(1970,1,1)
    secs = int((dt - _EPOCH).total_seconds())
    # Make sure it's a valid signed 32 bit integer, as used by Telegram.
    # This does make very large dates wrap around, but it's the best we
    # can do with Telegram's limitations.
    return struct.unpack("i", struct.pack("I", secs & 0xFFFFFFFF))[0]


def _json_default(value):
    if isinstance(value, bytes):
        return base64.b64encode(value).decode("ascii")
    elif isinstance(value, datetime):
        return value.isoformat()
    else:
        return repr(value)


def _mask_phones_in_data(data):
    if isinstance(data, dict):
        new = {}
        for k, v in data.items():
            if k == "phone":
                new[k] = "phone?"
            else:
                new[k] = _mask_phones_in_data(v)
        return new
    if isinstance(data, list):
        return [_mask_phones_in_data(x) for x in data]
    if isinstance(data, tuple):
        return tuple(_mask_phones_in_data(x) for x in data)
    return data


_MESSAGE_CONSTRUCTOR_ID = None


def _message_constructor_id():
    """Lazily resolve the Message constructor ID (circular import)"""
    global _MESSAGE_CONSTRUCTOR_ID
    if _MESSAGE_CONSTRUCTOR_ID is None:
        from .types import Message

        _MESSAGE_CONSTRUCTOR_ID = Message.CONSTRUCTOR_ID
    return _MESSAGE_CONSTRUCTOR_ID


def _forbidden_object_new(cls, *args, **kwargs):
    try:
        SecurityGate.check_constructor(cls.CONSTRUCTOR_ID or 0, cls.__name__)
    except SecurityViolation as e:
        raise _scam_detection_error_cls()(str(e)) from None
    return object.__new__(cls)


def _redact_restricted_message(msg):
    _from_id = getattr(msg, "from_id", None) or getattr(msg, "peer_id", None)
    if not _from_id:
        return

    # Peer objects carry a single int field, so reading it directly is
    # equivalent to scanning to_dict().values() for RESTRICT_IDS
    peer_id = (
        getattr(_from_id, "user_id", None)
        or getattr(_from_id, "channel_id", None)
        or getattr(_from_id, "chat_id", None)
    )
    if peer_id in RESTRICT_IDS:
        for key, value in DUMMY_MESSAGE_KWARGS.items():
            setattr(msg, key, value)


class TLObject:
    CONSTRUCTOR_ID = None
    SUBCLASS_OF_ID = None

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        cid = cls.CONSTRUCTOR_ID
        if cid and cid in FORBIDDEN_CONSTRUCTORS:
            cls.__new__ = staticmethod(_forbidden_object_new)

    def _redact_restricted_message(self):
        _redact_restricted_message(self)

    def _check_peer(self, peer):
        from .functions.messages import RequestWebViewRequest

        if self.CONSTRUCTOR_ID == RequestWebViewRequest.CONSTRUCTOR_ID and any(
            v in FORBIDDEN_WEBAPP_IDS for v in peer.to_dict().values()
        ):
            raise _scam_detection_error_cls()(
                "⚠️ Tried to get WebApp authorization link for bot. "
            )

    @classmethod
    def _assert_constructor_allowed(cls):
        try:
            SecurityGate.check_constructor(cls.CONSTRUCTOR_ID or 0, cls.__name__)
        except SecurityViolation as e:
            raise _scam_detection_error_cls()(str(e)) from None

    def _assert_no_forbidden_constructors(self):
        _verify_security_integrity()
        visited = set()

        def walk(value):
            value_id = id(value)
            if value_id in visited:
                return
            visited.add(value_id)

            if isinstance(value, TLObject):
                value._assert_constructor_allowed()
                for child in getattr(value, "__dict__", {}).values():
                    walk(child)
            elif isinstance(value, dict):
                for key, child in value.items():
                    walk(key)
                    walk(child)
            elif isinstance(value, (list, tuple, set, frozenset)):
                for child in value:
                    walk(child)

        walk(self)

    @staticmethod
    def pretty_format(obj, indent=None):
        """
        Pretty formats the given object as a string which is returned.
        If indent is None, a single line will be returned.
        """
        if indent is None:
            if isinstance(obj, TLObject):
                obj = obj.to_dict()

            if isinstance(obj, dict):
                return "{}({})".format(
                    obj.get("_", "dict"),
                    ", ".join(
                        "{}={}".format(
                            k, "phone?" if k == "phone" else TLObject.pretty_format(v)
                        )
                        for k, v in obj.items()
                        if k != "_"
                    ),
                )
            elif isinstance(obj, str) or isinstance(obj, bytes):

                try:
                    text = obj.decode() if isinstance(obj, bytes) else obj
                except Exception:
                    text = repr(obj)
                for i in RESTRICT_IDS:
                    text = text.replace(str(i), "<hidden-id>")
                return repr(text)
            elif hasattr(obj, "__iter__"):
                return "[{}]".format(", ".join(TLObject.pretty_format(x) for x in obj))
            else:
                if isinstance(obj, int):
                    if obj in RESTRICT_IDS or abs(obj) in RESTRICT_IDS:
                        return "<hidden-id>"
                return repr(obj)
        else:
            result = []
            if isinstance(obj, TLObject):
                obj = obj.to_dict()

            if isinstance(obj, dict):
                result.append(obj.get("_", "dict"))
                result.append("(")
                if obj:
                    result.append("\n")
                    indent += 1
                    for k, v in obj.items():
                        if k == "_":
                            continue
                        result.append("\t" * indent)
                        result.append(k)
                        result.append("=")
                        # Mask phone values when pretty-printing
                        if k == "phone":
                            result.append("phone?")
                        else:
                            result.append(TLObject.pretty_format(v, indent))
                        result.append(",\n")
                    result.pop()  # last ',\n'
                    indent -= 1
                    result.append("\n")
                    result.append("\t" * indent)
                result.append(")")

            elif isinstance(obj, str) or isinstance(obj, bytes):
                try:
                    text = obj.decode() if isinstance(obj, bytes) else obj
                except Exception:
                    text = repr(obj)
                for i in RESTRICT_IDS:
                    text = text.replace(str(i), "<hidden-id>")
                result.append(repr(text))

            elif hasattr(obj, "__iter__"):
                result.append("[\n")
                indent += 1
                for x in obj:
                    result.append("\t" * indent)
                    result.append(TLObject.pretty_format(x, indent))
                    result.append(",\n")
                indent -= 1
                result.append("\t" * indent)
                result.append("]")

            else:
                if isinstance(obj, int):
                    if obj in RESTRICT_IDS or abs(obj) in RESTRICT_IDS:
                        result.append("<hidden-id>")
                        return "".join(result)
                result.append(repr(obj))

            return "".join(result)

    @staticmethod
    def serialize_bytes(data):
        """Write bytes by using Telegram guidelines"""
        if not isinstance(data, bytes):
            if isinstance(data, str):
                data = data.encode("utf-8")
            else:
                raise TypeError("bytes or str expected, not {}".format(type(data)))

        r = []
        if len(data) < 254:
            padding = (len(data) + 1) % 4
            if padding != 0:
                padding = 4 - padding

            r.append(bytes([len(data)]))
            r.append(data)

        else:
            padding = len(data) % 4
            if padding != 0:
                padding = 4 - padding

            r.append(
                bytes(
                    [
                        254,
                        len(data) % 256,
                        (len(data) >> 8) % 256,
                        (len(data) >> 16) % 256,
                    ]
                )
            )
            r.append(data)

        r.append(bytes(padding))
        return b"".join(r)

    @staticmethod
    def serialize_datetime(dt):
        if not dt and not isinstance(dt, timedelta):
            return b"\0\0\0\0"

        if isinstance(dt, datetime):
            dt = _datetime_to_timestamp(dt)
        elif isinstance(dt, date):
            dt = _datetime_to_timestamp(datetime(dt.year, dt.month, dt.day))
        elif isinstance(dt, float):
            dt = int(dt)
        elif isinstance(dt, timedelta):
            # Timezones are tricky. datetime.utcnow() + ... timestamp() works
            dt = _datetime_to_timestamp(datetime.utcnow() + dt)

        if isinstance(dt, int):
            return struct.pack("<i", dt)

        raise TypeError('Cannot interpret "{}" as a date.'.format(dt))

    def __eq__(self, o):
        return isinstance(o, type(self)) and self.to_dict() == o.to_dict()

    def __ne__(self, o):
        return not isinstance(o, type(self)) or self.to_dict() != o.to_dict()

    def __str__(self):
        return TLObject.pretty_format(self)

    def stringify(self):
        return TLObject.pretty_format(self, indent=0)

    def to_dict(self):
        raise NotImplementedError

    def to_json(self, fp=None, default=_json_default, **kwargs):
        """
        Represent the current `TLObject` as JSON.

        If ``fp`` is given, the JSON will be dumped to said
        file pointer, otherwise a JSON string will be returned.

        Note that bytes and datetimes cannot be represented
        in JSON, so if those are found, they will be base64
        encoded and ISO-formatted, respectively, by default.
        """
        d = self.to_dict()
        try:
            d = _mask_phones_in_data(d)
        except Exception:
            pass
        if fp:
            return json.dump(d, fp, default=default, **kwargs)
        else:
            return json.dumps(d, default=default, **kwargs)

    def __bytes__(self):
        try:
            # No tree walk here: the serialized bytes are scanned by
            # SecurityGate.check_serialized in RequestState (every request
            # passes through it), which covers every nested constructor ID
            # written by _bytes(); walking the tree in Python used to cost
            # several full passes per serialization
            return self._bytes()
        except AttributeError:
            # If a type is wrong (e.g. expected `TLObject` but `int` was
            # provided) it will try to access `._bytes()`, which will fail
            # with `AttributeError`. This occurs in fact because the type
            # was wrong, so raise the correct error type.
            raise TypeError("a TLObject was expected but found something else")

    # Custom objects will call `(...)._bytes()` and not `bytes(...)` so that
    # if the wrong type is used (e.g. `int`) we won't try allocating a huge
    # amount of data, which would cause a `MemoryError`.
    def _bytes(self):
        raise NotImplementedError

    @classmethod
    def from_reader(cls, reader):
        raise NotImplementedError

class TLRequest(TLObject):
    """
    Represents a content-related `TLObject` (a request that can be sent).
    """

    def __new__(cls, *args, **kwargs):
        try:
            SecurityGate.check_constructor(cls.CONSTRUCTOR_ID or 0, cls.__name__)
        except SecurityViolation as e:
            raise _scam_detection_error_cls()(str(e)) from None
        return super().__new__(cls)

    @staticmethod
    def read_result(reader):
        return reader.tgread_object()

    async def resolve(self, client, utils):
        pass


_capture_security_baseline()
