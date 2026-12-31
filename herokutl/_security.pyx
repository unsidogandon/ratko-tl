# cython: language_level=3
"""
Compiled enforcement gate for the account-safety constructor blocklist.

This exists because every equivalent check implemented in pure Python
(herokutl.tl.tlobject._raise_if_forbidden_constructor and friends) is an
ordinary mutable attribute: a class method or a module-level function
resolved through LOAD_GLOBAL/LOAD_ATTR at call time. Any module with
import access can silently rebind those names
(``TLObject._assert_constructor_allowed = lambda self: None``) and the
check simply stops firing - no error, no trace.

``SecurityGate`` below is a ``cdef class``, which CPython implements as a
non-heap (static) type. Ordinary attribute assignment against it -
``SecurityGate.check_constructor = ...`` or
``type.__setattr__(SecurityGate, ...)`` - raises ``TypeError`` instead of
silently succeeding. This is not a convention or a review rule, it is
enforced by the interpreter itself for any type that isn't a Python heap
type. A module can still replace *its own* name binding to this class
(``some_module.SecurityGate = FakeGate``) - callers must capture their own
reference at import time (``from herokutl._security import SecurityGate``)
and use that, not a fresh module-attribute lookup on each call. The
tamper-evidence baseline in tlobject.py additionally fingerprints that
captured reference, so even that residual seam is caught rather than silent.
"""

import zlib as _zlib

FORBIDDEN_CONSTRUCTORS = frozenset({
    0xA2C0CF74,  # account.deleteAccount (current)
    0x418D4E0B,  # account.deleteAccount (legacy, pre-2FA-password layer)
    0x449E0B51,  # account.getTmpPassword (current)
    0x4A82327E,  # account.getTmpPassword (legacy, password_hash variant)
    0x9308CE1B,  # account.resetPassword
    0x0D36BF79,  # auth.checkRecoveryPassword
    0xA59B102F,  # account.updatePasswordSettings (current)
    0xFA7C4B86,  # account.updatePasswordSettings (legacy, current_password_hash variant)
    0x9A5C33E5,  # account.passwordSettings (current)
    0x7BD9C3F1,  # account.passwordSettings (legacy, secure_salt/secure_secret variant)
    0xB7B72AB3,  # account.passwordSettings (legacy, email-only variant)
    0x9FAB0D1A,  # auth.resetAuthorizations
    0xA929597A,  # account.getAuthorizationForm (current)
    0xB86BA8E1,  # account.getAuthorizationForm (legacy, bot_id:int variant)
    0xDF77F3BC,  # account.resetAuthorization
    0xF3ED4C73,  # account.acceptAuthorization (current)
    0xE7027C94,  # account.acceptAuthorization (legacy, bot_id:int variant)
    0xF8654027,  # contacts.exportContactToken
    0xD9E5D9E2,  # wallet.sendTransfer
    0x9077C9AC,  # wallet.exportSecretPhrase
    0xF53925CF,  # wallet.fetchEncryptedSecretPhrasePart
    0xD8C72EEC,  # wallet.replaceWallet
    0x0B0BF0DA,  # wallet.disableBackup
    0x4500C525,  # wallet.enableBackup
    0xC2C00779,  # wallet.tonConnectSubmitConnectResult
    0x66B57B41,  # wallet.tonConnectClaimRequest
    0xFAC67D3C,  # wallet.tonConnectSubmitResponse
})


class SecurityViolation(Exception):
    """Raised when a forbidden constructor is used, constructed, or found
    serialized in outgoing bytes. herokutl.errors.common.ScamDetectionError
    subclasses this so existing ``except ScamDetectionError`` call sites
    keep working; see errors/common.py."""


cdef unsigned int _SAVE_FILE_PART = 0xB304A621      # upload.saveFilePart
cdef unsigned int _SAVE_BIG_FILE_PART = 0xDE7B673D  # upload.saveBigFilePart
cdef unsigned int _MSG_CONTAINER = 0x73F1F8DC       # msg_container
cdef unsigned int _MSG_COPY = 0xE06046B2            # msg_copy
cdef unsigned int _GZIP_PACKED = 0x3072CFA1         # gzip_packed

# All Layer 236 query:!X wrapper combinators (telethon_generator/data/api.tl)
# plus historical initConnection combinators accepted by older MTProto layers
cdef unsigned int _INVOKE_AFTER_MSG = 0xCB9F372D                 # invokeAfterMsg
cdef unsigned int _INVOKE_AFTER_MSGS = 0x3DC4B4F0                # invokeAfterMsgs
cdef unsigned int _INIT_CONNECTION = 0xC1CD5EA9                  # initConnection (Layer 105+: flags + 6 strings + proxy + params)
cdef unsigned int _INIT_CONNECTION_PROXY = 0x785188B8            # initConnection (Layer 82-104: flags + 6 strings + proxy)
cdef unsigned int _INIT_CONNECTION_LANG_PACK = 0xC7481DA6        # initConnection (Layer 68-81: api_id + 6 strings)
cdef unsigned int _INIT_CONNECTION_LEGACY = 0x69796DE9           # initConnection (pre-Layer 68: api_id + 4 strings)
cdef unsigned int _INVOKE_WITH_LAYER = 0xDA9B0D0D                # invokeWithLayer
cdef unsigned int _INVOKE_WITHOUT_UPDATES = 0xBF9459B7           # invokeWithoutUpdates
cdef unsigned int _INVOKE_WITH_MESSAGES_RANGE = 0x365275F2       # invokeWithMessagesRange
cdef unsigned int _INVOKE_WITH_TAKEOUT = 0xACA9FD2E              # invokeWithTakeout
cdef unsigned int _INVOKE_WITH_BUSINESS_CONNECTION = 0xDD289F8E  # invokeWithBusinessConnection
cdef unsigned int _INVOKE_WITH_GOOGLE_PLAY_INTEGRITY = 0x1DF92984  # invokeWithGooglePlayIntegrity
cdef unsigned int _INVOKE_WITH_APNS_SECRET = 0x0DAE54F8          # invokeWithApnsSecret
cdef unsigned int _INVOKE_WITH_RECAPTCHA = 0xADBB0F94            # invokeWithReCaptcha

# Auxiliary TL constructor IDs used to skip query:!X wrapper headers accurately
cdef unsigned int _VECTOR_CID = 0x1CB5C415          # vector
cdef unsigned int _BOOL_FALSE = 0xBC799737          # boolFalse
cdef unsigned int _BOOL_TRUE = 0x997275B5           # boolTrue
cdef unsigned int _MESSAGE_RANGE = 0x0AE30253       # messageRange
cdef unsigned int _INPUT_CLIENT_PROXY = 0x75588B3F  # inputClientProxy
cdef unsigned int _JSON_OBJECT_VALUE = 0xC0DE1BD9   # jsonObjectValue
cdef unsigned int _JSON_NULL = 0x3F6D7B68           # jsonNull
cdef unsigned int _JSON_BOOL = 0xC7345E6A           # jsonBool
cdef unsigned int _JSON_NUMBER = 0x2BE0DFA4         # jsonNumber
cdef unsigned int _JSON_STRING = 0xB71E767A         # jsonString
cdef unsigned int _JSON_ARRAY = 0xF7444763          # jsonArray
cdef unsigned int _JSON_OBJECT = 0x99C1D49D         # jsonObject

cdef object _decompressobj = _zlib.decompressobj
cdef int _GZIP_WBITS = 16 + _zlib.MAX_WBITS
cdef Py_ssize_t _MAX_INFLATED = 4 * 1024 * 1024     # 4 MiB cap on outgoing gzip inflation
cdef int _MAX_DEPTH = 8                             # max container / gzip recursion depth
cdef int _MAX_GZIP_DEPTH = 3                        # max nested gzip_packed layers
cdef int _MAX_WRAPPER_DEPTH = 16                    # max chained query:!X wrappers per body
cdef int _MAX_JSON_DEPTH = 32                       # max JSONValue nesting in initConnection.params

# Pure-C filter + dense array populated from FORBIDDEN_CONSTRUCTORS once at
# module import so there is a single source of truth and zero Python boxing
# or frozenset lookups on the hot scan / TLObject.__new__ paths.
cdef unsigned char _FORBIDDEN_FILTER[1024]
cdef unsigned int _FORBIDDEN_ARRAY[256]
cdef int _FORBIDDEN_COUNT = 0


cdef void _init_forbidden_tables() except *:
    global _FORBIDDEN_COUNT
    cdef int idx
    cdef unsigned int cid
    for idx in range(1024):
        _FORBIDDEN_FILTER[idx] = 0
    _FORBIDDEN_COUNT = 0
    if len(FORBIDDEN_CONSTRUCTORS) > 256:
        raise RuntimeError("FORBIDDEN_CONSTRUCTORS exceeds static table capacity")
    for obj in FORBIDDEN_CONSTRUCTORS:
        cid = <unsigned int> obj
        _FORBIDDEN_FILTER[(cid ^ (cid >> 10)) & 1023] = 1
        _FORBIDDEN_ARRAY[_FORBIDDEN_COUNT] = cid
        _FORBIDDEN_COUNT += 1


_init_forbidden_tables()


cdef inline bint _is_forbidden(unsigned int cid) noexcept nogil:
    cdef int idx
    if not _FORBIDDEN_FILTER[(cid ^ (cid >> 10)) & 1023]:
        return 0
    for idx in range(_FORBIDDEN_COUNT):
        if _FORBIDDEN_ARRAY[idx] == cid:
            return 1
    return 0


cdef inline unsigned int _u32_ptr(const unsigned char* p, Py_ssize_t i) noexcept nogil:
    return (
        (<unsigned int> p[i])
        | (<unsigned int> p[i + 1] << 8)
        | (<unsigned int> p[i + 2] << 16)
        | (<unsigned int> p[i + 3] << 24)
    )


cdef void _scan_ptr(const unsigned char* p, Py_ssize_t start, Py_ssize_t stop) except *:
    cdef Py_ssize_t i = start
    cdef Py_ssize_t limit = stop - 3
    cdef bint hit = 0
    with nogil:
        while i < limit:
            if _is_forbidden(_u32_ptr(p, i)):
                hit = 1
                break
            i += 4
    if hit:
        raise SecurityViolation(
            "Usage of a forbidden raw TL constructor is forbidden."
        )


cdef inline bint _tl_bytes_span_ptr(
    const unsigned char* p,
    Py_ssize_t pos,
    Py_ssize_t stop,
    Py_ssize_t *payload_start,
    Py_ssize_t *payload_end,
    Py_ssize_t *next_pos,
) noexcept nogil:
    cdef unsigned int first
    cdef Py_ssize_t length, total
    if pos < 0 or pos >= stop:
        return 0
    first = p[pos]
    if first < 254:
        length = <Py_ssize_t> first
        total = (length + 4) & ~(<Py_ssize_t> 3)
        if total > stop - pos:
            return 0
        payload_start[0] = pos + 1
        payload_end[0] = pos + 1 + length
        next_pos[0] = pos + total
        return 1
    elif first == 254:
        if stop - pos < 4:
            return 0
        length = (
            <Py_ssize_t> p[pos + 1]
            | (<Py_ssize_t> p[pos + 2] << 8)
            | (<Py_ssize_t> p[pos + 3] << 16)
        )
        total = 4 + ((length + 3) & ~(<Py_ssize_t> 3))
        if total > stop - pos:
            return 0
        payload_start[0] = pos + 4
        payload_end[0] = pos + 4 + length
        next_pos[0] = pos + total
        return 1
    return 0


cdef inline Py_ssize_t _skip_tl_bytes_ptr(
    const unsigned char* p,
    Py_ssize_t pos,
    Py_ssize_t stop,
) noexcept nogil:
    cdef Py_ssize_t ps, pe, nxt
    if not _tl_bytes_span_ptr(p, pos, stop, &ps, &pe, &nxt):
        return -1
    return nxt


cdef inline Py_ssize_t _skip_tl_vector_long_ptr(
    const unsigned char* p,
    Py_ssize_t pos,
    Py_ssize_t stop,
) noexcept nogil:
    cdef int count
    if stop - pos < 8 or _u32_ptr(p, pos) != _VECTOR_CID:
        return -1
    count = <int> _u32_ptr(p, pos + 4)
    pos += 8
    if count < 0 or (<Py_ssize_t> count) > (stop - pos) // 8:
        return -1
    return pos + (<Py_ssize_t> count) * 8


cdef Py_ssize_t _skip_json_value_ptr(
    const unsigned char* p,
    Py_ssize_t pos,
    Py_ssize_t stop,
    int depth,
) noexcept nogil:
    cdef unsigned int cid, bval
    cdef int count, idx
    if depth > _MAX_JSON_DEPTH:
        return -3
    if stop - pos < 4:
        return -1
    cid = _u32_ptr(p, pos)
    pos += 4
    if cid == _JSON_NULL:
        return pos
    if cid == _JSON_BOOL:
        if stop - pos < 4:
            return -1
        bval = _u32_ptr(p, pos)
        if bval != _BOOL_TRUE and bval != _BOOL_FALSE:
            return -1
        return pos + 4
    if cid == _JSON_NUMBER:
        if stop - pos < 8:
            return -1
        return pos + 8
    if cid == _JSON_STRING:
        return _skip_tl_bytes_ptr(p, pos, stop)
    if cid == _JSON_ARRAY:
        if stop - pos < 8 or _u32_ptr(p, pos) != _VECTOR_CID:
            return -1
        count = <int> _u32_ptr(p, pos + 4)
        pos += 8
        if count < 0 or (<Py_ssize_t> count) > (stop - pos) // 4:
            return -1
        for idx in range(count):
            pos = _skip_json_value_ptr(p, pos, stop, depth + 1)
            if pos < 0:
                return pos
        return pos
    if cid == _JSON_OBJECT:
        if stop - pos < 8 or _u32_ptr(p, pos) != _VECTOR_CID:
            return -1
        count = <int> _u32_ptr(p, pos + 4)
        pos += 8
        if count < 0 or (<Py_ssize_t> count) > (stop - pos) // 12:
            return -1
        for idx in range(count):
            if stop - pos < 4 or _u32_ptr(p, pos) != _JSON_OBJECT_VALUE:
                return -1
            pos = _skip_tl_bytes_ptr(p, pos + 4, stop)
            if pos < 0:
                return -1
            pos = _skip_json_value_ptr(p, pos, stop, depth + 1)
            if pos < 0:
                return pos
        return pos
    return -1


cdef Py_ssize_t _skip_query_wrapper_ptr(
    const unsigned char* p,
    Py_ssize_t pos,
    Py_ssize_t stop,
) noexcept nogil:
    """If ``p[pos:stop]`` begins with a Layer 236 ``query:!X`` wrapper
    combinator, return the byte offset where its ``query`` starts.

    Returns ``-2`` if ``p[pos:stop]`` does not start with a known wrapper, or
    ``-1`` if a known wrapper's header is truncated or malformed.
    """
    cdef unsigned int cid, flags
    cdef Py_ssize_t cur
    cdef int i
    if stop - pos < 4:
        return -2
    cid = _u32_ptr(p, pos)
    if cid == _INVOKE_WITHOUT_UPDATES:
        return pos + 4
    if cid == _INVOKE_WITH_LAYER:
        if stop - pos < 8:
            return -1
        return pos + 8
    if cid == _INVOKE_AFTER_MSG or cid == _INVOKE_WITH_TAKEOUT:
        if stop - pos < 12:
            return -1
        return pos + 12
    if cid == _INVOKE_AFTER_MSGS:
        return _skip_tl_vector_long_ptr(p, pos + 4, stop)
    if cid == _INVOKE_WITH_MESSAGES_RANGE:
        if stop - pos < 16 or _u32_ptr(p, pos + 4) != _MESSAGE_RANGE:
            return -1
        return pos + 16
    if cid == _INVOKE_WITH_BUSINESS_CONNECTION or cid == _INVOKE_WITH_RECAPTCHA:
        return _skip_tl_bytes_ptr(p, pos + 4, stop)
    if cid == _INVOKE_WITH_GOOGLE_PLAY_INTEGRITY or cid == _INVOKE_WITH_APNS_SECRET:
        cur = _skip_tl_bytes_ptr(p, pos + 4, stop)
        if cur < 0:
            return -1
        return _skip_tl_bytes_ptr(p, cur, stop)
    if cid == _INIT_CONNECTION or cid == _INIT_CONNECTION_PROXY:
        if stop - pos < 12:
            return -1
        flags = _u32_ptr(p, pos + 4)
        cur = pos + 12  # ctor + flags + api_id
        for i in range(6):
            cur = _skip_tl_bytes_ptr(p, cur, stop)
            if cur < 0:
                return -1
        if flags & 1:
            if stop - cur < 4 or _u32_ptr(p, cur) != _INPUT_CLIENT_PROXY:
                return -1
            cur = _skip_tl_bytes_ptr(p, cur + 4, stop)
            if cur < 0 or stop - cur < 4:
                return -1
            cur += 4  # port:int
        if cid == _INIT_CONNECTION and (flags & 2):
            cur = _skip_json_value_ptr(p, cur, stop, 0)
            if cur < 0:
                return cur
        return cur
    if cid == _INIT_CONNECTION_LANG_PACK or cid == _INIT_CONNECTION_LEGACY:
        if stop - pos < 8:
            return -1
        cur = pos + 8  # ctor + api_id
        for i in range(6 if cid == _INIT_CONNECTION_LANG_PACK else 4):
            cur = _skip_tl_bytes_ptr(p, cur, stop)
            if cur < 0:
                return -1
        return cur
    return -2


cdef void _scan_body_ptr(
    const unsigned char* p,
    Py_ssize_t start,
    Py_ssize_t stop,
    int depth,
    int gzip_depth,
    Py_ssize_t *remaining_inflated,
) except *:
    cdef unsigned int cid
    cdef int wrapper_hops = 0
    cdef int count
    cdef Py_ssize_t hdr, payload_start, payload_end, resume, inflated_len, next_pos, budget
    cdef bytes inflated
    cdef const unsigned char[::1] inner

    if depth > _MAX_DEPTH:
        raise SecurityViolation("Serialized request is nested too deeply.")

    while stop - start >= 4:
        next_pos = _skip_query_wrapper_ptr(p, start, stop)
        if next_pos == -2:
            break
        if next_pos == -3:
            raise SecurityViolation("Serialized request is nested too deeply.")
        if next_pos < 0:
            _scan_ptr(p, start, stop)  # malformed wrapper header: fail closed
            return
        wrapper_hops += 1
        if wrapper_hops > _MAX_WRAPPER_DEPTH:
            raise SecurityViolation("Serialized request is nested too deeply.")
        _scan_ptr(p, start, next_pos)
        start = next_pos

    if stop - start < 4:
        return
    cid = _u32_ptr(p, start)

    if cid == _GZIP_PACKED:
        if gzip_depth >= _MAX_GZIP_DEPTH:
            raise SecurityViolation("Serialized request is nested too deeply.")
        if not _tl_bytes_span_ptr(p, start + 4, stop, &payload_start, &payload_end, &resume):
            raise SecurityViolation("Malformed gzip_packed payload.")
        _scan_ptr(p, start, start + 4)
        budget = remaining_inflated[0]
        if budget < 0:
            raise SecurityViolation("gzip_packed payload is too large to inspect.")
        try:
            decomp = _decompressobj(_GZIP_WBITS)
            inflated = decomp.decompress(
                (<const char*> (p + payload_start))[: payload_end - payload_start],
                budget + 1,
            )
            inflated_len = len(inflated)
            oversized = inflated_len > budget or bool(decomp.unconsumed_tail)
            incomplete_or_trailing = not oversized and (
                not decomp.eof or bool(decomp.unused_data)
            )
        except Exception:
            raise SecurityViolation("Malformed gzip_packed payload.") from None
        if oversized:
            remaining_inflated[0] = -1
            raise SecurityViolation("gzip_packed payload is too large to inspect.")
        if incomplete_or_trailing:
            raise SecurityViolation("Malformed gzip_packed payload.")
        remaining_inflated[0] = budget - inflated_len
        if inflated_len > 0:
            inner = inflated
            _scan_body_ptr(
                &inner[0], 0, inflated_len, depth + 1, gzip_depth + 1, remaining_inflated
            )
        if resume < stop:
            _scan_ptr(p, resume, stop)
        return

    if cid == _MSG_CONTAINER:
        if stop - start < 8:
            _scan_ptr(p, start, stop)  # malformed container header: fail closed
            return
        count = <int> _u32_ptr(p, start + 4)
        if count < 0:
            _scan_ptr(p, start, stop)  # malformed container count: fail closed
            return
        _scan_ptr(p, start, start + 8)
        _scan_messages_ptr(p, start + 8, stop, depth + 1, gzip_depth, remaining_inflated)
        return

    if cid == _MSG_COPY:
        _scan_ptr(p, start, start + 4)
        _scan_messages_ptr(p, start + 4, stop, depth + 1, gzip_depth, remaining_inflated)
        return

    if cid == _SAVE_FILE_PART:
        hdr = start + 16  # ctor + file_id:long + file_part:int
    elif cid == _SAVE_BIG_FILE_PART:
        hdr = start + 20  # ctor + file_id:long + file_part:int + file_total_parts:int
    else:
        _scan_ptr(p, start, stop)
        return

    if hdr > stop or not _tl_bytes_span_ptr(p, hdr, stop, &payload_start, &payload_end, &resume):
        _scan_ptr(p, start, stop)  # malformed: fail closed
        return

    _scan_ptr(p, start, hdr)
    if resume < stop:
        _scan_ptr(p, resume, stop)


cdef void _scan_messages_ptr(
    const unsigned char* p,
    Py_ssize_t start,
    Py_ssize_t stop,
    int depth,
    int gzip_depth,
    Py_ssize_t *remaining_inflated,
) except *:
    cdef Py_ssize_t pos = start, blen, body
    if depth > _MAX_DEPTH:
        raise SecurityViolation("Serialized request is nested too deeply.")
    while stop - pos >= 16:
        blen = <Py_ssize_t> (<int> _u32_ptr(p, pos + 12))
        body = pos + 16
        if blen < 0 or blen > stop - body:
            _scan_ptr(p, pos, stop)  # malformed framing: fail closed
            return
        _scan_body_ptr(p, body, body + blen, depth, gzip_depth, remaining_inflated)
        pos = body + blen
    if pos < stop:
        _scan_ptr(p, pos, stop)


cdef class SecurityGate:
    """Non-heap extension type - see module docstring. Do not add any
    Python-level (heap-type) mixins or metaclass tricks to this class, as
    that would reintroduce a mutable attribute surface."""

    @staticmethod
    def check_constructor(unsigned int constructor_id, str type_name):
        if _is_forbidden(constructor_id):
            raise SecurityViolation(
                f"Usage of {type_name} is forbidden due to its CONSTRUCTOR_ID."
            )

    @staticmethod
    def check_serialized(data):
        cdef const unsigned char[::1] buf
        cdef Py_ssize_t n, remaining_inflated
        try:
            buf = data
        except (ValueError, BufferError):
            data = bytes(data)
            buf = data
        n = buf.shape[0]
        if n > 0:
            remaining_inflated = _MAX_INFLATED
            _scan_body_ptr(&buf[0], 0, n, 0, 0, &remaining_inflated)

    @staticmethod
    def check_serialized_batch(data):
        cdef const unsigned char[::1] buf
        cdef Py_ssize_t n, remaining_inflated
        try:
            buf = data
        except (ValueError, BufferError):
            data = bytes(data)
            buf = data
        n = buf.shape[0]
        if n > 0:
            remaining_inflated = _MAX_INFLATED
            _scan_messages_ptr(&buf[0], 0, n, 0, 0, &remaining_inflated)
