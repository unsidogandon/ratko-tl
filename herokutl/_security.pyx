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
cdef unsigned int _INVOKE_AFTER_MSG = 0xCB9F372D    # invokeAfterMsg
cdef unsigned int _MSG_CONTAINER = 0x73F1F8DC       # msg_container
cdef unsigned int _GZIP_PACKED = 0x3072CFA1         # gzip_packed
cdef object _decompressobj = _zlib.decompressobj
cdef int _GZIP_WBITS = 16 + _zlib.MAX_WBITS
cdef Py_ssize_t _MAX_INFLATED = 16 * 1024 * 1024    # GzipPacked.MAX_UNPACKED_SIZE
cdef int _MAX_DEPTH = 3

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
) noexcept nogil:
    cdef unsigned int first
    if pos >= stop:
        return 0
    first = p[pos]
    if first < 254:
        payload_start[0] = pos + 1
        payload_end[0] = pos + 1 + <Py_ssize_t> first
    elif first == 254 and pos + 4 <= stop:
        payload_start[0] = pos + 4
        payload_end[0] = pos + 4 + (
            <Py_ssize_t> p[pos + 1]
            | (<Py_ssize_t> p[pos + 2] << 8)
            | (<Py_ssize_t> p[pos + 3] << 16)
        )
    else:
        return 0
    return payload_end[0] <= stop


cdef void _scan_body_ptr(const unsigned char* p, Py_ssize_t start, Py_ssize_t stop, int depth) except *:
    cdef unsigned int cid
    cdef Py_ssize_t hdr, payload_start, payload_end, resume, inflated_len
    cdef bytes inflated
    cdef const unsigned char[::1] inner

    if depth > _MAX_DEPTH:
        raise SecurityViolation("Serialized request is nested too deeply.")

    while stop - start >= 12 and _u32_ptr(p, start) == _INVOKE_AFTER_MSG:
        _scan_ptr(p, start, start + 12)
        start += 12

    if stop - start < 4:
        return
    cid = _u32_ptr(p, start)

    if cid == _GZIP_PACKED:
        if not _tl_bytes_span_ptr(p, start + 4, stop, &payload_start, &payload_end):
            _scan_ptr(p, start, stop)  # malformed: fail closed
            return
        _scan_ptr(p, start, payload_start)
        try:
            decomp = _decompressobj(_GZIP_WBITS)
            inflated = decomp.decompress(
                (<const char*> (p + payload_start))[: payload_end - payload_start],
                _MAX_INFLATED + 1,
            )
            oversized = len(inflated) > _MAX_INFLATED or bool(decomp.unconsumed_tail)
            incomplete_or_trailing = not oversized and (
                not decomp.eof or bool(decomp.unused_data)
            )
        except Exception:
            raise SecurityViolation("Malformed gzip_packed payload.") from None
        if oversized:
            raise SecurityViolation("gzip_packed payload is too large to inspect.")
        if incomplete_or_trailing:
            raise SecurityViolation("Malformed gzip_packed payload.")
        inflated_len = len(inflated)
        if inflated_len > 0:
            inner = inflated
            _scan_body_ptr(&inner[0], 0, inflated_len, depth + 1)
        resume = start + ((payload_end - start + 3) // 4) * 4
        _scan_ptr(p, resume, stop)
        return

    if cid == _SAVE_FILE_PART:
        hdr = start + 16  # ctor + file_id:long + file_part:int
    elif cid == _SAVE_BIG_FILE_PART:
        hdr = start + 20  # ctor + file_id:long + file_part:int + file_total_parts:int
    else:
        _scan_ptr(p, start, stop)
        return

    if not _tl_bytes_span_ptr(p, hdr, stop, &payload_start, &payload_end):
        _scan_ptr(p, start, stop)  # malformed: fail closed
        return

    _scan_ptr(p, start, payload_start)
    resume = start + ((payload_end - start + 3) // 4) * 4  # skip TL padding
    _scan_ptr(p, resume, stop)


cdef void _scan_messages_ptr(const unsigned char* p, Py_ssize_t start, Py_ssize_t stop) except *:
    cdef Py_ssize_t pos = start, blen, body
    while pos + 16 <= stop:
        blen = <Py_ssize_t> (<int> _u32_ptr(p, pos + 12))
        body = pos + 16
        if blen < 0 or body + blen > stop:
            _scan_ptr(p, pos, stop)  # malformed framing: fail closed
            return
        if blen >= 8 and _u32_ptr(p, body) == _MSG_CONTAINER:
            _scan_ptr(p, body, body + 8)
            pos = body + 8  # inner messages follow back to back
            continue
        _scan_body_ptr(p, body, body + blen, 0)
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
        cdef Py_ssize_t n
        try:
            buf = data
        except (ValueError, BufferError):
            data = bytes(data)
            buf = data
        n = buf.shape[0]
        if n > 0:
            _scan_body_ptr(&buf[0], 0, n, 0)

    @staticmethod
    def check_serialized_batch(data):
        cdef const unsigned char[::1] buf
        cdef Py_ssize_t n
        try:
            buf = data
        except (ValueError, BufferError):
            data = bytes(data)
            buf = data
        n = buf.shape[0]
        if n > 0:
            _scan_messages_ptr(&buf[0], 0, n)
