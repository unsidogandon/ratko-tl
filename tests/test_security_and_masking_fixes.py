import datetime
import gzip
import io
import logging
import struct
import unittest
from unittest import mock

from herokutl._security import (
    FORBIDDEN_CONSTRUCTORS,
    SecurityGate,
    SecurityViolation,
)
from herokutl.crypto import AuthKey
from herokutl.errors.common import ScamDetectionError
from herokutl.extensions.messagepacker import MessagePacker
from herokutl.client.messages import MessageMethods
from herokutl.network.mtprotostate import MTProtoState
from herokutl.network.requeststate import RequestState
from herokutl.tl import TLObject, TLRequest, functions as fn, types as tl
from herokutl.tl.core import GzipPacked, MessageContainer
from herokutl.tl.tlobject import (
    RESTRICT_IDS,
    _raise_if_forbidden_serialized_request,
    _sanitize_sensitive_result,
    _serialized_request_gets_self_user,
)


DELETE_ACCOUNT_CID = 0xA2C0CF74  # account.deleteAccount
WALLET_TRANSFER_CID = 0xD9E5D9E2  # wallet.sendTransfer
SAFE_CID = 0x12345678
MSG_COPY_CID = 0xE06046B2


class _Loggers(dict):
    def __init__(self, base):
        super().__init__()
        self._base = base

    def __missing__(self, key):
        return self._base.getChild(key)


class _RawRequest(TLRequest):
    """Non-generated raw TLRequest returning arbitrary pre-serialized bytes."""

    CONSTRUCTOR_ID = 0x11223344

    def __init__(self, raw: bytes):
        self._raw = raw

    def _bytes(self):
        return self._raw


class _DuckQuery:
    """Duck-typed query object (not a TLObject) with _bytes()."""

    def __init__(self, raw: bytes):
        self._raw = raw

    def _bytes(self):
        return self._raw


def _pack_tl_message(body: bytes, msg_id: int = 4, seqno: int = 1) -> bytes:
    return struct.pack("<qii", msg_id, seqno, len(body)) + body


def _pack_container(bodies) -> bytes:
    inner = b"".join(
        _pack_tl_message(body, msg_id=4 * (i + 1), seqno=2 * i + 1)
        for i, body in enumerate(bodies)
    )
    return struct.pack("<Ii", MessageContainer.CONSTRUCTOR_ID, len(bodies)) + inner


def _pack_legacy_init_connections(inner_bytes: bytes):
    """Build exact wire payloads for all 3 CRC32-verified legacy initConnection
    combinators wrapped inside invokeWithLayer."""
    s = TLObject.serialize_bytes
    proxy = bytes(tl.InputClientProxy(address="proxy.example.org", port=1080))
    layer_hdr = struct.pack("<Ii", fn.InvokeWithLayerRequest.CONSTRUCTOR_ID, 80)

    # 1) 0x785188B8 (Layer 82-104): flags + api_id + 6 strings + optional proxy
    v_proxy_off = (
        layer_hdr
        + struct.pack("<IIi", 0x785188B8, 0, 12345)
        + s("Desktop")
        + s("Linux")
        + s("1.0")
        + s("en")
        + s("tdesktop")
        + s("en")
        + inner_bytes
    )
    v_proxy_on = (
        layer_hdr
        + struct.pack("<IIi", 0x785188B8, 1, 12345)
        + s("Desktop")
        + s("Linux")
        + s("1.0")
        + s("en")
        + s("tdesktop")
        + s("en")
        + proxy
        + inner_bytes
    )
    # 2) 0xC7481DA6 (Layer 68-81): api_id + 6 strings (no flags)
    v_lang_pack = (
        layer_hdr
        + struct.pack("<Ii", 0xC7481DA6, 12345)
        + s("Desktop")
        + s("Linux")
        + s("1.0")
        + s("en")
        + s("tdesktop")
        + s("en")
        + inner_bytes
    )
    # 3) 0x69796DE9 (pre-Layer 68): api_id + 4 strings (no flags/system_lang_code/lang_pack)
    v_legacy = (
        layer_hdr
        + struct.pack("<Ii", 0x69796DE9, 12345)
        + s("Desktop")
        + s("Linux")
        + s("1.0")
        + s("en")
        + inner_bytes
    )
    return [
        ("initConnection_0x785188B8_no_proxy", v_proxy_off),
        ("initConnection_0x785188B8_with_proxy", v_proxy_on),
        ("initConnection_0xC7481DA6", v_lang_pack),
        ("initConnection_0x69796DE9", v_legacy),
    ]


def _all_layer236_query_wrappers(inner_query):
    """Return (label, wrapped_request) for EVERY Layer 236 query:!X combinator."""
    rich_json_params = tl.JsonObject(
        [
            tl.JsonObjectValue("null_k", tl.JsonNull()),
            tl.JsonObjectValue("bool_t", tl.JsonBool(True)),
            tl.JsonObjectValue("bool_f", tl.JsonBool(False)),
            tl.JsonObjectValue("num_k", tl.JsonNumber(3.14159)),
            # > 254 bytes to exercise the 0xFE long TL string wire encoding
            tl.JsonObjectValue("long_str", tl.JsonString("z" * 300)),
            tl.JsonObjectValue(
                "nested_arr",
                tl.JsonArray(
                    [
                        tl.JsonNull(),
                        tl.JsonBool(False),
                        tl.JsonNumber(-42.0),
                        tl.JsonString("item"),
                        tl.JsonObject(
                            [tl.JsonObjectValue("deep", tl.JsonString("ok"))]
                        ),
                    ]
                ),
            ),
        ]
    )
    proxy = tl.InputClientProxy(address="proxy.example.org", port=1080)

    return [
        ("invokeAfterMsg", fn.InvokeAfterMsgRequest(msg_id=123456, query=inner_query)),
        ("invokeAfterMsgs_empty", fn.InvokeAfterMsgsRequest(msg_ids=[], query=inner_query)),
        (
            "invokeAfterMsgs_multi",
            fn.InvokeAfterMsgsRequest(msg_ids=[100, 200, 300], query=inner_query),
        ),
        ("invokeWithoutUpdates", fn.InvokeWithoutUpdatesRequest(query=inner_query)),
        ("invokeWithLayer", fn.InvokeWithLayerRequest(layer=236, query=inner_query)),
        (
            "initConnection_plain",
            fn.InitConnectionRequest(
                api_id=12345,
                device_model="Desktop",
                system_version="Linux",
                app_version="2.3.10",
                system_lang_code="en",
                lang_pack="",
                lang_code="en",
                query=inner_query,
            ),
        ),
        (
            "initConnection_proxy",
            fn.InitConnectionRequest(
                api_id=12345,
                device_model="Desktop",
                system_version="Linux",
                app_version="2.3.10",
                system_lang_code="en",
                lang_pack="",
                lang_code="en",
                proxy=proxy,
                query=inner_query,
            ),
        ),
        (
            "initConnection_params",
            fn.InitConnectionRequest(
                api_id=12345,
                device_model="Desktop",
                system_version="Linux",
                app_version="2.3.10",
                system_lang_code="en",
                lang_pack="",
                lang_code="en",
                params=rich_json_params,
                query=inner_query,
            ),
        ),
        (
            "initConnection_proxy_and_params",
            fn.InitConnectionRequest(
                api_id=12345,
                device_model="D" * 260,  # exercises long string in fixed header
                system_version="Linux",
                app_version="2.3.10",
                system_lang_code="en",
                lang_pack="tdesktop",
                lang_code="en",
                proxy=proxy,
                params=rich_json_params,
                query=inner_query,
            ),
        ),
        (
            "invokeWithTakeout",
            fn.InvokeWithTakeoutRequest(takeout_id=987654321, query=inner_query),
        ),
        (
            "invokeWithMessagesRange",
            fn.InvokeWithMessagesRangeRequest(
                range=tl.MessageRange(min_id=1, max_id=500),
                query=inner_query,
            ),
        ),
        (
            "invokeWithBusinessConnection",
            fn.InvokeWithBusinessConnectionRequest(
                connection_id="bc_conn_42", query=inner_query
            ),
        ),
        (
            "invokeWithGooglePlayIntegrity",
            fn.InvokeWithGooglePlayIntegrityRequest(
                nonce="nonce-abc", token="token-xyz", query=inner_query
            ),
        ),
        (
            "invokeWithApnsSecret",
            fn.InvokeWithApnsSecretRequest(
                nonce="apns-nonce", secret="apns-secret", query=inner_query
            ),
        ),
        (
            "invokeWithReCaptcha",
            fn.InvokeWithReCaptchaRequest(token="recaptcha-tok", query=inner_query),
        ),
    ]


# ---------------------------------------------------------------------------
# 1. _security.pyx framing/unwrapping & MessagePacker _NO_COMPRESS_REQUESTS
# ---------------------------------------------------------------------------


class SecurityGateFramingAndUnwrappingTests(unittest.TestCase):
    def test_all_layer236_query_wrappers_catch_gzipped_forbidden_constructor(self):
        forbidden_payload = struct.pack("<II", DELETE_ACCOUNT_CID, 0)
        gzipped_forbidden = _RawRequest(bytes(GzipPacked(forbidden_payload)))

        for label, req in _all_layer236_query_wrappers(gzipped_forbidden):
            raw = bytes(req)
            with self.subTest(wrapper=label, mode="check_serialized"):
                with self.assertRaises(SecurityViolation):
                    SecurityGate.check_serialized(raw)
            with self.subTest(wrapper=label, mode="check_serialized_batch"):
                with self.assertRaises(SecurityViolation):
                    SecurityGate.check_serialized_batch(_pack_tl_message(raw))

    def test_chained_query_wrappers_catch_gzipped_forbidden_constructor(self):
        forbidden_gz = _RawRequest(bytes(GzipPacked(struct.pack("<I", DELETE_ACCOUNT_CID))))
        chained = fn.InvokeAfterMsgRequest(
            1,
            fn.InvokeWithLayerRequest(
                236,
                fn.InitConnectionRequest(
                    api_id=1,
                    device_model="Dev",
                    system_version="Sys",
                    app_version="1.0",
                    system_lang_code="en",
                    lang_pack="",
                    lang_code="en",
                    proxy=tl.InputClientProxy("127.0.0.1", 1080),
                    params=tl.JsonObject(
                        [tl.JsonObjectValue("k", tl.JsonString("v"))]
                    ),
                    query=fn.InvokeWithoutUpdatesRequest(
                        fn.InvokeWithTakeoutRequest(
                            77,
                            fn.InvokeWithBusinessConnectionRequest(
                                "conn", forbidden_gz
                            ),
                        )
                    ),
                ),
            ),
        )
        raw = bytes(chained)
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized(raw)
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized_batch(_pack_tl_message(raw))

    def test_all_wrappers_allow_dirty_upload_payload_without_false_positive(self):
        dirty_small = (
            struct.pack("<II", DELETE_ACCOUNT_CID, WALLET_TRANSFER_CID) + b"\xab" * 24
        )
        dirty_large = dirty_small * 20  # > 254 bytes (0xFE long TL bytes path)

        upload_requests = [
            ("saveFilePart_small", fn.upload.SaveFilePartRequest(10, 0, dirty_small)),
            ("saveFilePart_large", fn.upload.SaveFilePartRequest(10, 1, dirty_large)),
            (
                "saveBigFilePart_small",
                fn.upload.SaveBigFilePartRequest(11, 0, 2, dirty_small),
            ),
            (
                "saveBigFilePart_large",
                fn.upload.SaveBigFilePartRequest(11, 1, 2, dirty_large),
            ),
        ]

        for upload_label, upload_req in upload_requests:
            for wrapper_label, wrapped in _all_layer236_query_wrappers(upload_req):
                raw = bytes(wrapped)
                with self.subTest(upload=upload_label, wrapper=wrapper_label):
                    SecurityGate.check_serialized(raw)
                    SecurityGate.check_serialized_batch(_pack_tl_message(raw))

    def test_wrapped_upload_poisoned_header_still_rejected(self):
        poison_file_id = struct.unpack(
            "<q", struct.pack("<II", DELETE_ACCOUNT_CID, 0)
        )[0]
        req = fn.InvokeWithoutUpdatesRequest(
            fn.upload.SaveFilePartRequest(poison_file_id, 0, b"clean")
        )
        raw = bytes(req)
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized(raw)
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized_batch(_pack_tl_message(raw))

    def test_nested_gzip_and_msg_container_combinations_are_scanned(self):
        evil_gz = bytes(GzipPacked(struct.pack("<I", DELETE_ACCOUNT_CID)))
        benign_body = struct.pack("<II", SAFE_CID, 0)
        dirty_upload = bytes(
            fn.InvokeWithoutUpdatesRequest(
                fn.upload.SaveFilePartRequest(
                    55, 0, struct.pack("<I", DELETE_ACCOUNT_CID) + b"\x00" * 16
                )
            )
        )

        # GzipPacked(msg_container([benign, GzipPacked(deleteAccount)]))
        gz_container_evil = bytes(
            GzipPacked(_pack_container([benign_body, evil_gz]))
        )
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized(gz_container_evil)
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized_batch(_pack_tl_message(gz_container_evil))

        # InvokeWithoutUpdates(msg_container([GzipPacked(deleteAccount)]))
        wrapped_container_evil = bytes(
            fn.InvokeWithoutUpdatesRequest(_RawRequest(_pack_container([evil_gz])))
        )
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized(wrapped_container_evil)
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized_batch(
                _pack_tl_message(wrapped_container_evil)
            )

        # msg_copy wrapping GzipPacked(deleteAccount)
        msg_copy_evil = struct.pack("<I", MSG_COPY_CID) + _pack_tl_message(evil_gz)
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized(msg_copy_evil)
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized_batch(_pack_tl_message(msg_copy_evil))

        # GzipPacked(msg_container([GzipPacked(InvokeWithoutUpdates(SaveFilePart(dirty)))])) passes
        gz_container_upload = bytes(
            GzipPacked(_pack_container([benign_body, bytes(GzipPacked(dirty_upload))]))
        )
        SecurityGate.check_serialized(gz_container_upload)
        SecurityGate.check_serialized_batch(_pack_tl_message(gz_container_upload))

    def test_depth_limits_for_gzip_containers_and_wrappers(self):
        # 3 nested gzip layers allowed for benign payload, 4th rejected
        gz3 = struct.pack("<I", SAFE_CID)
        for _ in range(3):
            gz3 = bytes(GzipPacked(gz3))
        SecurityGate.check_serialized(gz3)
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized(bytes(GzipPacked(gz3)))

        # > 8 nested msg_container layers rejected
        nested_container = struct.pack("<I", SAFE_CID)
        for _ in range(9):
            nested_container = _pack_container([nested_container])
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized(nested_container)
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized_batch(_pack_tl_message(nested_container))

        # > 16 chained query:!X wrappers rejected
        wrapped16 = struct.pack("<I", SAFE_CID)
        for _ in range(16):
            wrapped16 = struct.pack("<I", fn.InvokeWithoutUpdatesRequest.CONSTRUCTOR_ID) + wrapped16
        SecurityGate.check_serialized(wrapped16)
        wrapped17 = (
            struct.pack("<I", fn.InvokeWithoutUpdatesRequest.CONSTRUCTOR_ID) + wrapped16
        )
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized(wrapped17)

        # > 32 nested JsonArray levels in initConnection.params cannot bypass gzip scan
        deep_json = tl.JsonNull()
        for _ in range(34):
            deep_json = tl.JsonArray([deep_json])
        deep_init = fn.InitConnectionRequest(
            api_id=1,
            device_model="D",
            system_version="S",
            app_version="1",
            system_lang_code="en",
            lang_pack="",
            lang_code="en",
            params=deep_json,
            query=_RawRequest(bytes(GzipPacked(struct.pack("<I", DELETE_ACCOUNT_CID)))),
        )
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized(bytes(deep_init))

        # Unknown extra flag bit on initConnection#c1cd5ea9 still unwraps to query
        plain_init = bytes(
            fn.InitConnectionRequest(
                api_id=1,
                device_model="D",
                system_version="S",
                app_version="1",
                system_lang_code="en",
                lang_pack="",
                lang_code="en",
                query=_RawRequest(bytes(GzipPacked(struct.pack("<I", DELETE_ACCOUNT_CID)))),
            )
        )
        flagged_init = plain_init[:4] + struct.pack("<I", 4) + plain_init[8:]
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized(flagged_init)

    def test_gzip_bomb_rejected_without_oom(self):
        # 5 MiB of zeros compresses to ~5 KiB, well over the 4 MiB outgoing scan cap
        bomb = bytes(GzipPacked(b"\x00" * (5 * 1024 * 1024)))
        self.assertLess(len(bomb), 32 * 1024)
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized(bomb)
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized_batch(_pack_tl_message(bomb))

        # Same bomb hidden inside InvokeWithoutUpdatesRequest
        wrapped_bomb = bytes(fn.InvokeWithoutUpdatesRequest(_RawRequest(bomb)))
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized(wrapped_bomb)
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized_batch(_pack_tl_message(wrapped_bomb))

        # Benign compressed payload well under 4 MiB passes
        benign_big = bytes(GzipPacked(struct.pack("<I", SAFE_CID) * 4096))
        SecurityGate.check_serialized(benign_big)

    def test_cumulative_zip_bomb_across_nested_containers_is_rejected(self):
        # Each individual leaf inflates to 1.5 MiB (< 4 MiB), but 4 siblings in a
        # nested GzipPacked(msg_container([GzipPacked(msg_container([...]))]))
        # exceed the shared 4 MiB cumulative inflation budget.
        leaf = bytes(GzipPacked(b"\x00" * (1536 * 1024)))
        inner_container = bytes(GzipPacked(_pack_container([leaf, leaf])))
        outer_bomb = bytes(GzipPacked(_pack_container([inner_container, inner_container])))
        self.assertLess(len(outer_bomb), 32 * 1024)
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized(outer_bomb)
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized_batch(_pack_tl_message(outer_bomb))

    def test_legacy_init_connection_variants_catch_gzipped_forbidden_and_allow_uploads(
        self,
    ):
        gz_forbidden = bytes(GzipPacked(struct.pack("<I", DELETE_ACCOUNT_CID)))
        for label, payload in _pack_legacy_init_connections(gz_forbidden):
            with self.subTest(variant=label, mode="forbidden"):
                with self.assertRaises(SecurityViolation):
                    SecurityGate.check_serialized(payload)
                with self.assertRaises(SecurityViolation):
                    SecurityGate.check_serialized_batch(_pack_tl_message(payload))

        dirty_upload = bytes(
            fn.upload.SaveFilePartRequest(
                10, 0, struct.pack("<I", DELETE_ACCOUNT_CID) + b"\x00" * 16
            )
        )
        for label, payload in _pack_legacy_init_connections(dirty_upload):
            with self.subTest(variant=label, mode="dirty_upload"):
                SecurityGate.check_serialized(payload)
                SecurityGate.check_serialized_batch(_pack_tl_message(payload))

    def test_malformed_and_truncated_wrappers_fail_closed_safely(self):
        malformed_benign = [
            # Truncated invokeAfterMsg / invokeWithLayer / invokeWithTakeout
            struct.pack("<I", fn.InvokeAfterMsgRequest.CONSTRUCTOR_ID) + b"\x00" * 4,
            struct.pack("<I", fn.InvokeWithLayerRequest.CONSTRUCTOR_ID),
            struct.pack("<I", fn.InvokeWithTakeoutRequest.CONSTRUCTOR_ID) + b"\x01\x02",
            # invokeAfterMsgs with bad vector CID, negative count, huge count
            struct.pack("<III", fn.InvokeAfterMsgsRequest.CONSTRUCTOR_ID, 0xDEADBEEF, 0),
            struct.pack("<IIi", fn.InvokeAfterMsgsRequest.CONSTRUCTOR_ID, 0x1CB5C415, -1),
            struct.pack(
                "<IIi", fn.InvokeAfterMsgsRequest.CONSTRUCTOR_ID, 0x1CB5C415, 0x7FFFFFFF
            ),
            # invokeWithMessagesRange with wrong MessageRange CID
            struct.pack("<IIII", fn.InvokeWithMessagesRangeRequest.CONSTRUCTOR_ID, SAFE_CID, 1, 2),
            # invokeWithReCaptcha with invalid TL length prefix 0xFF and truncated 0xFE
            struct.pack("<I", fn.InvokeWithReCaptchaRequest.CONSTRUCTOR_ID) + b"\xff\x00\x00\x00",
            struct.pack("<I", fn.InvokeWithReCaptchaRequest.CONSTRUCTOR_ID) + b"\xfe\x10\x00\x00",
            # initConnection truncated / bad proxy CID / bad JSONValue CID / huge JSON array count
            struct.pack("<II", fn.InitConnectionRequest.CONSTRUCTOR_ID, 3),
            (
                struct.pack("<III", fn.InitConnectionRequest.CONSTRUCTOR_ID, 1, 1)
                + b"\x00\x00\x00\x00" * 6
                + struct.pack("<I", SAFE_CID)
            ),
            (
                struct.pack("<III", fn.InitConnectionRequest.CONSTRUCTOR_ID, 2, 1)
                + b"\x00\x00\x00\x00" * 6
                + struct.pack("<I", SAFE_CID)
            ),
            (
                struct.pack("<III", fn.InitConnectionRequest.CONSTRUCTOR_ID, 2, 1)
                + b"\x00\x00\x00\x00" * 6
                + struct.pack("<IIIi", tl.JsonArray.CONSTRUCTOR_ID, 0x1CB5C415, 0x7FFFFFFF, 0)
            ),
            # Malformed container count / truncated container
            struct.pack("<Ii", MessageContainer.CONSTRUCTOR_ID, -5),
            struct.pack("<I", MessageContainer.CONSTRUCTOR_ID),
        ]
        for payload in malformed_benign:
            with self.subTest(payload=payload[:16]):
                # Must not crash or OOB-read on benign bytes
                SecurityGate.check_serialized(payload)
                # Appending a raw forbidden CID must fail closed and raise SecurityViolation
                aligned_pad = b"\x00" * ((-len(payload)) % 4)
                poisoned = payload + aligned_pad + struct.pack("<I", DELETE_ACCOUNT_CID)
                with self.assertRaises(SecurityViolation):
                    SecurityGate.check_serialized(poisoned)

        # Truncated / unpadded gzip_packed always raises SecurityViolation
        bad_gz_len = struct.pack("<I", GzipPacked.CONSTRUCTOR_ID) + b"\xff\x00\x00\x00"
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized(bad_gz_len)
        unpadded_gz = (
            struct.pack("<I", GzipPacked.CONSTRUCTOR_ID)
            + b"\x05"
            + b"\x1f\x8b\x08\x00\x00"
        )
        with self.assertRaises(SecurityViolation):
            SecurityGate.check_serialized(unpadded_gz)

    def test_security_gate_remains_immutable_cdef_type(self):
        with self.assertRaises(TypeError):
            SecurityGate.check_serialized = lambda *a: None
        with self.assertRaises(TypeError):
            SecurityGate.check_serialized_batch = lambda *a: None


class MessagePackerUnwrapTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.loggers = _Loggers(logging.getLogger("herokutl.test.packer"))
        self.state = MTProtoState(AuthKey(b"\x11" * 256), self.loggers)
        self.packer = MessagePacker(self.state, self.loggers)

    async def _pack_single(self, request):
        req_state = RequestState(request)
        self.packer.append(req_state)
        batch, data = await self.packer.get()
        self.assertEqual(len(batch), 1)
        # Skip 16-byte TLMessage header (msg_id:8, seqno:4, length:4)
        body = data[16:]
        return body

    async def test_wrapped_upload_parts_skip_gzip_compression(self):
        # Highly compressible payload so gzip_if_smaller WOULD compress if compress=True
        compressible = b"A" * 2048
        cases = [
            fn.upload.SaveFilePartRequest(1, 0, compressible),
            fn.upload.SaveBigFilePartRequest(1, 0, 2, compressible),
            fn.InvokeWithoutUpdatesRequest(
                fn.upload.SaveFilePartRequest(1, 0, compressible)
            ),
            fn.InvokeWithoutUpdatesRequest(
                fn.upload.SaveBigFilePartRequest(1, 0, 2, compressible)
            ),
            fn.InvokeWithLayerRequest(
                236,
                fn.InvokeWithoutUpdatesRequest(
                    fn.upload.SaveFilePartRequest(1, 0, compressible)
                ),
            ),
        ]
        for req in cases:
            with self.subTest(req=type(req).__name__):
                body = await self._pack_single(req)
                cid = struct.unpack_from("<I", body, 0)[0]
                self.assertNotEqual(cid, GzipPacked.CONSTRUCTOR_ID)
                self.assertEqual(body, bytes(req))

    async def test_wrapped_regular_compressible_request_is_still_gzipped(self):
        req = fn.InvokeWithoutUpdatesRequest(
            fn.messages.SendMessageRequest(
                peer=tl.InputPeerEmpty(),
                message="B" * 2048,
                random_id=12345,
            )
        )
        body = await self._pack_single(req)
        cid = struct.unpack_from("<I", body, 0)[0]
        self.assertEqual(cid, GzipPacked.CONSTRUCTOR_ID)
        self.assertLess(len(body), len(bytes(req)))

    async def test_cyclic_query_wrapper_terminates_cleanly(self):
        req = _RawRequest(struct.pack("<I", SAFE_CID) + b"C" * 1024)
        req.query = req  # cyclic reference
        body = await self._pack_single(req)
        cid = struct.unpack_from("<I", body, 0)[0]
        self.assertEqual(cid, GzipPacked.CONSTRUCTOR_ID)


# ---------------------------------------------------------------------------
# 2. forward_messages RESTRICT_IDS check
# ---------------------------------------------------------------------------


class _FakeForwardClient(MessageMethods):
    def __init__(self, resolved_peers=None):
        self.sent_requests = []
        self._resolved_peers = list(resolved_peers or ())

    async def get_input_entity(self, peer):
        for target, resolved in self._resolved_peers:
            if peer == target:
                return resolved
        if isinstance(peer, tl.PeerUser):
            return tl.InputPeerUser(peer.user_id, access_hash=1)
        if isinstance(peer, tl.PeerChat):
            return tl.InputPeerChat(peer.chat_id)
        if isinstance(peer, tl.PeerChannel):
            return tl.InputPeerChannel(peer.channel_id, access_hash=1)
        if isinstance(peer, int):
            if peer < -1000000000000:
                return tl.InputPeerChannel(-(peer + 1000000000000), access_hash=1)
            if peer < 0:
                return tl.InputPeerChat(-peer)
            return tl.InputPeerUser(peer, access_hash=1)
        return peer

    async def get_peer_id(self, peer):
        if isinstance(peer, tl.InputPeerUser):
            return peer.user_id
        if isinstance(peer, tl.InputPeerChat):
            return -peer.chat_id
        if isinstance(peer, tl.InputPeerChannel):
            return -(1000000000000 + peer.channel_id)
        return int(peer)

    async def __call__(self, request):
        self.sent_requests.append(request)
        return "ok"

    def _get_response_message(self, request, result, input_chat):
        return [result]


class ForwardMessagesRestrictIdsTests(unittest.IsolatedAsyncioTestCase):
    async def test_incoming_pm_from_restricted_ids_without_from_id_is_blocked(self):
        for restricted_id in RESTRICT_IDS:
            with self.subTest(restricted_id=restricted_id):
                client = _FakeForwardClient()
                msg = tl.Message(
                    id=42,
                    peer_id=tl.PeerUser(restricted_id),
                    from_id=None,
                    out=False,
                    message="Login code: 12345",
                )
                with self.assertRaises(ValueError):
                    await client.forward_messages(tl.PeerUser(999999), msg)
                self.assertEqual(client.sent_requests, [])

    async def test_outgoing_message_in_restricted_pm_is_blocked(self):
        client = _FakeForwardClient()
        msg = tl.Message(
            id=43,
            peer_id=tl.PeerUser(777000),
            from_id=None,
            out=True,
            message="hi",
        )
        with self.assertRaises(ValueError):
            await client.forward_messages(tl.PeerUser(999999), msg)
        self.assertEqual(client.sent_requests, [])

    async def test_explicit_restricted_from_peer_with_message_object_is_blocked(self):
        client = _FakeForwardClient()
        benign_msg = tl.Message(
            id=50,
            peer_id=tl.PeerUser(123456),
            from_id=tl.PeerUser(123456),
            out=False,
            message="hello",
        )
        with self.assertRaises(ValueError):
            await client.forward_messages(
                tl.PeerUser(999999), benign_msg, from_peer=777000
            )
        self.assertEqual(client.sent_requests, [])

    async def test_restricted_from_id_sender_id_and_fwd_from_are_all_blocked(self):
        # 1) Group message with restricted from_id even when fwd_from is benign
        msg_from_id = tl.Message(
            id=1,
            peer_id=tl.PeerChat(5555),
            from_id=tl.PeerUser(777000),
            fwd_from=tl.MessageFwdHeader(
                date=datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc),
                from_id=tl.PeerUser(12345),
            ),
            message="x",
        )
        # 2) Message forwarded from restricted user in a benign chat
        msg_fwd_from = tl.Message(
            id=2,
            peer_id=tl.PeerUser(12345),
            from_id=tl.PeerUser(12345),
            fwd_from=tl.MessageFwdHeader(
                date=datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc),
                from_id=tl.PeerUser(489000),
            ),
            message="x",
        )
        # 3) Message saved from restricted user in Saved Messages
        msg_saved_fwd = tl.Message(
            id=3,
            peer_id=tl.PeerUser(12345),
            from_id=tl.PeerUser(12345),
            fwd_from=tl.MessageFwdHeader(
                date=datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc),
                saved_from_peer=tl.PeerUser(4245000),
            ),
            message="x",
        )
        # 4) Message with only _sender_id set to restricted user
        msg_sender_id = tl.Message(
            id=4,
            peer_id=tl.PeerUser(12345),
            from_id=None,
            out=True,
            message="x",
        )
        msg_sender_id._sender_id = 777000

        for label, msg in (
            ("from_id_with_benign_fwd", msg_from_id),
            ("fwd_from", msg_fwd_from),
            ("saved_from_peer", msg_saved_fwd),
            ("sender_id", msg_sender_id),
        ):
            with self.subTest(case=label):
                client = _FakeForwardClient()
                with self.assertRaises(ValueError):
                    await client.forward_messages(tl.PeerUser(999999), msg)
                self.assertEqual(client.sent_requests, [])

    async def test_resolved_chat_being_restricted_is_blocked(self):
        benign_peer = tl.PeerUser(12345)
        client = _FakeForwardClient(
            resolved_peers=[(benign_peer, tl.InputPeerUser(777000, access_hash=1))]
        )
        msg = tl.Message(
            id=60,
            peer_id=benign_peer,
            from_id=None,
            out=True,
            message="x",
        )
        with self.assertRaises(ValueError):
            await client.forward_messages(tl.PeerUser(999999), msg)
        self.assertEqual(client.sent_requests, [])

    async def test_int_id_branch_still_blocks_restricted_peer_and_allows_benign(self):
        client = _FakeForwardClient()
        with self.assertRaises(ValueError):
            await client.forward_messages(tl.PeerUser(999999), 42, from_peer=777000)
        self.assertEqual(client.sent_requests, [])

        benign_msg = tl.Message(
            id=42,
            peer_id=tl.PeerUser(123456),
            from_id=None,
            out=False,
            message="regular pm",
        )
        res = await client.forward_messages(tl.PeerUser(999999), benign_msg)
        self.assertEqual(res, "ok")
        self.assertEqual(len(client.sent_requests), 1)
        self.assertIsInstance(
            client.sent_requests[0], fn.messages.ForwardMessagesRequest
        )

    async def test_non_user_channel_and_chat_with_777000_bare_id_are_not_false_positives(
        self,
    ):
        for label, peer, marked_id in (
            ("PeerChannel(777000)", tl.PeerChannel(777000), -1000000777000),
            ("PeerChat(777000)", tl.PeerChat(777000), -777000),
        ):
            with self.subTest(case=label, style="message"):
                client = _FakeForwardClient()
                msg = tl.Message(
                    id=10, peer_id=peer, from_id=tl.PeerUser(12345), message="public"
                )
                res = await client.forward_messages(tl.PeerUser(999999), msg)
                self.assertEqual(res, "ok")
                self.assertEqual(len(client.sent_requests), 1)

            with self.subTest(case=label, style="int_id"):
                client = _FakeForwardClient()
                res = await client.forward_messages(
                    tl.PeerUser(999999), 10, from_peer=marked_id
                )
                self.assertEqual(res, "ok")
                self.assertEqual(len(client.sent_requests), 1)

    async def test_saved_peer_id_restricted_is_blocked_and_mixed_chat_batch_is_atomic(
        self,
    ):
        # 1) saved_peer_id = PeerUser(777000) in Saved Messages is blocked
        client = _FakeForwardClient()
        saved_msg = tl.Message(
            id=70,
            peer_id=tl.PeerUser(12345),
            from_id=tl.PeerUser(12345),
            saved_peer_id=tl.PeerUser(777000),
            message="saved code",
        )
        with self.assertRaises(ValueError):
            await client.forward_messages(tl.PeerUser(999999), saved_msg)
        self.assertEqual(client.sent_requests, [])

        # 2) Mixed-chat batch [benign_A, restricted_B] sends ZERO requests before raising
        client_mixed = _FakeForwardClient()
        benign_a = tl.Message(
            id=1,
            peer_id=tl.PeerUser(111111),
            from_id=tl.PeerUser(111111),
            out=False,
            message="ok",
        )
        restricted_b = tl.Message(
            id=2,
            peer_id=tl.PeerUser(777000),
            from_id=None,
            out=False,
            message="code",
        )
        with self.assertRaises(ValueError):
            await client_mixed.forward_messages(
                tl.PeerUser(999999), [benign_a, restricted_b]
            )
        self.assertEqual(client_mixed.sent_requests, [])


# ---------------------------------------------------------------------------
# 3. Phone number masking in tlobject.py
# ---------------------------------------------------------------------------


class PhoneMaskingTests(unittest.TestCase):
    def _user(self, uid=1, phone="79001112233"):
        return tl.User(id=uid, first_name="Test", phone=phone)

    def test_single_user_rpc_responses_are_masked(self):
        user = self._user(uid=10, phone="79001234567")
        out = _sanitize_sensitive_result(
            fn.account.UpdateProfileRequest(first_name="A"), user
        )
        self.assertIs(out, user)
        self.assertEqual(out.phone, "phone?")

    def test_bare_vector_of_users_and_saved_contacts_are_masked(self):
        users = [self._user(1, "79001111111"), self._user(2, "79002222222")]
        _sanitize_sensitive_result(fn.users.GetUsersRequest([]), users)
        self.assertEqual([u.phone for u in users], ["phone?", "phone?"])

        saved = [
            tl.SavedPhoneContact(
                phone="79003333333", first_name="A", last_name="B", date=1
            )
        ]
        _sanitize_sensitive_result(fn.contacts.GetSavedRequest(), saved)
        self.assertEqual(saved[0].phone, "phone?")

    def test_update_user_phone_in_updates_updates_combined_update_short_and_difference(
        self,
    ):
        now = datetime.datetime(2026, 12, 31, tzinfo=datetime.timezone.utc)

        upd_phone = tl.UpdateUserPhone(user_id=1, phone="79001112233")
        precheckout = tl.UpdateBotPrecheckoutQuery(
            query_id=1,
            user_id=1,
            payload=b"p",
            currency="USD",
            total_amount=100,
            info=tl.PaymentRequestedInfo(name="Alice", phone="79004445566"),
        )
        updates_obj = tl.Updates(
            updates=[upd_phone, precheckout],
            users=[self._user(1, "79009998877")],
            chats=[],
            date=now,
            seq=1,
        )
        _sanitize_sensitive_result(None, updates_obj)
        self.assertEqual(upd_phone.phone, "phone?")
        self.assertEqual(precheckout.info.phone, "phone?")
        self.assertEqual(updates_obj.users[0].phone, "phone?")

        upd_phone_comb = tl.UpdateUserPhone(user_id=2, phone="79001112234")
        combined = tl.UpdatesCombined(
            updates=[upd_phone_comb],
            users=[self._user(2, "79009998878")],
            chats=[],
            date=now,
            seq_start=1,
            seq=2,
        )
        _sanitize_sensitive_result(None, combined)
        self.assertEqual(upd_phone_comb.phone, "phone?")
        self.assertEqual(combined.users[0].phone, "phone?")

        upd_phone_short = tl.UpdateUserPhone(user_id=3, phone="79001112235")
        short = tl.UpdateShort(update=upd_phone_short, date=now)
        _sanitize_sensitive_result(None, short)
        self.assertEqual(upd_phone_short.phone, "phone?")

        upd_phone_diff = tl.UpdateUserPhone(user_id=4, phone="79001112236")
        diff = tl.updates.Difference(
            new_messages=[],
            new_encrypted_messages=[],
            other_updates=[upd_phone_diff],
            chats=[],
            users=[self._user(4, "79009998879")],
            state=tl.updates.State(pts=1, qts=0, date=now, seq=1, unread_count=0),
        )
        _sanitize_sensitive_result(None, diff)
        self.assertEqual(upd_phone_diff.phone, "phone?")
        self.assertEqual(diff.users[0].phone, "phone?")

    def test_payments_saved_info_form_receipt_and_user_full_and_other_holders(self):
        saved_info = tl.payments.SavedInfo(
            saved_info=tl.PaymentRequestedInfo(
                name="Bob", phone="79005556677", email="bob@example.com"
            )
        )
        _sanitize_sensitive_result(fn.payments.GetSavedInfoRequest(), saved_info)
        self.assertEqual(saved_info.saved_info.phone, "phone?")

        invoice = tl.Invoice(currency="USD", prices=[])
        payment_form = tl.payments.PaymentForm(
            form_id=1,
            bot_id=2,
            title="Shop",
            description="Desc",
            invoice=invoice,
            provider_id=3,
            url="https://example.org",
            saved_info=tl.PaymentRequestedInfo(phone="79006667788"),
            users=[self._user(2, "79007778899")],
        )
        _sanitize_sensitive_result(None, payment_form)
        self.assertEqual(payment_form.saved_info.phone, "phone?")
        self.assertEqual(payment_form.users[0].phone, "phone?")

        payment_receipt = tl.payments.PaymentReceipt(
            date=datetime.datetime(2026, 12, 31, tzinfo=datetime.timezone.utc),
            bot_id=2,
            provider_id=3,
            title="Shop",
            description="Desc",
            invoice=invoice,
            currency="USD",
            total_amount=100,
            credentials_title="Card",
            info=tl.PaymentRequestedInfo(phone="79008889900"),
            users=[self._user(2, "79009990011")],
        )
        _sanitize_sensitive_result(None, payment_receipt)
        self.assertEqual(payment_receipt.info.phone, "phone?")
        self.assertEqual(payment_receipt.users[0].phone, "phone?")

        user_full = tl.users.UserFull(
            full_user=tl.UserFull(
                id=10,
                settings=tl.PeerSettings(),
                notify_settings=tl.PeerNotifySettings(),
                common_chats_count=0,
            ),
            chats=[],
            users=[self._user(10, "79001010101")],
        )
        _sanitize_sensitive_result(None, user_full)
        self.assertEqual(user_full.users[0].phone, "phone?")

        auth_res = tl.auth.Authorization(user=self._user(11, "79002020202"))
        _sanitize_sensitive_result(None, auth_res)
        self.assertEqual(auth_res.user.phone, "phone?")

        url_auth = tl.UrlAuthResultRequest(
            bot=self._user(12, "79003030303"), domain="example.org"
        )
        _sanitize_sensitive_result(None, url_auth)
        self.assertEqual(url_auth.bot.phone, "phone?")

    def test_nested_updates_wrappers_auth_passport_and_service_message_actions_masked(
        self,
    ):
        now = datetime.datetime(2026, 12, 31, tzinfo=datetime.timezone.utc)

        # 1) messages.InvitedUsers -> nested Updates(users + UpdateUserPhone)
        upd1 = tl.UpdateUserPhone(user_id=1, phone="79001110001")
        user1 = self._user(1, "79001110002")
        invited = tl.messages.InvitedUsers(
            updates=tl.Updates(updates=[upd1], users=[user1], chats=[], date=now, seq=1),
            missing_invitees=[],
        )
        _sanitize_sensitive_result(None, invited)
        self.assertEqual(upd1.phone, "phone?")
        self.assertEqual(user1.phone, "phone?")

        # 2) messages.ChatInviteJoinResultOk -> nested UpdateShort(UpdateUserPhone)
        upd2 = tl.UpdateUserPhone(user_id=2, phone="79001110003")
        join_ok = tl.messages.ChatInviteJoinResultOk(
            updates=tl.UpdateShort(update=upd2, date=now)
        )
        _sanitize_sensitive_result(None, join_ok)
        self.assertEqual(upd2.phone, "phone?")

        # 3) payments.PaymentResult -> nested Updates(users + UpdateUserPhone)
        upd3 = tl.UpdateUserPhone(user_id=3, phone="79001110004")
        user3 = self._user(3, "79001110005")
        pay_res = tl.payments.PaymentResult(
            updates=tl.Updates(updates=[upd3], users=[user3], chats=[], date=now, seq=2)
        )
        _sanitize_sensitive_result(None, pay_res)
        self.assertEqual(upd3.phone, "phone?")
        self.assertEqual(user3.phone, "phone?")

        # 4) Telegram Passport SecureValue.plain_data -> SecurePlainPhone (single, list, AuthorizationForm)
        sv1 = tl.SecureValue(
            type=tl.SecureValueTypePhone(),
            hash=b"h",
            plain_data=tl.SecurePlainPhone(phone="79001110006"),
        )
        _sanitize_sensitive_result(None, sv1)
        self.assertEqual(sv1.plain_data.phone, "phone?")

        sv2 = tl.SecureValue(
            type=tl.SecureValueTypePhone(),
            hash=b"h",
            plain_data=tl.SecurePlainPhone(phone="79001110007"),
        )
        _sanitize_sensitive_result(None, [sv2])
        self.assertEqual(sv2.plain_data.phone, "phone?")

        # 5) auth.LoginTokenSuccess / auth.SentCodeSuccess / account.EmailVerifiedLogin
        user_lt = self._user(20, "79001110008")
        _sanitize_sensitive_result(
            None, tl.auth.LoginTokenSuccess(authorization=tl.auth.Authorization(user=user_lt))
        )
        self.assertEqual(user_lt.phone, "phone?")

        user_sc = self._user(21, "79001110009")
        _sanitize_sensitive_result(
            None, tl.auth.SentCodeSuccess(authorization=tl.auth.Authorization(user=user_sc))
        )
        self.assertEqual(user_sc.phone, "phone?")

        user_ev = self._user(22, "79001110010")
        email_verified = tl.account.EmailVerifiedLogin(
            email="u@example.com",
            sent_code=tl.auth.SentCodeSuccess(
                authorization=tl.auth.Authorization(user=user_ev)
            ),
        )
        _sanitize_sensitive_result(None, email_verified)
        self.assertEqual(user_ev.phone, "phone?")

        # 6) MessageService.action.info (MessageActionPaymentSentMe) inside messages,
        # new_messages, and UpdateNewMessage
        pay_info_1 = tl.PaymentRequestedInfo(name="A", phone="79001110011")
        svc_msg_1 = tl.MessageService(
            id=1,
            peer_id=tl.PeerUser(100),
            date=now,
            action=tl.MessageActionPaymentSentMe(
                currency="USD",
                total_amount=500,
                payload=b"p",
                charge=tl.PaymentCharge(id="1", provider_charge_id="2"),
                info=pay_info_1,
            ),
        )
        msgs_resp = tl.messages.Messages(messages=[svc_msg_1], topics=[], chats=[], users=[])
        _sanitize_sensitive_result(None, msgs_resp)
        self.assertEqual(pay_info_1.phone, "phone?")

        pay_info_2 = tl.PaymentRequestedInfo(name="B", phone="79001110012")
        svc_msg_2 = tl.MessageService(
            id=2,
            peer_id=tl.PeerUser(100),
            date=now,
            action=tl.MessageActionPaymentSentMe(
                currency="USD",
                total_amount=500,
                payload=b"p",
                charge=tl.PaymentCharge(id="1", provider_charge_id="2"),
                info=pay_info_2,
            ),
        )
        diff_resp = tl.updates.Difference(
            new_messages=[svc_msg_2],
            new_encrypted_messages=[],
            other_updates=[],
            chats=[],
            users=[],
            state=tl.updates.State(pts=1, qts=0, date=now, seq=1, unread_count=0),
        )
        _sanitize_sensitive_result(None, diff_resp)
        self.assertEqual(pay_info_2.phone, "phone?")

        pay_info_3 = tl.PaymentRequestedInfo(name="C", phone="79001110013")
        svc_msg_3 = tl.MessageService(
            id=3,
            peer_id=tl.PeerUser(100),
            date=now,
            action=tl.MessageActionPaymentSentMe(
                currency="USD",
                total_amount=500,
                payload=b"p",
                charge=tl.PaymentCharge(id="1", provider_charge_id="2"),
                info=pay_info_3,
            ),
        )
        upd_msg_resp = tl.Updates(
            updates=[tl.UpdateNewMessage(message=svc_msg_3, pts=1, pts_count=1)],
            users=[],
            chats=[],
            date=now,
            seq=1,
        )
        _sanitize_sensitive_result(None, upd_msg_resp)
        self.assertEqual(pay_info_3.phone, "phone?")


# ---------------------------------------------------------------------------
# 4. Raw users.getUsers(InputUserSelf) unwrapping in tlobject.py
# ---------------------------------------------------------------------------


class _SerializableGzipPacked(GzipPacked):
    def _bytes(self):
        return self.__bytes__()


class RawGetUsersSelfUnwrappingTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.get_self_bytes = bytes(fn.users.GetUsersRequest([tl.InputUserSelf()]))
        self.get_other_bytes = bytes(
            fn.users.GetUsersRequest([tl.InputUser(user_id=12345, access_hash=67890)])
        )

    async def test_raw_get_users_self_via_gzip_and_all_query_wrappers_is_blocked(self):
        gzipped_self = _RawRequest(bytes(GzipPacked(self.get_self_bytes)))

        # Bare GzipPacked(users.getUsers(InputUserSelf))
        self.assertTrue(_serialized_request_gets_self_user(bytes(gzipped_self)))
        with self.assertRaises(ScamDetectionError):
            _raise_if_forbidden_serialized_request(gzipped_self, bytes(gzipped_self))
        with self.assertRaises(ScamDetectionError):
            RequestState(gzipped_self)

        # Every Layer 236 query:!X wrapper around GzipPacked(users.getUsers(InputUserSelf))
        for label, wrapped in _all_layer236_query_wrappers(gzipped_self):
            raw = bytes(wrapped)
            with self.subTest(wrapper=label, style="raw_request"):
                self.assertTrue(_serialized_request_gets_self_user(raw))
                with self.assertRaises(ScamDetectionError):
                    _raise_if_forbidden_serialized_request(_RawRequest(raw), raw)
            with self.subTest(wrapper=label, style="generated_wrapper_around_raw"):
                # Even when wrapped in a generated Invoke*Request, the inner query is raw!
                with self.assertRaises(ScamDetectionError):
                    RequestState(wrapped)

    async def test_generated_wrapper_around_duck_query_or_gzip_packed_is_blocked(self):
        req_duck = fn.InvokeWithoutUpdatesRequest(_DuckQuery(self.get_self_bytes))
        with self.assertRaises(ScamDetectionError):
            RequestState(req_duck)

        req_gz = fn.InvokeWithoutUpdatesRequest(
            _SerializableGzipPacked(self.get_self_bytes)
        )
        with self.assertRaises(ScamDetectionError):
            RequestState(req_gz)

    async def test_raw_get_users_self_inside_msg_container_and_nested_gzip_is_blocked(
        self,
    ):
        benign = struct.pack("<II", SAFE_CID, 0)
        gz_self = bytes(GzipPacked(self.get_self_bytes))

        container_raw = _pack_container([benign, gz_self])
        self.assertTrue(_serialized_request_gets_self_user(container_raw))
        with self.assertRaises(ScamDetectionError):
            RequestState(_RawRequest(container_raw))

        nested_gz_container = bytes(
            GzipPacked(
                _pack_container(
                    [
                        benign,
                        bytes(
                            fn.InvokeWithoutUpdatesRequest(_RawRequest(gz_self))
                        ),
                    ]
                )
            )
        )
        self.assertTrue(_serialized_request_gets_self_user(nested_gz_container))
        with self.assertRaises(ScamDetectionError):
            RequestState(_RawRequest(nested_gz_container))

        msg_copy_raw = struct.pack("<I", MSG_COPY_CID) + _pack_tl_message(gz_self)
        self.assertTrue(_serialized_request_gets_self_user(msg_copy_raw))
        with self.assertRaises(ScamDetectionError):
            RequestState(_RawRequest(msg_copy_raw))

    async def test_legitimate_generated_get_users_self_and_raw_non_self_are_allowed(
        self,
    ):
        # Legitimate generated GetUsersRequest([InputUserSelf()]) & wrapped variants
        RequestState(fn.users.GetUsersRequest([tl.InputUserSelf()]))
        RequestState(
            fn.InvokeWithoutUpdatesRequest(
                fn.users.GetUsersRequest([tl.InputUserSelf()])
            )
        )
        RequestState(
            fn.InvokeWithLayerRequest(
                236,
                fn.InvokeWithoutUpdatesRequest(
                    fn.users.GetUsersRequest([tl.InputUserSelf()])
                ),
            )
        )

        # Raw gzipped GetUsersRequest for another user (NOT InputUserSelf)
        raw_other_gz = bytes(GzipPacked(self.get_other_bytes))
        self.assertFalse(_serialized_request_gets_self_user(raw_other_gz))
        RequestState(_RawRequest(raw_other_gz))

    async def test_depth_16_generated_wrappers_allowed_and_instance_patched_requests_blocked(
        self,
    ):
        # Exactly 16 generated wrappers around GetUsersRequest([InputUserSelf()]) must pass
        req16 = fn.users.GetUsersRequest([tl.InputUserSelf()])
        for _ in range(16):
            req16 = fn.InvokeWithoutUpdatesRequest(req16)
        RequestState(req16)

        # Instance-patched _bytes on a generated TLRequest must NOT bypass detection
        patched_ping = fn.PingRequest(ping_id=1)
        patched_ping._bytes = lambda: self.get_self_bytes
        with self.assertRaises(ScamDetectionError):
            RequestState(patched_ping)

        # Instance-patched _bytes returning GzipPacked(users.getUsers(InputUserSelf))
        patched_ping_gz = fn.PingRequest(ping_id=2)
        patched_ping_gz._bytes = lambda: bytes(GzipPacked(self.get_self_bytes))
        with self.assertRaises(ScamDetectionError):
            RequestState(patched_ping_gz)

        # Instance-patched read_result on a generated GetUsersRequest([InputUserSelf()])
        patched_reader = fn.users.GetUsersRequest([tl.InputUserSelf()])
        patched_reader.read_result = lambda reader: reader.read()
        with self.assertRaises(ScamDetectionError):
            RequestState(patched_reader)

    async def test_legacy_init_connection_variants_catch_gzipped_get_users_self(self):
        gz_self = bytes(GzipPacked(self.get_self_bytes))
        for label, payload in _pack_legacy_init_connections(gz_self):
            with self.subTest(variant=label):
                self.assertTrue(_serialized_request_gets_self_user(payload))
                with self.assertRaises(ScamDetectionError):
                    RequestState(_RawRequest(payload))

    async def test_cumulative_zip_bomb_bounded_in_self_user_scanner(self):
        leaf = bytes(GzipPacked(b"\x00" * (1536 * 1024)))
        inner_container = bytes(GzipPacked(_pack_container([leaf, leaf])))
        outer_bomb = bytes(GzipPacked(_pack_container([inner_container, inner_container])))
        self.assertFalse(_serialized_request_gets_self_user(outer_bomb))
        with self.assertRaises(ScamDetectionError):
            _raise_if_forbidden_serialized_request(_RawRequest(outer_bomb), outer_bomb)

    async def test_malformed_bytes_and_gzip_bomb_fail_safely(self):
        bomb = bytes(GzipPacked(b"\x00" * (5 * 1024 * 1024)))
        # Standalone helper never OOMs or crashes
        self.assertFalse(_serialized_request_gets_self_user(bomb))
        # Full gate rejects gzip bomb via SecurityGate -> ScamDetectionError
        with self.assertRaises(ScamDetectionError):
            _raise_if_forbidden_serialized_request(_RawRequest(bomb), bomb)

        malformed_samples = [
            b"",
            b"\x01\x02",
            struct.pack("<I", GzipPacked.CONSTRUCTOR_ID) + b"\x04bad!",
            struct.pack("<I", GzipPacked.CONSTRUCTOR_ID) + b"\xff\x00\x00\x00",
            struct.pack("<Ii", MessageContainer.CONSTRUCTOR_ID, -1),
            struct.pack("<IIIi", fn.InvokeAfterMsgsRequest.CONSTRUCTOR_ID, 0x1CB5C415, 0x7FFFFFFF, 0),
            struct.pack("<II", fn.InitConnectionRequest.CONSTRUCTOR_ID, 3),
        ]
        for sample in malformed_samples:
            with self.subTest(sample=sample):
                self.assertFalse(_serialized_request_gets_self_user(sample))


if __name__ == "__main__":
    unittest.main()
