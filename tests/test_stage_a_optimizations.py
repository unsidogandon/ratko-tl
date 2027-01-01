import asyncio
import datetime
import hashlib
import logging
import os
import sqlite3
import struct
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from herokutl import utils
from herokutl._security import FORBIDDEN_CONSTRUCTORS, SecurityGate
from herokutl._updates import EntityCache, MessageBox
from herokutl._updates.messagebox import LOG_LEVEL_TRACE
from herokutl.crypto import AES, AESModeCTR, AuthKey, Factorization, rsa as crypto_rsa
from herokutl.errors import InvalidBufferError, TypeNotFoundError
from herokutl.errors.common import ScamDetectionError
from herokutl.extensions import BinaryReader
from herokutl.network.connection.connection import Connection, PacketCodec
from herokutl.network.mtprotostate import MTProtoState
from herokutl.sessions import MemorySession, SQLiteSession
from herokutl.tl import TLObject, TLRequest, alltlobjects, functions as fn, types as tl
from herokutl.tl.custom.file import File
from herokutl.tl.tlobject import (
    DUMMY_MESSAGE_KWARGS,
    RESTRICT_IDS,
    _snapshot_security_state,
)


class _Loggers(dict):
    def __init__(self, base):
        super().__init__()
        self._base = base

    def __missing__(self, key):
        return self._base.getChild(key)


# ---------------------------------------------------------------------------
# 1. Lazy crypto & utility imports
# ---------------------------------------------------------------------------


class LazyImportsTests(unittest.TestCase):
    def test_cold_import_herokutl_defers_heavy_crypto_and_mimetypes(self):
        import herokutl as _hk

        herokutl_parent = os.path.dirname(
            os.path.dirname(os.path.abspath(_hk.__file__))
        )
        code = (
            f"import sys; _p = {herokutl_parent!r}\n"
            "if _p not in sys.path: sys.path.insert(0, _p)\n"
            "import json, herokutl; "
            "print(json.dumps({"
            "'cryptg': 'cryptg' in sys.modules, "
            "'libssl': 'herokutl.crypto.libssl' in sys.modules, "
            "'pyaes': 'pyaes' in sys.modules, "
            "'rsa': 'rsa' in sys.modules, "
            "'pyasn1': 'pyasn1' in sys.modules, "
            "'mimetypes': 'mimetypes' in sys.modules"
            "}))"
        )
        out = subprocess.check_output(
            [sys.executable, "-I", "-c", code],
            cwd=tempfile.gettempdir(),
            text=True,
        ).strip()
        import json

        loaded = json.loads(out)
        self.assertFalse(loaded["rsa"], loaded)
        self.assertFalse(loaded["pyasn1"], loaded)
        self.assertFalse(loaded["mimetypes"], loaded)
        if loaded["cryptg"]:
            self.assertFalse(loaded["libssl"], loaded)
            self.assertFalse(loaded["pyaes"], loaded)

    def test_lazy_rsa_encrypt_add_key_and_pep562_attrs(self):
        self.assertIsNone(crypto_rsa.encrypt("invalid", b"testdata"))
        current_fp = next(
            fp for fp, (_, old) in crypto_rsa._server_keys.items() if not old
        )
        old_fp = next(fp for fp, (_, old) in crypto_rsa._server_keys.items() if old)

        self.assertIsNone(crypto_rsa.encrypt(old_fp, b"testdata"))
        ct_old = crypto_rsa.encrypt(old_fp, b"testdata", use_old=True)
        ct_cur = crypto_rsa.encrypt(current_fp, b"testdata")
        self.assertEqual(len(ct_old), 256)
        self.assertEqual(len(ct_cur), 256)
        self.assertTrue(hasattr(crypto_rsa.rsa, "PublicKey"))

    def test_lazy_mimetypes_in_utils_and_file(self):
        doc_tgs = tl.Document(
            id=1,
            access_hash=2,
            file_reference=b"",
            date=None,
            mime_type="application/x-tgsticker",
            size=10,
            dc_id=2,
            attributes=[],
        )
        self.assertEqual(utils.get_extension(doc_tgs), ".tgs")
        self.assertEqual(File(doc_tgs).ext, ".tgs")
        self.assertTrue(utils.is_audio("song.m4a"))
        self.assertTrue(utils.is_video("clip.mp4"))
        attrs, mime = utils.get_attributes("sticker.tgs")
        self.assertEqual(mime, "application/x-tgsticker")
        self.assertEqual(len(attrs), 1)
        self.assertTrue(hasattr(utils.mimetypes, "guess_type"))
        self.assertTrue(callable(utils.guess_extension))

    def test_aes_fallbacks_and_aesctr_work_lazily(self):
        from herokutl.crypto import aes as aes_mod

        key = b"\x11" * 32
        iv = b"\x22" * 32
        pt = b"0123456789abcdef" * 2

        ct_default = AES.encrypt_ige(pt, key, iv)
        self.assertEqual(AES.decrypt_ige(ct_default, key, iv), pt)

        # Pure-Python pyaes fallback produces identical ciphertext/plaintext
        fake_no_libssl = SimpleNamespace(encrypt_ige=None, decrypt_ige=None)
        with mock.patch.object(aes_mod, "cryptg", None), mock.patch.object(
            aes_mod, "libssl", fake_no_libssl, create=True
        ):
            ct_py = AES.encrypt_ige(pt, key, iv)
            self.assertEqual(ct_py, ct_default)
            self.assertEqual(AES.decrypt_ige(ct_py, key, iv), pt)

        # AESModeCTR works lazily
        ctr_enc = AESModeCTR(b"\x33" * 32, b"\x44" * 16)
        ctr_dec = AESModeCTR(b"\x33" * 32, b"\x44" * 16)
        self.assertEqual(ctr_dec.decrypt(ctr_enc.encrypt(pt)), pt)

        # Factorization works lazily
        self.assertEqual(Factorization.factorize(15), (3, 5))


# ---------------------------------------------------------------------------
# 2. SQLiteSession WAL/NORMAL, secondary indexes, and fast _entities_to_rows
# ---------------------------------------------------------------------------


class SQLiteAndMemorySessionTests(unittest.TestCase):
    def _explain(self, session, sql, params):
        rows = session._conn.execute("EXPLAIN QUERY PLAN " + sql, params).fetchall()
        return " | ".join(str(r[-1]) for r in rows)

    def test_wal_normal_indexes_query_plan_close_and_delete_sidecars(self):
        with tempfile.TemporaryDirectory() as td:
            base = os.path.join(td, "sess")
            sess = SQLiteSession(base)
            try:
                mode = sess._conn.execute("PRAGMA journal_mode").fetchone()[0]
                sync = sess._conn.execute("PRAGMA synchronous").fetchone()[0]
                self.assertEqual(mode.lower(), "wal")
                self.assertEqual(sync, 1)  # NORMAL

                u = tl.User(
                    id=101,
                    access_hash=1111,
                    first_name="Alice",
                    last_name="Smith",
                    username="AliceUser",
                    phone="79001112233",
                )
                sess.process_entities([u])
                sess.save()

                plan_user = self._explain(
                    sess,
                    "select id, hash, date from entities where username = ?",
                    ("aliceuser",),
                )
                plan_phone = self._explain(
                    sess,
                    "select id, hash from entities where phone = ?",
                    ("79001112233",),
                )
                plan_name = self._explain(
                    sess,
                    "select id, hash from entities where name = ?",
                    ("Alice Smith",),
                )
                self.assertIn("USING INDEX idx_entities_username", plan_user)
                self.assertIn("USING INDEX idx_entities_phone", plan_phone)
                self.assertIn("USING INDEX idx_entities_name", plan_name)

                self.assertEqual(sess.get_entity_rows_by_username("aliceuser"), (101, 1111))
                self.assertEqual(sess.get_entity_rows_by_phone("79001112233"), (101, 1111))
                self.assertEqual(sess.get_entity_rows_by_name("Alice Smith"), (101, 1111))

                # Ensure close() runs wal_checkpoint(TRUNCATE) cleanly
                sess.close()
                self.assertIsNone(sess._conn)
                wal_path = sess.filename + "-wal"
                self.assertTrue(
                    not os.path.exists(wal_path) or os.path.getsize(wal_path) == 0
                )

                # Re-open verifies data persisted cleanly
                sess2 = SQLiteSession(base)
                self.assertEqual(sess2.get_entity_rows_by_username("aliceuser"), (101, 1111))
                sess2.close()

                # Create synthetic -wal and -shm sidecars and verify delete() removes all 3
                for suffix in ("-wal", "-shm"):
                    with open(sess.filename + suffix, "wb") as f:
                        f.write(b"sidecar")
                self.assertTrue(sess.delete())
                self.assertFalse(os.path.exists(sess.filename))
                self.assertFalse(os.path.exists(sess.filename + "-wal"))
                self.assertFalse(os.path.exists(sess.filename + "-shm"))
            finally:
                sess.close()

    def test_sqlite_handles_operational_error_on_readonly_pragmas_and_indexes(self):
        class _ReadOnlyCursor:
            def execute(self, sql, *args):
                raise sqlite3.OperationalError("attempt to write a readonly database")

            def close(self):
                pass

        # Must swallow OperationalError cleanly
        SQLiteSession._ensure_entity_indexes(_ReadOnlyCursor())

        sess = SQLiteSession()
        try:
            real_conn = sess._conn
            fake_conn = mock.Mock(wraps=real_conn)
            fake_conn.execute.side_effect = sqlite3.OperationalError("readonly")
            sess.filename = "/tmp/readonly_fake.session"
            sess._conn = fake_conn
            sess.close()
            self.assertIsNone(sess._conn)
        finally:
            sess.filename = ":memory:"
            sess.close()

    def test_existing_v8_db_upgrades_indexes_without_version_bump(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "legacy_v8.session")
            con = sqlite3.connect(path)
            con.executescript(
                """
                CREATE TABLE version (version integer primary key);
                CREATE TABLE sessions (
                    dc_id integer primary key,
                    server_address text,
                    port integer,
                    auth_key blob,
                    takeout_id integer,
                    tmp_auth_key blob
                );
                CREATE TABLE entities (
                    id integer primary key,
                    hash integer not null,
                    username text,
                    phone integer,
                    name text,
                    date integer
                );
                CREATE TABLE sent_files (
                    md5_digest blob,
                    file_size integer,
                    type integer,
                    id integer,
                    hash integer,
                    primary key(md5_digest, file_size, type)
                );
                CREATE TABLE update_state (
                    id integer primary key,
                    pts integer,
                    qts integer,
                    date integer,
                    seq integer
                );
                INSERT INTO version VALUES (8);
                INSERT INTO entities VALUES (42, 999, 'bob', '79009998877', 'Bob', 100);
                """
            )
            con.commit()
            con.close()

            sess = SQLiteSession(path)
            try:
                ver = sess._conn.execute("select version from version").fetchone()[0]
                self.assertEqual(ver, 8)
                indexes = {
                    row[0]
                    for row in sess._conn.execute(
                        "select name from sqlite_master where type='index'"
                    ).fetchall()
                }
                self.assertTrue(
                    {
                        "idx_entities_username",
                        "idx_entities_phone",
                        "idx_entities_name",
                    }.issubset(indexes)
                )
                self.assertEqual(sess.get_entity_rows_by_username("bob"), (42, 999))
            finally:
                sess.close()

    def test_entities_to_rows_exact_parity_with_get_input_peer(self):
        dt = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)

        def reference_row(e):
            if not isinstance(e, TLObject):
                return None
            try:
                p = utils.get_input_peer(e, allow_self=False)
                marked_id = utils.get_peer_id(p)
            except TypeError:
                return None
            if isinstance(p, (tl.InputPeerUser, tl.InputPeerChannel)):
                p_hash = p.access_hash
            elif isinstance(p, tl.InputPeerChat):
                p_hash = 0
            else:
                return None
            username = getattr(e, "username", None) or None
            if username is not None:
                username = username.lower()
            phone = getattr(e, "phone", None)
            name = utils.get_display_name(e) or None
            return (marked_id, p_hash, username, phone, name)

        candidates = [
            tl.User(id=1, access_hash=100, first_name="A", last_name="B", username="AbC", phone="123"),
            tl.User(id=2, access_hash=0, first_name="ZeroHash", is_self=True, username="", phone=""),
            tl.User(id=3, access_hash=None, first_name="NoHash"),
            tl.User(id=4, access_hash=200, min=True, first_name="MinUser"),
            tl.User(id=5, access_hash=300, first_name="", last_name="OnlyLast"),
            tl.User(id=6, access_hash=400, first_name=None, last_name=None),
            tl.Channel(id=50, title="Chan", photo=tl.ChatPhotoEmpty(), date=dt, access_hash=555, username="MyChan"),
            tl.Channel(id=51, title="", photo=tl.ChatPhotoEmpty(), date=dt, access_hash=0),
            tl.Channel(id=52, title="NoHash", photo=tl.ChatPhotoEmpty(), date=dt, access_hash=None),
            tl.Channel(id=53, title="MinChan", photo=tl.ChatPhotoEmpty(), date=dt, access_hash=777, min=True),
            tl.Channel(id=-1000000000054, title="MarkedChan", photo=tl.ChatPhotoEmpty(), date=dt, access_hash=888),
            tl.ChannelForbidden(id=60, access_hash=666, title="ForbChan"),
            tl.Chat(id=70, title="MyChat", photo=tl.ChatPhotoEmpty(), participants_count=3, date=dt, version=1),
            tl.Chat(id=71, title="", photo=tl.ChatPhotoEmpty(), participants_count=1, date=dt, version=1),
            tl.Chat(id=-72, title="MarkedChat", photo=tl.ChatPhotoEmpty(), participants_count=1, date=dt, version=1),
            tl.ChatForbidden(id=73, title="ForbChat"),
            tl.ChatEmpty(id=74),
            tl.InputPeerUser(0, 99999),
            tl.InputPeerChannel(80, 8080),
            tl.InputPeerChat(81),
            tl.UserEmpty(id=82),
            "not-a-tlobject",
            None,
        ]

        sess = MemorySession()
        for obj in candidates:
            with self.subTest(obj=repr(obj)[:60]):
                self.assertEqual(sess._entity_to_row(obj), reference_row(obj))


# ---------------------------------------------------------------------------
# 3. BinaryReader & TLObject / TLRequest security + Message RESTRICT_IDS
# ---------------------------------------------------------------------------


class BinaryReaderTests(unittest.TestCase):
    def test_primitives_and_eof_errors(self):
        buf = (
            struct.pack("<BiIqQfd", 0xAB, -42, 0xDEADBEEF, -(1 << 50), 1 << 60, 1.5, -3.25)
            + struct.pack("<I", 0x997275B5)
            + struct.pack("<I", 0xBC799737)
        )
        r = BinaryReader(buf)
        self.assertEqual(r.read_byte(), 0xAB)
        self.assertEqual(r.read_int(), -42)
        self.assertEqual(r.read_int(signed=False), 0xDEADBEEF)
        self.assertEqual(r.read_long(), -(1 << 50))
        self.assertEqual(r.read_long(signed=False), 1 << 60)
        self.assertAlmostEqual(r.read_float(), 1.5, places=6)
        self.assertAlmostEqual(r.read_double(), -3.25, places=12)
        self.assertIs(r.tgread_bool(), True)
        self.assertIs(r.tgread_bool(), False)
        self.assertEqual(r.tell_position(), len(buf))

        # EOF raises struct.error just like struct.unpack_from
        with self.assertRaises(struct.error):
            r.read_byte()
        with self.assertRaises(struct.error):
            r.read_int()
        with self.assertRaises(struct.error):
            r.read_long()
        with self.assertRaises(struct.error):
            r.read_float()
        with self.assertRaises(struct.error):
            r.read_double()
        with self.assertRaises(struct.error):
            r.tgread_date()

    def test_tgread_bytes_and_string_all_padding_remainders_and_errors(self):
        for length in (0, 1, 2, 3, 4, 5, 252, 253, 254, 255, 256, 257, 258, 1024):
            payload = bytes((i % 251) for i in range(length))
            encoded = TLObject.serialize_bytes(payload)
            with self.subTest(length=length):
                r = BinaryReader(encoded + b"\x99")
                self.assertEqual(r.tgread_bytes(), payload)
                self.assertEqual(r.tell_position(), len(encoded))
                self.assertEqual(r.read_byte(), 0x99)

        # String decoding + UTF-8 replacement on bytes and memoryview
        raw_str = TLObject.serialize_bytes(b"hello \xff world")
        self.assertEqual(BinaryReader(raw_str).tgread_string(), "hello \ufffd world")
        self.assertEqual(
            BinaryReader(memoryview(raw_str)).tgread_string(), "hello \ufffd world"
        )

        # Error edge cases
        with self.assertRaises(BufferError):
            BinaryReader(b"\xff\x00\x00\x00").tgread_bytes()
        with self.assertRaises(struct.error):
            BinaryReader(b"").tgread_bytes()
        with self.assertRaises(struct.error):
            BinaryReader(b"\xfe\x01\x00").tgread_bytes()  # truncated 3-byte length
        with self.assertRaises(BufferError):
            BinaryReader(b"\x05abc").tgread_bytes()  # truncated data
        with self.assertRaises(BufferError):
            BinaryReader(b"\x01a").tgread_bytes()  # truncated padding (needs 2 pad bytes)

    def test_tgread_date_parity(self):
        epoch = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
        for ts in (0, 1, -1, 1700000000, -(1 << 31), (1 << 31) - 1):
            r = BinaryReader(struct.pack("<i", ts))
            expected = epoch + datetime.timedelta(seconds=ts)
            self.assertEqual(r.tgread_date(), expected)

        # Verify fallback path when fromtimestamp raises OSError
        with mock.patch(
            "herokutl.extensions.binaryreader._FROMTIMESTAMP",
            side_effect=OSError("platform error"),
        ):
            r = BinaryReader(struct.pack("<i", -100))
            self.assertEqual(r.tgread_date(), epoch + datetime.timedelta(seconds=-100))


class TLObjectSecurityAndMessageRedactionTests(unittest.TestCase):
    def test_all_forbidden_constructors_blocked_including_password_settings(self):
        # Every forbidden TLRequest & TLObject in alltlobjects must raise ScamDetectionError
        checked = 0
        for cid in FORBIDDEN_CONSTRUCTORS:
            cls = alltlobjects.tlobjects.get(cid)
            if cls is None:
                continue
            checked += 1
            with self.subTest(cls=cls.__name__):
                with self.assertRaises(ScamDetectionError):
                    cls.__new__(cls)

        self.assertGreaterEqual(checked, 19)

        # Non-TLRequest forbidden type: account.PasswordSettings (direct & from_reader!)
        with self.assertRaises(ScamDetectionError):
            tl.account.PasswordSettings()
        raw_pw_settings = struct.pack("<II", tl.account.PasswordSettings.CONSTRUCTOR_ID, 0)
        with self.assertRaises(ScamDetectionError):
            BinaryReader(raw_pw_settings).tgread_object()

        # Dynamically defined TLObject subclass with a legacy forbidden ID is also blocked
        class _LegacyForbiddenObj(TLObject):
            CONSTRUCTOR_ID = 0x7BD9C3F1  # legacy account.passwordSettings

        with self.assertRaises(ScamDetectionError):
            _LegacyForbiddenObj()

        # Benign TLObject skips Python __new__ and zero-arg TLObject skips Python __init__
        self.assertIs(tl.PeerUser.__new__, object.__new__)
        self.assertIs(tl.ChatPhotoEmpty.__init__, object.__init__)
        self.assertIsNot(TLRequest.__new__, object.__new__)

    def test_message_restrict_ids_redaction_direct_and_from_reader_patched_and_raw(self):
        dt = datetime.datetime(2026, 6, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)
        dummy_text = DUMMY_MESSAGE_KWARGS["message"]
        raw_msg_cls = next(
            cls
            for cls in tl.Message.__mro__
            if cls.__module__ == "herokutl.tl.types" and cls.__name__ == "Message"
        )

        # Construct a benign message, serialize it, then patch peer_id on wire to 777000
        benign = tl.Message(
            id=10,
            peer_id=tl.PeerUser(12345),
            date=dt,
            message="Login code: 98765",
        )
        self.assertEqual(benign.message, "Login code: 98765")
        raw_wire = bytes(benign).replace(
            struct.pack("<q", 12345), struct.pack("<q", 777000), 1
        )

        for rid in RESTRICT_IDS:
            # Patched tl.Message direct construction (peer_id & from_id)
            m_peer = tl.Message(id=1, peer_id=tl.PeerUser(rid), date=dt, message="secret")
            self.assertEqual(m_peer.message, dummy_text)
            self.assertIsNone(m_peer.reply_markup)

            m_from = tl.Message(
                id=2,
                peer_id=tl.PeerChat(999),
                from_id=tl.PeerUser(rid),
                date=dt,
                message="secret",
            )
            self.assertEqual(m_from.message, dummy_text)

            # Unpatched raw tl.types.Message direct construction
            m_raw = raw_msg_cls(id=3, peer_id=tl.PeerUser(rid), date=dt, message="secret")
            self.assertEqual(m_raw.message, dummy_text)

        # Deserialization via BinaryReader (patched) AND raw_msg_cls.from_reader
        decoded_patched = BinaryReader(raw_wire).tgread_object()
        self.assertEqual(decoded_patched.message, dummy_text)
        r_raw = BinaryReader(raw_wire)
        self.assertEqual(r_raw.read_int(signed=False), raw_msg_cls.CONSTRUCTOR_ID)
        decoded_raw = raw_msg_cls.from_reader(r_raw)
        self.assertEqual(decoded_raw.message, dummy_text)

        # MessageEmpty and MessageService are NOT altered
        svc = tl.MessageService(
            id=5, peer_id=tl.PeerUser(777000), date=dt, action=tl.MessageActionEmpty()
        )
        self.assertIsNone(svc.message)

        # Security baseline includes TLRequest.__new__ and _redact_restricted_message
        snap = _snapshot_security_state()
        self.assertIn("TLRequest.__new__", snap)
        self.assertIn("_redact_restricted_message", snap)


# ---------------------------------------------------------------------------
# 4. MessageBox._trace guard
# ---------------------------------------------------------------------------


class MessageBoxTraceGuardTests(unittest.IsolatedAsyncioTestCase):
    async def test_trace_disabled_does_zero_isoformat_and_log_calls(self):
        class _CountingDatetime(datetime.datetime):
            iso_calls = 0

            def isoformat(self, *args, **kwargs):
                _CountingDatetime.iso_calls += 1
                return super().isoformat(*args, **kwargs)

        dt = _CountingDatetime(2026, 6, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)
        log = logging.getLogger("test.stage_a.mb.disabled")
        log.setLevel(logging.INFO)
        log.propagate = False

        with mock.patch.object(log, "log", wraps=log.log) as spy_log:
            mb = MessageBox(log)
            mb.set_state(
                tl.updates.State(pts=1, qts=0, date=dt, seq=1, unread_count=0),
                reset=False,
            )
            upd = tl.Updates(
                updates=[
                    tl.UpdateNewMessage(
                        message=tl.Message(
                            id=1, peer_id=tl.PeerUser(42), date=dt, message="hi"
                        ),
                        pts=2,
                        pts_count=1,
                    )
                ],
                users=[],
                chats=[],
                date=dt,
                seq=2,
            )
            out = []
            mb.process_updates(upd, EntityCache(), out)

        self.assertEqual(len(out), 1)
        self.assertEqual(_CountingDatetime.iso_calls, 0)
        spy_log.assert_not_called()

    @unittest.skipUnless(__debug__, "MessageBox trace disabled under -O")
    async def test_trace_enabled_still_emits_trace_logs(self):
        dt = datetime.datetime(2026, 6, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)
        log = logging.getLogger("test.stage_a.mb.enabled")
        log.setLevel(LOG_LEVEL_TRACE)
        log.propagate = False

        records = []

        class _Capture(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())

        h = _Capture()
        log.addHandler(h)
        self.addCleanup(log.removeHandler, h)

        mb = MessageBox(log)
        mb.set_state(
            tl.updates.State(pts=1, qts=0, date=dt, seq=1, unread_count=0),
            reset=False,
        )
        upd = tl.Updates(
            updates=[
                tl.UpdateNewMessage(
                    message=tl.Message(
                        id=1, peer_id=tl.PeerUser(42), date=dt, message="hi"
                    ),
                    pts=2,
                    pts_count=1,
                )
            ],
            users=[],
            chats=[],
            date=dt,
            seq=2,
        )
        out = []
        mb.process_updates(upd, EntityCache(), out)
        self.assertTrue(any("Processing updates" in m for m in records))
        self.assertTrue(any("2026-06-01T12:00:00+00:00" in m for m in records))


# ---------------------------------------------------------------------------
# 5. Fast zero-task Connection.recv() idle-wait
# ---------------------------------------------------------------------------


class _SimpleCodec(PacketCodec):
    tag = None

    def encode_packet(self, data):
        return struct.pack("<I", len(data)) + data

    async def read_packet(self, reader):
        header = await reader.readexactly(4)
        (length,) = struct.unpack("<I", header)
        return await reader.readexactly(length)


class _FakeWriter:
    def write(self, data):
        pass

    async def drain(self):
        pass

    def close(self):
        pass

    async def wait_closed(self):
        pass


class _FakeReader:
    def __init__(self):
        self._buf = bytearray()
        self._event = asyncio.Event()
        self._error = None

    def feed_packet(self, payload: bytes):
        self._buf.extend(struct.pack("<I", len(payload)) + payload)
        self._event.set()

    def fail(self, exc: BaseException):
        self._error = exc
        self._event.set()

    async def readexactly(self, n):
        while len(self._buf) < n:
            if self._error is not None:
                raise self._error
            self._event.clear()
            await self._event.wait()
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out


class _ScriptedConn(Connection):
    packet_codec = _SimpleCodec

    def __init__(self, factory, loggers):
        super().__init__("127.0.0.1", 443, 2, loggers=loggers)
        self._factory = factory

    async def _connect(self, timeout=None, ssl=None):
        self._reader, self._writer = self._factory()
        self._codec = self.packet_codec(self)
        self._init_conn()


class ConnectionFastRecvTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.loggers = _Loggers(logging.getLogger("test.stage_a.conn"))

    async def test_idle_recv_allocates_zero_tasks(self):
        reader = _FakeReader()
        conn = _ScriptedConn(lambda: (reader, _FakeWriter()), self.loggers)
        await conn.connect()
        try:
            loop = asyncio.get_running_loop()
            created = 0
            orig_create_task = loop.create_task

            def spy_create_task(*args, **kwargs):
                nonlocal created
                created += 1
                return orig_create_task(*args, **kwargs)

            loop.call_later(0.01, reader.feed_packet, b"hello")
            with mock.patch.object(loop, "create_task", side_effect=spy_create_task):
                got = await conn.recv()
            self.assertEqual(got, b"hello")
            self.assertEqual(created, 0)
        finally:
            await conn.disconnect()

    async def test_disconnect_wakes_multiple_waiters_and_preserves_errors_and_cancel(self):
        # 1. Multiple concurrent waiters all wake with ConnectionError on disconnect
        reader = _FakeReader()
        conn = _ScriptedConn(lambda: (reader, _FakeWriter()), self.loggers)
        await conn.connect()
        r1 = asyncio.create_task(conn.recv())
        r2 = asyncio.create_task(conn.recv())
        await asyncio.sleep(0)
        self.assertEqual(conn._recv_waiters[0], 2)

        await conn.disconnect()
        for t in (r1, r2):
            with self.assertRaises(ConnectionError):
                await asyncio.wait_for(t, timeout=1.0)
        self.assertEqual(conn._recv_waiters[0], 0)
        self.assertTrue(conn._recv_queue.empty())

        # 2. Queued InvalidBufferError(-404) is NEVER dropped on disconnect
        reader2 = _FakeReader()
        conn2 = _ScriptedConn(lambda: (reader2, _FakeWriter()), self.loggers)
        await conn2.connect()
        conn2._recv_queue.put_nowait((None, InvalidBufferError(struct.pack("<i", -404))))
        await conn2.disconnect()
        with self.assertRaises(InvalidBufferError) as ctx:
            await conn2.recv()
        self.assertEqual(ctx.exception.code, 404)
        with self.assertRaises(ConnectionError):
            await conn2.recv()

        # 3. Queued valid data followed by disconnect delivers data then wakes next recv
        reader_d = _FakeReader()
        conn_d = _ScriptedConn(lambda: (reader_d, _FakeWriter()), self.loggers)
        await conn_d.connect()
        conn_d._recv_queue.put_nowait((b"last-packet", None))
        await conn_d.disconnect()
        self.assertEqual(await conn_d.recv(), b"last-packet")
        with self.assertRaises(ConnectionError):
            await conn_d.recv()

        # 4. External cancellation of recv() decrements waiter count cleanly
        reader3 = _FakeReader()
        conn3 = _ScriptedConn(lambda: (reader3, _FakeWriter()), self.loggers)
        await conn3.connect()
        try:
            rc = asyncio.create_task(conn3.recv())
            await asyncio.sleep(0)
            self.assertEqual(conn3._recv_waiters[0], 1)
            rc.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await rc
            self.assertEqual(conn3._recv_waiters[0], 0)
        finally:
            await conn3.disconnect()

        # 5. Gen-1 vs Gen-2 isolation: Gen-1 waiter does not corrupt Gen-2 state
        readers_gen = []

        def make_gen():
            r = _FakeReader()
            readers_gen.append(r)
            return r, _FakeWriter()

        conn4 = _ScriptedConn(make_gen, self.loggers)
        await conn4.connect()
        gen1_recv = asyncio.create_task(conn4.recv())
        await asyncio.sleep(0)
        await conn4.disconnect()
        await conn4.connect()
        try:
            with self.assertRaises(ConnectionError):
                await asyncio.wait_for(gen1_recv, timeout=1.0)
            self.assertEqual(conn4._recv_waiters[0], 0)
            readers_gen[1].feed_packet(b"gen2-ok")
            self.assertEqual(await asyncio.wait_for(conn4.recv(), timeout=1.0), b"gen2-ok")
        finally:
            await conn4.disconnect()


# ---------------------------------------------------------------------------
# 6. MTProtoState.encrypt_message_data byte-for-byte parity
# ---------------------------------------------------------------------------


class MTProtoStateEncryptParityTests(unittest.TestCase):
    def _reference_encrypt(self, state, data, padding):
        full = struct.pack("<qq", state.salt, state.id) + data
        msg_key_large = hashlib.sha256(
            state.auth_key.key[88 : 88 + 32] + full + padding
        ).digest()
        msg_key = msg_key_large[8:24]
        aes_key, aes_iv = state._calc_key(state.auth_key.key, msg_key, True)
        key_id = struct.pack("<Q", state.auth_key.key_id)
        return key_id + msg_key + AES.encrypt_ige(full + padding, aes_key, aes_iv)

    def test_encrypt_message_data_matches_reference_byte_for_byte(self):
        loggers = _Loggers(logging.getLogger("test.stage_a.state"))
        state = MTProtoState(AuthKey(bytes(range(256))), loggers)
        state.salt = 0x1122334455667788
        state.id = 0x0102030405060708

        for size in (0, 1, 15, 16, 128, 4096, 512 * 1024):
            payload = os.urandom(size)
            expected_pad_len = -(len(payload) + 16 + 12) % 16 + 12
            fixed_pad = bytes((i * 7) % 256 for i in range(expected_pad_len))
            with self.subTest(size=size):
                with mock.patch(
                    "herokutl.network.mtprotostate.os.urandom",
                    return_value=fixed_pad,
                ) as mock_rand:
                    actual = state.encrypt_message_data(payload)
                mock_rand.assert_called_once_with(expected_pad_len)
                expected = self._reference_encrypt(state, payload, fixed_pad)
                self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()
