import os
import tempfile
import unittest

from herokutl.crypto import AuthKey
from herokutl.sessions import MemorySession, SQLiteSession


class SessionTmpAuthKeyTests(unittest.TestCase):
    def test_memory_session_auth_key_and_tmp_auth_key_are_independent(self):
        session = MemorySession()
        self.assertIsNone(session.auth_key)
        self.assertIsNone(session.tmp_auth_key)

        main_key = AuthKey(b"\x11" * 256)
        tmp_key = AuthKey(b"\x22" * 256)

        session.auth_key = main_key
        self.assertIs(session.auth_key, main_key)
        self.assertIsNone(session.tmp_auth_key)

        session.tmp_auth_key = tmp_key
        self.assertIs(session.auth_key, main_key)
        self.assertIs(session.tmp_auth_key, tmp_key)
        self.assertNotEqual(session.auth_key.key, session.tmp_auth_key.key)

        # Replacing or clearing one must not disturb the other
        new_main_key = AuthKey(b"\x33" * 256)
        session.auth_key = new_main_key
        self.assertIs(session.auth_key, new_main_key)
        self.assertIs(session.tmp_auth_key, tmp_key)

        session.tmp_auth_key = None
        self.assertIs(session.auth_key, new_main_key)
        self.assertIsNone(session.tmp_auth_key)

    def test_sqlite_session_in_memory_auth_key_and_tmp_auth_key_are_independent(self):
        session = SQLiteSession()
        try:
            main_key = AuthKey(b"\x44" * 256)
            tmp_key = AuthKey(b"\x55" * 256)

            session.set_dc(2, "149.154.167.51", 443)
            session.auth_key = main_key
            self.assertIs(session.auth_key, main_key)
            self.assertIsNone(session.tmp_auth_key)

            session.tmp_auth_key = tmp_key
            self.assertIs(session.auth_key, main_key)
            self.assertIs(session.tmp_auth_key, tmp_key)
            self.assertEqual(session.auth_key.key, main_key.key)
            self.assertEqual(session.tmp_auth_key.key, tmp_key.key)
        finally:
            session.close()

    def test_sqlite_session_disk_roundtrip_tmp_auth_key(self):
        main_key = AuthKey(b"\x66" * 256)
        tmp_key = AuthKey(b"\x77" * 256)

        with tempfile.TemporaryDirectory() as tmpdir:
            # Default: store_tmp_auth_key_on_disk=False keeps tmp_auth_key in memory only
            path_default = os.path.join(tmpdir, "default_sess")
            s1 = SQLiteSession(path_default)
            try:
                s1.set_dc(2, "149.154.167.51", 443)
                s1.auth_key = main_key
                s1.tmp_auth_key = tmp_key
                self.assertIs(s1.auth_key, main_key)
                self.assertIs(s1.tmp_auth_key, tmp_key)
                s1.save()
            finally:
                s1.close()

            s1_reopened = SQLiteSession(path_default)
            try:
                self.assertEqual(s1_reopened.auth_key.key, main_key.key)
                self.assertIsNone(s1_reopened.tmp_auth_key.key)
            finally:
                s1_reopened.close()

            # Opt-in: store_tmp_auth_key_on_disk=True persists both keys independently
            path_persisted = os.path.join(tmpdir, "persisted_sess")
            s2 = SQLiteSession(path_persisted, store_tmp_auth_key_on_disk=True)
            try:
                s2.set_dc(2, "149.154.167.51", 443)
                s2.auth_key = main_key
                s2.tmp_auth_key = tmp_key
                self.assertIs(s2.auth_key, main_key)
                self.assertIs(s2.tmp_auth_key, tmp_key)
                s2.save()
            finally:
                s2.close()

            s2_reopened = SQLiteSession(path_persisted, store_tmp_auth_key_on_disk=True)
            try:
                self.assertEqual(s2_reopened.auth_key.key, main_key.key)
                self.assertEqual(s2_reopened.tmp_auth_key.key, tmp_key.key)
                self.assertNotEqual(
                    s2_reopened.auth_key.key, s2_reopened.tmp_auth_key.key
                )
            finally:
                s2_reopened.close()

    def test_sqlite_session_set_dc_preserves_tmp_auth_key_on_same_dc_and_clears_on_dc_change(
        self,
    ):
        main_key = AuthKey(b"\x88" * 256)
        tmp_key = AuthKey(b"\x99" * 256)

        with tempfile.TemporaryDirectory() as tmpdir:
            # store_tmp_auth_key_on_disk=False: same-DC set_dc must keep in-memory tmp_auth_key
            path_mem_tmp = os.path.join(tmpdir, "same_dc_mem_tmp")
            s1 = SQLiteSession(path_mem_tmp, store_tmp_auth_key_on_disk=False)
            try:
                s1.set_dc(2, "149.154.167.51", 443)
                s1.auth_key = main_key
                s1.tmp_auth_key = tmp_key

                # Same DC (same or updated IP/port) must NOT wipe in-memory tmp_auth_key
                s1.set_dc(2, "149.154.167.52", 443)
                self.assertIsNotNone(s1.tmp_auth_key)
                self.assertEqual(s1.tmp_auth_key.key, tmp_key.key)
                self.assertEqual(s1.auth_key.key, main_key.key)
                s1.save()

                # Disk row still does not store tmp_auth_key
                row = s1._execute("select tmp_auth_key from sessions")
                self.assertEqual(row[0], b"")

                # Switching to a different DC MUST clear tmp_auth_key
                s1.set_dc(4, "149.154.167.91", 443)
                self.assertIsNone(s1.tmp_auth_key)
            finally:
                s1.close()

            # store_tmp_auth_key_on_disk=True: same DC preserves, different DC clears both RAM and disk
            path_disk_tmp = os.path.join(tmpdir, "same_dc_disk_tmp")
            s2 = SQLiteSession(path_disk_tmp, store_tmp_auth_key_on_disk=True)
            try:
                s2.set_dc(2, "149.154.167.51", 443)
                s2.auth_key = main_key
                s2.tmp_auth_key = tmp_key

                s2.set_dc(2, "149.154.167.52", 443)
                self.assertIsNotNone(s2.tmp_auth_key)
                self.assertEqual(s2.tmp_auth_key.key, tmp_key.key)

                s2.set_dc(4, "149.154.167.91", 443)
                self.assertIsNone(s2.tmp_auth_key)
                row = s2._execute("select tmp_auth_key from sessions")
                self.assertEqual(row[0], b"")
            finally:
                s2.close()


if __name__ == "__main__":
    unittest.main()
