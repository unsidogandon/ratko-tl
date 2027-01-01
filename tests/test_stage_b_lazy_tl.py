import asyncio
import copy
import json
import logging
import os
import pickle
import struct
import subprocess
import sys
import tempfile
import threading
import typing
import unittest
from types import MappingProxyType, SimpleNamespace
from unittest import mock

import herokutl
from herokutl import errors, functions as top_functions, hints, types as top_types
from herokutl._security import FORBIDDEN_CONSTRUCTORS
from herokutl.crypto import AuthKey
from herokutl.errors import (
    BadRequestError,
    FloodError,
    InvalidDCError,
    RPCError,
    ServerError,
    TimedOutError,
    rpc_message_to_error,
    rpcerrorlist,
)
from herokutl.errors.common import ScamDetectionError
from herokutl.extensions import BinaryReader
from herokutl.extensions.messagepacker import MessagePacker
from herokutl.network.mtprotosender import MTProtoSender
from herokutl.network.mtprotostate import MTProtoState
from herokutl.network.requeststate import RequestState
from herokutl.tl import alltlobjects, functions as tl_functions, types as tl_types
from herokutl.tl.alltlobjects import _TLOBJECTS_SPECS, _LazyTLObjects
from herokutl.tl.core import GzipPacked
from herokutl.tl.patched import Message as PatchedMessage


def _run_fresh(code: str) -> dict:
    """Execute *code* in an isolated child Python process using the same herokutl install."""
    herokutl_parent = os.path.dirname(os.path.dirname(os.path.abspath(herokutl.__file__)))
    preamble = (
        f"import sys; _p = {herokutl_parent!r}\n"
        "if _p not in sys.path: sys.path.insert(0, _p)\n"
    )
    out = subprocess.check_output(
        [sys.executable, "-I", "-c", preamble + code],
        cwd=tempfile.gettempdir(),
        text=True,
    )
    return json.loads(out.strip())


# ---------------------------------------------------------------------------
# 1. Cold import laziness invariants (isolated subprocesses)
# ---------------------------------------------------------------------------


class ColdImportLazinessTests(unittest.TestCase):
    def test_cold_import_herokutl_leaves_tl_submodules_and_rpc_errors_unloaded(self):
        data = _run_fresh(
            """
import json, sys, herokutl
from herokutl.tl import alltlobjects, functions, types
from herokutl.errors import rpcerrorlist

fn_sub = sorted(m for m in sys.modules if m.startswith("herokutl.tl.functions."))
ty_sub = sorted(m for m in sys.modules if m.startswith("herokutl.tl.types."))
err_classes = sorted(
    k for k, v in vars(rpcerrorlist).items()
    if isinstance(v, type) and issubclass(v, Exception)
)
print(json.dumps({
    "fn_sub": fn_sub,
    "ty_sub": ty_sub,
    "err_classes": err_classes,
    "has_rpc_errors_dict": "rpc_errors_dict" in vars(rpcerrorlist),
    "has_rpc_errors_re": "rpc_errors_re" in vars(rpcerrorlist),
    "compiled_re_is_none": herokutl.errors._COMPILED_REGEX_ERRORS is None,
    "tlobjects_resolved": dict.__len__(alltlobjects.tlobjects),
    "tlobjects_total": len(alltlobjects.tlobjects),
    "root_message_in_types": "Message" in vars(types),
    "root_ping_in_functions": "PingRequest" in vars(functions),
}))
"""
        )
        self.assertEqual(data["fn_sub"], [])
        self.assertEqual(data["ty_sub"], [])
        for unused in (
            "payments",
            "stories",
            "phone",
            "stats",
            "smsjobs",
            "fragment",
            "stickers",
            "chatlists",
            "messages",
            "upload",
            "account",
        ):
            self.assertNotIn(f"herokutl.tl.functions.{unused}", data["fn_sub"])
            self.assertNotIn(f"herokutl.tl.types.{unused}", data["ty_sub"])
        # Only the 9 imported base classes should exist in rpcerrorlist
        self.assertEqual(len(data["err_classes"]), 9)
        self.assertNotIn("FloodWaitError", data["err_classes"])
        self.assertNotIn("MessageNotModifiedError", data["err_classes"])
        self.assertFalse(data["has_rpc_errors_dict"])
        self.assertFalse(data["has_rpc_errors_re"])
        self.assertTrue(data["compiled_re_is_none"])
        # Only patched Message, MessageEmpty, MessageService should be populated
        self.assertEqual(data["tlobjects_resolved"], 3)
        self.assertGreater(data["tlobjects_total"], 2500)
        # Root classes must remain directly in tl.types and tl.functions
        self.assertTrue(data["root_message_in_types"])
        self.assertTrue(data["root_ping_in_functions"])

    def test_importing_single_error_or_dir_does_not_instantiate_other_errors(self):
        data = _run_fresh(
            """
import json, sys
import herokutl
from herokutl import errors
from herokutl.errors import rpcerrorlist

# dir() must NOT instantiate any error classes or load any TL submodules
d_err = dir(errors)
d_rbl = dir(rpcerrorlist)
d_fn = dir(herokutl.tl.functions)
d_ty = dir(herokutl.tl.types)
d_top_fn = dir(herokutl.functions)
d_top_ty = dir(herokutl.types)
after_dir_errs = sorted(
    k for k, v in vars(rpcerrorlist).items()
    if isinstance(v, type) and issubclass(v, Exception)
)
after_dir_sub = sorted(
    m for m in sys.modules
    if m.startswith("herokutl.tl.functions.") or m.startswith("herokutl.tl.types.")
)

from herokutl.errors import FloodWaitError
after_fw_errs = sorted(
    k for k, v in vars(rpcerrorlist).items()
    if isinstance(v, type) and issubclass(v, Exception)
)

print(json.dumps({
    "dir_has_floodwait": "FloodWaitError" in d_err and "FloodWaitError" in d_rbl,
    "dir_has_submods": (
        "messages" in d_fn
        and "payments" in d_ty
        and "messages" in d_top_fn
        and "payments" in d_top_ty
    ),
    "after_dir_errs_count": len(after_dir_errs),
    "after_dir_sub": after_dir_sub,
    "after_fw_errs_count": len(after_fw_errs),
    "fw_created": "FloodWaitError" in after_fw_errs,
    "unrelated_absent": "AboutTooLongError" not in after_fw_errs,
    "same_identity": errors.FloodWaitError is rpcerrorlist.FloodWaitError,
}))
"""
        )
        self.assertTrue(data["dir_has_floodwait"])
        self.assertTrue(data["dir_has_submods"])
        self.assertEqual(data["after_dir_errs_count"], 9)
        self.assertEqual(data["after_dir_sub"], [])
        self.assertEqual(data["after_fw_errs_count"], 10)
        self.assertTrue(data["fw_created"])
        self.assertTrue(data["unrelated_absent"])
        self.assertTrue(data["same_identity"])

    def test_lazy_tlobjects_non_resolving_ops_load_zero_submodules(self):
        data = _run_fresh(
            """
import json, sys, herokutl
from herokutl.tl.alltlobjects import tlobjects, _TLOBJECTS_SPECS

# Pick a CID belonging to herokutl.tl.functions.stories
stories_cid = next(
    cid for cid, (mod, _) in _TLOBJECTS_SPECS.items()
    if mod == ".functions.stories"
)
payments_cid = next(
    cid for cid, (mod, _) in _TLOBJECTS_SPECS.items()
    if mod == ".types.payments"
)

# All these operations must load ZERO submodules
is_dict = isinstance(tlobjects, dict)
truthy = bool(tlobjects)
in_ok = (stories_cid in tlobjects) and (payments_cid in tlobjects) and (0xDEADBEEF not in tlobjects)
length = len(tlobjects)
keys_list = list(tlobjects)
keys_view = tlobjects.keys()
kv_len = len(keys_view)
kv_in = stories_cid in keys_view
rev_len = len(list(reversed(tlobjects)))
eq_empty = (tlobjects == {})

sub_before_get = sorted(
    m for m in sys.modules
    if m.startswith("herokutl.tl.functions.") or m.startswith("herokutl.tl.types.")
)

# Now resolve ONLY stories_cid via get()
cls1 = tlobjects.get(stories_cid)
sub_after_stories = sorted(
    m for m in sys.modules
    if m.startswith("herokutl.tl.functions.") or m.startswith("herokutl.tl.types.")
)
cached_after_get = dict.__contains__(tlobjects, stories_cid)
cls2 = tlobjects[stories_cid]

# Now resolve ONLY payments_cid via __getitem__
pcls = tlobjects[payments_cid]
sub_after_payments = sorted(
    m for m in sys.modules
    if m.startswith("herokutl.tl.functions.") or m.startswith("herokutl.tl.types.")
)

print(json.dumps({
    "is_dict": is_dict,
    "truthy": truthy,
    "in_ok": in_ok,
    "length": length,
    "keys_match": len(keys_list) == length and kv_len == length and kv_in and rev_len == length,
    "eq_empty": eq_empty,
    "sub_before_get": sub_before_get,
    "sub_after_stories": sub_after_stories,
    "cached_after_get": cached_after_get,
    "same_cls": cls1 is cls2,
    "sub_after_payments": sub_after_payments,
    "pcls_mod": pcls.__module__,
}))
"""
        )
        self.assertTrue(data["is_dict"])
        self.assertTrue(data["truthy"])
        self.assertTrue(data["in_ok"])
        self.assertTrue(data["keys_match"])
        self.assertFalse(data["eq_empty"])
        self.assertEqual(data["sub_before_get"], [])
        self.assertEqual(data["sub_after_stories"], ["herokutl.tl.functions.stories"])
        self.assertTrue(data["cached_after_get"])
        self.assertTrue(data["same_cls"])
        self.assertEqual(
            data["sub_after_payments"],
            ["herokutl.tl.functions.stories", "herokutl.tl.types.payments"],
        )
        self.assertEqual(data["pcls_mod"], "herokutl.tl.types.payments")


# ---------------------------------------------------------------------------
# 2. _LazyTLObjects(dict) full semantics, mutability, BinaryReader & security
# ---------------------------------------------------------------------------


class LazyTLObjectsTests(unittest.TestCase):
    def _small_specs(self):
        # Pick 6 real entries across root types, root functions, namespaced types, namespaced functions
        picks = {}
        wanted = {
            ".types",
            ".functions",
            ".types.updates",
            ".types.payments",
            ".functions.help",
            ".functions.messages",
        }
        for cid, (mod, name) in _TLOBJECTS_SPECS.items():
            if mod in wanted and mod not in {m for m, _ in picks.values()}:
                picks[cid] = (mod, name)
            if len(picks) == len(wanted):
                break
        self.assertEqual(len(picks), len(wanted))
        return picks

    def test_dict_interface_and_mutation_consistency(self):
        specs = self._small_specs()
        cids = list(specs.keys())
        lazy = _LazyTLObjects(specs)

        self.assertIsInstance(lazy, dict)
        self.assertTrue(bool(lazy))
        self.assertFalse(bool(_LazyTLObjects({})))
        self.assertEqual(len(lazy), len(specs))
        self.assertEqual(set(lazy.keys()), set(specs.keys()))
        self.assertEqual(set(iter(lazy)), set(specs.keys()))

        # Cache miss then cache hit (2nd access must not invoke _resolve)
        c0 = cids[0]
        cls0 = lazy.get(c0)
        self.assertIsNotNone(cls0)
        with mock.patch.object(
            _LazyTLObjects, "_resolve", side_effect=AssertionError("should hit cache")
        ):
            self.assertIs(lazy.get(c0), cls0)
            self.assertIs(lazy[c0], cls0)

        # Unknown key
        sentinel = object()
        self.assertIs(lazy.get(0xCAFEBABE, sentinel), sentinel)
        self.assertIsNone(lazy.get(0xCAFEBABE))
        with self.assertRaises(KeyError):
            _ = lazy[0xCAFEBABE]

        # Override unresolved key via __setitem__
        c1 = cids[1]
        custom = type("CustomMarker", (), {})
        lazy[c1] = custom
        self.assertIs(lazy[c1], custom)
        self.assertEqual(len(lazy), len(specs))
        self.assertNotIn(c1, lazy._specs)

        # Delete unresolved key & resolved key
        c2, c3 = cids[2], cids[3]
        del lazy[c2]
        self.assertNotIn(c2, lazy)
        self.assertIsNone(lazy.get(c2))
        self.assertEqual(len(lazy), len(specs) - 1)
        with self.assertRaises(KeyError):
            del lazy[c2]

        # Pop unresolved key returns resolved class
        popped = lazy.pop(c3)
        self.assertEqual(popped.__name__, specs[c3][1])
        self.assertNotIn(c3, lazy)
        self.assertEqual(len(lazy), len(specs) - 2)
        self.assertEqual(lazy.pop(c3, "fallback"), "fallback")
        with self.assertRaises(KeyError):
            lazy.pop(c3)

        # setdefault on existing unresolved key resolves without overwriting
        c4 = cids[4]
        sd_existing = lazy.setdefault(c4, "should-not-replace")
        self.assertEqual(sd_existing.__name__, specs[c4][1])
        # setdefault on new key inserts default
        self.assertEqual(lazy.setdefault(0x11111111, "inserted"), "inserted")
        self.assertEqual(lazy[0x11111111], "inserted")

        # update() with another _LazyTLObjects and plain dict
        other = _LazyTLObjects({c2: specs[c2]})
        lazy.update(other)
        self.assertIn(c2, lazy)
        self.assertEqual(lazy[c2].__name__, specs[c2][1])
        lazy.update({0x22222222: "u2"})
        self.assertEqual(lazy[0x22222222], "u2")

        # Clear removes both resolved and unresolved entries
        lazy.clear()
        self.assertEqual(len(lazy), 0)
        self.assertFalse(bool(lazy))
        self.assertEqual(list(lazy), [])
        self.assertEqual(lazy.copy(), {})

    def test_iter_while_resolving_dict_copy_values_items_eq_and_or(self):
        specs = self._small_specs()
        lazy1 = _LazyTLObjects(specs)
        lazy2 = _LazyTLObjects(specs)

        # Iterating keys while resolving values in the loop body must NOT raise RuntimeError
        manual = {}
        for cid in lazy1:
            manual[cid] = lazy1[cid]
        self.assertEqual(len(manual), len(specs))

        # dict(lazy), copy(), items(), values(), __eq__ (both directions), __repr__, |
        lazy_for_dict = _LazyTLObjects(specs)
        self.assertEqual(dict(lazy_for_dict), manual)
        self.assertEqual(lazy2.copy(), manual)
        self.assertEqual(dict(_LazyTLObjects(specs).items()), manual)
        self.assertEqual(set(_LazyTLObjects(specs).values()), set(manual.values()))
        self.assertEqual(_LazyTLObjects(specs), manual)
        self.assertEqual(manual, _LazyTLObjects(specs))
        self.assertNotEqual(_LazyTLObjects(specs), {1: 2})
        self.assertEqual(_LazyTLObjects(specs), _LazyTLObjects(specs))
        self.assertIn("0x", hex(next(iter(manual))))
        self.assertEqual(repr(_LazyTLObjects(specs)), repr(manual))

        merged = _LazyTLObjects(specs) | {0x99999999: "extra"}
        self.assertEqual(merged[0x99999999], "extra")
        self.assertEqual(len(merged), len(specs) + 1)

        rmerged = {0x99999999: "extra"} | _LazyTLObjects(specs)
        self.assertEqual(rmerged, merged)

        in_place = _LazyTLObjects(specs)
        in_place |= {0x99999999: "extra"}
        self.assertEqual(in_place, merged)

    def test_patched_message_preserved_across_materialization(self):
        msg_cid = PatchedMessage.CONSTRUCTOR_ID
        self.assertIs(alltlobjects.tlobjects[msg_cid], PatchedMessage)
        # Materializing a copy or calling _materialize on tlobjects must never overwrite patched Message
        alltlobjects.tlobjects._materialize()
        self.assertIs(alltlobjects.tlobjects[msg_cid], PatchedMessage)

    def test_binary_reader_resolves_objects_across_namespaces(self):
        import datetime

        dt = datetime.datetime(2026, 6, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)
        objs = [
            tl_types.PeerUser(12345),
            tl_types.updates.State(pts=10, qts=2, date=dt, seq=3, unread_count=0),
            tl_types.payments.SavedInfo(has_saved_credentials=True),
            tl_functions.help.GetConfigRequest(),
        ]
        for obj in objs:
            with self.subTest(obj=type(obj).__name__):
                decoded = BinaryReader(bytes(obj)).tgread_object()
                self.assertEqual(decoded, obj)

    def test_all_forbidden_constructors_remain_blocked_via_lazy_tlobjects(self):
        # Explicit check for account.PasswordSettings (0x9A5C33E5) via tlobjects & BinaryReader
        pw_cid = 0x9A5C33E5
        self.assertIn(pw_cid, alltlobjects.tlobjects)
        pw_cls = alltlobjects.tlobjects[pw_cid]
        self.assertEqual(pw_cls.__name__, "PasswordSettings")
        with self.assertRaises(ScamDetectionError):
            pw_cls()
        with self.assertRaises(ScamDetectionError):
            BinaryReader(struct.pack("<II", pw_cid, 0)).tgread_object()

        checked = 0
        for cid in FORBIDDEN_CONSTRUCTORS:
            cls = alltlobjects.tlobjects.get(cid)
            if cls is None:
                continue
            checked += 1
            with self.subTest(cid=hex(cid), cls=cls.__name__):
                with self.assertRaises(ScamDetectionError):
                    cls.__new__(cls)
        self.assertGreaterEqual(checked, 19)

    def test_concurrent_resolve_and_materialize_is_thread_safe(self):
        # Stress test across ALL 2,747 TL specs with 8 concurrent threads running
        # get(), __getitem__(), `in`, len(), setdefault(), and _materialize().
        lazy = _LazyTLObjects(_TLOBJECTS_SPECS)
        all_cids = list(_TLOBJECTS_SPECS.keys())
        expected_len = len(all_cids)
        sentinel = object()
        errors_seen = []
        barrier = threading.Barrier(8)

        def worker(idx):
            try:
                barrier.wait()
                step = 1 if idx % 2 == 0 else -1
                ordered = all_cids[::step]
                if idx == 0:
                    for cid in ordered:
                        cls = lazy.get(cid)
                        if cls is None:
                            raise AssertionError(f"get({cid:#x}) returned None")
                elif idx == 1:
                    for cid in ordered:
                        cls = lazy[cid]
                        if cls is None:
                            raise AssertionError(f"__getitem__({cid:#x}) returned None")
                elif idx == 2:
                    for cid in ordered:
                        if cid not in lazy:
                            raise AssertionError(f"{cid:#x} missing from __contains__")
                        cur_len = len(lazy)
                        if cur_len != expected_len:
                            raise AssertionError(
                                f"torn len(): got {cur_len}, expected {expected_len}"
                            )
                elif idx == 3:
                    for cid in ordered:
                        val = lazy.setdefault(cid, sentinel)
                        if val is sentinel or val is None:
                            raise AssertionError(
                                f"setdefault({cid:#x}) overwrote TL spec with sentinel"
                            )
                elif idx in (4, 5):
                    lazy._materialize()
                    if len(lazy) != expected_len:
                        raise AssertionError(
                            f"post-materialize len mismatch: {len(lazy)} != {expected_len}"
                        )
                else:
                    for i, cid in enumerate(ordered):
                        if i % 3 == 0:
                            if len(lazy) != expected_len:
                                raise AssertionError("torn len()")
                        val = lazy[cid] if i % 2 else lazy.get(cid)
                        if val is None or val is sentinel:
                            raise AssertionError(f"bad resolved value for {cid:#x}")
            except Exception as exc:
                errors_seen.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors_seen, [])
        self.assertEqual(len(lazy), expected_len)
        self.assertEqual(len(lazy._specs), 0)
        self.assertNotIn(sentinel, lazy.values())

    def test_pickle_copy_deepcopy_and_keys_view_extras(self):
        specs = self._small_specs()
        cids = list(specs.keys())
        lazy = _LazyTLObjects(specs)
        # Resolve one entry so both resolved & unresolved halves are exercised
        first_cls = lazy[cids[0]]
        self.assertIn(cids[0], dict.keys(lazy))
        self.assertIn(cids[1], lazy._specs)

        # copy.copy() must NOT alias _specs or _lock and must preserve unresolved specs
        shallow = copy.copy(lazy)
        self.assertIsInstance(shallow, _LazyTLObjects)
        self.assertIsNot(shallow._specs, lazy._specs)
        self.assertIsNot(shallow._lock, lazy._lock)
        self.assertIn(cids[1], shallow._specs)
        self.assertIs(dict.__getitem__(shallow, cids[0]), first_cls)
        del shallow[cids[1]]
        self.assertIn(cids[1], lazy)
        self.assertNotIn(cids[1], shallow)

        # copy.deepcopy()
        deep = copy.deepcopy(lazy)
        self.assertIsInstance(deep, _LazyTLObjects)
        self.assertIsNot(deep._specs, lazy._specs)
        self.assertIsNot(deep._lock, lazy._lock)
        self.assertEqual(deep, lazy)

        # pickle round-trip across all protocols (including on full tlobjects)
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            with self.subTest(protocol=proto):
                unpickled = pickle.loads(pickle.dumps(lazy, protocol=proto))
                self.assertIsInstance(unpickled, _LazyTLObjects)
                self.assertEqual(len(unpickled), len(specs))
                self.assertIs(unpickled[cids[0]], first_cls)
                self.assertEqual(unpickled[cids[1]].__name__, specs[cids[1]][1])
                self.assertEqual(unpickled, lazy)

        # Pickle full alltlobjects.tlobjects without AttributeError on _specs
        full_unpickled = pickle.loads(pickle.dumps(alltlobjects.tlobjects))
        self.assertIsInstance(full_unpickled, _LazyTLObjects)
        self.assertEqual(len(full_unpickled), len(alltlobjects.tlobjects))
        self.assertIs(
            full_unpickled[PatchedMessage.CONSTRUCTOR_ID], PatchedMessage
        )

        # keys() view supports reversed() and .mapping without loading modules
        kv = lazy.keys()
        self.assertEqual(list(reversed(kv)), list(reversed(list(kv))))
        self.assertIsInstance(kv.mapping, MappingProxyType)
        self.assertEqual(len(kv.mapping), len(lazy))
        self.assertIn(cids[1], kv.mapping)
        with self.assertRaises(TypeError):
            kv.mapping[0x1234] = object()

        # Verify in a fresh subprocess that copy.copy, pickle, reversed(keys), and keys().mapping load 0 submodules
        data = _run_fresh(
            """
import copy, json, pickle, sys, herokutl
from herokutl.tl.alltlobjects import tlobjects

cloned = copy.copy(tlobjects)
blob = pickle.dumps(tlobjects)
restored = pickle.loads(blob)
kv = tlobjects.keys()
rev_keys = list(reversed(kv))
mp = kv.mapping
mp_len = len(mp)
sub_loaded = sorted(
    m for m in sys.modules
    if m.startswith("herokutl.tl.functions.") or m.startswith("herokutl.tl.types.")
)
print(json.dumps({
    "sub_loaded": sub_loaded,
    "cloned_distinct": cloned._specs is not tlobjects._specs,
    "restored_len": len(restored),
    "rev_len": len(rev_keys),
    "mp_len": mp_len,
    "total_len": len(tlobjects),
}))
"""
        )
        self.assertEqual(data["sub_loaded"], [])
        self.assertTrue(data["cloned_distinct"])
        self.assertEqual(data["restored_len"], data["total_len"])
        self.assertEqual(data["rev_len"], data["total_len"])
        self.assertEqual(data["mp_len"], data["total_len"])


# ---------------------------------------------------------------------------
# 3. PEP 562 lazy submodules for tl.types / tl.functions & top-level aliases
# ---------------------------------------------------------------------------


class LazyTLSubmodulesTests(unittest.TestCase):
    def test_tl_functions_and_types_pep562_access_patterns(self):
        from herokutl.tl.functions import messages as fn_messages_direct
        from herokutl.tl.functions.messages import SendMessageRequest

        self.assertIs(tl_functions.messages, fn_messages_direct)
        self.assertIs(tl_functions.messages.SendMessageRequest, SendMessageRequest)
        self.assertIs(top_functions.messages, fn_messages_direct)
        self.assertIs(top_functions.messages.SendMessageRequest, SendMessageRequest)

        self.assertTrue(hasattr(tl_functions, "messages"))
        self.assertFalse(hasattr(tl_functions, "nonexistent_namespace_xyz"))
        self.assertTrue(hasattr(top_functions, "channels"))
        self.assertFalse(hasattr(top_functions, "nonexistent_namespace_xyz"))

        with self.assertRaises(AttributeError):
            _ = tl_functions.nonexistent_namespace_xyz
        with self.assertRaises(AttributeError):
            _ = top_functions.nonexistent_namespace_xyz

        # tl.types & top_types
        from herokutl.tl.types import messages as ty_messages_direct

        self.assertIs(tl_types.messages, ty_messages_direct)
        self.assertIs(top_types.messages, ty_messages_direct)
        self.assertTrue(hasattr(tl_types, "payments"))
        self.assertFalse(hasattr(tl_types, "nonexistent_namespace_xyz"))
        self.assertTrue(hasattr(top_types, "payments"))
        self.assertFalse(hasattr(top_types, "nonexistent_namespace_xyz"))

        with self.assertRaises(AttributeError):
            _ = tl_types.nonexistent_namespace_xyz
        with self.assertRaises(AttributeError):
            _ = top_types.nonexistent_namespace_xyz

        # __dir__ includes submodules and root classes
        self.assertIn("messages", dir(tl_functions))
        self.assertIn("PingRequest", dir(tl_functions))
        self.assertIn("messages", dir(top_functions))
        self.assertIn("payments", dir(tl_types))
        self.assertIn("Message", dir(tl_types))
        self.assertIn("payments", dir(top_types))

        # hints lazy aliases
        self.assertIn("EntityLike", dir(hints))
        self.assertIsNotNone(hints.FullEntity)
        self.assertIsNotNone(hints.EntityLike)
        self.assertIsNotNone(hints.EntitiesLike)
        with self.assertRaises(AttributeError):
            _ = hints.NonExistentHintAlias

    def test_wildcard_imports_export_all_submodules_and_lazy_hints(self):
        # Verify each wildcard import in a fresh subprocess exports all submodules / hints
        # while a plain `import herokutl` still loads 0/28 functions.* and 0/28 types.*!
        data = _run_fresh(
            """
import json, sys, herokutl

# Confirm cold import loaded 0 submodules first
cold_fn = [m for m in sys.modules if m.startswith("herokutl.tl.functions.")]
cold_ty = [m for m in sys.modules if m.startswith("herokutl.tl.types.")]

ns_top_ty = {}
exec("from herokutl.types import *", ns_top_ty)
ns_tl_ty = {}
exec("from herokutl.tl.types import *", ns_tl_ty)
ns_top_fn = {}
exec("from herokutl.functions import *", ns_top_fn)
ns_tl_fn = {}
exec("from herokutl.tl.functions import *", ns_tl_fn)
ns_hints = {}
exec("from herokutl.hints import *", ns_hints)

ty_subs = sorted(herokutl.tl.types._SUBMODULES)
fn_subs = sorted(herokutl.tl.functions._SUBMODULES)
print(json.dumps({
    "cold_fn": cold_fn,
    "cold_ty": cold_ty,
    "top_ty_has_all_subs": all(s in ns_top_ty for s in ty_subs),
    "tl_ty_has_all_subs": all(s in ns_tl_ty for s in ty_subs),
    "top_fn_has_all_subs": all(s in ns_top_fn for s in fn_subs),
    "tl_fn_has_all_subs": all(s in ns_tl_fn for s in fn_subs),
    "top_ty_has_root": "Message" in ns_top_ty and "PeerUser" in ns_top_ty,
    "top_fn_has_root": "PingRequest" in ns_top_fn,
    "hints_has_lazy": all(k in ns_hints for k in ("EntityLike", "FullEntity", "EntitiesLike")),
    "ty_sub_count": len(ty_subs),
    "fn_sub_count": len(fn_subs),
}))
"""
        )
        self.assertEqual(data["cold_fn"], [])
        self.assertEqual(data["cold_ty"], [])
        self.assertGreaterEqual(data["ty_sub_count"], 28)
        self.assertGreaterEqual(data["fn_sub_count"], 28)
        self.assertTrue(data["top_ty_has_all_subs"])
        self.assertTrue(data["tl_ty_has_all_subs"])
        self.assertTrue(data["top_fn_has_all_subs"])
        self.assertTrue(data["tl_fn_has_all_subs"])
        self.assertTrue(data["top_ty_has_root"])
        self.assertTrue(data["top_fn_has_root"])
        self.assertTrue(data["hints_has_lazy"])

    def test_stargift_upgrade_get_type_hints_succeeds(self):
        from herokutl.tl.custom.stargift import StarGift

        resolved = typing.get_type_hints(StarGift.upgrade)
        self.assertIs(resolved["return"], tl_types.payments.PaymentResult)


# ---------------------------------------------------------------------------
# 4. Lazy herokutl.errors & rpcerrorlist
# ---------------------------------------------------------------------------


class LazyRPCErrorsTests(unittest.TestCase):
    def test_identity_inheritance_and_duplicate_definitions(self):
        # Identity across both access orders
        self.assertIs(errors.FloodWaitError, rpcerrorlist.FloodWaitError)
        self.assertIs(rpcerrorlist.MessageNotModifiedError, errors.MessageNotModifiedError)

        # Inheritance, code, message, str()
        fw = errors.FloodWaitError(request=None, capture=42)
        self.assertIsInstance(fw, FloodError)
        self.assertIsInstance(fw, RPCError)
        self.assertEqual(fw.code, 420)
        self.assertEqual(fw.message, "FLOOD")
        self.assertEqual(fw.seconds, 42)
        self.assertIn("42 seconds", str(fw))
        self.assertIn("NoneType", str(fw))

        # Default capture value
        fw0 = errors.FloodWaitError(request=None)
        self.assertEqual(fw0.seconds, 0)

        # Duplicate error names preserve last-definition semantics (matching Stage A)
        self.assertIs(errors.TimeoutError, rpcerrorlist.TimeoutError)
        self.assertTrue(issubclass(errors.TimeoutError, TimedOutError))
        self.assertIsNot(errors.TimeoutError, TimeoutError)
        self.assertEqual(errors.TimeoutError.code, 503)

        self.assertIs(errors.EmailUnconfirmedError, rpcerrorlist.EmailUnconfirmedError)
        eu0 = errors.EmailUnconfirmedError(None)
        eu6 = errors.EmailUnconfirmedError(None, 6)
        self.assertEqual(eu0.code_length, 0)
        self.assertEqual(eu6.code_length, 6)

        with self.assertRaises(AttributeError):
            _ = errors.DefinitelyDoesNotExistError
        with self.assertRaises(AttributeError):
            _ = rpcerrorlist.DefinitelyDoesNotExistError

    def test_rpc_message_to_error_exact_regex_fallback_and_laziness(self):
        # Verify in a fresh subprocess that exact match creates only 1 class & does NOT compile regexes,
        # and regex match creates only 1 additional class!
        data = _run_fresh(
            """
import json
from types import SimpleNamespace
import herokutl
from herokutl import errors
from herokutl.errors import rpcerrorlist

e_exact = errors.rpc_message_to_error(SimpleNamespace(error_code=400, error_message="about_too_long"), None)
after_exact_re_none = errors._COMPILED_REGEX_ERRORS is None
after_exact_count = sum(
    1 for v in vars(rpcerrorlist).values() if isinstance(v, type) and issubclass(v, Exception)
)

e_fw = errors.rpc_message_to_error(SimpleNamespace(error_code=420, error_message="FLOOD_WAIT_42"), None)
after_fw_re_ready = errors._COMPILED_REGEX_ERRORS is not None
after_fw_count = sum(
    1 for v in vars(rpcerrorlist).values() if isinstance(v, type) and issubclass(v, Exception)
)

print(json.dumps({
    "exact_cls": type(e_exact).__name__,
    "after_exact_re_none": after_exact_re_none,
    "after_exact_count": after_exact_count,
    "fw_cls": type(e_fw).__name__,
    "fw_seconds": e_fw.seconds,
    "after_fw_re_ready": after_fw_re_ready,
    "after_fw_count": after_fw_count,
}))
"""
        )
        self.assertEqual(data["exact_cls"], "AboutTooLongError")
        self.assertTrue(data["after_exact_re_none"])
        self.assertEqual(data["after_exact_count"], 10)  # 9 base + AboutTooLongError
        self.assertEqual(data["fw_cls"], "FloodWaitError")
        self.assertEqual(data["fw_seconds"], 42)
        self.assertTrue(data["after_fw_re_ready"])
        self.assertEqual(data["after_fw_count"], 11)  # + FloodWaitError

        # Exact-match (case-insensitive)
        e_not_mod = rpc_message_to_error(
            SimpleNamespace(error_code=400, error_message="MESSAGE_NOT_MODIFIED"), None
        )
        self.assertIsInstance(e_not_mod, errors.MessageNotModifiedError)
        self.assertIsInstance(e_not_mod, BadRequestError)

        e_timeout = rpc_message_to_error(
            SimpleNamespace(error_code=-503, error_message="Timeout"), None
        )
        self.assertIsInstance(e_timeout, errors.TimeoutError)
        self.assertIsInstance(e_timeout, TimedOutError)

        # Capture-regex errors
        cases = [
            (420, "FLOOD_WAIT_42", "FloodWaitError", FloodError, "seconds", 42),
            (303, "PHONE_MIGRATE_2", "PhoneMigrateError", InvalidDCError, "new_dc", 2),
            (303, "FILE_MIGRATE_4", "FileMigrateError", InvalidDCError, "new_dc", 4),
            (303, "USER_MIGRATE_5", "UserMigrateError", InvalidDCError, "new_dc", 5),
            (420, "SLOWMODE_WAIT_10", "SlowModeWaitError", FloodError, "seconds", 10),
            (400, "FILE_PART_3_MISSING", "FilePartMissingError", BadRequestError, "which", 3),
        ]
        for code, msg, cls_name, base_cls, attr, expected_val in cases:
            with self.subTest(msg=msg):
                err = rpc_message_to_error(
                    SimpleNamespace(error_code=code, error_message=msg), None
                )
                self.assertIs(type(err), getattr(errors, cls_name))
                self.assertIsInstance(err, base_cls)
                self.assertEqual(getattr(err, attr), expected_val)

        # Unknown errors fall back to base_errors (including negative codes) or RPCError
        e_neg500 = rpc_message_to_error(
            SimpleNamespace(error_code=-500, error_message="NO_WORKERS_RUNNING"), None
        )
        self.assertIs(type(e_neg500), ServerError)
        self.assertEqual(e_neg500.code, -500)
        self.assertEqual(e_neg500.message, "NO_WORKERS_RUNNING")

        e_unknown = rpc_message_to_error(
            SimpleNamespace(error_code=999, error_message="TOTALLY_UNKNOWN_XYZ"), None
        )
        self.assertIs(type(e_unknown), RPCError)
        self.assertEqual(e_unknown.code, 999)
        self.assertEqual(e_unknown.message, "TOTALLY_UNKNOWN_XYZ")

    def test_pickle_roundtrip_including_fresh_process(self):
        fw = errors.FloodWaitError(request="req", capture=42)
        fw_bytes = pickle.dumps(fw)
        fw_unpickled = pickle.loads(fw_bytes)
        self.assertIs(type(fw_unpickled), errors.FloodWaitError)
        self.assertEqual(fw_unpickled.seconds, 42)
        self.assertEqual(fw_unpickled.code, fw.code)
        self.assertEqual(fw_unpickled.message, fw.message)
        self.assertEqual(str(fw_unpickled), str(fw))

        simple = errors.FileIdInvalidError("req")
        simple_unpickled = pickle.loads(pickle.dumps(simple))
        self.assertIs(type(simple_unpickled), errors.FileIdInvalidError)
        self.assertEqual(str(simple_unpickled), str(simple))

        # Unpickle in a brand-new process where FloodWaitError has NEVER been accessed yet
        data = _run_fresh(
            f"""
import json, pickle
obj = pickle.loads({fw_bytes!r})
from herokutl import errors
print(json.dumps({{
    "same_type": type(obj) is errors.FloodWaitError,
    "is_flood": isinstance(obj, errors.FloodError),
    "seconds": obj.seconds,
    "text": str(obj),
}}))
"""
        )
        self.assertTrue(data["same_type"])
        self.assertTrue(data["is_flood"])
        self.assertEqual(data["seconds"], 42)
        self.assertEqual(data["text"], str(fw))

    def test_star_import_and_legacy_tables_work(self):
        ns = {}
        exec("from herokutl.errors import *", ns)
        self.assertIs(ns["FloodWaitError"], errors.FloodWaitError)
        self.assertIs(ns["AboutTooLongError"], errors.AboutTooLongError)
        self.assertIs(ns["RPCError"], RPCError)
        self.assertIs(ns["rpc_message_to_error"], rpc_message_to_error)
        self.assertIn("ABOUT_TOO_LONG", ns["rpc_errors_dict"])
        self.assertIs(ns["rpc_errors_dict"]["ABOUT_TOO_LONG"], errors.AboutTooLongError)
        self.assertTrue(
            any(cls is errors.FloodWaitError for _, cls in ns["rpc_errors_re"])
        )

        ns_rbl = {}
        exec("from herokutl.errors.rpcerrorlist import *", ns_rbl)
        self.assertIs(ns_rbl["FloodWaitError"], rpcerrorlist.FloodWaitError)
        self.assertIs(ns_rbl["rpc_errors_dict"], rpcerrorlist.rpc_errors_dict)


# ---------------------------------------------------------------------------
# 5. Deferred eager imports in MessagePacker & MTProtoSender
# ---------------------------------------------------------------------------


class _Loggers(dict):
    def __init__(self, base):
        super().__init__()
        self._base = base

    def __missing__(self, key):
        return self._base.getChild(key)


class DeferredInternalImportsTests(unittest.IsolatedAsyncioTestCase):
    async def test_messagepacker_lazy_no_compress_and_compat_export(self):
        from herokutl.extensions import messagepacker
        from herokutl.tl.functions.upload import (
            SaveBigFilePartRequest,
            SaveFilePartRequest,
        )

        self.assertEqual(
            messagepacker._NO_COMPRESS_REQUESTS,
            (SaveFilePartRequest, SaveBigFilePartRequest),
        )
        loggers = _Loggers(logging.getLogger("test.stage_b.packer"))
        state = MTProtoState(AuthKey(b"\x22" * 256), loggers)
        packer = MessagePacker(state, loggers)
        req = SaveFilePartRequest(file_id=1, file_part=0, bytes=b"Z" * 2048)
        packer.append(RequestState(req))
        batch, data = await packer.get()
        self.assertEqual(len(batch), 1)
        body = data[16:]
        cid = struct.unpack_from("<I", body, 0)[0]
        self.assertNotEqual(cid, GzipPacked.CONSTRUCTOR_ID)
        self.assertEqual(body, bytes(req))

    async def test_mtprotosender_logout_ack_and_affected_messages_lazy(self):
        loggers = _Loggers(logging.getLogger("test.stage_b.sender"))
        queue = asyncio.Queue()
        sender = MTProtoSender(
            AuthKey(b"\x33" * 256), loggers=loggers, updates_queue=queue
        )

        # LogOutRequest ack resolves future once functions.auth is loaded
        logout_req = tl_functions.auth.LogOutRequest()
        st = RequestState(logout_req)
        sender._pending_state[42] = st
        await sender._handle_ack(SimpleNamespace(obj=tl_types.MsgsAck([42])))
        self.assertTrue(st.future.done())
        self.assertTrue(st.future.result())

        # _store_own_updates still enqueues UpdateShort for messages.AffectedMessages
        affected = tl_types.messages.AffectedMessages(pts=10, pts_count=1)
        sender._store_own_updates(affected)
        queued = sender._updates_queue.get_nowait()
        self.assertIsInstance(queued, tl_types.UpdateShort)
        self.assertEqual(queued.update.pts, 10)
        self.assertEqual(queued.update.pts_count, 1)

    async def test_mtprotosender_store_own_updates_constant_ids_and_laziness(self):
        from herokutl.network import mtprotosender

        # Verify all 5 constant constructor IDs match generated tl.types.messages.*
        self.assertEqual(
            mtprotosender._AFFECTED_UPDATE_LIKE_IDS,
            frozenset(
                (
                    tl_types.messages.AffectedHistory.CONSTRUCTOR_ID,
                    tl_types.messages.AffectedMessages.CONSTRUCTOR_ID,
                    tl_types.messages.AffectedFoundMessages.CONSTRUCTOR_ID,
                )
            ),
        )
        self.assertEqual(
            mtprotosender._NESTED_UPDATES_CONSTRUCTOR_IDS,
            frozenset(
                (
                    tl_types.messages.InvitedUsers.CONSTRUCTOR_ID,
                    tl_types.messages.ChatInviteJoinResultOk.CONSTRUCTOR_ID,
                )
            ),
        )

        # In a fresh subprocess (where tl.types.messages is NOT imported):
        # 1) _store_own_updates(PeerUser(123)) must NOT load herokutl.tl.types.messages
        # 2) Passing an AffectedMessages mock and InvitedUsers mock works on the VERY FIRST call
        data = _run_fresh(
            """
import asyncio, json, logging, sys
from types import SimpleNamespace
import herokutl
from herokutl.crypto import AuthKey
from herokutl.network.mtprotosender import MTProtoSender
from herokutl.tl import types as tl

class _L(dict):
    def __missing__(self, k):
        return logging.getLogger("test").getChild(k)

q = asyncio.Queue()
sender = MTProtoSender(AuthKey(b"\\x44" * 256), loggers=_L(), updates_queue=q)

# Non-update RPC result must NOT trigger tl.types.messages import
sender._store_own_updates(tl.PeerUser(123))
loaded_after_peer = "herokutl.tl.types.messages" in sys.modules
qsize_after_peer = q.qsize()

# AffectedMessages mock works on first call BEFORE tl.types.messages is loaded
mock_affected = SimpleNamespace(CONSTRUCTOR_ID=0x84D19185, pts=77, pts_count=2)
sender._store_own_updates(mock_affected)
item1 = q.get_nowait()

# InvitedUsers mock also works without loading tl.types.messages
inner_upd = tl.UpdateShort(tl.UpdateDeleteMessages([], 88, 1), None)
mock_invited = SimpleNamespace(CONSTRUCTOR_ID=0x7F5DEFA6, updates=inner_upd)
sender._store_own_updates(mock_invited)
item2 = q.get_nowait()

loaded_after_mocks = "herokutl.tl.types.messages" in sys.modules
print(json.dumps({
    "loaded_after_peer": loaded_after_peer,
    "qsize_after_peer": qsize_after_peer,
    "item1_ok": isinstance(item1, tl.UpdateShort) and item1.update.pts == 77 and item1.update.pts_count == 2 and getattr(item1, "_self_outgoing", False),
    "item2_ok": item2 is inner_upd and getattr(item2, "_self_outgoing", False),
    "loaded_after_mocks": loaded_after_mocks,
}))
"""
        )
        self.assertFalse(data["loaded_after_peer"])
        self.assertEqual(data["qsize_after_peer"], 0)
        self.assertTrue(data["item1_ok"])
        self.assertTrue(data["item2_ok"])
        self.assertFalse(data["loaded_after_mocks"])


if __name__ == "__main__":
    unittest.main()
