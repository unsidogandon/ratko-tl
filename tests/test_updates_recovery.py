import asyncio
import datetime
import logging
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from herokutl import errors
from herokutl._updates import (
    ChannelState,
    Entity,
    EntityCache,
    EntityType,
    MessageBox,
    PrematureEndReason,
    SessionState,
)
from herokutl._updates.messagebox import (
    DIFF_RETRY_BASE_DELAY,
    ENTRY_ACCOUNT,
    ENTRY_SECRET,
    GapError,
    NO_SEQ,
    NO_UPDATES_TIMEOUT,
    POSSIBLE_GAP_TIMEOUT,
    PossibleGap,
    State,
)
from herokutl.client.updates import UpdateMethods
from herokutl.network.mtprotosender import MTProtoSender
from herokutl.sessions import MemorySession
from herokutl.tl import functions as fn, types as tl


_EPOCH_DT = datetime.datetime(2025, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)


def _make_message(msg_id, peer, text="hello"):
    return tl.Message(
        id=msg_id,
        peer_id=peer,
        date=_EPOCH_DT,
        message=text,
    )


def _make_user(user_id, access_hash=123456):
    return tl.User(id=user_id, access_hash=access_hash, first_name=f"U{user_id}")


def _make_channel(channel_id, access_hash=987654):
    return tl.Channel(
        id=channel_id,
        title=f"C{channel_id}",
        photo=tl.ChatPhotoEmpty(),
        date=_EPOCH_DT,
        access_hash=access_hash,
    )


def _make_dialog(channel_id, pts):
    return tl.Dialog(
        peer=tl.PeerChannel(channel_id),
        top_message=1,
        read_inbox_max_id=0,
        read_outbox_max_id=0,
        unread_count=0,
        unread_mentions_count=0,
        unread_reactions_count=0,
        unread_poll_votes_count=0,
        notify_settings=tl.PeerNotifySettings(),
        pts=pts,
    )


class _FakeLoop:
    def __init__(self, now=1000.0):
        self.now = float(now)

    def time(self):
        return self.now


class _Loggers(dict):
    def __init__(self, base):
        super().__init__()
        self._base = base

    def __missing__(self, key):
        return self._base.getChild(key)


class MessageBoxRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.fake_loop = _FakeLoop(1000.0)
        self.loop_patch = mock.patch(
            "herokutl._updates.messagebox.get_running_loop",
            return_value=self.fake_loop,
        )
        self.loop_patch.start()
        self.addCleanup(self.loop_patch.stop)
        self.log = logging.getLogger("test.ratko_tl.messagebox")
        self.mb = MessageBox(self.log)
        self.hashes = EntityCache()

    # --- Fix 1: apply_difference / apply_difference_type ---

    def test_apply_difference_delivers_edit_delete_filters_stale_and_handles_foreign(self):
        self.mb.set_state(
            tl.updates.State(pts=100, qts=10, date=_EPOCH_DT, seq=1, unread_count=0),
            reset=False,
        )
        self.mb.try_set_channel_state(999, 50)
        self.mb.try_set_channel_state(888, 10)
        self.mb.try_begin_get_diff(ENTRY_ACCOUNT, "test")
        self.mb.try_begin_get_diff(ENTRY_SECRET, "test")

        stale_edit = tl.UpdateEditMessage(
            message=_make_message(1, tl.PeerUser(10), "stale"),
            pts=100,
            pts_count=1,
        )
        fresh_edit = tl.UpdateEditMessage(
            message=_make_message(2, tl.PeerUser(10), "edited"),
            pts=103,
            pts_count=1,
        )
        fresh_delete = tl.UpdateDeleteMessages(
            messages=[3],
            pts=104,
            pts_count=1,
        )
        read_at_old_pts = tl.UpdateReadHistoryInbox(
            peer=tl.PeerUser(10),
            max_id=2,
            still_unread_count=0,
            pts=100,
            pts_count=0,
        )
        stale_read = tl.UpdateReadHistoryInbox(
            peer=tl.PeerUser(10),
            max_id=1,
            still_unread_count=0,
            pts=99,
            pts_count=0,
        )
        stale_secret = tl.UpdateNewEncryptedMessage(
            message=tl.EncryptedMessageService(
                random_id=1, chat_id=7, date=_EPOCH_DT, bytes=b"a"
            ),
            qts=10,
        )
        fresh_secret = tl.UpdateNewEncryptedMessage(
            message=tl.EncryptedMessageService(
                random_id=2, chat_id=7, date=_EPOCH_DT, bytes=b"b"
            ),
            qts=11,
        )
        foreign_channel_edit = tl.UpdateEditChannelMessage(
            message=_make_message(5, tl.PeerChannel(999), "chan-edited"),
            pts=51,
            pts_count=1,
        )
        foreign_too_long = tl.UpdateChannelTooLong(channel_id=888, pts=200)
        ptsless_status = tl.UpdateUserStatus(
            user_id=10, status=tl.UserStatusEmpty()
        )
        new_msg = _make_message(10, tl.PeerUser(10), "new-msg")

        user = _make_user(10, access_hash=11111)
        chan = _make_channel(999, access_hash=22222)
        diff = tl.updates.Difference(
            new_messages=[new_msg],
            new_encrypted_messages=[],
            other_updates=[
                stale_edit,
                fresh_edit,
                fresh_delete,
                read_at_old_pts,
                stale_read,
                stale_secret,
                fresh_secret,
                foreign_channel_edit,
                foreign_too_long,
                ptsless_status,
            ],
            chats=[chan],
            users=[user],
            state=tl.updates.State(
                pts=104, qts=11, date=_EPOCH_DT, seq=5, unread_count=0
            ),
        )

        updates, users, chats = self.mb.apply_difference(diff, self.hashes)

        self.assertIn(fresh_edit, updates)
        self.assertIn(fresh_delete, updates)
        self.assertIn(read_at_old_pts, updates)
        self.assertIn(fresh_secret, updates)
        self.assertIn(foreign_channel_edit, updates)
        self.assertIn(ptsless_status, updates)
        self.assertTrue(
            any(
                isinstance(u, tl.UpdateNewMessage) and u.message is new_msg
                for u in updates
            )
        )

        self.assertNotIn(stale_edit, updates)
        self.assertNotIn(stale_read, updates)
        self.assertNotIn(stale_secret, updates)
        self.assertNotIn(foreign_too_long, updates)

        # Relative ordering of same-entry updates is preserved.
        self.assertLess(updates.index(fresh_edit), updates.index(fresh_delete))

        # No spurious gaps for account/secret; diff finished cleanly.
        self.assertNotIn(ENTRY_ACCOUNT, self.mb.possible_gaps)
        self.assertNotIn(ENTRY_SECRET, self.mb.possible_gaps)
        self.assertNotIn(ENTRY_ACCOUNT, self.mb.getting_diff_for)
        self.assertNotIn(ENTRY_SECRET, self.mb.getting_diff_for)
        self.assertEqual(self.mb.map[ENTRY_ACCOUNT].pts, 104)
        self.assertEqual(self.mb.map[ENTRY_SECRET].pts, 11)

        # Foreign channel updates were properly processed.
        self.assertEqual(self.mb.map[999].pts, 51)
        self.assertIn(888, self.mb.getting_diff_for)

        # Hashes and returned entity lists are populated.
        self.assertEqual(self.hashes.get(10).hash, 11111)
        self.assertEqual(self.hashes.get(999).hash, 22222)
        self.assertEqual(users, [user])
        self.assertEqual(chats, [chan])

    def test_apply_difference_multi_slice_delivers_edits_and_populates_entities_without_foreign(self):
        self.mb.set_state(
            tl.updates.State(pts=10, qts=0, date=_EPOCH_DT, seq=1, unread_count=0),
            reset=False,
        )
        self.mb.try_begin_get_diff(ENTRY_ACCOUNT, "test")

        user = _make_user(77, access_hash=77777)
        edit1 = tl.UpdateEditMessage(
            message=_make_message(1, tl.PeerUser(77), "slice1"),
            pts=12,
            pts_count=1,
        )
        del1 = tl.UpdateDeleteMessages(messages=[2], pts=15, pts_count=1)
        slice1 = tl.updates.DifferenceSlice(
            new_messages=[],
            new_encrypted_messages=[],
            other_updates=[edit1, del1],
            chats=[],
            users=[user],
            intermediate_state=tl.updates.State(
                pts=15, qts=0, date=_EPOCH_DT, seq=2, unread_count=0
            ),
        )

        updates1, users1, chats1 = self.mb.apply_difference(slice1, self.hashes)
        self.assertEqual(updates1, [edit1, del1])
        self.assertEqual(users1, [user])
        self.assertEqual(chats1, [])
        self.assertEqual(self.hashes.get(77).hash, 77777)
        self.assertIn(ENTRY_ACCOUNT, self.mb.getting_diff_for)
        self.assertEqual(self.mb.map[ENTRY_ACCOUNT].pts, 15)

        dup_edit = tl.UpdateEditMessage(
            message=_make_message(1, tl.PeerUser(77), "dup"),
            pts=12,
            pts_count=1,
        )
        edit2 = tl.UpdateEditMessage(
            message=_make_message(3, tl.PeerUser(77), "slice2"),
            pts=18,
            pts_count=1,
        )
        slice2 = tl.updates.Difference(
            new_messages=[],
            new_encrypted_messages=[],
            other_updates=[dup_edit, edit2],
            chats=[],
            users=[],
            state=tl.updates.State(
                pts=20, qts=0, date=_EPOCH_DT, seq=3, unread_count=0
            ),
        )

        updates2, _, _ = self.mb.apply_difference(slice2, self.hashes)
        self.assertEqual(updates2, [edit2])
        self.assertNotIn(ENTRY_ACCOUNT, self.mb.getting_diff_for)
        self.assertEqual(self.mb.map[ENTRY_ACCOUNT].pts, 20)

    # --- Fix 1 + Fix 4: apply_channel_difference ---

    def test_apply_channel_difference_delivers_edits_deletes_non_final_and_final(self):
        channel_id = 500
        self.mb.try_set_channel_state(channel_id, 20)
        self.mb.try_begin_get_diff(channel_id, "test")
        req = fn.updates.GetChannelDifferenceRequest(
            channel=tl.InputChannel(channel_id, 55555),
            filter=tl.ChannelMessagesFilterEmpty(),
            pts=20,
            limit=100,
        )

        stale_edit = tl.UpdateEditChannelMessage(
            message=_make_message(1, tl.PeerChannel(channel_id), "old"),
            pts=20,
            pts_count=1,
        )
        fresh_edit = tl.UpdateEditChannelMessage(
            message=_make_message(2, tl.PeerChannel(channel_id), "edited"),
            pts=22,
            pts_count=1,
        )
        fresh_del = tl.UpdateDeleteChannelMessages(
            channel_id=channel_id, messages=[3], pts=25, pts_count=1
        )
        read_boundary = tl.UpdateReadChannelInbox(
            channel_id=channel_id, max_id=2, still_unread_count=0, pts=20
        )
        stale_read = tl.UpdateReadChannelInbox(
            channel_id=channel_id, max_id=1, still_unread_count=0, pts=19
        )
        new_msg = _make_message(4, tl.PeerChannel(channel_id), "new")
        user = _make_user(5, access_hash=50505)
        chan = _make_channel(channel_id, access_hash=55555)

        diff1 = tl.updates.ChannelDifference(
            pts=25,
            new_messages=[new_msg],
            other_updates=[stale_edit, fresh_edit, fresh_del, read_boundary, stale_read],
            chats=[chan],
            users=[user],
            final=False,
            timeout=30,
        )
        updates1, users1, chats1 = self.mb.apply_channel_difference(
            req, diff1, self.hashes
        )

        self.assertIn(fresh_edit, updates1)
        self.assertIn(fresh_del, updates1)
        self.assertIn(read_boundary, updates1)
        self.assertTrue(
            any(
                isinstance(u, tl.UpdateNewChannelMessage) and u.message is new_msg
                for u in updates1
            )
        )
        self.assertNotIn(stale_edit, updates1)
        self.assertNotIn(stale_read, updates1)
        self.assertIn(channel_id, self.mb.getting_diff_for)
        self.assertEqual(self.mb.map[channel_id].pts, 25)
        self.assertNotIn(channel_id, self.mb.possible_gaps)
        self.assertEqual(self.hashes.get(5).hash, 50505)
        self.assertEqual(users1, [user])
        self.assertEqual(chats1, [chan])

        dup_edit = tl.UpdateEditChannelMessage(
            message=_make_message(2, tl.PeerChannel(channel_id), "dup"),
            pts=25,
            pts_count=1,
        )
        edit2 = tl.UpdateEditChannelMessage(
            message=_make_message(5, tl.PeerChannel(channel_id), "edited2"),
            pts=28,
            pts_count=1,
        )
        diff2 = tl.updates.ChannelDifference(
            pts=30,
            new_messages=[],
            other_updates=[dup_edit, edit2],
            chats=[],
            users=[],
            final=True,
            timeout=45,
        )
        updates2, _, _ = self.mb.apply_channel_difference(req, diff2, self.hashes)
        self.assertEqual(updates2, [edit2])
        self.assertNotIn(channel_id, self.mb.getting_diff_for)
        self.assertEqual(self.mb.map[channel_id].pts, 30)
        self.assertEqual(self.mb.map[channel_id].deadline, 1045.0)

    def test_channel_difference_too_long_and_empty_edge_cases(self):
        channel_id = 600
        self.mb.try_set_channel_state(channel_id, 10)
        req = fn.updates.GetChannelDifferenceRequest(
            channel=tl.InputChannel(channel_id, 66666),
            filter=tl.ChannelMessagesFilterEmpty(),
            pts=10,
            limit=100,
        )

        # TooLong with final=False, valid dialog.pts, custom timeout
        self.mb.try_begin_get_diff(channel_id, "test")
        diff_tl = tl.updates.ChannelDifferenceTooLong(
            dialog=_make_dialog(channel_id, pts=150),
            messages=[],
            chats=[_make_channel(channel_id, access_hash=66666)],
            users=[],
            final=False,
            timeout=42,
        )
        updates, _, _ = self.mb.apply_channel_difference(req, diff_tl, self.hashes)
        self.assertEqual(updates, [])
        self.assertNotIn(channel_id, self.mb.getting_diff_for)
        self.assertEqual(self.mb.map[channel_id].pts, 150)
        self.assertEqual(self.mb.map[channel_id].deadline, 1042.0)

        # TooLong with final=False and dialog.pts=None must not clobber pts
        self.mb.try_begin_get_diff(channel_id, "test2")
        diff_tl_none = tl.updates.ChannelDifferenceTooLong(
            dialog=_make_dialog(channel_id, pts=None),
            messages=[],
            chats=[],
            users=[],
            final=False,
            timeout=30,
        )
        self.mb.apply_channel_difference(req, diff_tl_none, self.hashes)
        self.assertNotIn(channel_id, self.mb.getting_diff_for)
        self.assertEqual(self.mb.map[channel_id].pts, 150)
        self.assertEqual(self.mb.map[channel_id].deadline, 1030.0)

        # ChannelDifferenceEmpty with final=False must not raise AssertionError
        self.mb.try_begin_get_diff(channel_id, "test3")
        diff_empty = tl.updates.ChannelDifferenceEmpty(
            pts=155, final=False, timeout=20
        )
        self.mb.apply_channel_difference(req, diff_empty, self.hashes)
        self.assertNotIn(channel_id, self.mb.getting_diff_for)
        self.assertEqual(self.mb.map[channel_id].pts, 155)
        self.assertEqual(self.mb.map[channel_id].deadline, 1020.0)

    # --- Fix 2: reset_deadlines always-False bug ---

    def test_process_updates_extends_deadline_for_active_entry_and_skips_during_diff(self):
        self.fake_loop.now = 100.0
        self.mb.set_state(
            tl.updates.State(pts=10, qts=0, date=_EPOCH_DT, seq=1, unread_count=0),
            reset=False,
        )
        self.assertEqual(self.mb.map[ENTRY_ACCOUNT].deadline, 100.0 + NO_UPDATES_TIMEOUT)

        # Advance time and deliver a normal update -> deadline must extend!
        self.fake_loop.now = 500.0
        out = []
        upd = tl.Updates(
            updates=[
                tl.UpdateEditMessage(
                    message=_make_message(1, tl.PeerUser(1), "hi"),
                    pts=11,
                    pts_count=1,
                )
            ],
            users=[],
            chats=[],
            date=_EPOCH_DT,
            seq=NO_SEQ,
        )
        self.mb.process_updates(upd, self.hashes, out)
        self.assertEqual(len(out), 1)
        self.assertEqual(self.mb.map[ENTRY_ACCOUNT].deadline, 500.0 + NO_UPDATES_TIMEOUT)

        # While getting diff, dropped updates must NOT mutate the entry's deadline.
        self.mb.try_begin_get_diff(ENTRY_ACCOUNT, "test")
        self.mb.map[ENTRY_ACCOUNT].deadline = 520.0
        self.fake_loop.now = 600.0
        out2 = []
        upd2 = tl.Updates(
            updates=[
                tl.UpdateEditMessage(
                    message=_make_message(2, tl.PeerUser(1), "during-diff"),
                    pts=12,
                    pts_count=1,
                )
            ],
            users=[],
            chats=[],
            date=_EPOCH_DT,
            seq=NO_SEQ,
        )
        self.mb.process_updates(upd2, self.hashes, out2)
        self.assertEqual(out2, [])
        self.assertEqual(self.mb.map[ENTRY_ACCOUNT].deadline, 520.0)

        # Stale/duplicate update must NOT overwrite an active backoff/FloodWait deadline.
        self.mb.end_difference(retry_after=120.0)
        backoff_deadline = self.mb.map[ENTRY_ACCOUNT].deadline
        self.assertEqual(backoff_deadline, 600.0 + 120.0)
        self.fake_loop.now = 610.0
        out3 = []
        dup_upd = tl.Updates(
            updates=[
                tl.UpdateEditMessage(
                    message=_make_message(1, tl.PeerUser(1), "dup"),
                    pts=11,
                    pts_count=1,
                )
            ],
            users=[],
            chats=[],
            date=_EPOCH_DT,
            seq=NO_SEQ,
        )
        self.mb.process_updates(dup_upd, self.hashes, out3)
        self.assertEqual(out3, [])
        self.assertEqual(self.mb.map[ENTRY_ACCOUNT].deadline, backoff_deadline)

        # Even a live contiguous update while waiting on a diff-retry/FloodWait deadline
        # must NOT overwrite the active backoff deadline.
        out4 = []
        live_during_backoff = tl.Updates(
            updates=[
                tl.UpdateEditMessage(
                    message=_make_message(3, tl.PeerUser(1), "live"),
                    pts=12,
                    pts_count=1,
                )
            ],
            users=[],
            chats=[],
            date=_EPOCH_DT,
            seq=NO_SEQ,
        )
        self.mb.process_updates(live_during_backoff, self.hashes, out4)
        self.assertEqual(len(out4), 1)
        self.assertEqual(self.mb.map[ENTRY_ACCOUNT].deadline, backoff_deadline)

    # --- Fix 3: next_deadline invariant & elif masking ---

    def test_next_deadline_invariant_load_removal_and_self_heal(self):
        # load() with NO_SEQ account pts must pick an existing channel entry
        self.mb.load(
            SessionState(0, 0, False, NO_SEQ, NO_SEQ, 1, 0, None),
            [ChannelState(777, 10)],
        )
        self.assertEqual(self.mb.next_deadline, 777)

        # Empty init -> try_set_channel_state / apply_pts_info maintain next_deadline
        mb2 = MessageBox(self.log)
        self.assertIsNone(mb2.next_deadline)
        self.fake_loop.now = 100.0
        mb2.try_set_channel_state(100, 1)
        self.assertEqual(mb2.next_deadline, 100)

        self.fake_loop.now = 200.0
        mb2.apply_pts_info(
            tl.UpdateEditChannelMessage(
                message=_make_message(1, tl.PeerChannel(200), "x"),
                pts=5,
                pts_count=1,
            ),
            reset_deadlines=None,
        )
        self.assertEqual(mb2.next_deadline, 100)

        # Removing channel 100 via BANNED advances next_deadline to 200
        mb2.try_begin_get_diff(100, "test")
        req100 = fn.updates.GetChannelDifferenceRequest(
            channel=tl.InputChannel(100, 1),
            filter=tl.ChannelMessagesFilterEmpty(),
            pts=1,
            limit=100,
        )
        mb2.end_channel_difference(req100, PrematureEndReason.BANNED, self.hashes)
        self.assertNotIn(100, mb2.map)
        self.assertEqual(mb2.next_deadline, 200)

        # Removing last entry via missing hash sets next_deadline to None
        mb2.try_begin_get_diff(200, "test")
        with self.assertLogs(self.log, level="WARNING"):
            self.assertIsNone(mb2.get_channel_difference(self.hashes))
        self.assertEqual(mb2.map, {})
        self.assertIsNone(mb2.next_deadline)

        # Stale next_deadline self-heals in check_deadlines and reset_deadlines
        mb2.try_set_channel_state(300, 5)
        mb2.next_deadline = 999999
        mb2.check_deadlines()
        self.assertEqual(mb2.next_deadline, 300)

        mb2.next_deadline = 999999
        mb2.reset_deadlines({300}, 500.0)
        self.assertEqual(mb2.next_deadline, 300)

    def test_check_deadlines_expired_map_entry_not_masked_by_possible_gap(self):
        self.fake_loop.now = 100.0
        self.mb.set_state(
            tl.updates.State(pts=10, qts=0, date=_EPOCH_DT, seq=1, unread_count=0),
            reset=False,
        )
        self.mb.try_set_channel_state(999, 10)
        self.mb.reset_deadlines({ENTRY_ACCOUNT}, 100.0)
        self.mb.possible_gaps[999] = PossibleGap(deadline=100.5, updates=[])

        self.fake_loop.now = 100.1
        deadline = self.mb.check_deadlines()
        self.assertLessEqual(deadline, 100.1)
        self.assertIn(ENTRY_ACCOUNT, self.mb.getting_diff_for)
        self.assertNotIn(999, self.mb.getting_diff_for)

    # --- Fix 5: Bounded exponential backoff & retry_after ---

    def test_account_diff_exponential_backoff_cap_and_reset(self):
        self.fake_loop.now = 1000.0
        self.mb.set_state(
            tl.updates.State(pts=10, qts=0, date=_EPOCH_DT, seq=1, unread_count=0),
            reset=False,
        )

        expected = [15.0, 30.0, 60.0, 120.0, 240.0, 480.0, 900.0, 900.0]
        for exp_delay in expected:
            start = self.fake_loop.now
            self.mb.try_begin_get_diff(ENTRY_ACCOUNT, "test")
            self.assertIn(ENTRY_ACCOUNT, self.mb.getting_diff_for)
            self.mb.end_difference()
            expected_deadline = start + exp_delay
            self.assertEqual(
                self.mb.map[ENTRY_ACCOUNT].deadline,
                expected_deadline,
            )
            self.assertEqual(
                self.mb._diff_backoff_until[ENTRY_ACCOUNT],
                expected_deadline,
            )

            # Before backoff expires, try_begin_get_diff must be blocked
            self.fake_loop.now = expected_deadline - 0.1
            self.mb.try_begin_get_diff(ENTRY_ACCOUNT, "too-early")
            self.assertNotIn(ENTRY_ACCOUNT, self.mb.getting_diff_for)
            self.assertIsNone(self.mb.get_difference())

            # At backoff deadline, retry is permitted again (keeping retry count intact)
            self.fake_loop.now = expected_deadline

        # Successful apply_difference resets backoff counter and active backoff
        self.mb.try_begin_get_diff(ENTRY_ACCOUNT, "test")
        self.mb.apply_difference(
            tl.updates.DifferenceEmpty(date=_EPOCH_DT, seq=1), self.hashes
        )
        self.assertNotIn(ENTRY_ACCOUNT, self.mb._diff_retry_counts)
        self.assertNotIn(ENTRY_ACCOUNT, self.mb._diff_backoff_until)

        now_after_reset = self.fake_loop.now
        self.mb.try_begin_get_diff(ENTRY_ACCOUNT, "test")
        self.mb.end_difference()
        self.assertEqual(
            self.mb.map[ENTRY_ACCOUNT].deadline,
            now_after_reset + DIFF_RETRY_BASE_DELAY,
        )

        # FloodWait retry_after overrides smaller backoff
        self.fake_loop.now = now_after_reset + DIFF_RETRY_BASE_DELAY
        flood_start = self.fake_loop.now
        self.mb.try_begin_get_diff(ENTRY_ACCOUNT, "flood")
        self.mb.end_difference(retry_after=120.0)
        self.assertEqual(self.mb.map[ENTRY_ACCOUNT].deadline, flood_start + 120.0)
        self.assertEqual(
            self.mb._diff_backoff_until[ENTRY_ACCOUNT], flood_start + 120.0
        )

        # Blocked before FloodWait deadline
        self.fake_loop.now = flood_start + 60.0
        self.mb.try_begin_get_diff(ENTRY_ACCOUNT, "during-flood")
        self.assertNotIn(ENTRY_ACCOUNT, self.mb.getting_diff_for)

        # reset() clears retry counters and backoff windows
        self.mb.reset()
        self.assertEqual(self.mb._diff_retry_counts, {})
        self.assertEqual(self.mb._diff_backoff_until, {})

    def test_channel_diff_backoff_flood_wait_and_banned_cleanup(self):
        channel_id = 700
        self.fake_loop.now = 2000.0
        self.mb.try_set_channel_state(channel_id, 10)
        req = fn.updates.GetChannelDifferenceRequest(
            channel=tl.InputChannel(channel_id, 777),
            filter=tl.ChannelMessagesFilterEmpty(),
            pts=10,
            limit=100,
        )

        for exp_delay in (15.0, 30.0):
            start = self.fake_loop.now
            self.mb.try_begin_get_diff(channel_id, "tmp")
            self.assertIn(channel_id, self.mb.getting_diff_for)
            self.mb.end_channel_difference(
                req, PrematureEndReason.TEMPORARY_SERVER_ISSUES, self.hashes
            )
            expected_deadline = start + exp_delay
            self.assertEqual(self.mb.map[channel_id].deadline, expected_deadline)
            self.assertEqual(
                self.mb._diff_backoff_until[channel_id], expected_deadline
            )

            # Blocked before backoff deadline
            self.fake_loop.now = expected_deadline - 1.0
            self.mb.try_begin_get_diff(channel_id, "too-early")
            self.assertNotIn(channel_id, self.mb.getting_diff_for)

            self.fake_loop.now = expected_deadline

        # retry_after > NO_UPDATES_TIMEOUT must still be respected in full
        flood_start = self.fake_loop.now
        self.mb.try_begin_get_diff(channel_id, "flood")
        self.mb.end_channel_difference(
            req,
            PrematureEndReason.TEMPORARY_SERVER_ISSUES,
            self.hashes,
            retry_after=1500.0,
        )
        self.assertEqual(self.mb.map[channel_id].deadline, flood_start + 1500.0)
        self.assertEqual(
            self.mb._diff_backoff_until[channel_id], flood_start + 1500.0
        )

        # Blocked before retry_after expires
        self.fake_loop.now = flood_start + 500.0
        self.mb.try_begin_get_diff(channel_id, "during-flood")
        self.assertNotIn(channel_id, self.mb.getting_diff_for)

        # Advance to deadline, then BANNED clears channel retry count, backoff, and map entry
        self.fake_loop.now = flood_start + 1500.0
        self.mb.try_begin_get_diff(channel_id, "ban")
        self.mb.end_channel_difference(
            req, PrematureEndReason.BANNED, self.hashes
        )
        self.assertNotIn(channel_id, self.mb.map)
        self.assertNotIn(channel_id, self.mb._diff_retry_counts)
        self.assertNotIn(channel_id, self.mb._diff_backoff_until)

    def test_channel_too_long_during_active_backoff_is_deferred_until_deadline(self):
        channel_id = 800
        self.fake_loop.now = 1000.0
        self.mb.try_set_channel_state(channel_id, 20)
        self.hashes.put(Entity(EntityType.CHANNEL, channel_id, 88888))
        req = fn.updates.GetChannelDifferenceRequest(
            channel=tl.InputChannel(channel_id, 88888),
            filter=tl.ChannelMessagesFilterEmpty(),
            pts=20,
            limit=100,
        )

        self.mb.try_begin_get_diff(channel_id, "initial")
        self.mb.end_channel_difference(
            req,
            PrematureEndReason.TEMPORARY_SERVER_ISSUES,
            self.hashes,
            retry_after=60.0,
        )
        self.assertEqual(self.mb._diff_backoff_until[channel_id], 1060.0)

        # UpdateChannelTooLong during active FloodWait must NOT bypass backoff
        self.fake_loop.now = 1010.0
        out = []
        self.mb.process_updates(
            tl.Updates(
                updates=[tl.UpdateChannelTooLong(channel_id=channel_id, pts=50)],
                users=[],
                chats=[],
                date=_EPOCH_DT,
                seq=NO_SEQ,
            ),
            self.hashes,
            out,
        )
        self.assertEqual(out, [])
        self.assertNotIn(channel_id, self.mb.getting_diff_for)
        self.assertIsNone(self.mb.get_channel_difference(self.hashes))
        self.assertEqual(self.mb.check_deadlines(), 1060.0)

        # Once backoff expires, check_deadlines() promotes the channel
        self.fake_loop.now = 1060.0
        deadline = self.mb.check_deadlines()
        self.assertLessEqual(deadline, 1060.0)
        self.assertIn(channel_id, self.mb.getting_diff_for)
        retry_req = self.mb.get_channel_difference(self.hashes)
        self.assertIsInstance(retry_req, fn.updates.GetChannelDifferenceRequest)

        # After successful apply_channel_difference, normal triggers work immediately
        self.mb.apply_channel_difference(
            retry_req,
            tl.updates.ChannelDifferenceEmpty(pts=50, final=True, timeout=30),
            self.hashes,
        )
        self.assertNotIn(channel_id, self.mb._diff_retry_counts)
        self.assertNotIn(channel_id, self.mb._diff_backoff_until)
        self.mb.process_updates(
            tl.Updates(
                updates=[tl.UpdateChannelTooLong(channel_id=channel_id, pts=55)],
                users=[],
                chats=[],
                date=_EPOCH_DT,
                seq=NO_SEQ,
            ),
            self.hashes,
            [],
        )
        self.assertIn(channel_id, self.mb.getting_diff_for)

    def test_account_updates_too_long_and_seq_gap_during_backoff_deferred(self):
        self.fake_loop.now = 1000.0
        self.mb.set_state(
            tl.updates.State(pts=10, qts=5, date=_EPOCH_DT, seq=10, unread_count=0),
            reset=False,
        )
        self.mb.try_begin_get_diff(ENTRY_ACCOUNT, "initial")
        self.mb.end_difference(retry_after=90.0)
        self.assertEqual(self.mb._diff_backoff_until[ENTRY_ACCOUNT], 1090.0)

        self.fake_loop.now = 1005.0
        # UpdatesTooLong (also emitted by catch_up()) raises GapError but stays deferred
        with self.assertRaises(GapError):
            self.mb.process_updates(tl.UpdatesTooLong(), self.hashes, [])
        self.assertNotIn(ENTRY_ACCOUNT, self.mb.getting_diff_for)
        self.assertIsNone(self.mb.get_difference())
        self.assertEqual(self.mb.check_deadlines(), 1090.0)

        # seq gap raises GapError but stays deferred without busy-looping
        with self.assertRaises(GapError):
            self.mb.process_updates(
                tl.Updates(
                    updates=[],
                    users=[],
                    chats=[],
                    date=_EPOCH_DT,
                    seq=20,
                ),
                self.hashes,
                [],
            )
        self.assertNotIn(ENTRY_ACCOUNT, self.mb.getting_diff_for)
        self.assertIsNone(self.mb.get_difference())
        self.assertEqual(self.mb.check_deadlines(), 1090.0)

        # At backoff expiry, check_deadlines() promotes ENTRY_ACCOUNT
        self.fake_loop.now = 1090.0
        deadline = self.mb.check_deadlines()
        self.assertLessEqual(deadline, 1090.0)
        self.assertIn(ENTRY_ACCOUNT, self.mb.getting_diff_for)
        self.assertIsInstance(
            self.mb.get_difference(), fn.updates.GetDifferenceRequest
        )

        # Successful apply_difference clears backoff so subsequent UpdatesTooLong triggers immediately
        self.mb.apply_difference(
            tl.updates.DifferenceEmpty(date=_EPOCH_DT, seq=20), self.hashes
        )
        self.assertNotIn(ENTRY_ACCOUNT, self.mb._diff_retry_counts)
        self.assertNotIn(ENTRY_ACCOUNT, self.mb._diff_backoff_until)
        with self.assertRaises(GapError):
            self.mb.process_updates(tl.UpdatesTooLong(), self.hashes, [])
        self.assertIn(ENTRY_ACCOUNT, self.mb.getting_diff_for)

    def test_secret_and_account_share_backoff_window(self):
        self.fake_loop.now = 1000.0
        self.mb.set_state(
            tl.updates.State(pts=10, qts=5, date=_EPOCH_DT, seq=1, unread_count=0),
            reset=False,
        )
        # Put a pre-existing gap on ENTRY_SECRET before account diff fails
        self.mb.possible_gaps[ENTRY_SECRET] = PossibleGap(deadline=1000.5, updates=[])

        self.mb.try_begin_get_diff(ENTRY_ACCOUNT, "acct")
        self.mb.end_difference(retry_after=60.0)
        self.assertEqual(self.mb.map[ENTRY_ACCOUNT].deadline, 1060.0)
        self.assertEqual(self.mb.map[ENTRY_SECRET].deadline, 1060.0)
        self.assertNotIn(ENTRY_SECRET, self.mb.possible_gaps)

        # ENTRY_SECRET must NOT bypass ENTRY_ACCOUNT's active backoff
        self.fake_loop.now = 1010.0
        self.mb.try_begin_get_diff(ENTRY_SECRET, "secret-trigger")
        self.assertNotIn(ENTRY_SECRET, self.mb.getting_diff_for)
        self.assertIsNone(self.mb.get_difference())

        # Gapped secret update during account backoff must not create a PossibleGap
        out = []
        self.mb.process_updates(
            tl.Updates(
                updates=[
                    tl.UpdateNewEncryptedMessage(
                        message=tl.EncryptedMessageService(
                            random_id=9, chat_id=1, date=_EPOCH_DT, bytes=b"x"
                        ),
                        qts=9,
                    )
                ],
                users=[],
                chats=[],
                date=_EPOCH_DT,
                seq=NO_SEQ,
            ),
            self.hashes,
            out,
        )
        self.assertEqual(out, [])
        self.assertNotIn(ENTRY_SECRET, self.mb.possible_gaps)
        self.assertEqual(self.mb.check_deadlines(), 1060.0)

        # Vice versa: ENTRY_SECRET backoff also blocks ENTRY_ACCOUNT
        self.fake_loop.now = 1060.0
        self.mb.try_begin_get_diff(ENTRY_SECRET, "secret-retry")
        self.assertIn(ENTRY_SECRET, self.mb.getting_diff_for)
        self.mb.end_difference(retry_after=45.0)
        self.assertEqual(self.mb._diff_backoff_until[ENTRY_ACCOUNT], 1105.0)
        self.assertEqual(self.mb.map[ENTRY_ACCOUNT].deadline, 1105.0)
        self.assertEqual(self.mb.map[ENTRY_SECRET].deadline, 1105.0)

        self.fake_loop.now = 1070.0
        self.mb.try_begin_get_diff(ENTRY_ACCOUNT, "acct-trigger")
        self.assertNotIn(ENTRY_ACCOUNT, self.mb.getting_diff_for)
        self.assertIsNone(self.mb.get_difference())

        # Even if ENTRY_SECRET's map deadline somehow fell behind backoff_until,
        # check_deadlines() bumps it instead of promoting or busy-looping.
        self.mb.reset_deadlines({ENTRY_SECRET}, 1070.0)
        deadline = self.mb.check_deadlines()
        self.assertNotIn(ENTRY_SECRET, self.mb.getting_diff_for)
        self.assertEqual(self.mb.map[ENTRY_SECRET].deadline, 1105.0)
        self.assertEqual(deadline, 1105.0)

    def test_gapped_pts_update_during_backoff_dropped_without_possible_gap_or_seq_blocking(self):
        channel_id = 900
        self.fake_loop.now = 1000.0
        self.mb.set_state(
            tl.updates.State(pts=10, qts=0, date=_EPOCH_DT, seq=1, unread_count=0),
            reset=False,
        )
        self.mb.try_set_channel_state(channel_id, 20)
        self.hashes.put(Entity(EntityType.CHANNEL, channel_id, 99999))
        req = fn.updates.GetChannelDifferenceRequest(
            channel=tl.InputChannel(channel_id, 99999),
            filter=tl.ChannelMessagesFilterEmpty(),
            pts=20,
            limit=100,
        )
        self.mb.try_begin_get_diff(channel_id, "tmp")
        self.mb.end_channel_difference(
            req,
            PrematureEndReason.TEMPORARY_SERVER_ISSUES,
            self.hashes,
            retry_after=60.0,
        )

        # Deliver packet with a gapped update for backed-off channel AND a valid account update
        self.fake_loop.now = 1005.0
        gapped_chan_upd = tl.UpdateEditChannelMessage(
            message=_make_message(10, tl.PeerChannel(channel_id), "gapped"),
            pts=25,
            pts_count=1,
        )
        valid_acct_upd = tl.UpdateEditMessage(
            message=_make_message(11, tl.PeerUser(1), "ok"),
            pts=11,
            pts_count=1,
        )
        out = []
        self.mb.process_updates(
            tl.Updates(
                updates=[gapped_chan_upd, valid_acct_upd],
                users=[],
                chats=[],
                date=_EPOCH_DT,
                seq=2,
            ),
            self.hashes,
            out,
        )
        self.assertEqual(out, [valid_acct_upd])
        self.assertNotIn(channel_id, self.mb.possible_gaps)
        self.assertNotIn(channel_id, self.mb.getting_diff_for)
        self.assertEqual(self.mb.map[ENTRY_ACCOUNT].pts, 11)
        self.assertEqual(self.mb.seq, 2)
        # Must wait for backoff deadline (1060.0), not wake in 0.5s
        self.assertEqual(self.mb.check_deadlines(), 1060.0)

        # After backoff expires and diff succeeds, PossibleGap resumes normal operation
        self.fake_loop.now = 1060.0
        self.mb.check_deadlines()
        self.assertIn(channel_id, self.mb.getting_diff_for)
        self.mb.apply_channel_difference(
            req,
            tl.updates.ChannelDifferenceEmpty(pts=25, final=True, timeout=300),
            self.hashes,
        )
        gapped_after = tl.UpdateEditChannelMessage(
            message=_make_message(12, tl.PeerChannel(channel_id), "gap-after"),
            pts=30,
            pts_count=1,
        )
        out2 = []
        self.mb.process_updates(
            tl.Updates(
                updates=[gapped_after],
                users=[],
                chats=[],
                date=_EPOCH_DT,
                seq=NO_SEQ,
            ),
            self.hashes,
            out2,
        )
        self.assertEqual(out2, [])
        self.assertIn(channel_id, self.mb.possible_gaps)
        self.assertEqual(
            self.mb.possible_gaps[channel_id].deadline,
            1060.0 + POSSIBLE_GAP_TIMEOUT,
        )

    def test_preexisting_possible_gap_expires_during_backoff_without_promoting_or_busyloop(self):
        channel_id = 901
        self.fake_loop.now = 1000.0
        self.mb.try_set_channel_state(channel_id, 20)
        req = fn.updates.GetChannelDifferenceRequest(
            channel=tl.InputChannel(channel_id, 111),
            filter=tl.ChannelMessagesFilterEmpty(),
            pts=20,
            limit=100,
        )
        self.mb.try_begin_get_diff(channel_id, "tmp")
        self.mb.end_channel_difference(
            req,
            PrematureEndReason.TEMPORARY_SERVER_ISSUES,
            self.hashes,
            retry_after=60.0,
        )

        # Inject a pre-existing PossibleGap expiring well before backoff_until (1060.0)
        self.mb.possible_gaps[channel_id] = PossibleGap(deadline=1000.5, updates=[])

        # Expiring at 1000.5 must discard the stale gap without promoting or busy-looping
        self.fake_loop.now = 1000.5
        deadline = self.mb.check_deadlines()
        self.assertNotIn(channel_id, self.mb.possible_gaps)
        self.assertNotIn(channel_id, self.mb.getting_diff_for)
        self.assertEqual(deadline, 1060.0)

        # try_begin_get_diff during backoff also cleans up any stale PossibleGap
        self.mb.possible_gaps[channel_id] = PossibleGap(deadline=1005.0, updates=[])
        self.mb.try_begin_get_diff(channel_id, "retry-during-backoff")
        self.assertNotIn(channel_id, self.mb.possible_gaps)
        self.assertNotIn(channel_id, self.mb.getting_diff_for)

    # --- Fix 6: Missing access_hash fallback ---

    def test_get_channel_difference_fallback_resolver_and_warning_on_miss(self):
        channel_id = 4242
        self.mb.try_set_channel_state(channel_id, 5)
        self.mb.try_begin_get_diff(channel_id, "test")

        req = self.mb.get_channel_difference(
            self.hashes,
            resolve_channel_hash=lambda cid: Entity(
                EntityType.CHANNEL, cid, 987654321
            ),
        )
        self.assertIsInstance(req, fn.updates.GetChannelDifferenceRequest)
        self.assertEqual(req.channel.channel_id, channel_id)
        self.assertEqual(req.channel.access_hash, 987654321)
        self.assertEqual(self.hashes.get(channel_id).hash, 987654321)
        self.assertIn(channel_id, self.mb.map)

        # Unresolvable channel logs warning and drops channel state cleanly
        missing_id = 4243
        self.mb.end_get_diff(channel_id)
        self.mb.try_set_channel_state(missing_id, 8)
        self.mb.try_begin_get_diff(missing_id, "test")
        with self.assertLogs(self.log, level="WARNING") as cm:
            req2 = self.mb.get_channel_difference(
                self.hashes, resolve_channel_hash=lambda cid: None
            )
        self.assertIsNone(req2)
        self.assertTrue(any("missing access_hash" in msg for msg in cm.output))
        self.assertNotIn(missing_id, self.mb.map)
        self.assertNotIn(missing_id, self.mb.getting_diff_for)

        # Bool returned by a custom resolver must be rejected (bool is a subclass of int)
        bool_id = 4244
        self.mb.try_set_channel_state(bool_id, 9)
        self.mb.try_begin_get_diff(bool_id, "test")
        with self.assertLogs(self.log, level="WARNING"):
            req3 = self.mb.get_channel_difference(
                self.hashes, resolve_channel_hash=lambda cid: True
            )
        self.assertIsNone(req3)
        self.assertIsNone(self.hashes.get(bool_id))
        self.assertNotIn(bool_id, self.mb.map)


class _DummyClient(UpdateMethods):
    def __init__(self, *, catch_up=False, no_updates=False):
        self._log = _Loggers(logging.getLogger("test.ratko_tl.client"))
        self._catch_up = catch_up
        self._no_updates = no_updates
        self._authorized = True
        self._updates_error = None
        self._sequential_updates = True
        self._event_handler_tasks = set()
        self._entity_cache_limit = 5000
        self._updates_queue = asyncio.Queue()
        self._message_box = MessageBox(self._log["messagebox"])
        self._mb_entity_cache = EntityCache()
        self.session = MemorySession()
        self.flood_sleep_threshold = 0
        self._connected = True
        self._sender = SimpleNamespace(
            _last_disconnect_duration=None,
            _disconnect_started_at=None,
        )
        self.me_result = _make_user(1, access_hash=1)
        self.me_error = None
        self.get_me_calls = 0
        self.catch_up_calls = 0
        self.rpc_handler = None

    def is_connected(self):
        return self._connected

    async def disconnect(self):
        self._connected = False

    def _save_states_and_entities(self):
        pass

    async def get_me(self):
        self.get_me_calls += 1
        if self.me_error is not None:
            raise self.me_error
        return self.me_result

    async def catch_up(self):
        self.catch_up_calls += 1
        await super().catch_up()

    async def __call__(self, request, flood_sleep_threshold=None):
        self.last_flood_sleep_threshold = flood_sleep_threshold
        return await self.rpc_handler(request)


class UpdateLoopAndReconnectTests(unittest.IsolatedAsyncioTestCase):
    # --- Fix 5 + Fix 6 integration in UpdateMethods ---

    async def test_update_loop_respects_flood_wait_seconds_for_account_and_channel(self):
        client = _DummyClient()
        client._message_box.set_state(
            tl.updates.State(pts=10, qts=0, date=_EPOCH_DT, seq=1, unread_count=0),
            reset=False,
        )
        client._message_box.try_set_channel_state(4242, 5)
        # Put channel in session only (NOT in _mb_entity_cache) to exercise Fix 6 too!
        client.session.process_entities(
            tl.contacts.ResolvedPeer(
                peer=tl.PeerChannel(4242),
                chats=[_make_channel(4242, access_hash=112233)],
                users=[],
            )
        )
        client._message_box.try_begin_get_diff(ENTRY_ACCOUNT, "test")
        client._message_box.try_begin_get_diff(4242, "test")

        seen = []

        async def fake_rpc(req):
            seen.append(type(req))
            if isinstance(req, fn.updates.GetDifferenceRequest):
                raise errors.FloodWaitError(req, capture=47)
            if isinstance(req, fn.updates.GetChannelDifferenceRequest):
                client._connected = False
                raise errors.FloodWaitError(req, capture=83)
            raise AssertionError(f"Unexpected request: {req!r}")

        client.rpc_handler = fake_rpc
        now_before = asyncio.get_running_loop().time()
        await client._update_loop()
        now_after = asyncio.get_running_loop().time()

        self.assertEqual(
            seen,
            [
                fn.updates.GetDifferenceRequest,
                fn.updates.GetChannelDifferenceRequest,
            ],
        )
        # Account deadline >= now_before + 47
        acct_dl = client._message_box.map[ENTRY_ACCOUNT].deadline
        self.assertGreaterEqual(acct_dl, now_before + 47.0 - 0.1)
        self.assertLessEqual(acct_dl, now_after + 47.0 + 0.5)

        # Channel hash resolved from session AND deadline >= now_before + 83
        self.assertEqual(client._mb_entity_cache.get(4242).hash, 112233)
        chan_dl = client._message_box.map[4242].deadline
        self.assertGreaterEqual(chan_dl, now_before + 83.0 - 0.1)
        self.assertLessEqual(chan_dl, now_after + 83.0 + 0.5)

    async def test_update_loop_catch_up_during_account_backoff_does_not_bypass_flood_wait(self):
        client = _DummyClient()
        client._message_box.set_state(
            tl.updates.State(pts=10, qts=0, date=_EPOCH_DT, seq=1, unread_count=0),
            reset=False,
        )
        client._message_box.try_begin_get_diff(ENTRY_ACCOUNT, "test")

        rpc_calls = []

        async def fake_rpc(req):
            rpc_calls.append(req)
            if len(rpc_calls) == 1:
                # Simulate a reconnect/catch_up pushing UpdatesTooLong right after FloodWait
                client._updates_queue.put_nowait(tl.UpdatesTooLong())
                raise errors.FloodWaitError(req, capture=60)
            raise AssertionError("Should not retry GetDifferenceRequest during active FloodWait")

        client.rpc_handler = fake_rpc

        real_wait_for = asyncio.wait_for
        observed_queue_timeouts = []

        async def spy_wait_for(coro, timeout):
            # After the FloodWait RPC and after UpdatesTooLong is dequeued & processed,
            # record the queue sleep timeout and stop the loop instead of waiting 60s.
            if rpc_calls and client._updates_queue.empty():
                observed_queue_timeouts.append(timeout)
                coro.close()
                client._connected = False
                raise asyncio.TimeoutError()
            return await real_wait_for(coro, timeout)

        with mock.patch("herokutl.client.updates.asyncio.wait_for", side_effect=spy_wait_for):
            await client._update_loop()

        self.assertEqual(len(rpc_calls), 1)
        self.assertIsInstance(rpc_calls[0], fn.updates.GetDifferenceRequest)
        self.assertEqual(len(observed_queue_timeouts), 1)
        self.assertGreaterEqual(observed_queue_timeouts[0], 55.0)
        self.assertNotIn(ENTRY_ACCOUNT, client._message_box.getting_diff_for)

    async def test_resolve_channel_hash_helper_uses_session(self):
        client = _DummyClient()
        client.session.process_entities(
            tl.contacts.ResolvedPeer(
                peer=tl.PeerChannel(9001),
                chats=[_make_channel(9001, access_hash=556677)],
                users=[],
            )
        )
        resolved = client._resolve_channel_hash(9001)
        self.assertIsInstance(resolved, Entity)
        self.assertEqual(resolved.id, 9001)
        self.assertEqual(resolved.hash, 556677)
        self.assertIsNone(client._resolve_channel_hash(9999))

        # session=None must return None cleanly
        client.session = None
        self.assertIsNone(client._resolve_channel_hash(9001))

    # --- Fix 7: _handle_auto_reconnect & MTProtoSender disconnect duration ---

    async def test_handle_auto_reconnect_brief_disconnect_catches_up(self):
        client = _DummyClient(catch_up=False, no_updates=False)
        client._sender._last_disconnect_duration = 5.0
        await client._handle_auto_reconnect()
        self.assertEqual(client.get_me_calls, 1)
        self.assertEqual(client.catch_up_calls, 1)
        self.assertIsInstance(client._updates_queue.get_nowait(), tl.UpdatesTooLong)

    async def test_handle_auto_reconnect_unrecorded_duration_catches_up(self):
        client = _DummyClient(catch_up=False, no_updates=False)
        client._sender._last_disconnect_duration = None
        client._sender._disconnect_started_at = None
        await client._handle_auto_reconnect()
        self.assertEqual(client.catch_up_calls, 1)

    async def test_handle_auto_reconnect_prolonged_disconnect_respects_catch_up_flag(self):
        # catch_up=False after long outage -> skip catch_up
        client_false = _DummyClient(catch_up=False, no_updates=False)
        client_false._sender._last_disconnect_duration = 300.0
        await client_false._handle_auto_reconnect()
        self.assertEqual(client_false.get_me_calls, 1)
        self.assertEqual(client_false.catch_up_calls, 0)

        # catch_up=True after long outage -> still catch_up
        client_true = _DummyClient(catch_up=True, no_updates=False)
        client_true._sender._last_disconnect_duration = 3600.0
        await client_true._handle_auto_reconnect()
        self.assertEqual(client_true.get_me_calls, 1)
        self.assertEqual(client_true.catch_up_calls, 1)

    async def test_handle_auto_reconnect_skips_when_no_updates_or_unauthenticated_or_error(self):
        # _no_updates=True -> skip even when catch_up=True
        c1 = _DummyClient(catch_up=True, no_updates=True)
        c1._sender._last_disconnect_duration = 2.0
        await c1._handle_auto_reconnect()
        self.assertEqual(c1.get_me_calls, 1)
        self.assertEqual(c1.catch_up_calls, 0)

        # get_me() returns None -> skip
        c2 = _DummyClient(catch_up=True, no_updates=False)
        c2.me_result = None
        await c2._handle_auto_reconnect()
        self.assertEqual(c2.catch_up_calls, 0)

        # get_me() raises -> handled, skip
        c3 = _DummyClient(catch_up=True, no_updates=False)
        c3.me_error = OSError("transient")
        await c3._handle_auto_reconnect()
        self.assertEqual(c3.catch_up_calls, 0)

    async def test_handle_auto_reconnect_snapshots_disconnect_duration_before_get_me(self):
        # Prolonged disconnect mutated to brief while get_me() is in flight -> still skips
        c_prolonged = _DummyClient(catch_up=False, no_updates=False)
        c_prolonged._sender._last_disconnect_duration = 300.0

        async def get_me_mutate_to_brief():
            c_prolonged.get_me_calls += 1
            c_prolonged._sender._last_disconnect_duration = 2.0
            return c_prolonged.me_result

        c_prolonged.get_me = get_me_mutate_to_brief
        await c_prolonged._handle_auto_reconnect()
        self.assertEqual(c_prolonged.get_me_calls, 1)
        self.assertEqual(c_prolonged.catch_up_calls, 0)

        # Brief disconnect mutated to prolonged while get_me() is in flight -> still catches up
        c_brief = _DummyClient(catch_up=False, no_updates=False)
        c_brief._sender._last_disconnect_duration = 5.0

        async def get_me_mutate_to_prolonged():
            c_brief.get_me_calls += 1
            c_brief._sender._last_disconnect_duration = 500.0
            return c_brief.me_result

        c_brief.get_me = get_me_mutate_to_prolonged
        await c_brief._handle_auto_reconnect()
        self.assertEqual(c_brief.get_me_calls, 1)
        self.assertEqual(c_brief.catch_up_calls, 1)

    async def test_mtprotosender_reconnect_records_duration_and_invokes_callback(self):
        callback_fired = asyncio.Event()
        observed = {}

        async def on_reconnect():
            observed["duration"] = sender._last_disconnect_duration
            observed["started"] = sender._disconnect_started_at
            callback_fired.set()

        sender = MTProtoSender(
            None,
            loggers=_Loggers(logging.getLogger("test.ratko_tl.sender")),
            retries=1,
            delay=0,
            auto_reconnect=True,
            auto_reconnect_callback=on_reconnect,
        )
        sender._user_connected = True
        sender._connection = SimpleNamespace(disconnect=mock.AsyncMock())
        sender._disconnect_started_at = time.monotonic() - 3.5

        with mock.patch.object(sender, "_connect", new=mock.AsyncMock()):
            await sender._reconnect(None)
            await asyncio.wait_for(callback_fired.wait(), timeout=2.0)

        self.assertIsNone(observed["started"])
        self.assertIsNotNone(observed["duration"])
        self.assertGreaterEqual(observed["duration"], 3.0)
        self.assertLess(observed["duration"], 10.0)


if __name__ == "__main__":
    unittest.main()
