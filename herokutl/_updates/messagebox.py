"""
This module deals with correct handling of updates, including gaps, and knowing when the code
should "get difference" (the set of updates that the client should know by now minus the set
of updates that it actually knows).

Each chat has its own [`Entry`] in the [`MessageBox`] (this `struct` is the "entry point").
At any given time, the message box may be either getting difference for them (entry is in
[`MessageBox::getting_diff_for`]) or not. If not getting difference, a possible gap may be
found for the updates (entry is in [`MessageBox::possible_gaps`]). Otherwise, the entry is
on its happy path.

Gaps are cleared when they are either resolved on their own (by waiting for a short time)
or because we got the difference for the corresponding entry.

While there are entries for which their difference must be fetched,
[`MessageBox::check_deadlines`] will always return [`Instant::now`], since "now" is the time
to get the difference.
"""

import asyncio
import datetime
import time
import logging
import typing
from enum import Enum
from .session import SessionState, ChannelState, Entity, EntityType
from ..tl import types as tl, functions as fn
from ..helpers import get_running_loop

# Telegram sends `seq` equal to `0` when "it doesn't matter", so we use that value too.
NO_SEQ = 0

# See https://core.telegram.org/method/updates.getChannelDifference.
BOT_CHANNEL_DIFF_LIMIT = 100000
USER_CHANNEL_DIFF_LIMIT = 100

# > It may be useful to wait up to 0.5 seconds
POSSIBLE_GAP_TIMEOUT = 0.5

# After how long without updates the client will "timeout".
#
# When this timeout occurs, the client will attempt to fetch updates by itself, ignoring all the
# updates that arrive in the meantime. After all updates are fetched when this happens, the
# client will resume normal operation, and the timeout will reset.
#
# Documentation recommends 15 minutes without updates (https://core.telegram.org/api/updates).
NO_UPDATES_TIMEOUT = 15 * 60

# Initial delay (in seconds) before retrying a failed getDifference / getChannelDifference,
# doubling on consecutive transient failures up to NO_UPDATES_TIMEOUT.
DIFF_RETRY_BASE_DELAY = 15.0


# object() but with a tag to make it easier to debug
class Sentinel:
    __slots__ = ("tag",)

    def __init__(self, tag=None):
        self.tag = tag or "_"

    def __repr__(self):
        return self.tag


# Entry "enum".
# Account-wide `pts` includes private conversations (one-to-one) and small group chats.
ENTRY_ACCOUNT = Sentinel("ACCOUNT")
# Account-wide `qts` includes only "secret" one-to-one chats.
ENTRY_SECRET = Sentinel("SECRET")
# Integers will be Channel-specific `pts`, and includes "megagroup", "broadcast" and "supergroup" channels.

# Python's logging doesn't define a TRACE level. Pick halfway between DEBUG and NOTSET.
# We don't define a name for this as libraries shouldn't do that though.
LOG_LEVEL_TRACE = (logging.DEBUG - logging.NOTSET) // 2

_sentinel = Sentinel()


def next_updates_deadline():
    return get_running_loop().time() + NO_UPDATES_TIMEOUT


_EPOCH = datetime.datetime(*time.gmtime(0)[:6]).replace(tzinfo=datetime.timezone.utc)


def epoch():
    return _EPOCH


class GapError(ValueError):
    def __repr__(self):
        return "GapError()"


class PrematureEndReason(Enum):
    TEMPORARY_SERVER_ISSUES = "tmp"
    BANNED = "ban"


# Represents the information needed to correctly handle a specific `tl::enums::Update`.
class PtsInfo:
    __slots__ = ("pts", "pts_count", "entry")

    def __init__(self, pts: int, pts_count: int, entry: object):
        self.pts = pts
        self.pts_count = pts_count
        self.entry = entry

    @classmethod
    def from_update(cls, update):
        pts = getattr(update, "pts", None)
        if pts:
            pts_count = getattr(update, "pts_count", None) or 0
            try:
                entry = update.message.peer_id.channel_id
            except AttributeError:
                entry = getattr(update, "channel_id", None) or ENTRY_ACCOUNT
            return cls(pts=pts, pts_count=pts_count, entry=entry)

        qts = getattr(update, "qts", None)
        if qts:
            return cls(pts=qts, pts_count=1, entry=ENTRY_SECRET)

        return None

    def __repr__(self):
        return (
            f"PtsInfo(pts={self.pts}, pts_count={self.pts_count}, entry={self.entry})"
        )


# The state of a particular entry in the message box.
class State:
    __slots__ = ("pts", "deadline")

    def __init__(
        self,
        # Current local persistent timestamp.
        pts: int,
        # Next instant when we would get the update difference if no updates arrived before then.
        deadline: float,
    ):
        self.pts = pts
        self.deadline = deadline

    def __repr__(self):
        return f"State(pts={self.pts}, deadline={self.deadline})"


# > ### Recovering gaps
# > […] Manually obtaining updates is also required in the following situations:
# > • Loss of sync: a gap was found in `seq` / `pts` / `qts` (as described above).
# >   It may be useful to wait up to 0.5 seconds in this situation and abort the sync in case a new update
# >   arrives, that fills the gap.
#
# This is really easy to trigger by spamming messages in a channel (with as little as 3 members works), because
# the updates produced by the RPC request take a while to arrive (whereas the read update comes faster alone).
class PossibleGap:
    __slots__ = ("deadline", "updates")

    def __init__(
        self,
        deadline: float,
        # Pending updates (those with a larger PTS, producing the gap which may later be filled).
        updates: list,  # of updates
    ):
        self.deadline = deadline
        self.updates = updates

    def __repr__(self):
        return (
            f"PossibleGap(deadline={self.deadline}, update_count={len(self.updates)})"
        )


# Represents a "message box" (event `pts` for a specific entry).
#
# See https://core.telegram.org/api/updates#message-related-event-sequences.
class MessageBox:
    __slots__ = (
        "_log",
        "map",
        "date",
        "seq",
        "next_deadline",
        "possible_gaps",
        "getting_diff_for",
        "_diff_retry_counts",
        "_diff_backoff_until",
    )

    def __init__(
        self,
        log,
        # Map each entry to their current state.
        map: dict = _sentinel,  # entry -> state
        # Additional fields beyond PTS needed by `ENTRY_ACCOUNT`.
        date: datetime.datetime = epoch() + datetime.timedelta(seconds=1),
        seq: int = NO_SEQ,
        # Holds the entry with the closest deadline (optimization to avoid recalculating the minimum deadline).
        next_deadline: object = None,  # entry
        # Which entries have a gap and may soon trigger a need to get difference.
        #
        # If a gap is found, stores the required information to resolve it (when should it timeout and what updates
        # should be held in case the gap is resolved on its own).
        #
        # Not stored directly in `map` as an optimization (else we would need another way of knowing which entries have
        # a gap in them).
        possible_gaps: dict = _sentinel,  # entry -> possiblegap
        # For which entries are we currently getting difference.
        getting_diff_for: set = _sentinel,  # entry
    ):
        self._log = log
        self.map = {} if map is _sentinel else map
        self.date = date
        self.seq = seq
        self.next_deadline = next_deadline
        self.possible_gaps = {} if possible_gaps is _sentinel else possible_gaps
        self.getting_diff_for = (
            set() if getting_diff_for is _sentinel else getting_diff_for
        )
        self._diff_retry_counts: dict[object, int] = {}
        self._diff_backoff_until: dict[object, float] = {}

        if self.map and self.next_deadline not in self.map:
            self._recompute_next_deadline()

        if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
            self._trace("MessageBox initialized")

    def _recompute_next_deadline(self):
        if not self.map:
            self.next_deadline = None
        else:
            self.next_deadline = min(
                self.map.items(), key=lambda entry_state: entry_state[1].deadline
            )[0]

    @staticmethod
    def _backoff_key(entry: object) -> object:
        return ENTRY_ACCOUNT if entry in (ENTRY_ACCOUNT, ENTRY_SECRET) else entry

    def _is_in_backoff(
        self, entry: object, now: typing.Optional[float] = None
    ) -> bool:
        key = self._backoff_key(entry)
        until = self._diff_backoff_until.get(key)
        if until is None:
            return False
        if now is None:
            now = get_running_loop().time()
        if now < until:
            return True
        self._diff_backoff_until.pop(key, None)
        return False

    def _clear_diff_backoff(self, entry: object) -> None:
        key = self._backoff_key(entry)
        self._diff_retry_counts.pop(key, None)
        self._diff_backoff_until.pop(key, None)

    def _next_retry_delay(
        self, entry: object, retry_after: typing.Optional[float] = None
    ) -> float:
        key = self._backoff_key(entry)
        count = self._diff_retry_counts.get(key, 0)
        backoff = min(
            DIFF_RETRY_BASE_DELAY * (2 ** min(count, 10)),
            float(NO_UPDATES_TIMEOUT),
        )
        self._diff_retry_counts[key] = count + 1
        if retry_after is not None:
            return max(backoff, float(retry_after))
        return backoff

    def reset(self):
        self.map.clear()
        self.date = epoch() + datetime.timedelta(seconds=1)
        self.seq = NO_SEQ
        self.next_deadline = None
        self.possible_gaps.clear()
        self.getting_diff_for.clear()
        self._diff_retry_counts.clear()
        self._diff_backoff_until.clear()

    def _trace(self, msg, *args, **kwargs):
        # Calls to trace can't really be removed beforehand without some dark magic.
        # So every call to trace is prefixed with `if __debug__` and gated on
        # `isEnabledFor(LOG_LEVEL_TRACE)` to avoid formatting/logging overhead
        # when trace logging is disabled.
        if not self._log.isEnabledFor(LOG_LEVEL_TRACE):
            return
        self._log.log(
            LOG_LEVEL_TRACE,
            "Current MessageBox state: seq = %r, date = %s, map = %r",
            self.seq,
            self.date.isoformat(),
            self.map,
        )
        self._log.log(LOG_LEVEL_TRACE, msg, *args, **kwargs)

    # region Creation, querying, and setting base state.

    def load(self, session_state, channel_states):
        """
        Create a [`MessageBox`] from a previously known update state.
        """
        if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
            self._trace(
                "Loading MessageBox with session_state = %r, channel_states = %r",
                session_state,
                channel_states,
            )

        deadline = next_updates_deadline()

        self.map.clear()
        if session_state.pts != NO_SEQ:
            self.map[ENTRY_ACCOUNT] = State(pts=session_state.pts, deadline=deadline)
        if session_state.qts != NO_SEQ:
            self.map[ENTRY_SECRET] = State(pts=session_state.qts, deadline=deadline)
        self.map.update(
            (s.channel_id, State(pts=s.pts, deadline=deadline)) for s in channel_states
        )

        self.date = datetime.datetime.fromtimestamp(
            session_state.date, tz=datetime.timezone.utc
        )
        self.seq = session_state.seq
        self.possible_gaps.clear()
        self.getting_diff_for.clear()
        self._diff_retry_counts.clear()
        self._diff_backoff_until.clear()
        self._recompute_next_deadline()

    def session_state(self):
        """
        Return the current state.

        This should be used for persisting the state.
        """
        return dict(
            pts=self.map[ENTRY_ACCOUNT].pts if ENTRY_ACCOUNT in self.map else NO_SEQ,
            qts=self.map[ENTRY_SECRET].pts if ENTRY_SECRET in self.map else NO_SEQ,
            date=self.date,
            seq=self.seq,
        ), {id: state.pts for id, state in self.map.items() if isinstance(id, int)}

    def is_empty(self) -> bool:
        """
        Return true if the message box is empty and has no state yet.
        """
        return ENTRY_ACCOUNT not in self.map

    def check_deadlines(self):
        """
        Return the next deadline when receiving updates should timeout.

        If a deadline expired, the corresponding entries will be marked as needing to get its difference.
        While there are entries pending of getting their difference, this method returns the current instant.
        """
        now = get_running_loop().time()

        if self.getting_diff_for:
            return now

        deadline = now + NO_UPDATES_TIMEOUT

        # Most of the time there will be zero or one gap in flight so finding the minimum is cheap.
        if self.possible_gaps:
            deadline = min(
                deadline, *(gap.deadline for gap in self.possible_gaps.values())
            )
        if self.map and self.next_deadline not in self.map:
            self._recompute_next_deadline()
        if self.next_deadline in self.map:
            deadline = min(deadline, self.map[self.next_deadline].deadline)

        # asyncio's loop time precision only seems to be about 3 decimal places, so it's possible that
        # we find the same number again on repeated calls. Without the "or equal" part we would log the
        # timeout for updates several times (it also makes sense to get difference if now is the deadline).
        if now >= deadline:
            # Check all expired entries and add them to the list that needs getting difference,
            # deferring any entry still within an active backoff / FloodWait window.
            dropped_backed_off = False
            for entry, gap in list(self.possible_gaps.items()):
                if now >= gap.deadline:
                    if self._is_in_backoff(entry, now):
                        self.possible_gaps.pop(entry, None)
                        dropped_backed_off = True
                    else:
                        self.getting_diff_for.add(entry)

            bumped_map_deadline = False
            for entry, state in self.map.items():
                if now >= state.deadline:
                    if self._is_in_backoff(entry, now):
                        state.deadline = self._diff_backoff_until[
                            self._backoff_key(entry)
                        ]
                        bumped_map_deadline = True
                    else:
                        self.getting_diff_for.add(entry)

            if bumped_map_deadline:
                self._recompute_next_deadline()

            if self.getting_diff_for:
                if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
                    self._trace(
                        "Deadlines met, now getting diff for %r", self.getting_diff_for
                    )

                # When extending `getting_diff_for`, it's important to have the moral equivalent of
                # `begin_get_diff` (that is, clear possible gaps if we're now getting difference).
                for entry in self.getting_diff_for:
                    self.possible_gaps.pop(entry, None)
            elif dropped_backed_off or bumped_map_deadline:
                # All expired deadlines belonged to backed-off entries; recompute the
                # next future deadline so callers sleep instead of busy-looping.
                deadline = now + NO_UPDATES_TIMEOUT
                if self.possible_gaps:
                    deadline = min(
                        deadline,
                        *(gap.deadline for gap in self.possible_gaps.values()),
                    )
                if self.next_deadline in self.map:
                    deadline = min(deadline, self.map[self.next_deadline].deadline)

        return deadline

    # Reset the deadline for the periods without updates for the given entries.
    #
    # It also updates the next deadline time to reflect the new closest deadline.
    def reset_deadlines(self, entries, deadline):
        if not entries:
            return
        for entry in entries:
            if entry not in self.map:
                raise RuntimeError(
                    "Called reset_deadline on an entry for which we do not have state"
                )
            self.map[entry].deadline = deadline

        if self.next_deadline not in self.map or self.next_deadline in entries:
            # If the updated deadline was the closest one (or next_deadline was invalid),
            # recalculate the new minimum.
            self._recompute_next_deadline()
        elif deadline < self.map[self.next_deadline].deadline:
            # If the updated deadline is smaller than the next deadline, change the next deadline to be the new one.
            # Any entry will do, so the one from the last iteration is fine.
            self.next_deadline = entry
        # else an unrelated deadline was updated, so the closest one remains unchanged.

    # Convenience to reset a channel's deadline, with optional timeout.
    def reset_channel_deadline(self, channel_id, timeout):
        self.reset_deadlines(
            {channel_id}, get_running_loop().time() + (timeout or NO_UPDATES_TIMEOUT)
        )

    # Sets the update state.
    #
    # Should be called right after login if [`MessageBox::new`] was used, otherwise undesirable
    # updates will be fetched.
    def set_state(self, state, reset=True):
        if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
            self._trace("Setting state %s", state)

        deadline = next_updates_deadline()

        if state.pts != NO_SEQ or not reset:
            self.map[ENTRY_ACCOUNT] = State(pts=state.pts, deadline=deadline)
        else:
            self.map.pop(ENTRY_ACCOUNT, None)

        # Telegram seems to use the `qts` for bot accounts, but while applying difference,
        # it might be reset back to 0. See issue #3873 for more details.
        #
        # During login, a value of zero would mean the `pts` is unknown,
        # so the map shouldn't contain that entry.
        # But while applying difference, if the value is zero, it (probably)
        # truly means that's what should be used (hence the `reset` flag).
        if state.qts != NO_SEQ or not reset:
            self.map[ENTRY_SECRET] = State(pts=state.qts, deadline=deadline)
        else:
            self.map.pop(ENTRY_SECRET, None)

        self.date = state.date
        self.seq = state.seq
        self._recompute_next_deadline()

    # Like [`MessageBox::set_state`], but for channels. Useful when getting dialogs.
    #
    # The update state will only be updated if no entry was known previously.
    def try_set_channel_state(self, id, pts):
        if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
            self._trace("Trying to set channel state for %r: %r", id, pts)

        if id not in self.map:
            deadline = next_updates_deadline()
            self.map[id] = State(pts=pts, deadline=deadline)
            if self.next_deadline not in self.map:
                self._recompute_next_deadline()
            elif deadline < self.map[self.next_deadline].deadline:
                self.next_deadline = id

    # Try to begin getting difference for the given entry.
    # Fails if the entry does not have a previously-known state that can be used to get its difference.
    #
    # Clears any previous gaps.
    def try_begin_get_diff(self, entry, reason):
        if entry not in self.map:
            # Won't actually be able to get difference for this entry if we don't have a pts to start off from.
            if entry in self.possible_gaps:
                raise RuntimeError(
                    "Should not have a possible_gap for an entry not in the state map"
                )

            if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
                self._trace(
                    "Should get difference for %r because %s but cannot due to missing hash",
                    entry,
                    reason,
                )
            return

        if self._is_in_backoff(entry):
            self.possible_gaps.pop(entry, None)
            self._log.debug(
                "Deferring get difference for %r because %s (active backoff until %.3f)",
                entry,
                reason,
                self._diff_backoff_until[self._backoff_key(entry)],
            )
            return

        if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
            self._trace("Marking %r as needing difference because %s", entry, reason)
        self.getting_diff_for.add(entry)
        self.possible_gaps.pop(entry, None)

    # Finish getting difference for the given entry.
    #
    # It also resets the deadline.
    def end_get_diff(self, entry):
        try:
            self.getting_diff_for.remove(entry)
        except KeyError:
            raise RuntimeError(
                "Called end_get_diff on an entry which was not getting diff for"
            )

        if entry in self.map:
            self.reset_deadlines({entry}, next_updates_deadline())
        assert (
            entry not in self.possible_gaps
        ), "gaps shouldn't be created while getting difference"

    # endregion Creation, querying, and setting base state.

    # region "Normal" updates flow (processing and detection of gaps).

    # Process an update and return what should be done with it.
    #
    # Updates corresponding to entries for which their difference is currently being fetched
    # will be ignored. While according to the [updates' documentation]:
    #
    # > Implementations [have] to postpone updates received via the socket while
    # > filling gaps in the event and `Update` sequences, as well as avoid filling
    # > gaps in the same sequence.
    #
    # In practice, these updates should have also been retrieved through getting difference.
    #
    # [updates documentation] https://core.telegram.org/api/updates
    def process_updates(
        self,
        updates,
        chat_hashes,
        result,  # out list of updates; returns list of user, chat, or raise if gap
    ):

        # v1 has never sent updates produced by the client itself to the handlers.
        # However proper update handling requires those to be processed.
        # This is an ugly workaround for that.
        self_outgoing = getattr(updates, "_self_outgoing", False)
        real_result = result
        result = []

        date = getattr(updates, "date", None)
        seq = getattr(updates, "seq", None)
        seq_start = getattr(updates, "seq_start", None)
        users = getattr(updates, "users", None) or []
        chats = getattr(updates, "chats", None) or []

        if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
            self._trace(
                "Processing updates with seq = %r, seq_start = %r, date = %s: %s",
                seq,
                seq_start,
                date.isoformat() if date else None,
                updates,
            )

        if date is None:
            # updatesTooLong is the only one with no date (we treat it as a gap)
            self.try_begin_get_diff(ENTRY_ACCOUNT, "received updatesTooLong")
            raise GapError
        if seq is None:
            seq = NO_SEQ
        if seq_start is None:
            seq_start = seq

        # updateShort is the only update which cannot be dispatched directly but doesn't have 'updates' field
        updates = getattr(updates, "updates", None) or [
            updates.update if isinstance(updates, tl.UpdateShort) else updates
        ]

        for u in updates:
            u._self_outgoing = self_outgoing

        # > For all the other [not `updates` or `updatesCombined`] `Updates` type constructors
        # > there is no need to check `seq` or change a local state.
        if seq_start != NO_SEQ:
            if self.seq + 1 > seq_start:
                # Skipping updates that were already handled
                if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
                    self._trace(
                        "Skipping updates as they should have already been handled"
                    )
                return (users, chats)
            elif self.seq + 1 < seq_start:
                # Gap detected
                self.try_begin_get_diff(ENTRY_ACCOUNT, "detected gap")
                raise GapError
            # else apply

        def _sort_gaps(update):
            pts = PtsInfo.from_update(update)
            return pts.pts - pts.pts_count if pts else 0

        reset_deadlines = set()  # temporary buffer

        result.extend(
            filter(
                None,
                (
                    self.apply_pts_info(u, reset_deadlines=reset_deadlines)
                    # Telegram can send updates out of order (e.g. ReadChannelInbox first
                    # and then NewChannelMessage, both with the same pts, but the count is
                    # 0 and 1 respectively), so we sort them first.
                    for u in sorted(updates, key=_sort_gaps)
                ),
            )
        )

        self.reset_deadlines(reset_deadlines, next_updates_deadline())

        if self.possible_gaps:
            if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
                self._trace(
                    "Trying to re-apply %r possible gaps", len(self.possible_gaps)
                )

            # For each update in possible gaps, see if the gap has been resolved already.
            for key in list(self.possible_gaps.keys()):
                self.possible_gaps[key].updates.sort(key=_sort_gaps)

                for _ in range(len(self.possible_gaps[key].updates)):
                    update = self.possible_gaps[key].updates.pop(0)

                    # If this fails to apply, it will get re-inserted at the end.
                    # All should fail, so the order will be preserved (it would've cycled once).
                    update = self.apply_pts_info(update, reset_deadlines=None)
                    if update:
                        result.append(update)
                        if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
                            self._trace(
                                "Resolved gap with %r: %s",
                                PtsInfo.from_update(update),
                                update,
                            )

            # Clear now-empty gaps.
            self.possible_gaps = {
                entry: gap for entry, gap in self.possible_gaps.items() if gap.updates
            }

        real_result.extend(u for u in result if not u._self_outgoing)

        if result and not self.possible_gaps:
            # > If the updates were applied, local *Updates* state must be updated
            # > with `seq` (unless it's 0) and `date` from the constructor.
            if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
                self._trace("Updating seq as all updates were applied")
            if date != epoch():
                self.date = date
            if seq != NO_SEQ:
                self.seq = seq

        return (users, chats)

    # Tries to apply the input update if its `PtsInfo` follows the correct order.
    #
    # If the update can be applied, it is returned; otherwise, the update is stored in a
    # possible gap (unless it was already handled or would be handled through getting
    # difference) and `None` is returned.
    def apply_pts_info(
        self,
        update,
        *,
        reset_deadlines,
    ):
        # This update means we need to call getChannelDifference to get the updates from the channel
        if isinstance(update, tl.UpdateChannelTooLong):
            self.try_begin_get_diff(update.channel_id, "received updateChannelTooLong")
            return None

        pts = PtsInfo.from_update(update)
        if not pts:
            # No pts means that the update can be applied in any order.
            if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
                self._trace(
                    "No pts in update, so it can be applied in any order: %s", update
                )
            return update

        if pts.entry in self.getting_diff_for:
            # Note: early returning here also prevents gap from being inserted (which they should
            # not be while getting difference).
            if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
                self._trace(
                    "Skipping update with %r as its difference is being fetched", pts
                )
            return None

        if pts.entry in self.map:
            local_pts = self.map[pts.entry].pts
            if local_pts + pts.pts_count > pts.pts:
                # Ignore
                if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
                    self._trace(
                        "Skipping update since local pts %r > %r: %s",
                        local_pts,
                        pts,
                        update,
                    )
                return None
            elif local_pts + pts.pts_count < pts.pts:
                # Possible gap
                if self._is_in_backoff(pts.entry):
                    if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
                        self._trace(
                            "Dropping gapped update with %r while entry is in diff backoff: %s",
                            pts,
                            update,
                        )
                    return None
                # TODO store chats too?
                if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
                    self._trace(
                        "Possible gap since local pts %r < %r: %s",
                        local_pts,
                        pts,
                        update,
                    )
                if pts.entry not in self.possible_gaps:
                    self.possible_gaps[pts.entry] = PossibleGap(
                        deadline=get_running_loop().time() + POSSIBLE_GAP_TIMEOUT,
                        updates=[],
                    )

                self.possible_gaps[pts.entry].updates.append(update)
                return None
            else:
                # Apply
                if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
                    self._trace(
                        "Applying update pts since local pts %r = %r: %s",
                        local_pts,
                        pts,
                        update,
                    )

        # As soon as we accept a live update related to messages (has `PtsInfo`),
        # the "no updates" period for that entry is reset unless it is currently
        # waiting on a diff-retry backoff / FloodWait deadline.
        if (
            reset_deadlines is not None
            and self._backoff_key(pts.entry) not in self._diff_retry_counts
        ):
            reset_deadlines.add(pts.entry)

        # In a channel, we may immediately receive:
        # * ReadChannelInbox (pts = X, pts_count = 0)
        # * NewChannelMessage (pts = X, pts_count = 1)
        #
        # Notice how both `pts` are the same. If they were to be applied out of order, the first
        # one however would've triggered a gap because `local_pts` + `pts_count` of 0 would be
        # less than `remote_pts`. So there is no risk by setting the `local_pts` to match the
        # `remote_pts` here of missing the new message.
        #
        # The message would however be lost if we initialized the pts with the first one, since
        # the second one would appear "already handled". To prevent this we set the pts to be
        # one less when the count is 0 (which might be wrong and trigger a gap later on, but is
        # unlikely). This will prevent us from losing updates in the unlikely scenario where these
        # two updates arrive in different packets (and therefore couldn't be sorted beforehand).
        if pts.entry in self.map:
            self.map[pts.entry].pts = pts.pts
        else:
            # When a chat is migrated to a megagroup, the first update can be a `ReadChannelInbox`
            # with `pts = 1, pts_count = 0` followed by a `NewChannelMessage` with `pts = 2, pts_count=1`.
            # Note how the `pts` for the message is 2 and not 1 unlike the case described before!
            # This is likely because the `pts` cannot be 0 (or it would fail with PERSISTENT_TIMESTAMP_EMPTY),
            # which forces the first update to be 1. But if we got difference with 1 and the second update
            # also used 1, we would miss it, so Telegram probably uses 2 to work around that.
            deadline = next_updates_deadline()
            self.map[pts.entry] = State(
                pts=(pts.pts - (0 if pts.pts_count else 1)) or 1,
                deadline=deadline,
            )
            if self.next_deadline not in self.map:
                self._recompute_next_deadline()
            elif deadline < self.map[self.next_deadline].deadline:
                self.next_deadline = pts.entry

        return update

    # endregion "Normal" updates flow (processing and detection of gaps).

    # region Getting and applying account difference.

    # Return the request that needs to be made to get the difference, if any.
    def get_difference(self):
        for entry in (ENTRY_ACCOUNT, ENTRY_SECRET):
            if entry in self.getting_diff_for:
                if entry not in self.map:
                    raise RuntimeError(
                        "Should not try to get difference for an entry without known state"
                    )

                gd = fn.updates.GetDifferenceRequest(
                    pts=self.map[ENTRY_ACCOUNT].pts,
                    pts_total_limit=None,
                    date=self.date,
                    qts=(
                        self.map[ENTRY_SECRET].pts
                        if ENTRY_SECRET in self.map
                        else NO_SEQ
                    ),
                )
                if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
                    self._trace("Requesting account difference %s", gd)
                return gd

        return None

    # Similar to [`MessageBox::process_updates`], but using the result from getting difference.
    def apply_difference(
        self,
        diff,
        chat_hashes,
    ):
        if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
            self._trace("Applying account difference %s", diff)

        finish = None
        result = None

        if isinstance(diff, tl.updates.DifferenceEmpty):
            finish = True
            self.date = diff.date
            self.seq = diff.seq
            result = [], [], []
        elif isinstance(diff, tl.updates.Difference):
            finish = True
            chat_hashes.extend(diff.users, diff.chats)
            result = self.apply_difference_type(diff, chat_hashes)
        elif isinstance(diff, tl.updates.DifferenceSlice):
            finish = False
            chat_hashes.extend(diff.users, diff.chats)
            result = self.apply_difference_type(diff, chat_hashes)
        elif isinstance(diff, tl.updates.DifferenceTooLong):
            finish = True
            if ENTRY_ACCOUNT in self.map:
                self.map[ENTRY_ACCOUNT].pts = (
                    diff.pts
                )  # the deadline will be reset once the diff ends
            result = [], [], []

        if result is not None:
            self._clear_diff_backoff(ENTRY_ACCOUNT)

        if finish:
            account = ENTRY_ACCOUNT in self.getting_diff_for
            secret = ENTRY_SECRET in self.getting_diff_for

            if not account and not secret:
                raise RuntimeError(
                    "Should not be applying the difference when neither account or secret was diff was active"
                )

            # Both may be active if both expired at the same time.
            if account:
                self.end_get_diff(ENTRY_ACCOUNT)
            if secret:
                self.end_get_diff(ENTRY_SECRET)

        return result

    def apply_difference_type(
        self,
        diff,
        chat_hashes,
    ):
        old_account_pts = (
            self.map[ENTRY_ACCOUNT].pts if ENTRY_ACCOUNT in self.map else None
        )
        old_secret_qts = (
            self.map[ENTRY_SECRET].pts if ENTRY_SECRET in self.map else None
        )
        state = getattr(diff, "intermediate_state", None) or diff.state
        self.set_state(state, reset=False)
        chat_hashes.extend(diff.users, diff.chats)

        # Partition diff.other_updates:
        # - Same-entry (ENTRY_ACCOUNT / ENTRY_SECRET) PTS updates cannot go through
        #   process_updates/apply_pts_info because ENTRY_ACCOUNT/ENTRY_SECRET are still
        #   in getting_diff_for, their local pts was already advanced by set_state(),
        #   and diff.new_messages create PTS holes in diff.other_updates.
        # - Foreign-entry (channel) updates, UpdateChannelTooLong, and PTS-less updates
        #   continue through process_updates as usual.
        same_entry_updates = []
        foreign_updates = []
        for u in diff.other_updates:
            pts_info = PtsInfo.from_update(u)
            if pts_info is not None and pts_info.entry in (
                ENTRY_ACCOUNT,
                ENTRY_SECRET,
            ):
                old_val = (
                    old_account_pts
                    if pts_info.entry == ENTRY_ACCOUNT
                    else old_secret_qts
                )
                if (
                    old_val is None
                    or pts_info.pts > old_val
                    or (pts_info.pts_count == 0 and pts_info.pts >= old_val)
                ):
                    same_entry_updates.append(u)
            else:
                foreign_updates.append(u)

        updates = list(same_entry_updates)
        if foreign_updates:
            self.process_updates(
                tl.Updates(
                    updates=foreign_updates,
                    users=diff.users,
                    chats=diff.chats,
                    date=epoch(),
                    seq=NO_SEQ,  # this way date is not used
                ),
                chat_hashes,
                updates,
            )

        updates.extend(
            tl.UpdateNewMessage(
                message=m,
                pts=NO_SEQ,
                pts_count=NO_SEQ,
            )
            for m in diff.new_messages
        )
        updates.extend(
            tl.UpdateNewEncryptedMessage(
                message=m,
                qts=NO_SEQ,
            )
            for m in diff.new_encrypted_messages
        )

        return updates, diff.users, diff.chats

    def end_difference(self, retry_after: typing.Optional[float] = None):
        if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
            self._trace("Ending account difference")

        account = ENTRY_ACCOUNT in self.getting_diff_for
        secret = ENTRY_SECRET in self.getting_diff_for

        if not account and not secret:
            raise RuntimeError(
                "Should not be ending get difference when neither account or secret was diff was active"
            )

        now = get_running_loop().time()
        # Both may be active if both expired at the same time; a single GetDifferenceRequest
        # serves both ENTRY_ACCOUNT and ENTRY_SECRET, so share one backoff step across both.
        if account:
            self.end_get_diff(ENTRY_ACCOUNT)
        if secret:
            self.end_get_diff(ENTRY_SECRET)

        delay = self._next_retry_delay(ENTRY_ACCOUNT, retry_after=retry_after)
        deadline = now + delay
        self._diff_backoff_until[ENTRY_ACCOUNT] = deadline

        entries_to_reset = set()
        for entry in (ENTRY_ACCOUNT, ENTRY_SECRET):
            self.possible_gaps.pop(entry, None)
            if entry in self.map:
                entries_to_reset.add(entry)
        if entries_to_reset:
            self.reset_deadlines(entries_to_reset, deadline)

    # endregion Getting and applying account difference.

    # region Getting and applying channel difference.

    # Return the request that needs to be made to get a channel's difference, if any.
    @staticmethod
    def _is_valid_channel_entity(entity, channel_id):
        return (
            isinstance(entity, Entity)
            and entity.ty
            in (
                EntityType.CHANNEL,
                EntityType.MEGAGROUP,
                EntityType.GIGAGROUP,
                EntityType.COMMUNITY,
            )
            and entity.id == channel_id
            and isinstance(entity.hash, int)
            and not isinstance(entity.hash, bool)
            and entity.hash != 0
        )

    @classmethod
    def _get_channel_entity(cls, chat_hashes, channel_id):
        get_channel = getattr(chat_hashes, "get_channel", None)
        if callable(get_channel):
            entity = get_channel(channel_id)
        else:
            try:
                entity = chat_hashes.get(channel_id, EntityType.CHANNEL)
            except TypeError:
                entity = chat_hashes.get(channel_id)
        return entity if cls._is_valid_channel_entity(entity, channel_id) else None

    def get_channel_difference(
        self,
        chat_hashes,
        resolve_channel_hash=None,
    ):
        entry = next((id for id in self.getting_diff_for if isinstance(id, int)), None)
        if not entry:
            return None

        packed = self._get_channel_entity(chat_hashes, entry)
        if not packed and resolve_channel_hash is not None:
            try:
                resolved = resolve_channel_hash(entry)
            except Exception:
                resolved = None
            if self._is_valid_channel_entity(resolved, entry):
                chat_hashes.put(resolved)
                packed = resolved
            elif (
                isinstance(resolved, int)
                and not isinstance(resolved, bool)
                and resolved
            ):
                packed = Entity(EntityType.CHANNEL, entry, resolved)
                chat_hashes.put(packed)
            else:
                packed = self._get_channel_entity(chat_hashes, entry)

        if not packed:
            # Cannot get channel difference as we're missing its hash
            self._log.warning(
                "Cannot get channel difference for %r: missing access_hash; dropping channel state",
                entry,
            )
            self.end_get_diff(entry)
            # Remove the outdated `pts` entry from the map so that the next update can correct
            # it. Otherwise, it will spam that the access hash is missing.
            self.map.pop(entry, None)
            self._clear_diff_backoff(entry)
            if self.next_deadline == entry or (
                self.map and self.next_deadline not in self.map
            ):
                self._recompute_next_deadline()
            return None

        state = self.map.get(entry)
        if not state:
            raise RuntimeError(
                "Should not try to get difference for an entry without known state"
            )

        gd = fn.updates.GetChannelDifferenceRequest(
            force=False,
            channel=tl.InputChannel(packed.id, packed.hash),
            filter=tl.ChannelMessagesFilterEmpty(),
            pts=state.pts,
            limit=(
                BOT_CHANNEL_DIFF_LIMIT
                if chat_hashes.self_bot
                else USER_CHANNEL_DIFF_LIMIT
            ),
        )
        if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
            self._trace("Requesting channel difference %s", gd)
        return gd

    # Similar to [`MessageBox::process_updates`], but using the result from getting difference.
    def apply_channel_difference(
        self,
        request,
        diff,
        chat_hashes,
    ):
        entry = request.channel.channel_id
        if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
            self._trace("Applying channel difference for %r: %s", entry, diff)

        self.possible_gaps.pop(entry, None)

        if isinstance(diff, tl.updates.ChannelDifferenceEmpty):
            self._clear_diff_backoff(entry)
            self.end_get_diff(entry)
            if entry in self.map:
                self.map[entry].pts = diff.pts
                self.reset_channel_deadline(entry, diff.timeout)
            return [], [], []
        elif isinstance(diff, tl.updates.ChannelDifferenceTooLong):
            self._clear_diff_backoff(entry)
            self.end_get_diff(entry)
            dialog_pts = getattr(diff.dialog, "pts", None)
            if dialog_pts is not None and entry in self.map:
                self.map[entry].pts = dialog_pts
            chat_hashes.extend(diff.users, diff.chats)
            if entry in self.map:
                self.reset_channel_deadline(entry, diff.timeout)
            # This `diff` has the "latest messages and corresponding chats", but it would
            # be strange to give the user only partial changes of these when they would
            # expect all updates to be fetched. Instead, nothing is returned.
            return [], [], []
        elif isinstance(diff, tl.updates.ChannelDifference):
            self._clear_diff_backoff(entry)
            old_pts = self.map[entry].pts if entry in self.map else None
            if diff.final:
                self.end_get_diff(entry)

            if entry in self.map:
                self.map[entry].pts = diff.pts
            else:
                deadline = next_updates_deadline()
                self.map[entry] = State(pts=diff.pts, deadline=deadline)
                if self.next_deadline not in self.map:
                    self._recompute_next_deadline()
                elif deadline < self.map[self.next_deadline].deadline:
                    self.next_deadline = entry
            chat_hashes.extend(diff.users, diff.chats)

            same_entry_updates = []
            foreign_updates = []
            for u in diff.other_updates:
                if isinstance(u, tl.UpdateChannelTooLong):
                    foreign_updates.append(u)
                    continue
                pts_info = PtsInfo.from_update(u)
                if pts_info is not None and pts_info.entry == entry:
                    if (
                        old_pts is None
                        or pts_info.pts > old_pts
                        or (pts_info.pts_count == 0 and pts_info.pts >= old_pts)
                    ):
                        same_entry_updates.append(u)
                else:
                    foreign_updates.append(u)

            updates = list(same_entry_updates)
            if foreign_updates:
                self.process_updates(
                    tl.Updates(
                        updates=foreign_updates,
                        users=diff.users,
                        chats=diff.chats,
                        date=epoch(),
                        seq=NO_SEQ,  # this way date is not used
                    ),
                    chat_hashes,
                    updates,
                )

            updates.extend(
                tl.UpdateNewChannelMessage(
                    message=m,
                    pts=NO_SEQ,
                    pts_count=NO_SEQ,
                )
                for m in diff.new_messages
            )
            if entry in self.map:
                self.reset_channel_deadline(entry, diff.timeout)

            return updates, diff.users, diff.chats

    def end_channel_difference(
        self,
        request,
        reason: PrematureEndReason,
        chat_hashes,
        retry_after: typing.Optional[float] = None,
    ):
        entry = request.channel.channel_id
        if __debug__ and self._log.isEnabledFor(LOG_LEVEL_TRACE):
            self._trace("Ending channel difference for %r because %s", entry, reason)

        if reason == PrematureEndReason.TEMPORARY_SERVER_ISSUES:
            # Temporary issues. End getting difference without updating the pts so we can retry later.
            self.possible_gaps.pop(entry, None)
            self.end_get_diff(entry)
            delay = self._next_retry_delay(entry, retry_after=retry_after)
            deadline = get_running_loop().time() + delay
            self._diff_backoff_until[self._backoff_key(entry)] = deadline
            if entry in self.map:
                self.reset_deadlines({entry}, deadline)
        elif reason == PrematureEndReason.BANNED:
            # Banned in the channel. Forget its state since we can no longer fetch updates from it.
            self.possible_gaps.pop(entry, None)
            self.end_get_diff(entry)
            self.map.pop(entry, None)
            self._clear_diff_backoff(entry)
            if self.next_deadline == entry or (
                self.map and self.next_deadline not in self.map
            ):
                self._recompute_next_deadline()
        else:
            raise RuntimeError("Unknown reason to end channel difference")

    # endregion Getting and applying channel difference.
