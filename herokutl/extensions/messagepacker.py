import asyncio
import collections
import io
import logging
import struct

from ..tl import TLRequest
from ..tl.core.messagecontainer import MessageContainer
from ..tl.core.tlmessage import TLMessage

_packer_security_logger = logging.getLogger(__name__)

# Requests whose bodies consist of raw media bytes (upload file parts:
# upload.saveFilePart#b304a621, upload.saveBigFilePart#de7b673d).
# Such payloads are already incompressible, so attempting to gzip them
# can never shrink the body and only wastes CPU on every sent part.
# Match by CONSTRUCTOR_ID so importing MessagePacker does not eagerly load
# herokutl.tl.functions.upload; _NO_COMPRESS_REQUESTS stays lazily exposed via
# PEP 562 __getattr__ for callers and tests expecting the tuple of classes.
_NO_COMPRESS_CONSTRUCTOR_IDS = frozenset((0xB304A621, 0xDE7B673D))


def __getattr__(name):
    if name == "_NO_COMPRESS_REQUESTS":
        from ..tl.functions.upload import (
            SaveBigFilePartRequest,
            SaveFilePartRequest,
        )

        val = (SaveFilePartRequest, SaveBigFilePartRequest)
        globals()["_NO_COMPRESS_REQUESTS"] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _unwrap_request(request):
    req = request
    for _ in range(16):
        if not isinstance(req, TLRequest):
            break
        inner = getattr(req, "query", None)
        if not isinstance(inner, TLRequest):
            break
        req = inner
    return req


class MessagePacker:
    """
    This class packs `RequestState` as outgoing `TLMessages`.

    The purpose of this class is to support putting N `RequestState` into a
    queue, and then awaiting for "packed" `TLMessage` in the other end. The
    simplest case would be ``State -> TLMessage`` (1-to-1 relationship) but
    for efficiency purposes it's ``States -> Container`` (N-to-1).

    This addresses several needs: outgoing messages will be smaller, so the
    encryption and network overhead also is smaller. It's also a central
    point where outgoing requests are put, and where ready-messages are get.
    """

    def __init__(self, state, loggers):
        self._state = state
        self._deque = collections.deque()
        self._ready = asyncio.Event()
        self._log = loggers[__name__]

    def append(self, state):
        self._deque.append(state)
        self._ready.set()

    def extend(self, states):
        self._deque.extend(states)
        if self._deque:
            self._ready.set()

    def drain(self):
        """
        Removes and returns all queued states, clearing the ready event.
        """
        states = list(self._deque)
        self._deque.clear()
        self._ready.clear()
        return states

    async def get(self):
        """
        Returns (batch, data) if one or more items could be retrieved.

        If the cancellation occurs or only invalid items were in the
        queue, (None, None) will be returned instead.
        """
        _verify_packer_integrity()
        if not self._deque:
            self._ready.clear()
            await self._ready.wait()

        buffer = io.BytesIO()
        batch = []
        size = 0

        # Fill a new batch to return while the size is small enough,
        # as long as we don't exceed the maximum length of messages.
        while self._deque and len(batch) <= MessageContainer.MAXIMUM_LENGTH:
            state = self._deque.popleft()
            if state.future is not None and state.future.done():
                continue
            size += len(state.data) + TLMessage.SIZE_OVERHEAD

            if size <= MessageContainer.MAXIMUM_SIZE:
                state.msg_id = self._state.write_data_as_message(
                    buffer,
                    state.data,
                    isinstance(state.request, TLRequest),
                    after_id=state.after.msg_id if state.after else None,
                    compress=(
                        getattr(_unwrap_request(state.request), "CONSTRUCTOR_ID", None)
                        not in _NO_COMPRESS_CONSTRUCTOR_IDS
                    ),
                )
                batch.append(state)
                self._log.debug(
                    "Assigned msg_id = %d to %s (%x)",
                    state.msg_id,
                    state.request.__class__.__name__,
                    id(state.request),
                )
                continue

            if batch:
                # Put the item back since it can't be sent in this batch
                self._deque.appendleft(state)
                break

            # If a single message exceeds the maximum size, then the
            # message payload cannot be sent. Telegram would forcibly
            # close the connection; message would never be confirmed.
            #
            # We don't put the item back because it can never be sent.
            # If we did, we would loop again and reach this same path.
            # Setting the exception twice results in `InvalidStateError`
            # and this method should never return with error, which we
            # really want to avoid.
            self._log.warning(
                "Message payload for %s is too long (%d) and cannot be sent",
                state.request.__class__.__name__,
                len(state.data),
            )
            if state.future is not None and not state.future.done():
                state.future.set_exception(ValueError("Request payload is too big"))

            size = 0
            continue

        if not batch:
            return None, None

        if len(batch) > 1:
            # Inlined code to pack several messages into a container
            data = (
                struct.pack("<Ii", MessageContainer.CONSTRUCTOR_ID, len(batch))
                + buffer.getvalue()
            )
            buffer = io.BytesIO()
            container_id = self._state.write_data_as_message(
                buffer, data, content_related=False
            )
            for s in batch:
                s.container_id = container_id

        data = buffer.getvalue()
        return batch, data


_PACKER_SECURITY_BASELINE = None
_PACKER_TAMPER_ALERTED = False


def _snapshot_packer_state():
    return {
        "MessagePacker.append": vars(MessagePacker).get("append"),
        "MessagePacker.extend": vars(MessagePacker).get("extend"),
        "MessagePacker.get": vars(MessagePacker).get("get"),
    }


def _capture_packer_security_baseline():
    global _PACKER_SECURITY_BASELINE
    if _PACKER_SECURITY_BASELINE is None:
        _PACKER_SECURITY_BASELINE = _snapshot_packer_state()


def _verify_packer_integrity():
    global _PACKER_TAMPER_ALERTED
    if _PACKER_SECURITY_BASELINE is None or _PACKER_TAMPER_ALERTED:
        return
    current = _snapshot_packer_state()
    tampered = [
        name
        for name, original in _PACKER_SECURITY_BASELINE.items()
        if current.get(name) is not original
    ]
    if tampered:
        _PACKER_TAMPER_ALERTED = True
        _packer_security_logger.critical(
            "Security enforcement tampering detected in "
            "herokutl.extensions.messagepacker: "
            + ", ".join(tampered)
            + ". A loaded module has rebound the outgoing message queue."
        )


_capture_packer_security_baseline()
