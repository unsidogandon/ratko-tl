"""
This module holds all the base and automatically generated errors that the
Telegram API has. See telethon_generator/errors.json for more.
"""

import re

from .common import (
    ReadCancelledError,
    TypeNotFoundError,
    InvalidChecksumError,
    InvalidBufferError,
    AuthKeyNotFound,
    SecurityError,
    CdnFileTamperedError,
    AlreadyInConversationError,
    BadMessageError,
    MultiError,
)

# This imports the base errors too, as they're imported there
from .rpcbaseerrors import *
from . import rpcerrorlist
from .rpcerrorlist import (
    _EXACT_ERROR_NAMES,
    _REGEX_ERROR_NAMES,
    _build_error_class,
)

_COMPILED_REGEX_ERRORS = None
_LAZY_RPC_EXPORTS = frozenset(rpcerrorlist.__all__)


def _get_compiled_regex_errors():
    global _COMPILED_REGEX_ERRORS
    compiled = _COMPILED_REGEX_ERRORS
    if compiled is None:
        compiled = tuple(
            (re.compile(pattern), cls_name)
            for pattern, cls_name in _REGEX_ERROR_NAMES
        )
        _COMPILED_REGEX_ERRORS = compiled
    return compiled


def _get_error_class(name):
    cls = _build_error_class(name)
    if cls is not None:
        globals()[name] = cls
    return cls


def rpc_message_to_error(rpc_error, request):
    """
    Converts a Telegram's RPC Error to a Python error.

    :param rpc_error: the RpcError instance.
    :param request: the request that caused this error.
    :return: the RPCError as a Python exception that represents this error.
    """
    # Try to get the error by direct look-up, otherwise regex
    # Case-insensitive, for things like "timeout" which don't conform.
    cls_name = _EXACT_ERROR_NAMES.get(rpc_error.error_message.upper())
    if cls_name is not None:
        cls = _get_error_class(cls_name)
        return cls(request=request)

    for msg_regex, cls_name in _get_compiled_regex_errors():
        m = msg_regex.match(rpc_error.error_message)
        if m:
            cls = _get_error_class(cls_name)
            capture = int(m.group(1)) if m.groups() else None
            return cls(request=request, capture=capture)

    # Some errors are negative:
    # * -500 for "No workers running",
    # * -503 for "Timeout"
    #
    # We treat them as if they were positive, so -500 will be treated
    # as a `ServerError`, etc.
    cls = base_errors.get(abs(rpc_error.error_code), RPCError)
    return cls(
        request=request, message=rpc_error.error_message, code=rpc_error.error_code
    )


def __getattr__(name):
    if name in _LAZY_RPC_EXPORTS:
        val = getattr(rpcerrorlist, name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted(set(globals()) | _LAZY_RPC_EXPORTS)


__all__ = tuple(
    sorted(
        {name for name in globals() if not name.startswith("_")}
        | _LAZY_RPC_EXPORTS
    )
)
