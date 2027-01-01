import datetime
import typing

from . import helpers
from .tl import types, custom

Phone = str
Username = str
PeerID = int
Entity = typing.Union[types.User, types.Chat, types.Channel, types.Community]

if typing.TYPE_CHECKING:
    FullEntity = typing.Union[
        types.UserFull,
        types.messages.ChatFull,
        types.ChatFull,
        types.ChannelFull,
        types.CommunityFull,
    ]
    EntityLike = typing.Union[
        Phone, Username, PeerID, types.TypePeer, types.TypeInputPeer, Entity, FullEntity
    ]
    EntitiesLike = typing.Union[EntityLike, typing.Sequence[EntityLike]]

_LAZY_HINTS = frozenset(("FullEntity", "EntityLike", "EntitiesLike"))


def __getattr__(name):
    if name in _LAZY_HINTS:
        full_entity = typing.Union[
            types.UserFull,
            types.messages.ChatFull,
            types.ChatFull,
            types.ChannelFull,
            types.CommunityFull,
        ]
        entity_like = typing.Union[
            Phone,
            Username,
            PeerID,
            types.TypePeer,
            types.TypeInputPeer,
            Entity,
            full_entity,
        ]
        entities_like = typing.Union[entity_like, typing.Sequence[entity_like]]
        globals().update(
            FullEntity=full_entity,
            EntityLike=entity_like,
            EntitiesLike=entities_like,
        )
        return globals()[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted(set(globals()) | _LAZY_HINTS)

ButtonLike = typing.Union[types.TypeKeyboardButton, custom.Button]
MarkupLike = typing.Union[
    types.TypeReplyMarkup,
    ButtonLike,
    typing.Sequence[ButtonLike],
    typing.Sequence[typing.Sequence[ButtonLike]],
]

TotalList = helpers.TotalList

DateLike = typing.Optional[
    typing.Union[float, datetime.datetime, datetime.date, datetime.timedelta]
]

LocalPath = str
ExternalUrl = str
BotFileID = str
FileLike = typing.Union[
    LocalPath,
    ExternalUrl,
    BotFileID,
    bytes,
    typing.BinaryIO,
    types.TypeMessageMedia,
    types.TypeInputFile,
    types.TypeInputFileLocation,
    types.TypeInputMedia,
    types.TypePhoto,
    types.TypeInputPhoto,
    types.TypeDocument,
    types.TypeInputDocument,
]

# Can't use `typing.Type` in Python 3.5.2
# See https://github.com/python/typing/issues/266
try:
    OutFileLike = typing.Union[str, typing.Type[bytes], typing.BinaryIO]
except TypeError:
    OutFileLike = typing.Union[str, typing.BinaryIO]

MessageLike = typing.Union[str, types.Message]
MessageIDLike = typing.Union[int, types.Message, types.TypeInputMessage]

ProgressCallback = typing.Callable[[int, int], None]

__all__ = sorted(
    {name for name in globals() if not name.startswith("_")} | _LAZY_HINTS
)
