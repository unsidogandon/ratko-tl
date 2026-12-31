import abc

try:
    import sqlite3

    SQLiteError = sqlite3.Error
except ImportError:
    sqlite3 = None

    class SQLiteError(Exception):
        pass  # won't be created and thus never caught


from ... import errors, utils
from ..._updates.session import Entity, EntityType
from ...tl import types


def _is_valid_access_hash(access_hash):
    return (
        isinstance(access_hash, int)
        and not isinstance(access_hash, bool)
        and access_hash != 0
    )


def _resolve_input_peer(client, peer):
    if isinstance(peer, bool):
        return None

    try:
        peer = utils.get_peer(peer)
    except TypeError:
        return None

    if isinstance(peer, types.PeerChat):
        bare_id = utils.get_peer_id(peer, add_mark=False)
        if bare_id <= 0:
            return None
        return types.InputPeerChat(bare_id)

    if isinstance(peer, types.PeerChannel):
        expected_input_type = types.InputPeerChannel
        expected_entity_type = EntityType.CHANNEL
    elif isinstance(peer, types.PeerUser):
        expected_input_type = types.InputPeerUser
        expected_entity_type = EntityType.USER
    else:
        return None

    bare_id = utils.get_peer_id(peer, add_mark=False)
    if bare_id <= 0:
        return None
    cache = getattr(client, "_mb_entity_cache", None)
    cached = None
    if cache is not None:
        try:
            try:
                cached = cache.get(bare_id, expected_entity_type)
            except TypeError:
                cached = cache.get(bare_id)
            input_peer = cached._as_input_peer() if cached is not None else None
        except AttributeError:
            cached = None
            input_peer = None
        if isinstance(input_peer, expected_input_type) and _is_valid_access_hash(
            getattr(input_peer, "access_hash", None)
        ):
            return input_peer

    session = getattr(client, "session", None)
    if session is None:
        return None

    try:
        entity = session.get_input_entity(peer)
    except (ValueError, TypeError, AttributeError, SQLiteError):
        return None

    if isinstance(entity, types.InputChannel):
        entity = types.InputPeerChannel(entity.channel_id, entity.access_hash)
    elif isinstance(entity, types.InputUser):
        entity = types.InputPeerUser(entity.user_id, entity.access_hash)
    elif expected_input_type is types.InputPeerUser and isinstance(
        entity, types.InputPeerSelf
    ):
        return entity

    if not isinstance(entity, expected_input_type):
        return None

    access_hash = getattr(entity, "access_hash", None)
    if not _is_valid_access_hash(access_hash):
        return None

    entity_id = (
        entity.channel_id
        if isinstance(entity, types.InputPeerChannel)
        else entity.user_id
    )
    if entity_id != bare_id:
        return None

    if cache is not None and (
        cached is None or not _is_valid_access_hash(getattr(cached, "hash", None))
    ):
        try:
            entity_type = (
                EntityType.CHANNEL
                if isinstance(entity, types.InputPeerChannel)
                else EntityType.USER
            )
            cache.put(Entity(entity_type, entity_id, access_hash))
        except AttributeError:
            pass

    return entity


class ChatGetter(abc.ABC):
    """
    Helper base class that introduces the `chat`, `input_chat`
    and `chat_id` properties and `get_chat` and `get_input_chat`
    methods.
    """

    def __init__(self, chat_peer=None, *, input_chat=None, chat=None, broadcast=None):
        self._chat_peer = chat_peer
        self._input_chat = input_chat
        self._chat = chat
        self._broadcast = broadcast
        self._client = None

    @property
    def chat(self):
        """
        Returns the :tl:`User`, :tl:`Chat` or :tl:`Channel` where this object
        belongs to. It may be `None` if Telegram didn't send the chat.

        If you only need the ID, use `chat_id` instead.

        If you need to call a method which needs
        this chat, use `input_chat` instead.

        If you're using `telethon.events`, use `get_chat()` instead.
        """
        return self._chat

    async def get_chat(self):
        """
        Returns `chat`, but will make an API call to find the
        chat unless it's already cached.

        If you only need the ID, use `chat_id` instead.

        If you need to call a method which needs
        this chat, use `get_input_chat()` instead.
        """
        # See `get_sender` for information about 'min'.
        if (
            self._chat is None or getattr(self._chat, "min", None)
        ) and await self.get_input_chat():
            try:
                self._chat = await self._client.get_entity(self._input_chat)
            except ValueError:
                await self._refetch_chat()
        return self._chat

    @property
    def input_chat(self):
        """
        This :tl:`InputPeer` is the input version of the chat where the
        message was sent. Similarly to `input_sender
        <telethon.tl.custom.sendergetter.SenderGetter.input_sender>`, this
        doesn't have things like username or similar, but still useful in
        some cases.

        Note that this might not be available if the library doesn't
        have enough information available.
        """
        if self._input_chat is None and self._chat_peer and self._client:
            self._input_chat = _resolve_input_peer(self._client, self._chat_peer)

        return self._input_chat

    async def get_input_chat(self):
        """
        Returns `input_chat`, but will make an API call to find the
        input chat unless it's already cached.
        """
        if self.input_chat is None and self.chat_id and self._client:
            try:
                # The chat may be recent, look in dialogs
                target = self.chat_id
                async for d in self._client.iter_dialogs(100):
                    if d.id == target:
                        self._chat = d.entity
                        self._input_chat = d.input_entity
                        break
            except errors.RPCError:
                pass

        return self._input_chat

    @property
    def chat_id(self):
        """
        Returns the marked chat integer ID. Note that this value **will
        be different** from ``peer_id`` for incoming private messages, since
        the chat *to* which the messages go is to your own person, but
        the *chat* itself is with the one who sent the message.

        TL;DR; this gets the ID that you expect.

        If there is a chat in the object, `chat_id` will *always* be set,
        which is why you should use it instead of `chat.id <chat>`.
        """
        return utils.get_peer_id(self._chat_peer) if self._chat_peer else None

    @property
    def is_private(self):
        """
        `True` if the message was sent as a private message.

        Returns `None` if there isn't enough information
        (e.g. on `events.MessageDeleted <telethon.events.messagedeleted.MessageDeleted>`).
        """
        return isinstance(self._chat_peer, types.PeerUser) if self._chat_peer else None

    @property
    def is_group(self):
        """
        True if the message was sent on a group or megagroup.

        Returns `None` if there isn't enough information
        (e.g. on `events.MessageDeleted <telethon.events.messagedeleted.MessageDeleted>`).
        """
        # TODO Cache could tell us more in the future
        if self._broadcast is None and hasattr(self.chat, "broadcast"):
            self._broadcast = bool(self.chat.broadcast)

        if isinstance(self._chat_peer, types.PeerChannel):
            if self._broadcast is None:
                return None
            else:
                return not self._broadcast

        return isinstance(self._chat_peer, types.PeerChat)

    @property
    def is_channel(self):
        """`True` if the message was sent on a megagroup or channel."""
        # The only case where chat peer could be none is in MessageDeleted,
        # however those always have the peer in channels.
        return isinstance(self._chat_peer, types.PeerChannel)

    async def _refetch_chat(self):
        """
        Re-fetches chat information through other means.
        """
