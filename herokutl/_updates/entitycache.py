from .session import EntityType, Entity
from .. import utils
from ..tl import types

_sentinel = object()

_PEER_KIND_MAP = {
    EntityType.USER: EntityType.USER,
    EntityType.BOT: EntityType.USER,
    EntityType.GROUP: EntityType.GROUP,
    EntityType.CHANNEL: EntityType.CHANNEL,
    EntityType.MEGAGROUP: EntityType.CHANNEL,
    EntityType.GIGAGROUP: EntityType.CHANNEL,
    EntityType.COMMUNITY: EntityType.CHANNEL,
    types.PeerUser: EntityType.USER,
    types.PeerChat: EntityType.GROUP,
    types.PeerChannel: EntityType.CHANNEL,
}
_UNTYPED_LOOKUP_ORDER = (EntityType.USER, EntityType.GROUP, EntityType.CHANNEL)


class EntityCache:
    def __init__(
        self, hash_map: dict = _sentinel, self_id: int = None, self_bot: bool = None
    ):
        if hash_map is _sentinel:
            self.hash_map = {}
        else:
            normalized = {}
            for k, v in hash_map.items():
                if isinstance(k, tuple) and len(k) == 2:
                    kind = _PEER_KIND_MAP[k[0]]
                    normalized[(kind, k[1])] = v
                else:
                    hash_, ty = v
                    normalized[(_PEER_KIND_MAP[ty], k)] = (hash_, ty)
            self.hash_map = normalized
        self.self_id = self_id
        self.self_bot = self_bot

    def set_self_user(self, id, bot, hash):
        self.self_id = id
        self.self_bot = bot
        if hash:
            self.hash_map[(EntityType.USER, id)] = (
                hash,
                EntityType.BOT if bot else EntityType.USER,
            )

    def get(self, id, entity_type=None):
        if entity_type is not None:
            kind = _PEER_KIND_MAP.get(entity_type)
            if kind is None:
                raise ValueError(f"Unsupported entity_type: {entity_type!r}")
            entry = self.hash_map.get((kind, id))
            if entry is None:
                return None
            hash, ty = entry
            return Entity(ty, id, hash)

        for kind in _UNTYPED_LOOKUP_ORDER:
            entry = self.hash_map.get((kind, id))
            if entry is not None:
                hash, ty = entry
                return Entity(ty, id, hash)
        return None

    def get_user(self, id):
        return self.get(id, EntityType.USER)

    def get_chat(self, id):
        return self.get(id, EntityType.GROUP)

    def get_channel(self, id):
        return self.get(id, EntityType.CHANNEL)

    def get_by_peer(self, peer):
        if isinstance(peer, types.PeerUser):
            return self.get(peer.user_id, EntityType.USER)
        if isinstance(peer, types.PeerChat):
            return self.get(
                utils.get_peer_id(peer, add_mark=False), EntityType.GROUP
            )
        if isinstance(peer, types.PeerChannel):
            return self.get(
                utils.get_peer_id(peer, add_mark=False), EntityType.CHANNEL
            )
        if isinstance(peer, int) and not isinstance(peer, bool):
            bare_id, peer_cls = utils.resolve_id(peer)
            return self.get(bare_id, peer_cls)
        raise TypeError(
            f"Expected Peer or marked int, got {type(peer).__name__}"
        )

    def extend(self, users, chats):
        # See https://core.telegram.org/api/min for "issues" with "min constructors".
        self.hash_map.update(
            (
                (EntityType.USER, u.id),
                (
                    u.access_hash,
                    EntityType.BOT if u.bot else EntityType.USER,
                ),
            )
            for u in users
            if getattr(u, "access_hash", None) and not u.min
        )
        self.hash_map.update(
            (
                (EntityType.CHANNEL, c.id),
                (
                    c.access_hash,
                    (
                        EntityType.COMMUNITY
                        if isinstance(c, types.Community)
                        else (
                            EntityType.MEGAGROUP
                            if getattr(c, "megagroup", None)
                            else (
                                EntityType.GIGAGROUP
                                if getattr(c, "gigagroup", None)
                                else EntityType.CHANNEL
                            )
                        )
                    ),
                ),
            )
            for c in chats
            if getattr(c, "access_hash", None) and not getattr(c, "min", None)
        )

    def put(self, entity):
        kind = _PEER_KIND_MAP[entity.ty]
        self.hash_map[(kind, entity.id)] = (entity.hash, entity.ty)

    def retain(self, filter):
        self.hash_map = {
            k: v for k, v in self.hash_map.items() if filter(k[1])
        }

    def __len__(self):
        return len(self.hash_map)
