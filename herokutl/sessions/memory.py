from enum import Enum

from .abstract import Session
from .. import utils
from ..tl import TLObject
from ..tl.types import (
    User,
    Channel,
    Chat,
    PeerUser,
    PeerChat,
    PeerChannel,
    InputPeerUser,
    InputPeerChat,
    InputPeerChannel,
    InputPhoto,
    InputDocument,
)


class _SentFileType(Enum):
    DOCUMENT = 0
    PHOTO = 1

    @staticmethod
    def from_type(cls):
        if cls == InputDocument:
            return _SentFileType.DOCUMENT
        elif cls == InputPhoto:
            return _SentFileType.PHOTO
        else:
            raise ValueError("The cls must be either InputDocument/InputPhoto")


class MemorySession(Session):
    def __init__(self):
        super().__init__()

        self._dc_id = 0
        self._server_address = None
        self._port = None
        self._auth_key = None
        self._tmp_auth_key = None
        self._takeout_id = None

        self._files = {}
        self._entities = set()
        self._entity_rows_by_id = {}
        self._entities_by_id = {}
        self._entities_by_username = {}
        self._entities_by_phone = {}
        self._entities_by_name = {}
        self._entities_indexed_ref = self._entities
        self._entities_indexed_len = 0
        self._update_states = {}

    def set_dc(self, dc_id, server_address, port):
        self._dc_id = dc_id or 0
        self._server_address = server_address
        self._port = port

    @property
    def dc_id(self):
        return self._dc_id

    @property
    def server_address(self):
        return self._server_address

    @property
    def port(self):
        return self._port

    @property
    def auth_key(self):
        return self._auth_key

    @property
    def tmp_auth_key(self):
        return self._tmp_auth_key

    @auth_key.setter
    def auth_key(self, value):
        self._auth_key = value

    @tmp_auth_key.setter
    def tmp_auth_key(self, value):
        self._tmp_auth_key = value

    @property
    def takeout_id(self):
        return self._takeout_id

    @takeout_id.setter
    def takeout_id(self, value):
        self._takeout_id = value

    def get_update_state(self, entity_id):
        return self._update_states.get(entity_id, None)

    def set_update_state(self, entity_id, state):
        self._update_states[entity_id] = state

    def get_update_states(self):
        return self._update_states.items()

    def close(self):
        pass

    def save(self):
        pass

    def delete(self):
        pass

    @staticmethod
    def _entity_values_to_row(id, hash, username, phone, name):
        # While this is a simple implementation it might be overrode by,
        # other classes so they don't need to implement the plural form
        # of the method. Don't remove.
        return id, hash, username, phone, name

    def _entity_to_row(self, e):
        cls = type(e)
        if cls is User:
            p_hash = e.access_hash
            if p_hash is None or e.min:
                return
            username = e.username
            if username:
                username = username.lower()
            else:
                username = None
            first = e.first_name
            last = e.last_name
            if first and last:
                name = f"{first} {last}"
            else:
                name = first or last or None
            return self._entity_values_to_row(e.id, p_hash, username, e.phone, name)

        if cls is Channel:
            p_hash = e.access_hash
            if p_hash is None or e.min:
                return
            eid = e.id
            if not (0 < eid <= 9999999999):
                eid = utils.resolve_id(eid)[0]
            username = e.username
            if username:
                username = username.lower()
            else:
                username = None
            return self._entity_values_to_row(
                -(1000000000000 + eid), p_hash, username, None, e.title or None
            )

        if cls is Chat:
            eid = e.id
            if not (0 < eid <= 9999999999):
                eid = utils.resolve_id(eid)[0]
            return self._entity_values_to_row(-eid, 0, None, None, e.title or None)

        if not isinstance(e, TLObject):
            return
        try:
            p = utils.get_input_peer(e, allow_self=False)
            marked_id = utils.get_peer_id(p)
        except TypeError:
            # Note: `get_input_peer` already checks for non-zero `access_hash`.
            #        See issues #354 and #392. It also checks that the entity
            #        is not `min`, because its `access_hash` cannot be used
            #        anywhere (since layer 102, there are two access hashes).
            return

        if isinstance(p, (InputPeerUser, InputPeerChannel)):
            p_hash = p.access_hash
        elif isinstance(p, InputPeerChat):
            p_hash = 0
        else:
            return

        username = getattr(e, "username", None) or None
        if username is not None:
            username = username.lower()
        phone = getattr(e, "phone", None)
        name = utils.get_display_name(e) or None
        return self._entity_values_to_row(marked_id, p_hash, username, phone, name)

    def _entities_to_rows(self, tlo):
        if not isinstance(tlo, TLObject) and utils.is_list_like(tlo):
            # This may be a list of users already for instance
            entities = tlo
        else:
            entities = []
            if hasattr(tlo, "user"):
                entities.append(tlo.user)
            if hasattr(tlo, "chat"):
                entities.append(tlo.chat)
            if hasattr(tlo, "chats") and utils.is_list_like(tlo.chats):
                entities.extend(tlo.chats)
            if hasattr(tlo, "users") and utils.is_list_like(tlo.users):
                entities.extend(tlo.users)

        rows = []  # Rows to add (id, hash, username, phone, name)
        to_row = self._entity_to_row
        for e in entities:
            row = to_row(e)
            if row:
                rows.append(row)
        return rows

    def _rebuild_entity_indices(self):
        rows_by_id = {}
        by_id = {}
        by_username = {}
        by_phone = {}
        by_name = {}
        for row in self._entities:
            eid, ehash, username, phone, name = row
            pair = (eid, ehash)
            rows_by_id[eid] = row
            by_id[eid] = pair
            if username is not None:
                by_username[username] = pair
            if phone is not None:
                by_phone[phone] = pair
            if name is not None:
                by_name[name] = pair
        self._entity_rows_by_id = rows_by_id
        self._entities_by_id = by_id
        self._entities_by_username = by_username
        self._entities_by_phone = by_phone
        self._entities_by_name = by_name
        self._entities_indexed_ref = self._entities
        self._entities_indexed_len = len(self._entities)

    def _ensure_entity_indices(self):
        if (
            self._entities_indexed_ref is not self._entities
            or len(self._entities) != self._entities_indexed_len
        ):
            self._rebuild_entity_indices()

    def process_entities(self, tlo):
        rows = self._entities_to_rows(tlo)
        if not rows:
            return
        self._ensure_entity_indices()
        entities = self._entities
        rows_by_id = self._entity_rows_by_id
        by_id = self._entities_by_id
        by_username = self._entities_by_username
        by_phone = self._entities_by_phone
        by_name = self._entities_by_name
        for row in rows:
            eid, ehash, username, phone, name = row
            old_row = rows_by_id.get(eid)
            if old_row == row:
                continue
            rows_by_id[eid] = row
            if old_row is not None:
                entities.discard(old_row)
                _, _, old_username, old_phone, old_name = old_row
                if old_username is not None and old_username != username:
                    cur = by_username.get(old_username)
                    if cur is not None and cur[0] == eid:
                        del by_username[old_username]
                        for other in rows_by_id.values():
                            if other[2] == old_username:
                                by_username[old_username] = (other[0], other[1])
                                break
                if old_phone is not None and old_phone != phone:
                    cur = by_phone.get(old_phone)
                    if cur is not None and cur[0] == eid:
                        del by_phone[old_phone]
                        for other in rows_by_id.values():
                            if other[3] == old_phone:
                                by_phone[old_phone] = (other[0], other[1])
                                break
                if old_name is not None and old_name != name:
                    cur = by_name.get(old_name)
                    if cur is not None and cur[0] == eid:
                        del by_name[old_name]
                        for other in rows_by_id.values():
                            if other[4] == old_name:
                                by_name[old_name] = (other[0], other[1])
                                break
            entities.add(row)
            pair = (eid, ehash)
            by_id[eid] = pair
            if username is not None:
                by_username[username] = pair
            if phone is not None:
                by_phone[phone] = pair
            if name is not None:
                by_name[name] = pair
        self._entities_indexed_len = len(entities)

    def get_entity_rows_by_phone(self, phone):
        self._ensure_entity_indices()
        if phone is None:
            for eid, ehash, _, found_phone, _ in self._entities:
                if found_phone is None:
                    return (eid, ehash)
            return None
        return self._entities_by_phone.get(phone)

    def get_entity_rows_by_username(self, username):
        self._ensure_entity_indices()
        if username is None:
            for eid, ehash, found_username, _, _ in self._entities:
                if found_username is None:
                    return (eid, ehash)
            return None
        return self._entities_by_username.get(username)

    def get_entity_rows_by_name(self, name):
        self._ensure_entity_indices()
        if name is None:
            for eid, ehash, _, _, found_name in self._entities:
                if found_name is None:
                    return (eid, ehash)
            return None
        return self._entities_by_name.get(name)

    def get_entity_rows_by_id(self, id, exact=True):
        self._ensure_entity_indices()
        by_id = self._entities_by_id
        if exact:
            return by_id.get(id)
        row = by_id.get(id)
        if row is not None:
            return row
        bare = id if (0 < id <= 9999999999) else utils.resolve_id(id)[0]
        row = by_id.get(-bare)
        if row is not None:
            return row
        return by_id.get(-(1000000000000 + bare))

    def get_input_entity(self, key):
        try:
            if key.SUBCLASS_OF_ID in (0xC91C90B6, 0xE669BF46, 0x40F202FD):
                # hex(crc32(b'InputPeer', b'InputUser' and b'InputChannel'))
                # We already have an Input version, so nothing else required
                return key
            # Try to early return if this key can be casted as input peer
            return utils.get_input_peer(key)
        except (AttributeError, TypeError):
            # Not a TLObject or can't be cast into InputPeer
            if isinstance(key, TLObject):
                key = utils.get_peer_id(key)
                exact = True
            else:
                exact = not isinstance(key, int) or key < 0

        result = None
        if isinstance(key, str):
            phone = utils.parse_phone(key)
            if phone:
                result = self.get_entity_rows_by_phone(phone)
            else:
                username, invite = utils.parse_username(key)
                if username and not invite:
                    result = self.get_entity_rows_by_username(username)
                else:
                    tup = utils.resolve_invite_link(key)[1]
                    if tup:
                        result = self.get_entity_rows_by_id(tup, exact=False)

        elif isinstance(key, int):
            result = self.get_entity_rows_by_id(key, exact)

        if not result and isinstance(key, str):
            result = self.get_entity_rows_by_name(key)

        if result:
            entity_id, entity_hash = result  # unpack resulting tuple
            entity_id, kind = utils.resolve_id(entity_id)
            # removes the mark and returns type of entity
            if kind == PeerUser:
                return InputPeerUser(entity_id, entity_hash)
            elif kind == PeerChat:
                return InputPeerChat(entity_id)
            elif kind == PeerChannel:
                return InputPeerChannel(entity_id, entity_hash)
        else:
            raise ValueError("Could not find input entity with key ", key)

    def cache_file(self, md5_digest, file_size, instance):
        if not isinstance(instance, (InputDocument, InputPhoto)):
            raise TypeError("Cannot cache %s instance" % type(instance))
        key = (md5_digest, file_size, _SentFileType.from_type(type(instance)))
        value = (instance.id, instance.access_hash)
        self._files[key] = value

    def get_file(self, md5_digest, file_size, cls):
        key = (md5_digest, file_size, _SentFileType.from_type(cls))
        try:
            return cls(*self._files[key])
        except KeyError:
            return None
