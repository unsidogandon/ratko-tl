"""
This module contains the BinaryReader utility class.
"""

import struct
import time
from datetime import datetime, timedelta, timezone

from ..errors import TypeNotFoundError
from ..tl.alltlobjects import tlobjects
from ..tl.core import core_objects

_EPOCH_NAIVE = datetime(*time.gmtime(0)[:6])
_EPOCH = _EPOCH_NAIVE.replace(tzinfo=timezone.utc)
_UTC = timezone.utc
_FROMTIMESTAMP = datetime.fromtimestamp

_UNPACK_BYTE = struct.Struct("<B").unpack_from
_UNPACK_INT = struct.Struct("<i").unpack_from
_UNPACK_UINT = struct.Struct("<I").unpack_from
_UNPACK_LONG = struct.Struct("<q").unpack_from
_UNPACK_ULONG = struct.Struct("<Q").unpack_from
_UNPACK_FLOAT = struct.Struct("<f").unpack_from
_UNPACK_DOUBLE = struct.Struct("<d").unpack_from


class BinaryReader:
    """
    Small utility class to read binary data.
    """

    def __init__(self, data):
        self.stream = data or b""
        self.position = 0
        self._last = None  # Should come in handy to spot -404 errors

    # region Reading

    # "All numbers are written as little endian."
    # https://core.telegram.org/mtproto
    def read_byte(self):
        """Reads a single byte value."""
        pos = self.position
        stream = self.stream
        if 0 <= pos < len(stream):
            self.position = pos + 1
            return stream[pos]
        (value,) = _UNPACK_BYTE(stream, pos)
        self.position = pos + 1
        return value

    def read_int(self, signed=True):
        """Reads an integer (4 bytes) value."""
        pos = self.position
        if signed:
            (value,) = _UNPACK_INT(self.stream, pos)
        else:
            (value,) = _UNPACK_UINT(self.stream, pos)
        self.position = pos + 4
        return value

    def read_long(self, signed=True):
        """Reads a long integer (8 bytes) value."""
        pos = self.position
        if signed:
            (value,) = _UNPACK_LONG(self.stream, pos)
        else:
            (value,) = _UNPACK_ULONG(self.stream, pos)
        self.position = pos + 8
        return value

    def read_float(self):
        """Reads a real floating point (4 bytes) value."""
        pos = self.position
        (value,) = _UNPACK_FLOAT(self.stream, pos)
        self.position = pos + 4
        return value

    def read_double(self):
        """Reads a real floating point (8 bytes) value."""
        pos = self.position
        (value,) = _UNPACK_DOUBLE(self.stream, pos)
        self.position = pos + 8
        return value

    def read_large_int(self, bits, signed=True):
        """Reads a n-bits long integer value."""
        return int.from_bytes(self.read(bits // 8), byteorder="little", signed=signed)

    def read(self, length=-1):
        """Read the given amount of bytes, or -1 to read all remaining."""
        pos = self.position
        stream = self.stream
        if length >= 0:
            end = pos + length
            result = stream[pos:end]
            self.position = end
            if len(result) != length:
                raise BufferError(
                    "No more data left to read (need {}, got {})".format(
                        length, len(result)
                    )
                )
        else:
            result = stream[pos:]
            self.position = pos + len(result)

        self._last = result
        return result

    def get_bytes(self):
        """Gets the byte array representing the current buffer as a whole."""
        return self.stream

    # endregion

    # region Telegram custom reading

    def tgread_bytes(self):
        """
        Reads a Telegram-encoded byte array, without the need of
        specifying its length.
        """
        stream = self.stream
        pos = self.position
        stream_len = len(stream)
        if 0 <= pos < stream_len:
            first_byte = stream[pos]
            if first_byte < 254:
                length = first_byte
                start = pos + 1
                padding = (length + 1) & 3
            elif first_byte == 254:
                if pos + 4 <= stream_len:
                    length = (
                        stream[pos + 1]
                        | (stream[pos + 2] << 8)
                        | (stream[pos + 3] << 16)
                    )
                    start = pos + 4
                    padding = length & 3
                else:
                    self.position = pos + 1
                    length = (
                        self.read_byte()
                        | (self.read_byte() << 8)
                        | (self.read_byte() << 16)
                    )
                    start = self.position
                    padding = length & 3
            else:
                self.position = pos + 1
                raise BufferError("Invalid Telegram byte string length prefix")

            end = start + length
            pad_len = (4 - padding) if padding else 0
            total_end = end + pad_len
            if total_end <= stream_len:
                data = stream[start:end]
                self.position = total_end
                return data
            if end > stream_len:
                got = max(0, stream_len - start)
                self.position = end
                raise BufferError(
                    "No more data left to read (need {}, got {})".format(length, got)
                )
            got = stream_len - end
            self.position = total_end
            raise BufferError(
                "No more data left to read (need {}, got {})".format(pad_len, got)
            )

        first_byte = self.read_byte()
        if first_byte == 255:
            raise BufferError("Invalid Telegram byte string length prefix")
        if first_byte == 254:
            length = (
                self.read_byte() | (self.read_byte() << 8) | (self.read_byte() << 16)
            )
            padding = length % 4
        else:
            length = first_byte
            padding = (length + 1) % 4

        data = self.read(length)
        if padding > 0:
            padding = 4 - padding
            self.read(padding)

        return data

    def tgread_string(self):
        """Reads a Telegram-encoded string."""
        data = self.tgread_bytes()
        if isinstance(data, bytes):
            return data.decode("utf-8", "replace")
        return str(data, encoding="utf-8", errors="replace")

    def tgread_bool(self):
        """Reads a Telegram boolean value."""
        pos = self.position
        (value,) = _UNPACK_UINT(self.stream, pos)
        self.position = pos + 4
        if value == 0x997275B5:  # boolTrue
            return True
        elif value == 0xBC799737:  # boolFalse
            return False
        else:
            raise RuntimeError("Invalid boolean code {}".format(hex(value)))

    def tgread_date(self):
        """Reads and converts Unix time (used by Telegram)
        into a Python datetime object.
        """
        pos = self.position
        (value,) = _UNPACK_INT(self.stream, pos)
        self.position = pos + 4
        try:
            return _FROMTIMESTAMP(value, _UTC)
        except (OverflowError, OSError, ValueError):
            return _EPOCH + timedelta(seconds=value)

    def tgread_object(self):
        """Reads a Telegram object."""
        pos = self.position
        (constructor_id,) = _UNPACK_UINT(self.stream, pos)
        self.position = pos + 4
        clazz = tlobjects.get(constructor_id)
        if clazz is not None:
            return clazz.from_reader(self)

        # The class was None, but there's still a
        # chance of it being a manually parsed value like bool!
        if constructor_id == 0x997275B5:  # boolTrue
            return True
        elif constructor_id == 0xBC799737:  # boolFalse
            return False
        elif constructor_id == 0x1CB5C415:  # Vector
            return [self.tgread_object() for _ in range(self.read_int())]

        clazz = core_objects.get(constructor_id)
        if clazz is None:
            # If there was still no luck, give up
            self.seek(-4)  # Go back
            pos = self.tell_position()
            error = TypeNotFoundError(constructor_id, self.read())
            self.set_position(pos)
            raise error

        return clazz.from_reader(self)

    def tgread_vector(self):
        """Reads a vector (a list) of Telegram objects."""
        if 0x1CB5C415 != self.read_int(signed=False):
            raise RuntimeError("Invalid constructor code, vector was expected")

        count = self.read_int()
        return [self.tgread_object() for _ in range(count)]

    # endregion

    def close(self):
        """Closes the reader, freeing the BytesIO stream."""
        self.stream = b""

    # region Position related

    def tell_position(self):
        """Tells the current position on the stream."""
        return self.position

    def set_position(self, position):
        """Sets the current position on the stream."""
        self.position = position

    def seek(self, offset):
        """
        Seeks the stream position given an offset from the current position.
        The offset may be negative.
        """
        self.position += offset

    # endregion

    # region with block

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    # endregion
