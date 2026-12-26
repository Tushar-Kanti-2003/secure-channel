"""Framing. Every message on the wire is

    type (1 byte) | body length (4 bytes, big-endian) | body
"""
import struct

HEADER = struct.Struct(">BI")
MAX_BODY = 1 << 20                  # refuse absurd lengths before allocating memory for them

HELLO, REPLY, CONFIRM = 1, 2, 3     # the three handshake messages, in order
DATA, CLOSE = 16, 17                # encrypted records


class ProtocolError(Exception):
    """A message that is malformed, cut short or out of order."""


def pack(kind, body):
    return HEADER.pack(kind, len(body)) + body


def unpack(frame, *allowed):
    """Split a frame into (type, body), insisting on an allowed type and an exact length."""
    if frame is None:
        raise ProtocolError("the other side hung up")
    if len(frame) < HEADER.size:
        raise ProtocolError("message shorter than its header")
    kind, length = HEADER.unpack_from(frame)
    body = frame[HEADER.size:]
    if kind not in allowed:
        raise ProtocolError(f"unexpected message type {kind}")
    if length != len(body):
        raise ProtocolError("length field does not match the message")
    return kind, body


def read_frame(sock):
    """Read exactly one frame from a socket. None means the stream ended between frames."""
    header = _read_exactly(sock, HEADER.size)
    if header is None:
        return None
    _, length = HEADER.unpack(header)
    if length > MAX_BODY:
        raise ProtocolError(f"message of {length} bytes is over the {MAX_BODY} byte limit")
    body = _read_exactly(sock, length)
    if body is None:
        raise ProtocolError("connection cut in the middle of a message")
    return header + body


def _read_exactly(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            if data:
                raise ProtocolError("connection cut in the middle of a message")
            return None
        data += chunk
    return data
