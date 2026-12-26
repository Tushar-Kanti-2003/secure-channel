"""The message layer: one Ascon-AEAD128 encryption per record.

    record = header (type, length) | ciphertext | 16-byte tag
    header = sent in the clear, authenticated as associated data
    nonce  = the record's position, 0, 1, 2, ..., as 16 bytes. Never sent.

Each direction has its own key, so a counter nonce never repeats under a key. The receiver
counts for itself, so a replayed, reordered or missing record meets the wrong nonce and
fails the tag.
"""
from . import ascon_aead, wire
from .dh import fingerprint

BYTES_PER_KEY = 1 << 54             # data limit per key, NIST SP 800-232


class RecordRejected(Exception):
    """A record failed its tag. No plaintext was released and the session is over."""


class _Direction:
    """One key and the position of the next record under it."""

    def __init__(self, key):
        self.key, self.position, self.processed = key, 0, 0

    def next_nonce(self, size):
        self.processed += size
        if self.processed > BYTES_PER_KEY:
            raise RuntimeError("data limit for this key reached; run a new handshake")
        nonce = self.position.to_bytes(ascon_aead.NONCE_LEN, "big")
        self.position += 1
        return nonce


class Session:
    def __init__(self, send_key, receive_key):
        self._out, self._in = _Direction(send_key), _Direction(receive_key)
        self._broken = False

    def seal(self, message):
        """Encrypt one message into a record."""
        return self._seal(wire.DATA, message)

    def seal_close(self):
        """An authenticated goodbye, so a cut connection cannot pass for a finished one."""
        return self._seal(wire.CLOSE, b"")

    def open(self, record):
        """Decrypt one record. Returns the message, or None for an authenticated goodbye."""
        if self._broken:
            raise RecordRejected("session already ended by a rejected record")
        kind, body = wire.unpack(record, wire.DATA, wire.CLOSE)
        if len(body) < ascon_aead.TAG_LEN:
            raise wire.ProtocolError("record too short to hold a tag")
        header = record[:wire.HEADER.size]
        ciphertext, tag = body[:-ascon_aead.TAG_LEN], body[-ascon_aead.TAG_LEN:]
        nonce = self._in.next_nonce(len(record))
        message = ascon_aead.decrypt(self._in.key, nonce, header, ciphertext, tag)
        if message is None:
            self._broken = True             # no second guess for a forger
            raise RecordRejected("Ascon tag check failed: record altered, replayed or out of order")
        return message if kind == wire.DATA else None

    def _seal(self, kind, message):
        if len(message) > wire.MAX_BODY - ascon_aead.TAG_LEN:
            raise ValueError("message too long for one record")
        header = wire.HEADER.pack(kind, len(message) + ascon_aead.TAG_LEN)
        nonce = self._out.next_nonce(len(header) + len(message) + ascon_aead.TAG_LEN)
        ciphertext, tag = ascon_aead.encrypt(self._out.key, nonce, header, message)
        return header + ciphertext + tag

    def key_fingerprints(self):
        """(sending key, receiving key) as SHA-256, for comparing two ends without showing a key."""
        return fingerprint(self._out.key), fingerprint(self._in.key)
