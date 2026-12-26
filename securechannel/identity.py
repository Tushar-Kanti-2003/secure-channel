"""Long-term identities: one neutrosophic RSA key pair per party.

phi(a + bI) = (a, a + b) maps Z(I) onto Z x Z, so a neutrosophic RSA key is two independent
RSA keys used side by side. Strength therefore comes from the size of EACH coordinate, and
each one is a full 2048-bit modulus here.
"""
import json
import os
import secrets
from dataclasses import dataclass, field

import gmpy2

from . import neutrosophic as ns
from .dh import fingerprint

COORD_BITS = 2048
COORD_BYTES = COORD_BITS // 8
SIGNATURE_BYTES = 2 * COORD_BYTES
PUBLIC_EXPONENT = 65537


class KeyFileError(Exception):
    """A key file that is missing, malformed, or too weak to use."""


@dataclass(frozen=True)
class PublicKey:
    name: str       # a label for humans; the key itself is the identity
    N: tuple        # modulus n1 + (n2 - n1)I
    E: tuple        # exponent e1 + (e2 - e1)I

    @property
    def id(self):
        """SHA-256 of the key. This is what gets signed as "who is talking"."""
        parts = [n.to_bytes(COORD_BYTES, "big") for n in ns.to_coords(*self.N)]
        parts += [e.to_bytes(4, "big") for e in ns.to_coords(*self.E)]
        return fingerprint(b"neutrosophic-rsa-public-key|" + b"".join(parts))

    def verify(self, fields, signature):
        """True only for the one canonical signature on `fields` under this key."""
        if len(signature) != SIGNATURE_BYTES:
            return False
        s1 = int.from_bytes(signature[:COORD_BYTES], "big")
        s2 = int.from_bytes(signature[COORD_BYTES:], "big")
        n1, n2 = ns.to_coords(*self.N)
        if s1 >= n1 or s2 >= n2:        # s and s + n verify alike, so accept only the reduced one
            return False
        return ns.rsa_verify(fields, ns.from_coords(s1, s2), self.E, self.N)


@dataclass(frozen=True)
class KeyPair:
    public: PublicKey
    D: tuple = field(repr=False)        # never shown in logs or tracebacks

    def sign(self, fields):
        s1, s2 = ns.to_coords(*ns.rsa_sign(fields, self.D, self.public.N))
        return s1.to_bytes(COORD_BYTES, "big") + s2.to_bytes(COORD_BYTES, "big")


def _prime():
    """A random 1024-bit prime p with gcd(p - 1, e) = 1.

    The top two bits are set so that the product of two such primes has exactly 2048 bits.
    """
    bits = COORD_BITS // 2
    while True:
        p = secrets.randbits(bits) | (0b11 << (bits - 2)) | 1
        if p % PUBLIC_EXPONENT != 1 and gmpy2.is_prime(p):
            return p


def generate(name):
    N, E, D = ns.make_rsa(_prime(), _prime(), _prime(), _prime(), PUBLIC_EXPONENT)
    return KeyPair(PublicKey(name, N, E), D)


# --- key files: JSON, with each neutrosophic number stored as its two coordinates in hex ---

def save(pair, directory):
    """Write NAME.pub and NAME.key. Never overwrites an existing key."""
    os.makedirs(directory, exist_ok=True)
    name = pair.public.name
    public = {"name": name, "n": _to_hex(pair.public.N), "e": _to_hex(pair.public.E)}
    paths = [os.path.join(directory, name + ending) for ending in (".pub", ".key")]
    for path in paths:
        if os.path.exists(path):
            raise KeyFileError(f"{path} already exists; move it away first")
    for path, content, mode in ((paths[0], public, 0o644),
                                (paths[1], {**public, "d": _to_hex(pair.D)}, 0o600)):
        handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(handle, "w") as f:
            json.dump(content, f, indent=1)
    return paths


def load_public(path):
    return _public_from(_read_json(path), path)


def load_private(path):
    data = _read_json(path)
    public = _public_from(data, path)
    if "d" not in data:
        raise KeyFileError(f"{path} holds a public key; the private .key file is needed here")
    pair = KeyPair(public, _from_hex(data["d"], path))
    if not public.verify({"check": path}, pair.sign({"check": path})):
        raise KeyFileError(f"{path}: private and public halves do not belong together")
    return pair


def _public_from(data, path):
    try:
        name, N, E = data["name"], _from_hex(data["n"], path), _from_hex(data["e"], path)
    except (KeyError, TypeError):
        raise KeyFileError(f"{path} is not a key file") from None
    if not (isinstance(name, str) and name.isprintable()):
        raise KeyFileError(f"{path}: the name is not printable text")
    for n, e in zip(ns.to_coords(*N), ns.to_coords(*E)):
        if n.bit_length() != COORD_BITS or n % 2 == 0:
            raise KeyFileError(f"{path}: each coordinate needs a {COORD_BITS}-bit modulus")
        if not (PUBLIC_EXPONENT <= e < 1 << 32) or e % 2 == 0:
            raise KeyFileError(f"{path}: unacceptable public exponent")
    return PublicKey(name, N, E)


def _read_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError) as error:
        raise KeyFileError(f"cannot read key file {path}: {error}") from None


def _to_hex(value):
    return [f"{coordinate:x}" for coordinate in ns.to_coords(*value)]


def _from_hex(pair, path):
    try:
        u, v = (int(coordinate, 16) for coordinate in pair)
    except (TypeError, ValueError):
        raise KeyFileError(f"{path} is not a key file") from None
    return ns.from_coords(u, v)
