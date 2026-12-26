"""Eve's side: what someone who controls the network can try, run against the real protocol code.

unauthenticated_exchange() shows the attack that succeeds when nobody signs anything. Every
function listed in HANDSHAKE_ATTACKS and RECORD_ATTACKS plays one scenario against the
finished channel and is expected to be stopped; stopped_by() reports by what.
"""
import secrets
from unittest import mock

from . import ascon_aead, dh, identity, wire
from .handshake import (BadPublicValue, Initiator, Responder, SignatureRejected, decode, encode,
                        signed_fields)
from .session import RecordRejected

BODY = wire.HEADER.size             # where a message body starts


def unauthenticated_exchange(message, replacement):
    """Assignment 3's protocol with Eve in the middle: same DH, same Ascon, no signatures.

    Returns (what Eve reads, what Bob accepts).
    """
    a, b, e = dh.generate_private(), dh.generate_private(), dh.generate_private()
    A, B, E = dh.public(a), dh.public(b), dh.public(e)

    # Alice and Bob each receive E and believe it came from the other.
    alice_ad, bob_ad = encode(A) + encode(E), encode(E) + encode(B)
    nonce = secrets.token_bytes(ascon_aead.NONCE_LEN)
    sent = ascon_aead.encrypt(dh.derive_key(dh.shared(E, a)), nonce, alice_ad, message)

    # Eve shares one key with Alice and another with Bob.
    eve_reads = ascon_aead.decrypt(dh.derive_key(dh.shared(A, e)), nonce, alice_ad, *sent)
    forged = ascon_aead.encrypt(dh.derive_key(dh.shared(B, e)), nonce, bob_ad, replacement)
    bob_accepts = ascon_aead.decrypt(dh.derive_key(dh.shared(E, b)), nonce, bob_ad, *forged)
    return eve_reads, bob_accepts


class World:
    """Alice and Bob hold each other's public key. Eve has her own key pair and the network."""

    def __init__(self):
        self.alice, self.bob, self.eve = (identity.generate(n) for n in ("alice", "bob", "eve"))

    def handshake(self):
        return Initiator(self.alice, self.bob.public), Responder(self.bob, self.alice.public)

    def sessions(self):
        """A handshake Eve leaves alone. Returns Alice's session and Bob's."""
        alice, bob = self.handshake()
        m3, alice_session = alice.finish(bob.reply(alice.hello()))
        return alice_session, bob.finish(m3)


# --- tools ---

def eve_public():
    return dh.public(dh.generate_private())


def with_dh_value(frame, value):
    """The same handshake message with another DH value. Messages 1 and 2 both start with one."""
    return frame[:BODY] + encode(value) + frame[BODY + dh.P_BYTES:]


def flip_bit(frame, index):
    return frame[:index] + bytes([frame[index] ^ 1]) + frame[index + 1:]


def flip_dh_bit(frame):
    return flip_bit(frame, BODY + dh.P_BYTES - 1)


# --- against the handshake ---

def swap_b(world):
    alice, bob = world.handshake()
    alice.finish(with_dh_value(bob.reply(alice.hello()), eve_public()))


def swap_a(world):
    alice, bob = world.handshake()
    alice.finish(bob.reply(with_dh_value(alice.hello(), eve_public())))


def flip_b(world):
    alice, bob = world.handshake()
    alice.finish(flip_dh_bit(bob.reply(alice.hello())))


def resign_b(world):
    alice, _ = world.handshake()
    A, E = decode(alice.hello()[BODY:]), eve_public()
    claim = signed_fields("responder", world.alice.public, world.bob.public, A, E)
    alice.finish(wire.pack(wire.REPLY, encode(E) + world.eve.sign(claim)))


def replay_b(world):
    earlier_alice, bob = world.handshake()
    recorded = bob.reply(earlier_alice.hello())
    alice, _ = world.handshake()
    alice.hello()
    alice.finish(recorded)


def pose_as_alice(world):
    _, bob = world.handshake()
    E = eve_public()
    B = decode(bob.reply(wire.pack(wire.HELLO, encode(E)))[BODY:BODY + dh.P_BYTES])
    claim = signed_fields("initiator", world.alice.public, world.bob.public, E, B)
    bob.finish(wire.pack(wire.CONFIRM, world.eve.sign(claim)))


def misbind(world):
    alice, _ = world.handshake()
    bob = Responder(world.bob, world.eve.public)    # Eve is also a contact of Bob's
    alice.finish(bob.reply(alice.hello()))          # and hands him Alice's g^a as if it were hers


def echo_signature(world):
    device = Responder(world.bob, world.bob.public)     # Bob keeps one key pair on two devices
    m2 = device.reply(wire.pack(wire.HELLO, encode(eve_public())))
    device.finish(wire.pack(wire.CONFIRM, m2[BODY + dh.P_BYTES:]))


def invalid_b(world):
    alice, _ = world.handshake()
    A, bad = decode(alice.hello()[BODY:]), dh.P - 1
    claim = signed_fields("responder", world.alice.public, world.bob.public, A, bad)
    alice.finish(wire.pack(wire.REPLY, encode(bad) + world.bob.sign(claim)))


# --- against the encrypted records ---

def alter_record(world):
    alice, bob = world.sessions()
    bob.open(flip_bit(alice.seal(b"Pay 100 to Carol"), BODY))


def alter_header(world):
    alice, bob = world.sessions()
    bob.open(bytes([wire.CLOSE]) + alice.seal(b"Pay 100 to Carol")[1:])


def replay_record(world):
    alice, bob = world.sessions()
    record = alice.seal(b"Pay 100 to Carol")
    bob.open(record)
    bob.open(record)


def drop_record(world):
    alice, bob = world.sessions()
    alice.seal(b"Ignore the next request")
    bob.open(alice.seal(b"Pay 100 to Carol"))


def reflect_record(world):
    alice, _ = world.sessions()
    alice.open(alice.seal(b"Pay 100 to Carol"))


# (attack, what happens, who notices, which check stops it)
HANDSHAKE_ATTACKS = [
    (swap_b, "Eve swaps Bob's g^b for her own and keeps his signature", "alice", "signature check"),
    (swap_a, "Eve swaps Alice's g^a for her own on its way to Bob", "alice", "signature check"),
    (flip_b, "Eve flips a single bit of g^b", "alice", "signature check"),
    (resign_b, "Eve sends her own g^e with a signature made by her key", "alice", "signature check"),
    (replay_b, "Eve replays Bob's signed reply from an earlier session", "alice", "signature check"),
    (pose_as_alice, "Eve poses as Alice, signing with her own key", "bob", "signature check"),
    (misbind, "Eve passes Alice's g^a off to Bob as her own", "alice", "signature check"),
    (echo_signature, "Eve poses as Bob's other device, echoing his signature", "bob",
     "signature check"),
    (invalid_b, "Bob himself cheats and signs the invalid value p - 1", "alice", "group check"),
]
RECORD_ATTACKS = [
    (alter_record, "Eve flips one ciphertext bit", "bob", "Ascon tag"),
    (alter_header, "Eve relabels a message as a goodbye", "bob", "Ascon tag"),
    (replay_record, "Eve delivers the same record twice", "bob", "Ascon tag"),
    (drop_record, "Eve drops a record and delivers the next", "bob", "Ascon tag"),
    (reflect_record, "Eve sends Alice's own record back to her", "alice", "Ascon tag"),
]


def stopped_by(attack, world):
    """Run one attack. Returns (the check that stopped it or None, shared secrets computed)."""
    with mock.patch.object(dh, "shared", wraps=dh.shared) as shared:
        try:
            attack(world)
        except SignatureRejected:
            check = "signature check"
        except BadPublicValue:
            check = "group check"
        except RecordRejected:
            check = "Ascon tag"
        else:
            check = None
    return check, shared.call_count
