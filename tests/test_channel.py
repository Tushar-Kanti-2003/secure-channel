"""Integration tests: identities, handshake, message layer, attacks, controls, command line."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import traceback
import unittest
from unittest import mock

from securechannel import ascon_aead, attacks, dh, handshake, identity, session, wire
from securechannel import neutrosophic as ns
from securechannel.handshake import BadPublicValue, Initiator, Responder, SignatureRejected
from securechannel.session import RecordRejected

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORLD = attacks.World()             # three key pairs, made once


class TestIdentity(unittest.TestCase):
    FIELDS = {"x": 1}

    def test_each_coordinate_is_a_full_size_modulus(self):
        for n in ns.to_coords(*WORLD.alice.public.N):
            self.assertEqual(n.bit_length(), 2048)

    def test_only_the_signer_and_the_exact_fields_verify(self):
        signature = WORLD.alice.sign(self.FIELDS)
        self.assertTrue(WORLD.alice.public.verify(self.FIELDS, signature))
        self.assertFalse(WORLD.bob.public.verify(self.FIELDS, signature))
        self.assertFalse(WORLD.alice.public.verify({"x": 2}, signature))

    def test_both_coordinates_must_be_right(self):
        good, other = WORLD.alice.sign(self.FIELDS), WORLD.alice.sign({"x": 2})
        self.assertFalse(WORLD.alice.public.verify(self.FIELDS, good[:256] + other[256:]))
        self.assertFalse(WORLD.alice.public.verify(self.FIELDS, other[:256] + good[256:]))

    def test_unreduced_signature_is_refused(self):
        # s + n satisfies the bare RSA equation too, so it has to be turned away by size.
        # The smallest modulus at hand leaves the most room for s + n to fit in 256 bytes.
        n, pair, index = min((ns.to_coords(*pair.public.N)[index], pair, index)
                             for pair in (WORLD.alice, WORLD.bob, WORLD.eve) for index in (0, 1))
        for x in range(300):
            halves = [pair.sign({"x": x})[:256], pair.sign({"x": x})[256:]]
            shifted = int.from_bytes(halves[index], "big") + n
            if shifted < 1 << 2048:
                break
        halves[index] = shifted.to_bytes(256, "big")
        as_numbers = ns.from_coords(*(int.from_bytes(half, "big") for half in halves))
        self.assertTrue(ns.rsa_verify({"x": x}, as_numbers, pair.public.E, pair.public.N))
        self.assertFalse(pair.public.verify({"x": x}, b"".join(halves)))

    def test_key_files(self):
        with tempfile.TemporaryDirectory() as folder:
            public_path, private_path = identity.save(WORLD.alice, folder)
            self.assertEqual(identity.load_public(public_path), WORLD.alice.public)
            self.assertEqual(identity.load_private(private_path), WORLD.alice)
            if os.name == "posix":
                self.assertEqual(os.stat(private_path).st_mode & 0o777, 0o600)
            with self.assertRaises(identity.KeyFileError):      # no silent overwrite
                identity.save(WORLD.alice, folder)
            with self.assertRaises(identity.KeyFileError):      # a public key is not a private one
                identity.load_private(public_path)

    def test_bad_key_files_are_refused(self):
        with open_key(WORLD.alice) as (path, data):
            mismatched = {**data, "d": [f"{d + 2:x}" for d in ns.to_coords(*WORLD.alice.D)]}
            weak = {**data, "n": [f"{(1 << 511) + 1:x}"] * 2}   # the size Assignment 2 generated
            for content in (mismatched, weak, {**data, "e": ["3", "3"]}, {}, [], "text"):
                with open(path, "w") as f:
                    json.dump(content, f)
                with self.assertRaises(identity.KeyFileError):
                    identity.load_private(path)

    def test_private_exponent_is_not_in_repr(self):
        self.assertNotIn(str(WORLD.alice.D[0]), repr(WORLD.alice))


class TestHandshake(unittest.TestCase):
    def test_both_sides_get_the_same_two_keys(self):
        alice, bob = WORLD.sessions()
        self.assertEqual(alice.key_fingerprints(), bob.key_fingerprints()[::-1])
        self.assertNotEqual(*alice.key_fingerprints())

    def test_every_session_has_new_keys(self):
        keys = [k for _ in range(3) for k in WORLD.sessions()[0].key_fingerprints()]
        self.assertEqual(len(set(keys)), 6)

    def test_signature_is_checked_before_the_secret_is_computed(self):
        order = []
        verify, shared = identity.PublicKey.verify, dh.shared
        with mock.patch.object(identity.PublicKey, "verify",
                               lambda *a: (order.append("verify"), verify(*a))[1]), \
             mock.patch.object(dh, "shared", lambda *a: (order.append("shared"), shared(*a))[1]):
            WORLD.sessions()
        self.assertEqual(order, ["verify", "shared"] * 2)       # Alice, then Bob

    def test_a_change_anywhere_in_any_message_is_refused(self):
        refused = (SignatureRejected, wire.ProtocolError)
        for index in (0, 4, 5, 100, 260):                       # message 1: header, then g^a
            alice, bob = WORLD.handshake()
            with self.assertRaises(refused):
                alice.finish(bob.reply(attacks.flip_bit(alice.hello(), index)))
        for index in (0, 4, 5, 100, 260, 261, 400, 516, 517, 700, 772):     # g^b, then signature
            alice, bob = WORLD.handshake()
            m2 = bob.reply(alice.hello())
            with self.assertRaises(refused):
                alice.finish(attacks.flip_bit(m2, index))
        for index in (0, 4, 5, 260, 261, 516):                  # message 3: signature
            alice, bob = WORLD.handshake()
            m3, _ = alice.finish(bob.reply(alice.hello()))
            with self.assertRaises(refused):
                bob.finish(attacks.flip_bit(m3, index))

    def test_signed_but_invalid_group_elements_are_refused(self):
        non_residue = next(x for x in range(2, 50) if pow(x, handshake.Q, dh.P) != 1)
        for bad in (0, 1, dh.P - 1, dh.P, non_residue):
            alice, _ = WORLD.handshake()
            A = handshake.decode(alice.hello()[attacks.BODY:])
            claim = handshake.signed_fields("responder", WORLD.alice.public, WORLD.bob.public,
                                            A, bad)
            reply = wire.pack(wire.REPLY, handshake.encode(bad) + WORLD.bob.sign(claim))
            with mock.patch.object(dh, "shared") as shared, self.assertRaises(BadPublicValue):
                alice.finish(reply)
            shared.assert_not_called()

    def test_messages_of_the_wrong_kind_or_size(self):
        alice, bob = WORLD.handshake()
        m1 = alice.hello()
        for junk in (b"", b"\x01", m1[:-1], m1 + b"\x00", wire.pack(wire.HELLO, b""), None):
            with self.assertRaises(wire.ProtocolError):
                bob.reply(junk)
        with self.assertRaises(wire.ProtocolError):
            alice.finish(m1)


class TestSession(unittest.TestCase):
    def test_messages_of_every_length_both_ways(self):
        alice, bob = WORLD.sessions()
        for size in [*range(70), 5000]:
            message = os.urandom(size)
            self.assertEqual(bob.open(alice.seal(message)), message)
            self.assertEqual(alice.open(bob.seal(message)), message)
        self.assertIsNone(bob.open(alice.seal_close()))

    def test_no_nonce_is_ever_used_twice_under_a_key(self):
        with mock.patch.object(ascon_aead, "encrypt", wraps=ascon_aead.encrypt) as encrypt:
            for _ in range(2):
                alice, bob = WORLD.sessions()
                for _ in range(20):
                    alice.seal(b"x")
                    bob.seal(b"x")
        used = [(call.args[0], call.args[1]) for call in encrypt.call_args_list]
        self.assertEqual(len(used), 80)
        self.assertEqual(len(set(used)), 80)

    def test_one_bad_record_ends_the_session(self):
        alice, bob = WORLD.sessions()
        genuine = alice.seal(b"hello")
        with self.assertRaises(RecordRejected):
            bob.open(attacks.flip_bit(genuine, 6))
        with self.assertRaises(RecordRejected):
            bob.open(genuine)

    def test_limits(self):
        alice, bob = WORLD.sessions()
        with self.assertRaises(ValueError):
            alice.seal(bytes(wire.MAX_BODY))
        with self.assertRaises(wire.ProtocolError):
            bob.open(wire.pack(wire.DATA, bytes(15)))
        alice._out.processed = session.BYTES_PER_KEY
        with self.assertRaises(RuntimeError):
            alice.seal(b"x")


class TestAttacks(unittest.TestCase):
    def test_without_signatures_eve_reads_and_rewrites(self):
        self.assertEqual(attacks.unauthenticated_exchange(b"secret", b"forged"),
                         (b"secret", b"forged"))

    def test_handshake_attacks_stop_before_any_shared_secret(self):
        for attack, story, _, expected in attacks.HANDSHAKE_ATTACKS:
            with self.subTest(story):
                self.assertEqual(attacks.stopped_by(attack, WORLD), (expected, 0))

    def test_the_party_named_in_the_demo_is_the_one_who_notices(self):
        def who_raises(attack, expected_error, kind):
            try:
                attack(WORLD)
            except expected_error as error:
                owners = [frame.f_locals.get("self")
                          for frame, _ in traceback.walk_tb(error.__traceback__)]
                return [owner for owner in owners if isinstance(owner, kind)][-1]
            self.fail("nobody noticed")

        for attack, story, victim, _ in attacks.HANDSHAKE_ATTACKS:
            with self.subTest(story):
                side = who_raises(attack, handshake.HandshakeError, (Initiator, Responder))
                self.assertEqual(side.me.public.name, victim)
        for attack, story, victim, _ in attacks.RECORD_ATTACKS:
            pair = WORLD.sessions()
            with self.subTest(story), mock.patch.object(WORLD, "sessions", lambda: pair):
                side = who_raises(attack, RecordRejected, session.Session)
                self.assertIs(side, pair[("alice", "bob").index(victim)])

    def test_record_attacks_stop_at_the_tag(self):
        for attack, story, _, expected in attacks.RECORD_ATTACKS:
            with self.subTest(story):
                self.assertEqual(attacks.stopped_by(attack, WORLD)[0], expected)


class TestControls(unittest.TestCase):
    """Take one protection away and the attack it exists for has to succeed.

    This is what shows that the attacks are real and that each check is what stops them.
    """

    def assertGetsThrough(self, *names):
        for attack in names:
            with self.subTest(attack.__name__):
                self.assertEqual(attacks.stopped_by(attack, WORLD)[0], None)

    def signing_without(self, *lines):
        full = handshake.signed_fields

        def partial(*args):
            return {k: v for k, v in full(*args).items() if k not in lines}

        for module in (handshake, attacks):
            patch = mock.patch.object(module, "signed_fields", partial)
            patch.start()
            self.addCleanup(patch.stop)

    def test_no_signature_check(self):
        with mock.patch.object(identity.PublicKey, "verify", lambda *a: True):
            self.assertGetsThrough(attacks.swap_b, attacks.swap_a, attacks.resign_b,
                                   attacks.replay_b, attacks.pose_as_alice, attacks.misbind,
                                   attacks.echo_signature)

    def test_dh_values_not_signed(self):
        self.signing_without("initiator_dh", "responder_dh")
        self.assertGetsThrough(attacks.swap_b, attacks.swap_a)

    def test_signing_only_your_own_dh_value(self):
        self.signing_without("initiator_dh")        # what Bob signs no longer includes Alice's
        self.assertGetsThrough(attacks.replay_b)

    def test_identities_not_signed(self):
        self.signing_without("initiator_id", "responder_id")
        self.assertGetsThrough(attacks.misbind)

    def test_role_not_signed(self):
        self.signing_without("signer")
        self.assertGetsThrough(attacks.echo_signature)

    def test_no_group_check(self):
        # p - 1 has order 2, so the "secret" is 1 or p - 1 whatever Alice's exponent is
        for _ in range(5):
            secret = handshake.decode(dh.shared(dh.P - 1, dh.generate_private()))
            self.assertIn(secret, (1, dh.P - 1))

    def test_no_tag_check(self):
        with mock.patch.object(ascon_aead, "tags_equal", lambda a, b: True):
            self.assertGetsThrough(attacks.alter_record)

    def test_header_not_authenticated(self):
        encrypt, decrypt = ascon_aead.encrypt, ascon_aead.decrypt
        with mock.patch.object(ascon_aead, "encrypt", lambda k, n, ad, m: encrypt(k, n, b"", m)), \
             mock.patch.object(ascon_aead, "decrypt",
                               lambda k, n, ad, c, t: decrypt(k, n, b"", c, t)):
            self.assertGetsThrough(attacks.alter_header)

    def test_no_record_counter(self):
        with mock.patch.object(session._Direction, "next_nonce", lambda self, size: bytes(16)):
            self.assertGetsThrough(attacks.replay_record, attacks.drop_record)

    def test_one_key_for_both_directions(self):
        def one_key(secret, transcript):
            return (dh.derive_key(secret),) * 2

        with mock.patch.object(handshake, "session_keys", one_key):
            self.assertGetsThrough(attacks.reflect_record)


class TestCommandLine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.folder.cleanup)
        for pair in (WORLD.alice, WORLD.bob, WORLD.eve):
            identity.save(pair, cls.folder.name)

    def key(self, name):
        return os.path.join(self.folder.name, name)

    def start(self, *args):
        process = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "channel.py"), *args], cwd=self.folder.name,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8")

        def stop():
            process.kill()
            process.wait()
            for pipe in (process.stdin, process.stdout, process.stderr):
                pipe.close()

        self.addCleanup(stop)
        return process

    def run_to_end(self, *args):
        process = self.start(*args)
        out, err = process.communicate(timeout=60)
        return process.returncode, out, err

    def line_with(self, process, text):
        for line in process.stdout:
            if text in line:
                return line.strip()
        self.fail(f"never printed {text!r}; stderr: {process.stderr.read()}")

    def start_bob(self):
        bob = self.start("listen", "--key", self.key("bob.key"), "--peer", self.key("alice.pub"),
                         "--port", "0")
        return bob, self.line_with(bob, "listening on").rsplit(":", 1)[1]

    def start_alice(self, port):
        return self.start("connect", "--key", self.key("alice.key"), "--peer", self.key("bob.pub"),
                          "--port", port)

    def start_eve(self, tamper, bob_port):
        eve = self.start("mitm", "--tamper", tamper, "--port", "0", "--target-port", bob_port)
        return eve, self.line_with(eve, "waiting on").rsplit(":", 1)[1]

    def talk(self, alice, bob, hang_up):
        alice.stdin.write("hello bob\n")
        alice.stdin.flush()
        self.assertEqual(self.line_with(bob, "alice>"), "alice> hello bob")
        bob.stdin.write("namaste \u0928\u092e\u0938\u094d\u0924\u0947\n")
        bob.stdin.flush()
        self.assertEqual(self.line_with(alice, "bob>").split()[1], "namaste")
        hang_up(alice.stdin)                        # Alice says goodbye, and Bob answers it
        self.assertEqual((alice.wait(timeout=30), bob.wait(timeout=30)), (0, 0))

    def test_demo(self):
        code, out, err = self.run_to_end("demo", "--message", "hi there", "--reply", "yes")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("bob reads    hi there", out)
        self.assertIn("alice reads  yes", out)

    def test_attack(self):
        code, out, err = self.run_to_end("attack")
        total = len(attacks.HANDSHAKE_ATTACKS) + len(attacks.RECORD_ATTACKS)
        self.assertEqual((code, err), (0, ""))
        self.assertIn(f"{total} of {total} attempts stopped", out)

    def test_keygen_makes_usable_keys(self):
        code, out, _ = self.run_to_end("keygen", "carol", "--dir", "made")
        self.assertEqual(code, 0)
        self.assertEqual(identity.load_private(self.key("made/carol.key")).public.name, "carol")
        self.assertEqual(self.run_to_end("keygen", "carol", "--dir", "made")[0], 2)
        self.assertEqual(self.run_to_end("keygen", "../carol")[0], 2)

    def test_two_processes_talk(self):
        def type_quit(stdin):
            stdin.write("/quit\n")
            stdin.flush()

        bob, port = self.start_bob()
        self.talk(self.start_alice(port), bob, hang_up=type_quit)

    def test_eve_relaying_sees_only_ciphertext(self):
        bob, bob_port = self.start_bob()
        eve, eve_port = self.start_eve("none", bob_port)
        self.talk(self.start_alice(eve_port), bob, hang_up=lambda stdin: stdin.close())
        seen, _ = eve.communicate(timeout=30)
        self.assertIn("eve: ->", seen)
        self.assertNotIn(b"hello bob".hex(), seen)

    def test_eve_tampering_is_caught_over_tcp(self):
        for tamper in ("swap-a", "swap-b", "flip-b"):
            with self.subTest(tamper):
                bob, bob_port = self.start_bob()
                eve, eve_port = self.start_eve(tamper, bob_port)
                alice = self.start_alice(eve_port)
                _, error = alice.communicate(timeout=30)
                self.assertEqual(alice.returncode, 1)
                self.assertIn("signature check failed", error)
                self.assertIn("I got nothing", eve.communicate(timeout=30)[0])
                self.assertEqual(bob.wait(timeout=30), 1)

    def test_a_stranger_cannot_log_in_as_alice(self):
        bob, port = self.start_bob()                # Bob expects Alice; this caller is Eve
        with socket.create_connection(("127.0.0.1", int(port))) as sock:
            E = attacks.eve_public()
            sock.sendall(wire.pack(wire.HELLO, handshake.encode(E)))
            m2 = wire.read_frame(sock)
            B = handshake.decode(m2[attacks.BODY:attacks.BODY + dh.P_BYTES])
            claim = handshake.signed_fields("initiator", WORLD.alice.public, WORLD.bob.public,
                                            E, B)
            sock.sendall(wire.pack(wire.CONFIRM, WORLD.eve.sign(claim)))
            self.assertEqual(bob.wait(timeout=30), 1)
        self.assertIn("signature check failed", bob.stderr.read())

    def test_missing_key_file_is_an_input_error(self):
        code, _, err = self.run_to_end("connect", "--key", "nowhere.key", "--peer", "nowhere.pub")
        self.assertEqual(code, 2)
        self.assertIn("cannot read key file", err)


class open_key:
    """A temporary copy of a private key file, for tests that damage it."""

    def __init__(self, pair):
        self.pair = pair

    def __enter__(self):
        self.folder = tempfile.TemporaryDirectory()
        _, path = identity.save(self.pair, self.folder.name)
        with open(path) as f:
            return path, json.load(f)

    def __exit__(self, *exc):
        self.folder.cleanup()


if __name__ == "__main__":
    unittest.main(verbosity=2)
