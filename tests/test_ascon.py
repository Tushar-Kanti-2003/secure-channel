"""Ascon-AEAD128 and DH unit tests from SIL7159 Assignment 3, plus the full official vector file."""
import os
import unittest

from securechannel import ascon_aead as A
from securechannel import dh

HERE = os.path.dirname(os.path.abspath(__file__))

OFFICIAL_KAT = [
    ('000102030405060708090a0b0c0d0e0f', '101112131415161718191a1b1c1d1e1f', '', '', '4f9c278211bec9316bf68f46ee8b2ec6'),
    ('000102030405060708090a0b0c0d0e0f', '101112131415161718191a1b1c1d1e1f', '30', '', 'cccb674fe18a09a285d6ab11b35675c0'),
    ('000102030405060708090a0b0c0d0e0f', '101112131415161718191a1b1c1d1e1f', '', '20', 'e8dd576aba1cd3e6fc704de02aedb79588'),
    ('000102030405060708090a0b0c0d0e0f', '101112131415161718191a1b1c1d1e1f', '30313233343536', '20212223242526', '6e024bd403f3868aac3ac98ab105666cdc41b57f182ebf'),
    ('000102030405060708090a0b0c0d0e0f', '101112131415161718191a1b1c1d1e1f', '3031323334353637', '2021222324252627', 'fabe2cb1e7eba63240524bc3388725341b84c3537042dec5'),
    ('000102030405060708090a0b0c0d0e0f', '101112131415161718191a1b1c1d1e1f', '303132333435363738393a3b3c3d3e', '202122232425262728', '20fd19dabc1a5cc449cf7089e8c1c27a8bbd286393716751cb'),
    ('000102030405060708090a0b0c0d0e0f', '101112131415161718191a1b1c1d1e1f', '303132333435363738393a3b3c3d3e3f', '202122232425262728292a2b2c2d2e', '6373ebb28be97c9bac090cf399c13e646be0c80b0404770341eb48d6178948'),
    ('000102030405060708090a0b0c0d0e0f', '101112131415161718191a1b1c1d1e1f', '303132333435363738393a3b3c3d3e3f', '202122232425262728292a2b2c2d2e2f', '6373ebb28be97c9bac090cf399c13ef13abfc0d209e8f4844c90814d13f32c59'),
    ('000102030405060708090a0b0c0d0e0f', '101112131415161718191a1b1c1d1e1f', '303132333435363738393a3b3c3d3e3f40', '202122232425262728292a2b2c2d2e2f', 'bf77c71b3de9f1c5b372ef273a08e89b6a67a7a5995c860ce8f00bc0fc2ebad6'),
    ('000102030405060708090a0b0c0d0e0f', '101112131415161718191a1b1c1d1e1f', '303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f', '202122232425262728292a2b2c2d2e2f30', 'cb34d04660a66dbfbe9c856601f5b8aa510d7caab912fc145145df923a2403a85f'),
    ('000102030405060708090a0b0c0d0e0f', '101112131415161718191a1b1c1d1e1f', '303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f', '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f', 'cb34d04660a66dbfbe9c856601f5b8aa51a499b55ac8f7fbefbc331a613ee9cdfd191750a47f211c0a15ed28173d7caa'),
]


SBOX_TABLE = [
    0x04, 0x0B, 0x1F, 0x14, 0x1A, 0x15, 0x09, 0x02,
    0x1B, 0x05, 0x08, 0x12, 0x1D, 0x03, 0x06, 0x1C,
    0x1E, 0x13, 0x07, 0x0E, 0x00, 0x0D, 0x11, 0x18,
    0x10, 0x0C, 0x01, 0x19, 0x16, 0x0A, 0x0F, 0x17,
]


class TestPermutation(unittest.TestCase):
    def test_sbox_matches_table_6(self):
        words = [0] * 5
        for v in range(32):
            for i in range(5):
                words[i] |= ((v >> (4 - i)) & 1) << v        # x0 = MSB
        out = A.substitution_layer(words)
        for v in range(32):
            y = 0
            for i in range(5):
                y |= ((out[i] >> v) & 1) << (4 - i)
            self.assertEqual(y, SBOX_TABLE[v], "S-box input %d" % v)
        self.assertEqual(SBOX_TABLE[0], 0x04)

    def test_rotation(self):
        self.assertEqual(A.rotr(1, 1), 1 << 63)
        self.assertEqual(A.rotr(0x8000000000000001, 4), 0x1800000000000000)
        self.assertEqual(A.rotr(0x0123456789ABCDEF, 8), 0xEF0123456789ABCD)

    def test_round_constant_indices(self):
        self.assertEqual(A.CONST[16 - 12], 0xF0)    # first round of p[12]
        self.assertEqual(A.CONST[16 - 8], 0xB4)     # first round of p[8]
        self.assertEqual(A.CONST[15], 0x4B)         # last round of both

    def test_xof128_self_check(self):
        S = A.permutation([0x0000080000CC0003, 0, 0, 0, 0], 12)
        self.assertEqual(S, [0xDA82CE768D9447EB, 0xCC7CE6C75F1EF969,
                             0xE7508FD780085631, 0x0EE0EA53416B58CC,
                             0xE0547524DB6F0BDE])


class TestPadding(unittest.TestCase):
    def test_table_11_and_extension(self):
        for n in range(16):
            data = bytes((0xA0 + i) & 0xFF for i in range(n))
            expected = data + b"\x01" + bytes(15 - n)       # byte-level definition
            w0, w1 = A.pad_block(data)
            got = A.store(w0) + A.store(w1)
            self.assertEqual(got, expected, "n = %d" % n)

    def test_table_11_formula_n_lt_8(self):
        for n in range(8):
            x = int.from_bytes(bytes(range(1, n + 1)), "little")
            self.assertEqual(A.pad_block(bytes(range(1, n + 1)))[0],
                             x ^ (1 << (8 * n)))

    def test_n_ge_8_goes_into_s1(self):
        w0, w1 = A.pad_block(bytes(range(1, 9)))             # n = 8
        self.assertEqual((w0, w1), (0x0807060504030201, 1))
        w0, w1 = A.pad_block(bytes(15))                      # n = 15
        self.assertEqual((w0, w1), (0, 1 << 56))


class TestAEAD(unittest.TestCase):
    def test_official_vectors(self):
        for key, nonce, ad, pt, ctt in OFFICIAL_KAT:
            k, n, a, p = (bytes.fromhex(x) for x in (key, nonce, ad, pt))
            c, t = A.encrypt(k, n, a, p)
            self.assertEqual((c + t).hex(), ctt)
            self.assertEqual(A.decrypt(k, n, a, c, t), p)

    def test_all_1089_official_vectors(self):
        # LWC_AEAD_KAT_128_128.txt from github.com/ascon/ascon-c, crypto_aead/asconaead128
        with open(os.path.join(HERE, "LWC_AEAD_KAT_128_128.txt")) as f:
            entries = f.read().strip().split("\n\n")
        self.assertEqual(len(entries), 1089)
        for entry in entries:
            v = dict((part.strip() for part in line.split("=", 1)) for line in entry.split("\n"))
            k, n, a, p, ctt = (bytes.fromhex(v[x]) for x in ("Key", "Nonce", "AD", "PT", "CT"))
            c, t = A.encrypt(k, n, a, p)
            self.assertEqual(c + t, ctt, "Count = " + v["Count"])
            self.assertEqual(A.decrypt(k, n, a, c, t), p)

    def test_roundtrip_all_boundary_lengths(self):
        k, n = os.urandom(16), os.urandom(16)
        for al in range(0, 50):
            for pl in range(0, 50):
                ad, pt = os.urandom(al), os.urandom(pl)
                c, t = A.encrypt(k, n, ad, pt)
                self.assertEqual(len(c), pl)
                self.assertEqual(A.decrypt(k, n, ad, c, t), pt)

    def test_empty_ad_differs_from_one_padded_block(self):
        # Empty AD skips absorption, so it must NOT equal AD = 0x00-less padding.
        k, n = bytes(16), bytes(16)
        self.assertNotEqual(A.encrypt(k, n, b"", b"x")[1],
                            A.encrypt(k, n, b"\x00", b"x")[1])

    def test_full_block_plaintext_still_gets_padding_block(self):
        k, n = bytes(16), bytes(16)
        c16, t16 = A.encrypt(k, n, b"", bytes(16))
        c17, t17 = A.encrypt(k, n, b"", bytes(17))
        self.assertEqual(c16, c17[:16])        # keystream is shared...
        self.assertNotEqual(t16, t17)

    def test_tamper_detection(self):
        k, n, ad, pt = os.urandom(16), os.urandom(16), b"header", b"hello world!!!!!!!!!!"
        c, t = A.encrypt(k, n, ad, pt)
        for i in range(len(c)):
            for bit in range(8):
                bad = bytearray(c); bad[i] ^= 1 << bit
                self.assertIsNone(A.decrypt(k, n, ad, bytes(bad), t))
        for i in range(16):
            bad = bytearray(t); bad[i] ^= 0x80
            self.assertIsNone(A.decrypt(k, n, ad, c, bytes(bad)))
        self.assertIsNone(A.decrypt(k, n, b"headeR", c, t))
        self.assertIsNone(A.decrypt(k, bytes(16), ad, c, t))
        self.assertIsNone(A.decrypt(bytes(16), n, ad, c, t))

    def test_length_checks(self):
        with self.assertRaises(ValueError):
            A.encrypt(bytes(15), bytes(16), b"", b"")
        with self.assertRaises(ValueError):
            A.encrypt(bytes(16), bytes(17), b"", b"")
        with self.assertRaises(ValueError):
            A.decrypt(bytes(16), bytes(16), b"", b"", bytes(15))


class TestDH(unittest.TestCase):
    def test_modulus_matches_rfc3526_formula(self):
        # p = 2^2048 - 2^1984 - 1 + 2^64 * (floor(2^1918 * pi) + 124476)
        prec = 2200

        def arctan_inv(x):
            one = 1 << prec
            term = one // x
            s, k, sign = term, 1, -1
            while term:
                term //= x * x
                k += 2
                s += sign * (term // k)
                sign = -sign
            return s
        pi = 4 * (4 * arctan_inv(5) - arctan_inv(239))
        f = pi >> (prec - 1918)
        self.assertEqual(dh.P, 2**2048 - 2**1984 - 1 + 2**64 * (f + 124476))

    def test_group_is_2048_bit_safe_prime(self):
        bits, p_ok, q_ok = dh.verify_group()
        self.assertEqual(bits, 2048)
        self.assertTrue(p_ok)
        self.assertTrue(q_ok)

    def test_miller_rabin_sanity(self):
        self.assertTrue(dh.is_probable_prime(2**127 - 1))
        self.assertFalse(dh.is_probable_prime((2**127 - 1) * (2**89 - 1)))
        self.assertFalse(dh.is_probable_prime(561))        # Carmichael number

    def test_agreement_and_range(self):
        for _ in range(3):
            a, b = dh.generate_private(), dh.generate_private()
            self.assertTrue(2 <= a <= dh.P - 2 and 2 <= b <= dh.P - 2)
            Sa = dh.shared(dh.public(b), a)
            Sb = dh.shared(dh.public(a), b)
            self.assertEqual(Sa, Sb)
            self.assertEqual(len(Sa), 256)
            self.assertEqual(len(dh.derive_key(Sa)), 16)


if __name__ == "__main__":
    unittest.main(verbosity=2)
