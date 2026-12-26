"""Neutrosophic arithmetic unit tests from SIL7159 Assignment 2, plus tests for the RSA layer."""
import unittest
from securechannel.neutrosophic import *

class TestNeutrosophicArithmetic(unittest.TestCase):
    def test_coordinates(self):
        self.assertEqual(to_coords(3,2),(3,5)); self.assertEqual(from_coords(9,5),(9,-4))
    def test_addition(self):
        self.assertEqual(addco((3,2),(5,6)),(8,8)); self.assertEqual(addco((9,-4),(2,7)),(11,3))
    def test_multiplication(self):
        self.assertEqual(mulco((3,2),(5,6)),(15,40)); self.assertEqual(mulco((2,1),(4,-2)),(8,-2))
    def test_gcd(self):
        self.assertEqual(gcdco((3,2),(5,6)),1); self.assertNotEqual(gcdco((3,3),(5,4)),1)
    def test_phi(self):
        self.assertEqual(phyco((15,40)),(8,32)); self.assertEqual(phyco(from_coords(12,35)),from_coords(4,24))
    def test_exponentiation(self):
        self.assertEqual(expoco((5,-3),from_coords(37,91),(167,12)),(159,16)); self.assertEqual(expoco((7,4),(0,0),(13,4)),(1,0))
    def test_inverse(self):
        self.assertEqual(inv(3,11),4); self.assertEqual(invco(from_coords(3,5),from_coords(11,17)),from_coords(4,7))

class TestNeutrosophicRSA(unittest.TestCase):
    # Mersenne primes: real primes, far too well known to be a key
    P1, Q1, P2, Q2 = 2**521-1, 2**607-1, 2**1279-1, 2**2203-1

    def setUp(self):
        self.N, self.E, self.D = make_rsa(self.P1, self.Q1, self.P2, self.Q2)
        self.fields = {"text": "hello", "number": 2**700}

    def test_sign_then_verify(self):
        signature = rsa_sign(self.fields, self.D, self.N)
        self.assertTrue(rsa_verify(self.fields, signature, self.E, self.N))
        self.assertFalse(rsa_verify({**self.fields, "text": "hellp"}, signature, self.E, self.N))

    def test_it_is_two_ordinary_rsa_signatures_side_by_side(self):
        s1, s2 = to_coords(*rsa_sign(self.fields, self.D, self.N))
        h1, h2 = to_coords(*transcript_value(self.fields, self.N))
        d1 = pow(65537, -1, (self.P1-1)*(self.Q1-1))
        d2 = pow(65537, -1, (self.P2-1)*(self.Q2-1))
        self.assertEqual((s1, s2), (pow(h1, d1, self.P1*self.Q1), pow(h2, d2, self.P2*self.Q2)))

    def test_hash_covers_the_whole_modulus(self):
        # 40 hashes, each uniform below n: the largest is over n/2 except with chance 2^-40
        for i in (0, 1):
            n = to_coords(*self.N)[i]
            largest = max(to_coords(*transcript_value({"i": k}, self.N))[i] for k in range(40))
            self.assertTrue(n//2 < largest < n)

if __name__=='__main__':
    unittest.main(verbosity=2)
