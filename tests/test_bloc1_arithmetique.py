"""Bloc 1 : arithmétique de base (avec le contrôle « Tests 3 » de la section 8)."""

import random
import unittest
import os 
import sys 

sys.path.append(os.path.abspath(".."))


import libgs15 as gs


class TestConversions(unittest.TestCase):
    def test_aller_retour(self):
        for n in (0, 1, 255, 256, 2 ** 64 + 5, 2 ** 1023 + 12345):
            self.assertEqual(gs.octets_vers_entier(gs.entier_vers_octets(n)), n)

    def test_longueur_imposee(self):
        self.assertEqual(gs.entier_vers_octets(1, 4), b"\x00\x00\x00\x01")
        with self.assertRaises(ValueError):
            gs.entier_vers_octets(256, 1)
        with self.assertRaises(ValueError):
            gs.entier_vers_octets(-1)


class TestEuclide(unittest.TestCase):
    def test_pgcd(self):
        self.assertEqual(gs.pgcd(240, 46), 2)
        self.assertEqual(gs.pgcd(17, 5), 1)
        self.assertEqual(gs.pgcd(0, 9), 9)

    def test_bezout(self):
        for _ in range(200):
            a, b = random.randrange(1, 10 ** 30), random.randrange(1, 10 ** 30)
            g, u, v = gs.bezout(a, b)
            self.assertEqual(a * u + b * v, g)
            self.assertEqual(g, gs.pgcd(a, b))

    def test_bezout_section8(self):
        # Relation utilisée dans « Tests 7 » : 7 * (-3) + 11 * 2 = 1
        self.assertEqual(gs.bezout(7, 11), (1, -3, 2))

    def test_inverse(self):
        self.assertEqual(gs.inverse_mod(3, 11), 4)
        for _ in range(100):
            n = random.randrange(3, 10 ** 20)
            a = random.randrange(1, n)
            if gs.pgcd(a, n) == 1:
                self.assertEqual(a * gs.inverse_mod(a, n) % n, 1)
        with self.assertRaises(ValueError):
            gs.inverse_mod(6, 9)


class TestExponentiation(unittest.TestCase):
    def test_contre_pow(self):
        """Notre exponentiation est validée contre pow() avant d'utiliser pow()."""
        for _ in range(300):
            n = random.randrange(2, 2 ** 256)
            a, e = random.randrange(0, n), random.randrange(0, 2 ** 256)
            self.assertEqual(gs.puissance_mod(a, e, n), pow(a, e, n))

    def test_cas_limites(self):
        self.assertEqual(gs.puissance_mod(5, 0, 7), 1)
        self.assertEqual(gs.puissance_mod(5, 3, 1), 0)
        self.assertEqual(gs.puissance_mod(3, -1, 11), 4)


class TestMillerRabin(unittest.TestCase):
    def test_section8_221(self):
        """221 - 1 = 2^2 * 55 ; 2^55 mod 221 = 128, puis 128^2 mod 221 = 30 :
        on n'obtient jamais 1 ni 220, donc 221 est composé (221 = 13 * 17)."""
        self.assertEqual(gs.puissance_mod(2, 55, 221), 128)
        self.assertEqual(128 * 128 % 221, 30)
        self.assertFalse(gs.miller_rabin(221, [2]))

    def test_section8_2047(self):
        """2047 = 23 * 89 passe la base 2 (pseudo-premier fort) mais pas la base 3 :
        d'où l'intérêt de multiplier les bases."""
        self.assertTrue(gs.miller_rabin(2047, [2]))
        self.assertFalse(gs.miller_rabin(2047, [3]))
        self.assertFalse(gs.miller_rabin(2047))

    def test_premiers_et_composes(self):
        for p in (2, 3, 5, 97, 7919, 2 ** 61 - 1, 2 ** 127 - 1):
            self.assertTrue(gs.miller_rabin(p), p)
        for n in (0, 1, 4, 561, 1105, 2 ** 61 + 1, (2 ** 61 - 1) * (2 ** 31 - 1)):
            self.assertFalse(gs.miller_rabin(n), n)

    def test_premier_sur(self):
        for bits in (32, 64, 128):
            p, q = gs.generer_premier_sur(bits)
            self.assertEqual(p, 2 * q + 1)
            self.assertEqual(p.bit_length(), bits)
            self.assertTrue(gs.miller_rabin(p) and gs.miller_rabin(q))

    def test_premier_blum(self):
        p = gs.generer_premier(128, blum=True)
        self.assertEqual(p % 4, 3)
        self.assertEqual(p.bit_length(), 128)
        self.assertTrue(gs.miller_rabin(p))


if __name__ == "__main__":
    unittest.main()
