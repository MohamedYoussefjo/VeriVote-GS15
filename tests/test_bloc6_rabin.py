"""Bloc 6 : Rabin-GS (« Tests 7 » de la section 8)."""

import os
import unittest

import os 
import sys 

sys.path.append(os.path.abspath(".."))
import libgs15 as gs


class TestSection8(unittest.TestCase):
    def test_tests7(self):
        """p = 7, q = 11, n = 77 : m = 20 donne c = 400 mod 77 = 15.
        m_p = 15^2 mod 7 = 1, m_q = 15^3 mod 11 = 9 ; avec 7*(-3) + 11*2 = 1,
        les quatre racines sont 64, 13, 57 et 20."""
        p, q, m = 7, 11, 20
        c = m * m % (p * q)
        self.assertEqual(c, 15)
        self.assertEqual(gs.exp_mod(c, (p + 1) // 4, p), 1)
        self.assertEqual(gs.exp_mod(c, (q + 1) // 4, q), 9)
        racines = gs.rabin_racines(c, p, q)
        self.assertEqual(sorted(racines), [13, 20, 57, 64])
        for r in racines:
            self.assertEqual(r * r % 77, 15)


class TestRabin(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.n, cls.p, cls.q = gs.rabin_generer_cles(128)

    def test_cles(self):
        self.assertEqual(self.p % 4, 3)
        self.assertEqual(self.q % 4, 3)
        self.assertEqual(self.n, self.p * self.q)

    def test_aller_retour(self):
        for _ in range(10):
            cle = os.urandom(16)
            c = gs.rabin_envelopper(cle, self.n)
            self.assertEqual(gs.rabin_ouvrir(c, self.p, self.q), cle)

    def test_enveloppe_alteree(self):
        c = gs.rabin_envelopper(os.urandom(16), self.n)
        with self.assertRaises(ValueError):
            gs.rabin_ouvrir((c + 1) % self.n, self.p, self.q)
        with self.assertRaises(ValueError):
            gs.rabin_ouvrir(self.n + 5, self.p, self.q)

    def test_entrees_invalides(self):
        with self.assertRaises(ValueError):
            gs.rabin_envelopper(b"court", self.n)
        with self.assertRaises(ValueError):
            gs.rabin_envelopper(os.urandom(16), 2 ** 100)  # module trop petit


if __name__ == "__main__":
    unittest.main()
