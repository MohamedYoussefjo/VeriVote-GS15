"""Bloc 7 : DSA-GS (« Tests 6 » de la section 8, avec l'attaque L1)."""

import unittest

import os 
import sys 

sys.path.append(os.path.abspath(".."))
import libgs15 as gs

PETIT = gs.Domaine(23, 11, 2)


class TestSection8(unittest.TestCase):
    def test_tests6_signature(self):
        """x = 3, y = 8, e = 7, k = 5 : r = (2^5 mod 23) mod 11 = 9 ; s = 5^-1 (7 + 27) mod 11 = 9."""
        sig = gs.dsa_signer_avec_k(PETIT, 3, 7, 5)
        self.assertEqual(sig, (9, 9))
        self.assertTrue(gs.dsa_verifier_e(PETIT, 8, 7, sig))
        self.assertFalse(gs.dsa_verifier_e(PETIT, 8, 6, sig))

    def test_tests6_attaque_l1(self):
        """Même k pour e = 7 et e' = 8 : k = (e - e') / (s - s'), puis x = (s k - e) / r."""
        r, s1 = gs.dsa_signer_avec_k(PETIT, 3, 7, 5)
        r2, s2 = gs.dsa_signer_avec_k(PETIT, 3, 8, 5)
        self.assertEqual((r2, s2), (9, 7))
        self.assertEqual(r, r2)  # même k -> même r : c'est ce qui trahit la réutilisation
        q = PETIT.q
        k = (7 - 8) * gs.inverse_mod(s1 - s2, q) % q
        x = (s1 * k - 7) * gs.inverse_mod(r, q) % q
        self.assertEqual((k, x), (5, 3))
        self.assertEqual(gs.exp_mod(2, x, 23), 8)  # g^x = y


class TestDsa(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.drbg = gs.DRBG_GS(gs.generer_module_blum(256), b"tests dsa")
        cls.dom = gs.generer_domaine(128, cls.drbg)
        cls.x, cls.y = gs.dsa_generer_cles(cls.dom, cls.drbg)

    def test_signature_verification(self):
        sig = gs.dsa_signer(self.dom, self.x, b"bulletin")
        self.assertTrue(gs.dsa_verifier(self.dom, self.y, b"bulletin", sig))
        self.assertFalse(gs.dsa_verifier(self.dom, self.y, b"bulletim", sig))
        r, s = sig
        self.assertFalse(gs.dsa_verifier(self.dom, self.y, b"bulletin", (r, s % (self.dom.q - 1) + 1)))

    def test_nonce_deterministe(self):
        """Même message -> même signature ; messages différents -> k (donc r) différents."""
        self.assertEqual(gs.dsa_signer(self.dom, self.x, b"m"), gs.dsa_signer(self.dom, self.x, b"m"))
        r1, _ = gs.dsa_signer(self.dom, self.x, b"m1")
        r2, _ = gs.dsa_signer(self.dom, self.x, b"m2")
        self.assertNotEqual(r1, r2)

    def test_nonce_dans_les_bornes(self):
        for compteur in range(50):
            k = gs.dsa_nonce(self.dom, self.x, gs.hash_gs(b"m"), compteur)
            self.assertTrue(1 <= k <= self.dom.q - 1)

    def test_signatures_mal_formees(self):
        for sig in ((0, 1), (1, 0), (self.dom.q, 1), "ab", None, (1, 2, 3), ("1", "x")):
            self.assertFalse(gs.dsa_verifier(self.dom, self.y, b"m", sig))

    def test_cle_publique_hors_groupe(self):
        sig = gs.dsa_signer(self.dom, self.x, b"m")
        self.assertFalse(gs.dsa_verifier(self.dom, self.dom.p - 1, b"m", sig))


if __name__ == "__main__":
    unittest.main()
