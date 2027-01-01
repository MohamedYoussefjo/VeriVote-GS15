"""Bloc 5 : ElGamal-GS homomorphe et dépouillement (« Tests 4 » et « Tests 5 »)."""

import unittest

import os 
import sys 

sys.path.append(os.path.abspath(".."))
import libgs15 as gs

# Petit domaine de la section 8 : p = 23, q = 11, g = 2 (2 est d'ordre 11 modulo 23).
PETIT = gs.Domaine(23, 11, 2)


class TestSection8(unittest.TestCase):
    def test_tests4_chiffrement_et_produit(self):
        """x = 3, h = 8 ; v = 1 avec r = 4 puis r = 5 ; le produit chiffre T = 2."""
        x, h = 3, 8
        self.assertEqual(gs.exp_mod(2, x, 23), h)
        c1 = gs.elgamal_chiffrer(PETIT, h, 1, r=4)
        c2 = gs.elgamal_chiffrer(PETIT, h, 1, r=5)
        self.assertEqual(c1, (16, 4))   # (2^4, 2 * 8^4) mod 23
        self.assertEqual(c2, (9, 9))    # (2^5, 2 * 8^5) mod 23
        A, B = gs.elgamal_produit(PETIT, [c1, c2])
        self.assertEqual((A, B), (6, 13))
        c = gs.elgamal_dechiffrer_exposant(PETIT, x, A, B)
        self.assertEqual(c, 4)          # 4 = 2^2
        self.assertEqual(gs.bsgs(c, 2, 23, 2), 2)

    def test_tests5_bsgs(self):
        """2^T = 9 (mod 23) avec une table de 4 éléments : T = 5."""
        self.assertEqual(gs.bsgs(9, 2, 23, 15, taille_table=4), 5)
        self.assertEqual(gs.bsgs(9, 2, 23, 15), 5)  # ceil(sqrt(16)) = 4 aussi

    def test_bsgs_borne(self):
        # 2^5 = 9 mais la borne 4 interdit T = 5 : échec propre (None).
        self.assertIsNone(gs.bsgs(9, 2, 23, 4))


class TestElGamal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.drbg = gs.DRBG_GS(gs.generer_module_blum(256), b"tests elgamal")
        cls.dom = gs.generer_domaine(128, cls.drbg)

    def test_domaine(self):
        self.assertEqual(gs.verifier_domaine(self.dom), [])
        self.assertEqual(self.dom.p, 2 * self.dom.q + 1)
        self.assertTrue(gs.dans_le_groupe(self.dom, self.dom.g))
        self.assertFalse(gs.dans_le_groupe(self.dom, self.dom.p - 1))  # élément d'ordre 2
        self.assertFalse(gs.dans_le_groupe(self.dom, 0))
        self.assertFalse(gs.dans_le_groupe(self.dom, self.dom.p))

    def test_homomorphie(self):
        x, h = gs.elgamal_generer_cles(self.dom, self.drbg)
        votes = [self.drbg.entier_borne(0, 1) for _ in range(40)]
        chiffres = [gs.elgamal_chiffrer(self.dom, h, v, self.drbg) for v in votes]
        A, B = gs.elgamal_produit(self.dom, chiffres)
        c = gs.elgamal_dechiffrer_exposant(self.dom, x, A, B)
        self.assertEqual(gs.bsgs(c, self.dom.g, self.dom.p, len(votes)), sum(votes))

    def test_chiffre_probabiliste(self):
        _, h = gs.elgamal_generer_cles(self.dom, self.drbg)
        self.assertNotEqual(gs.elgamal_chiffrer(self.dom, h, 1, self.drbg),
                            gs.elgamal_chiffrer(self.dom, h, 1, self.drbg))

    def test_partage_et_chaum_pedersen(self):
        parts, h_parts, h = gs.partager_secret(self.dom, 3, self.drbg)
        self.assertEqual(gs.exp_mod(self.dom.g, sum(parts) % self.dom.q, self.dom.p), h)
        chiffres = [gs.elgamal_chiffrer(self.dom, h, v, self.drbg) for v in (1, 0, 1, 1)]
        A, B = gs.elgamal_produit(self.dom, chiffres)
        produit_d = 1
        for xi, hi in zip(parts, h_parts):
            d = gs.exp_mod(A, xi, self.dom.p)
            preuve = gs.chaum_pedersen_prouver(self.dom, xi, A, self.drbg)
            self.assertTrue(gs.chaum_pedersen_verifier(self.dom, A, hi, d, preuve))
            # Un faux déchiffrement partiel est rejeté.
            self.assertFalse(gs.chaum_pedersen_verifier(self.dom, A, hi, d * self.dom.g % self.dom.p, preuve))
            produit_d = produit_d * d % self.dom.p
        c = B * gs.inverse_mod(produit_d, self.dom.p) % self.dom.p
        self.assertEqual(gs.bsgs(c, self.dom.g, self.dom.p, 4), 3)

    def test_chaum_pedersen_forme_du_sujet(self):
        """Avec un seul scrutateur : g^z = a1 h^c et A^z = a2 (B g^-T)^c."""
        x, h = gs.elgamal_generer_cles(self.dom, self.drbg)
        A, B = gs.elgamal_produit(self.dom, [gs.elgamal_chiffrer(self.dom, h, 1, self.drbg) for _ in range(3)])
        y2 = B * gs.inverse_mod(gs.exp_mod(self.dom.g, 3, self.dom.p), self.dom.p) % self.dom.p
        preuve = gs.chaum_pedersen_prouver(self.dom, x, A, self.drbg)
        self.assertTrue(gs.chaum_pedersen_verifier(self.dom, A, h, y2, preuve))
        preuve_fausse = dict(preuve, z=(preuve["z"] + 1) % self.dom.q)
        self.assertFalse(gs.chaum_pedersen_verifier(self.dom, A, h, y2, preuve_fausse))
        self.assertFalse(gs.chaum_pedersen_verifier(self.dom, A, h, y2, {"a1": "x"}))


if __name__ == "__main__":
    unittest.main()
