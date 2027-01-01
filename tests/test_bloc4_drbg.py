"""Bloc 4 : KDF-GS et DRBG-GS."""

import unittest

import os 
import sys 

sys.path.append(os.path.abspath(".."))
import libgs15 as gs


class TestKdf(unittest.TestCase):
    def test_vecteur_de_controle(self):
        self.assertEqual(gs.kdf(b"graine", 20).hex(), "9d9f77a3273aec1edf5f51cf347e4e8bd099a223")

    def test_definition(self):
        """kdf(graine, L) = H(graine || 0) || H(graine || 1) || ... tronqué à L octets."""
        attendu = gs.hash_gs(b"g" + (0).to_bytes(4, "big")) + gs.hash_gs(b"g" + (1).to_bytes(4, "big"))
        self.assertEqual(gs.kdf(b"g", 32), attendu)
        self.assertEqual(gs.kdf(b"g", 20), attendu[:20])
        self.assertEqual(gs.kdf(b"g", 0), b"")


class TestDrbg(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.n = gs.generer_module_blum(256)

    def test_module_blum(self):
        p = gs.generer_premier(64, blum=True)
        q = gs.generer_premier(64, blum=True)
        self.assertEqual(p % 4, 3)
        self.assertEqual(q % 4, 3)

    def test_determinisme(self):
        a = gs.DRBG_GS(self.n, b"nonce").octets(100)
        b = gs.DRBG_GS(self.n, b"nonce").octets(100)
        c = gs.DRBG_GS(self.n, b"nonce2").octets(100)
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)

    def test_definition(self):
        """s_0 = H(nonce) mod n ; s <- s^2 mod n ; sortie = octet de poids faible."""
        drbg = gs.DRBG_GS(self.n, b"x")
        s = gs.octets_vers_entier(gs.hash_gs(b"x")) % self.n
        for _ in range(10):
            s = s * s % self.n
            self.assertEqual(drbg.octet(), s & 0xFF)

    def test_resemence_toutes_les_2_16_sorties(self):
        drbg = gs.DRBG_GS(self.n, b"compteur")
        drbg.octets(1 << 16)
        self.assertEqual(drbg.nb_resemences, 0)
        drbg.octets(10)
        self.assertEqual(drbg.nb_resemences, 1)
        self.assertEqual(drbg.nb_appels, (1 << 16) + 10)
        self.assertEqual(drbg.sorties_depuis_semence, 10)
        self.assertEqual(len(drbg.journal), 2)  # semence initiale + re-semence tracées

    def test_entier_borne(self):
        drbg = gs.DRBG_GS(self.n, b"bornes")
        valeurs = [drbg.entier_borne(5, 9) for _ in range(500)]
        self.assertEqual(set(valeurs), {5, 6, 7, 8, 9})
        grand = 2 ** 200 + 7
        for _ in range(20):
            self.assertTrue(1 <= drbg.entier_borne(1, grand) <= grand)
        with self.assertRaises(ValueError):
            drbg.entier_borne(3, 2)

    def test_module_invalide(self):
        with self.assertRaises(ValueError):
            gs.DRBG_GS(16, b"x")


if __name__ == "__main__":
    unittest.main()
