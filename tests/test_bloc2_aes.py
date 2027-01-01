"""Bloc 2 : AES-GS-128 (avec « Tests 1 » et « Tests 2 » de la section 8)."""

import os
import unittest

import os 
import sys 

sys.path.append(os.path.abspath(".."))
import libgs15 as gs


class TestCorps(unittest.TestCase):
    def test_section8_produits(self):
        """Dans GF(2^8)/0x11D : 2·0x80 = 0x1D, 3·0x80 = 0x9D, 2·0x53 = 0xA6."""
        self.assertEqual(gs.gf_mul(2, 0x80), 0x1D)
        self.assertEqual(gs.gf_mul(3, 0x80), 0x9D)
        self.assertEqual(gs.gf_mul(2, 0x53), 0xA6)

    def test_section8_inverse_de_2(self):
        """2^-1 = 0x8E car x(x^7 + x^3 + x^2 + x) = x^8 + x^4 + x^3 + x^2 = 1."""
        self.assertEqual(gs.gf_inv(2), 0x8E)
        self.assertEqual(gs.gf_mul(2, 0x8E), 1)

    def test_inverses(self):
        self.assertEqual(gs.gf_inv(0), 0)
        for a in range(1, 256):
            self.assertEqual(gs.gf_mul(a, gs.gf_inv(a)), 1)


class TestSboxRcon(unittest.TestCase):
    def test_section8_sbox(self):
        self.assertEqual(gs.SBOX[0], 0x5A)
        self.assertEqual(gs.SBOX[1], 0x58)
        self.assertEqual(gs.SBOX[2], 0x47)

    def test_permutation(self):
        self.assertEqual(sorted(gs.SBOX), list(range(256)))
        for x in range(256):
            self.assertEqual(gs.INV_SBOX[gs.SBOX[x]], x)

    def test_section8_rcon(self):
        """Les 10 constantes de tournée dans le corps 0x11D (les deux dernières
        diffèrent de l'AES : 0x1D et 0x3A au lieu de 0x1B et 0x36)."""
        self.assertEqual(gs.RCON[1:], [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1D, 0x3A])


class TestTournees(unittest.TestCase):
    def test_shiftrows(self):
        """Ligne r tournée à gauche de (r + 1) mod 4 : décalages 1, 2, 3, 0."""
        etat = list(range(16))
        decale = [etat[i] for i in gs.SHIFT]
        lignes = [[decale[r + 4 * c] for c in range(4)] for r in range(4)]
        self.assertEqual(lignes[0], [4, 8, 12, 0])    # décalage 1
        self.assertEqual(lignes[1], [9, 13, 1, 5])    # décalage 2
        self.assertEqual(lignes[2], [14, 2, 6, 10])   # décalage 3
        self.assertEqual(lignes[3], [3, 7, 11, 15])   # décalage 0
        self.assertEqual([decale[i] for i in gs.INV_SHIFT], etat)

    def test_mixcolumns_inverse(self):
        for _ in range(50):
            etat = list(os.urandom(16))
            melange = gs._melanger_colonnes(etat, gs._MUL_MIX)
            self.assertEqual(gs._melanger_colonnes(melange, gs._MUL_INV_MIX), etat)

    def test_mixcolumns_comme_aes(self):
        """Colonne (1, 1, 1, 1) : 2 ^ 3 ^ 1 ^ 1 = 1, inchangée comme dans l'AES."""
        self.assertEqual(gs._melanger_colonnes([1] * 16, gs._MUL_MIX), [1] * 16)


class TestChiffrement(unittest.TestCase):
    CLE = bytes(range(16))
    CLAIR = bytes.fromhex("00112233445566778899aabbccddeeff")

    def test_vecteurs_de_controle(self):
        """Vecteurs de contrôle de notre implémentation (à comparer entre binômes)."""
        self.assertEqual(gs.AESGS128(self.CLE).chiffrer_bloc(self.CLAIR).hex(),
                         "537d1ebebed9edc11f98f3b5dae5f73a")
        self.assertEqual(gs.AESGS128(bytes(16)).chiffrer_bloc(bytes(16)).hex(),
                         "6ede80f714a41fcfbed54b0c40510f34")
        cles = gs.expansion_cle(self.CLE)
        self.assertEqual(bytes(cles[0]), self.CLE)
        self.assertEqual(bytes(cles[1]).hex(), "0ee175230ae4732402ed792f0ee07720")
        self.assertEqual(bytes(cles[10]).hex(), "ad02c81eb34f6c53c5947ec61183430d")

    def test_dechiffrement(self):
        for _ in range(30):
            aes = gs.AESGS128(os.urandom(16))
            bloc = os.urandom(16)
            self.assertEqual(aes.dechiffrer_bloc(aes.chiffrer_bloc(bloc)), bloc)

    def test_ctr(self):
        cle, nonce = os.urandom(16), os.urandom(8)
        for longueur in (0, 1, 15, 16, 17, 100):
            donnees = os.urandom(longueur)
            chiffre = gs.aes_ctr(cle, nonce, donnees)
            self.assertEqual(len(chiffre), longueur)
            self.assertEqual(gs.aes_ctr(cle, nonce, chiffre), donnees)
        # Bloc de flux i = E_k(nonce || i) : le premier bloc chiffre nonce || 0.
        flux = gs.aes_ctr(cle, nonce, bytes(16))
        self.assertEqual(flux, gs.AESGS128(cle).chiffrer_bloc(nonce + bytes(8)))
        with self.assertRaises(ValueError):
            gs.aes_ctr(cle, b"court", b"x")

    def test_cbc(self):
        cle, iv = os.urandom(16), os.urandom(16)
        for longueur in (0, 5, 16, 33):
            donnees = os.urandom(longueur)
            self.assertEqual(gs.aes_cbc_dechiffrer(cle, iv, gs.aes_cbc_chiffrer(cle, iv, donnees)), donnees)
        chiffre = bytearray(gs.aes_cbc_chiffrer(cle, iv, b"message"))
        chiffre[-1] ^= 1
        with self.assertRaises(ValueError):
            gs.aes_cbc_dechiffrer(cle, iv, bytes(chiffre))

    def test_ecb_blocs_identiques(self):
        """En ECB, deux blocs clairs identiques donnent deux blocs chiffrés identiques."""
        chiffre = gs.aes_ecb_chiffrer(self.CLE, b"A" * 32)
        self.assertEqual(chiffre[:16], chiffre[16:])

    def test_mauvaise_cle(self):
        with self.assertRaises(ValueError):
            gs.AESGS128(b"trop courte")


if __name__ == "__main__":
    unittest.main()
