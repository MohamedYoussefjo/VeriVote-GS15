"""Bloc 3 : HASH-GS-128 (déterminisme, bourrage, avalanche) et HMAC-GS."""

import os
import unittest

import os 
import sys 

sys.path.append(os.path.abspath(".."))
import libgs15 as gs


class TestHash(unittest.TestCase):
    def test_vecteurs_de_controle(self):
        self.assertEqual(gs.hash_gs(b"").hex(), "f4b187383c215f19d11b533b32375bb0")
        self.assertEqual(gs.hash_gs(b"abc").hex(), "f0a99bd0a7d137325e6364116a220e55")
        self.assertEqual(gs.hash_gs(b"GS15").hex(), "2b147e67fc476d5eb8fb1369c36d6ec2")

    def test_taille_et_determinisme(self):
        for _ in range(10):
            m = os.urandom(50)
            self.assertEqual(len(gs.hash_gs(m)), 16)
            self.assertEqual(gs.hash_gs(m), gs.hash_gs(m))

    def test_iv(self):
        self.assertEqual(gs.IV_HASH, b"GS15-Hash-128-v1")
        self.assertEqual(len(gs.IV_HASH), 16)

    def test_bourrage(self):
        """0x80, des zéros, la longueur en bits sur 8 octets, total multiple de 16."""
        self.assertEqual(gs.bourrage_md(b""), b"\x80" + bytes(15))
        # Message déjà aligné : un bloc entier de bourrage est ajouté.
        bourre = gs.bourrage_md(b"A" * 16)
        self.assertEqual(len(bourre), 32)
        self.assertEqual(bourre[16:], b"\x80" + bytes(7) + (128).to_bytes(8, "big"))
        for n in range(0, 40):
            bourre = gs.bourrage_md(b"x" * n)
            self.assertEqual(len(bourre) % 16, 0)
            self.assertEqual(bourre[n], 0x80)
            self.assertEqual(int.from_bytes(bourre[-8:], "big"), 8 * n)

    def test_bourrage_distingue_les_messages(self):
        self.assertNotEqual(gs.hash_gs(b"abc"), gs.hash_gs(b"abc\x80"))
        self.assertNotEqual(gs.hash_gs(b""), gs.hash_gs(b"\x00"))

    def test_avalanche(self):
        """Inverser 1 bit du message change environ la moitié des 128 bits de l'empreinte."""
        essais, total = 64, 0
        for _ in range(essais):
            m = bytearray(os.urandom(40))
            h1 = gs.hash_gs(bytes(m))
            bit = int.from_bytes(os.urandom(2), "big") % (8 * len(m))
            m[bit // 8] ^= 1 << (bit % 8)
            h2 = gs.hash_gs(bytes(m))
            total += bin(int.from_bytes(h1, "big") ^ int.from_bytes(h2, "big")).count("1")
        moyenne = total / essais
        self.assertTrue(54 <= moyenne <= 74, "moyenne de bits changés : %.1f" % moyenne)


class TestHmac(unittest.TestCase):
    def test_hmac(self):
        self.assertEqual(len(gs.hmac_gs(b"cle", b"message")), 16)
        self.assertEqual(gs.hmac_gs(b"cle", b"message"), gs.hmac_gs(b"cle", b"message"))
        self.assertNotEqual(gs.hmac_gs(b"cle", b"message"), gs.hmac_gs(b"cl3", b"message"))
        self.assertNotEqual(gs.hmac_gs(b"cle", b"message"), gs.hmac_gs(b"cle", b"messagf"))
        # Clé plus longue qu'un bloc : elle est d'abord hachée.
        self.assertEqual(gs.hmac_gs(b"k" * 40, b"m"), gs.hmac_gs(gs.hash_gs(b"k" * 40), b"m"))

    def test_comparaison(self):
        self.assertTrue(gs.comparer_constant(b"abc", b"abc"))
        self.assertFalse(gs.comparer_constant(b"abc", b"abd"))
        self.assertFalse(gs.comparer_constant(b"abc", b"ab"))


if __name__ == "__main__":
    unittest.main()
