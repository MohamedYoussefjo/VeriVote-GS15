"""Outils communs aux scripts d'attaque (lancés depuis la racine du projet,
par ex. : python attaques/attaque1_nonce_dsa.py)."""

import os
import sys
import time

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if RACINE not in sys.path:
    sys.path.insert(0, RACINE)

import libgs15 as gs  # noqa: E402


def titre(texte: str):
    print()
    print("=" * 78)
    print(texte)
    print("=" * 78)


def domaine_demo(bits: int = 128, graine: bytes = b"laboratoire"):
    """Domaine (p, q, g) et DRBG pour les démonstrations."""
    t = time.perf_counter()
    drbg = gs.DRBG_GS(gs.generer_module_blum(256), graine)
    dom = gs.generer_domaine(bits, drbg)
    print("Domaine : p premier sûr de %d bits (généré en %.2f s)" % (dom.p.bit_length(), time.perf_counter() - t))
    return dom, drbg


def racine_entiere(n: int) -> int:
    """Partie entière de la racine carrée (méthode de Newton sur les entiers)."""
    if n < 0:
        raise ValueError("nombre négatif")
    if n < 2:
        return n
    x = 1 << ((n.bit_length() + 1) // 2)
    while True:
        y = (x + n // x) // 2
        if y >= x:
            return x
        x = y
