"""Attaque 2 : paradoxe des anniversaires sur HASH-GS tronqué.

On garde les b premiers bits de l'empreinte (b = 32 par défaut) et on hache des
messages distincts jusqu'à trouver deux empreintes tronquées identiques.
Théorie : il faut environ sqrt(pi/2 * 2^b) essais, soit ~ 1,25 * 2^(b/2).

Usage : python attaques/attaque2_anniversaires.py [--bits 32] [--serie]
"""

import math
import sys
import time

from commun import gs, titre


def collision(bits: int, prefixe: bytes = b"bulletin-"):
    """Cherche une collision sur les `bits` premiers bits ; renvoie (m1, m2, essais)."""
    vus = {}
    decalage = 128 - bits
    i = 0
    while True:
        message = prefixe + str(i).encode()
        tronque = int.from_bytes(gs.hash_gs(message), "big") >> decalage
        if tronque in vus:
            return vus[tronque], message, i + 1
        vus[tronque] = message
        i += 1


def main():
    bits = 32
    if "--bits" in sys.argv:
        bits = int(sys.argv[sys.argv.index("--bits") + 1])
    titre("Attaque 2 : paradoxe des anniversaires sur HASH-GS tronqué à %d bits" % bits)

    if "--serie" in sys.argv:
        print("%6s %10s %12s %10s" % ("bits", "essais", "théorie", "ratio"))
        for b in (12, 16, 20, 24):
            essais = [collision(b, b"serie-%d-%d-" % (b, k))[2] for k in range(5)]
            moyenne = sum(essais) / len(essais)
            theorie = math.sqrt(math.pi / 2 * 2 ** b)
            print("%6d %10.0f %12.0f %10.2f" % (b, moyenne, theorie, moyenne / theorie))

    t = time.perf_counter()
    m1, m2, essais = collision(bits)
    duree = time.perf_counter() - t
    h1, h2 = gs.hash_gs(m1).hex(), gs.hash_gs(m2).hex()
    print("Collision trouvée en %d essais (%.1f s, %.0f empreintes/s)" % (essais, duree, essais / duree))
    print("  m1 = %r -> %s" % (m1, h1))
    print("  m2 = %r -> %s" % (m2, h2))
    print("  %d premiers bits identiques : %s" % (bits, h1[:bits // 4] == h2[:bits // 4]))
    print("Comparaison : sqrt(2^%d) = %d ; sqrt(pi/2 * 2^%d) = %.0f ; mesuré %d"
          % (bits, 2 ** (bits // 2), bits, math.sqrt(math.pi / 2 * 2 ** bits), essais))

    vitesse = essais / duree
    print("\nExtrapolation à notre vitesse (%.0f empreintes/s, Python) :" % vitesse)
    for b in (64, 128, 256):
        print("  collision sur %3d bits : ~2^%d essais, soit %.1e années" % (
            b, b // 2, 2 ** (b / 2) / vitesse / 3600 / 24 / 365))
    print("""
Conclusion : une collision coûte ~2^(b/2) empreintes, pas 2^b. Avec b = 128
(HASH-GS complet), 2^64 calculs restent à la portée d'un attaquant bien équipé
(matériel dédié : le réseau Bitcoin calcule plus de 2^90 empreintes par an). Pour garder une
marge de 2^128, il faut des empreintes d'au moins 256 bits (SHA-256, SHA-3).
Dans VeriVote, une collision permettrait de remplacer une ligne du bordereau
par une autre de même empreinte sans casser la chaîne.""")


if __name__ == "__main__":
    main()
