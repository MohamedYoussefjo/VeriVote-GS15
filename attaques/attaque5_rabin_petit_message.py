"""Analyse supplémentaire : Rabin-GS en mode production.

M = 0xB7 x 8 || K fait 24 octets (192 bits), donc M^2 fait au plus 384 bits.
En production, n fait 1024 bits : M^2 < n et c = M^2 SANS réduction modulaire.
N'importe qui retrouve alors M par une simple racine carrée entière, et donc la
clé K de l'archive, sans connaître p ni q.

Correction proposée : compléter M avec des octets aléatoires jusqu'à la taille de
n (comme OAEP pour RSA), pour que M^2 dépasse largement n ; l'ouverture vérifie
toujours la redondance 0xB7 x 8 en tête.

Usage : python attaques/attaque5_rabin_petit_message.py
"""

import os
import time

from commun import gs, racine_entiere, titre


def envelopper_renforce(cle: bytes, n: int) -> int:
    """M = 0xB7 x 8 || K || aléa, sur (taille de n - 1) octets."""
    taille = gs.taille_octets(n) - 1
    m = gs.octets_vers_entier(gs.REDONDANCE_RABIN + cle + os.urandom(taille - 24))
    return m * m % n


def ouvrir_renforce(c: int, p: int, q: int) -> bytes:
    taille = gs.taille_octets(p * q) - 1
    for r in gs.rabin_racines(c, p, q):
        if r.bit_length() <= 8 * taille:
            m = gs.entier_vers_octets(r, taille)
            if m[:8] == gs.REDONDANCE_RABIN:
                return m[8:24]
    raise ValueError("enveloppe invalide")


def main():
    titre("Rabin-GS : enveloppe d'une clé de 16 octets avec n de 1024 bits")
    t = time.perf_counter()
    n, p, q = gs.rabin_generer_cles(512)
    print("Clé Rabin de %d bits générée en %.2f s" % (n.bit_length(), time.perf_counter() - t))
    cle = os.urandom(16)
    c = gs.rabin_envelopper(cle, n)
    print("Enveloppe c : %d bits (n : %d bits) -> c < n sans réduction : %s"
          % (c.bit_length(), n.bit_length(), c == gs.octets_vers_entier(gs.REDONDANCE_RABIN + cle) ** 2))

    t = time.perf_counter()
    m = racine_entiere(c)
    cle_volee = gs.entier_vers_octets(m, 24)[8:]
    print("Attaque (racine carrée entière, sans p ni q) en %.6f s : clé retrouvée = %s"
          % (time.perf_counter() - t, cle_volee == cle))

    titre("Correction : bourrage aléatoire jusqu'à la taille de n")
    c2 = envelopper_renforce(cle, n)
    m2 = racine_entiere(c2)
    print("La racine entière ne donne plus rien : %s" % (m2 * m2 != c2))
    print("Le destinataire ouvre toujours l'enveloppe : %s" % (ouvrir_renforce(c2, p, q) == cle))
    print("""
Conclusion : en mode démo (n = 256 bits) M^2 > n et ce défaut n'existe pas
(mais n est alors trop petit, on le factorise vite) ; en production, la clé
d'archive est lisible par tous. Dans le rapport, nous gardons la version
normative (pour l'interopérabilité entre binômes) et signalons cette faiblesse
avec sa correction.""")


if __name__ == "__main__":
    main()
