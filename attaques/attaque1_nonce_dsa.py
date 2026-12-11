"""Attaque 1 : réutilisation du nonce DSA.

Deux signatures de messages différents (e1 != e2) avec le même k :
    s1 = k^-1 (e1 + x r)   et   s2 = k^-1 (e2 + x r)   (même r = (g^k mod p) mod q)
    => s1 - s2 = k^-1 (e1 - e2)  =>  k = (e1 - e2) / (s1 - s2) mod q
    => x = (s1 k - e1) / r mod q.
On vérifie ensuite que g^x = y : la clé privée est retrouvée.

Usage : python attaques/attaque1_nonce_dsa.py [--production]
"""

import sys
import time

from commun import domaine_demo, gs, titre


def retrouver_cle(dom, e1, sig1, e2, sig2):
    """Renvoie (k, x) à partir de deux signatures partageant le même nonce."""
    (r1, s1), (r2, s2) = sig1, sig2
    if r1 != r2:
        raise ValueError("r différents : le nonce n'a pas été réutilisé")
    q = dom.q
    k = (e1 - e2) * gs.inverse_mod((s1 - s2) % q, q) % q
    x = (s1 * k - e1) * gs.inverse_mod(r1, q) % q
    return k, x


def main():
    bits = 1024 if "--production" in sys.argv else 128
    titre("Attaque 1 : réutilisation du nonce DSA (p sur %d bits)" % bits)
    dom, drbg = domaine_demo(bits)
    x, y = gs.dsa_generer_cles(dom, drbg)

    # Fonction de bas niveau (laboratoire) : on impose le même k aux deux signatures.
    m1, m2 = b'{"a":1,"b":2,"electeur":"E1"}', b'{"a":3,"b":4,"electeur":"E1"}'
    e1, e2 = gs.dsa_hacher(dom, m1), gs.dsa_hacher(dom, m2)
    k = drbg.entier_borne(1, dom.q - 1)
    sig1 = gs.dsa_signer_avec_k(dom, x, e1, k)
    sig2 = gs.dsa_signer_avec_k(dom, x, e2, k)
    print("Deux signatures valides : %s, %s" % (gs.dsa_verifier(dom, y, m1, sig1), gs.dsa_verifier(dom, y, m2, sig2)))
    print("r1 = r2 ? %s  (même k -> même r : la réutilisation se voit dans les signatures publiques)"
          % (sig1[0] == sig2[0]))

    t = time.perf_counter()
    k_trouve, x_trouve = retrouver_cle(dom, e1, sig1, e2, sig2)
    duree = time.perf_counter() - t
    print("k retrouvé : %s" % (k_trouve == k))
    print("x retrouvé : %s   (g^x = y : %s) en %.6f s" % (x_trouve == x, gs.exp_mod(dom.g, x_trouve, dom.p) == y, duree))

    # Avec la clé, l'attaquant signe ce qu'il veut au nom de la victime.
    faux = b'{"a":5,"b":6,"electeur":"E1"}'
    print("Bulletin forgé accepté : %s" % gs.dsa_verifier(dom, y, faux, gs.dsa_signer(dom, x_trouve, faux)))

    titre("Avec le nonce déterministe de DSA-GS")
    s_a, s_b = gs.dsa_signer(dom, x, m1), gs.dsa_signer(dom, x, m2)
    print("r différents pour deux messages différents : %s" % (s_a[0] != s_b[0]))
    print("même message signé deux fois -> signature identique : %s" % (gs.dsa_signer(dom, x, m1) == s_a))
    try:
        retrouver_cle(dom, e1, s_a, e2, s_b)
    except ValueError as err:
        print("attaque impossible : %s" % err)
    print("""
Conclusion : k = kdf(x || H(m) || compteur) dépend du message ; deux messages
différents donnent deux nonces différents (sauf collision de HASH-GS), et
re-signer le même message redonne la même signature (aucune information
nouvelle). La sécurité ne dépend plus de la qualité du générateur aléatoire au
moment de signer (cf. la clé PS3 de Sony, retrouvée en 2010 de cette façon).""")


if __name__ == "__main__":
    main()
