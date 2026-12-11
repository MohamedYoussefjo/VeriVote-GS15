"""Attaque 3 : graine faible du DRBG.

Scénario : l'application d'un électeur sème son DRBG-GS avec une graine prise
dans un espace de 2^20 valeurs (par ex. un compteur ou une date), puis tire avec
le même générateur sa clé de signature x, puis l'aléa r de son bulletin.

L'attaquant ne lit que des données publiques : le module BBS n et les
paramètres (election.json), la clé publique y de la victime (registre) et son
bulletin (a, b) sur le bordereau. Pour chaque graine possible, il rejoue le DRBG
et compare g^x avec y. Une fois la graine trouvée, il connaît toute la suite :
  - la clé x : il forge un bulletin valide au nom de la victime ;
  - l'aléa r : il déchiffre le vote de la victime (g^v = b / h^r).

Usage : python attaques/attaque3_graine_faible.py [--bits 20]
(par défaut 16 bits pour une démonstration rapide ; le coût est extrapolé.)
"""

import json
import os
import shutil
import sys
import tempfile
import time

from commun import gs, titre
from verivote import protocole as P
from verivote.formats import Chemins, ecrire_json, lire_json


def graine_vers_octets(graine: int) -> bytes:
    return graine.to_bytes(3, "big")


def main():
    bits = 16
    if "--bits" in sys.argv:
        bits = int(sys.argv[sys.argv.index("--bits") + 1])
    titre("Attaque 3 : graine faible du DRBG (espace de 2^%d graines)" % bits)

    dossier = tempfile.mkdtemp(prefix="attaque3_")
    try:
        c = Chemins(dossier)
        P.setup(c, "Approuvez-vous le projet ?", ["NON", "OUI"], ["E2", "E3"], "demo", 2,
                graine="attaque3", journal=lambda *_: None)
        e, dom = P.lire_election(c.election)

        # --- Côté victime : graine faible -----------------------------------
        graine_secrete = int.from_bytes(os.urandom(4), "big") % (1 << bits)
        drbg_victime = gs.DRBG_GS(e["n_drbg"], graine_vers_octets(graine_secrete))
        x, y = gs.dsa_generer_cles(dom, drbg_victime)
        cle = {"election": e["id"], "id": "E1", "x": x, "y": y}
        registre = lire_json(c.registre)
        x_autorite = lire_json(c.autorite)["x"]
        registre["electeurs"].append(P.certifier(e, dom, x_autorite, "E1", y))
        ecrire_json(c.registre, registre)
        P.ajouter_bulletin(c.board, e, P.creer_bulletin(e, dom, cle, "NON", drbg_victime))
        print("Victime E1 inscrite ; elle a voté (vote secret) avec un DRBG semé par une graine de %d bits" % bits)

        # --- Côté attaquant : uniquement des fichiers publics ----------------
        e_pub, dom_pub = P.lire_election(c.election)
        y_pub = {ent["id"]: ent["y"] for ent in lire_json(c.registre)["electeurs"]}["E1"]
        bulletin = json.loads(P.lire_lignes(c.board)[-1])

        print("Recherche exhaustive de la graine...")
        t = time.perf_counter()
        trouvee = None
        for candidate in range(1 << bits):
            drbg = gs.DRBG_GS(e_pub["n_drbg"], graine_vers_octets(candidate))
            x_test = drbg.entier_borne(2, dom_pub.q - 1)
            if gs.exp_mod(dom_pub.g, x_test, dom_pub.p) == y_pub:
                trouvee = candidate
                break
        duree = time.perf_counter() - t
        essais = (trouvee + 1) if trouvee is not None else (1 << bits)
        print("Graine trouvée : %s (secrète : %d) après %d essais en %.1f s (%.0f graines/s)"
              % (trouvee, graine_secrete, essais, duree, essais / duree))
        if trouvee is None:
            return

        # Rejeu du générateur de la victime : clé puis aléa du bulletin.
        drbg = gs.DRBG_GS(e_pub["n_drbg"], graine_vers_octets(trouvee))
        x_vole = drbg.entier_borne(2, dom_pub.q - 1)
        r = drbg.entier_borne(1, dom_pub.q - 1)
        print("Clé privée retrouvée : %s" % (x_vole == x))
        print("Aléa r du bulletin prédit : a = g^r ? %s" % (gs.exp_mod(dom_pub.g, r, dom_pub.p) == bulletin["a"]))
        g_v = bulletin["b"] * gs.inverse_mod(gs.exp_mod(e_pub["h"], r, dom_pub.p), dom_pub.p) % dom_pub.p
        v = 0 if g_v == 1 else (1 if g_v == dom_pub.g else None)
        print("Vote de la victime déchiffré sans la clé des scrutateurs : %s" % e_pub["choix"][v])

        # Bulletin forgé au nom de la victime : il est valide et remplace son vote.
        faux = P.creer_bulletin(e_pub, dom_pub, {"id": "E1", "x": x_vole}, "OUI",
                                gs.DRBG_GS(e_pub["n_drbg"], b"attaquant"))
        P.ajouter_bulletin(c.board, e_pub, faux)
        res = P.depouiller(c)
        print("Bulletin forgé ajouté ; dépouillement : %s (exclusions : %s)"
              % (res["comptes"], [x["raison"] for x in res["exclusions"]]))
        print("-> le faux bulletin est accepté (signature valide) et remplace le vrai vote.")

        par_graine = duree / essais
        print("\nCoût : %.2e s par graine (Python, une exponentiation par essai)" % par_graine)
        for b in (20, 32, 64, 128):
            print("  espace de 2^%-3d graines : %.1e s au pire (%.1e années)"
                  % (b, par_graine * 2 ** b, par_graine * 2 ** b / 3600 / 24 / 365))
        print("""
Conclusion : la sécurité du DRBG ne dépasse jamais l'entropie de sa graine.
BBS reste « imprédictible » seulement si la graine est inconnue : avec 2^20
graines, l'attaque prend quelques minutes en Python, quelques secondes en C. Il faut une graine d'au moins 128 bits d'entropie (os.urandom), ce que
fait VeriVote-GS en dehors du mode reproductible --graine.""")
    finally:
        shutil.rmtree(dossier, ignore_errors=True)


if __name__ == "__main__":
    main()
