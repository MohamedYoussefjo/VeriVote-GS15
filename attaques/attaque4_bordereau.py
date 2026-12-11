"""Attaque 4 : altérations du bordereau.

On crée une élection honnête (dépouillée et archivée), puis on applique sur des
copies : modification d'un bulletin, suppression d'une ligne, permutation de deux
lignes, et deux attaques plus fortes où l'attaquant RECALCULE toute la chaîne
d'empreintes après sa modification. Pour chaque cas, l'audit doit échouer ; on
affiche précisément quels contrôles échouent et pourquoi.

Usage : python attaques/attaque4_bordereau.py
"""

import json
import os
import shutil
import tempfile

from commun import gs, titre
from verivote import protocole as P
from verivote.audit import auditer
from verivote.formats import Chemins, canonique


def lignes(c):
    with open(c.board, "rb") as f:
        return [json.loads(l) for l in f.read().split(b"\n") if l]


def ecrire(c, objets):
    with open(c.board, "wb") as f:
        f.write(b"".join(canonique(o) + b"\n" for o in objets))


def rechainer(e, objets):
    """Ce que ferait un attaquant qui contrôle le serveur du bordereau :
    recalculer num et h pour que la chaîne soit de nouveau cohérente."""
    h = P.h0(e)
    for i, o in enumerate(objets):
        o["num"] = i
        o["h"] = h.hex()
        h = P.maillon(h, o)
    return objets


def modifier(e, dom, c):
    objets = lignes(c)
    objets[2]["b"] = objets[2]["b"] * dom.g % dom.p  # + 1 voix « OUI » en secret
    ecrire(c, objets)


def supprimer(e, dom, c):
    objets = lignes(c)
    del objets[4]
    ecrire(c, objets)


def permuter(e, dom, c):
    objets = lignes(c)
    objets[1], objets[2] = objets[2], objets[1]
    ecrire(c, objets)


def modifier_et_rechainer(e, dom, c):
    objets = lignes(c)
    objets[2]["b"] = objets[2]["b"] * dom.g % dom.p
    ecrire(c, rechainer(e, objets))


def supprimer_et_rechainer(e, dom, c):
    objets = lignes(c)
    del objets[4]
    ecrire(c, rechainer(e, objets))


SCENARIOS = (
    ("Modification du bulletin de la ligne 2 (b multiplié par g)", modifier,
     "La chaîne casse à la ligne 3 (son champ h ne correspond plus à H(h_2 || bulletin_2)) ; "
     "la signature de l'électeur ne couvre plus (a, b) ; le bulletin devient exclu, donc "
     "les exclusions, le produit (A, B) et l'empreinte finale ne correspondent plus au PV."),
    ("Suppression de la ligne 4", supprimer,
     "La ligne suivante porte l'empreinte de la ligne supprimée : chaîne cassée à la ligne 4, "
     "et numérotation décalée ; le produit (A, B) change (une voix de moins)."),
    ("Permutation des lignes 1 et 2", permuter,
     "Chaque ligne déplacée porte l'empreinte de son ancien prédécesseur : chaîne cassée "
     "aux lignes 1, 2 et 3, numéros hors d'ordre. Le produit (A, B) est inchangé (la "
     "multiplication est commutative) : seule la chaîne détecte la permutation."),
    ("Modification + chaîne entièrement recalculée", modifier_et_rechainer,
     "La chaîne est de nouveau cohérente ! Mais la signature de l'électeur ne couvre pas le "
     "nouveau (a, b) et l'empreinte finale n'est plus celle signée dans le PV (h_board)."),
    ("Suppression + chaîne entièrement recalculée", supprimer_et_rechainer,
     "Chaîne et signatures sont valides : seul l'ancrage de la chaîne dans le PV signé "
     "(h_board) et dans l'archive, ainsi que le produit (A, B) publié, trahissent la suppression. "
     "Avant le dépouillement, il faut donc que les électeurs gardent un reçu (h de leur ligne)."),
)


def main():
    titre("Attaque 4 : altérations du bordereau")
    dossier = tempfile.mkdtemp(prefix="attaque4_")
    try:
        c = Chemins(os.path.join(dossier, "reference"))
        P.setup(c, "Approuvez-vous le projet ?", ["NON", "OUI"], ["E%d" % i for i in range(1, 9)],
                "demo", 2, graine="attaque4", journal=lambda *_: None)
        e, dom = P.lire_election(c.election)
        for i in range(1, 9):
            P.voter(c, c.cle_electeur("E%d" % i), "OUI" if i % 3 else "NON", graine="v%d" % i)
        res = P.depouiller(c)
        P.archiver(c)
        print("Élection de référence : %s ; audit : %s" % (res["comptes"], "OK" if auditer(c).succes else "ÉCHEC"))

        for nom, alterer, explication in SCENARIOS:
            copie = os.path.join(dossier, nom[:20].replace(" ", "_"))
            shutil.copytree(c.dossier, copie)
            cc = Chemins(copie)
            alterer(e, dom, cc)
            rapport = auditer(cc)
            print("\n--- %s ---" % nom)
            for controle, detail in rapport.echecs():
                print("  ÉCHEC %s" % controle)
                print("        %s" % detail.split("\n")[0])
            print("  Verdict : %s" % ("ÉCHEC (altération détectée)" if not rapport.succes else "OK (NON DÉTECTÉ !)"))
            print("  Pourquoi : %s" % explication)
    finally:
        shutil.rmtree(dossier, ignore_errors=True)


if __name__ == "__main__":
    main()
