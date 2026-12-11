"""Formats des fichiers échangés et validation des entrées.

Toutes les signatures et empreintes portent sur la forme canonique d'un objet JSON :
clés triées, séparateurs "," et ":" sans espace, UTF-8. Deux implémentations
conformes produisent donc exactement les mêmes octets.

Les fichiers lus peuvent venir d'un adversaire : chaque lecture vérifie le type et
les bornes des champs et lève ErreurVeriVote avec un diagnostic lisible, au lieu de
laisser le programme planter.
"""

import json
import os


class ErreurVeriVote(Exception):
    """Erreur d'entrée ou de protocole, avec un message de diagnostic."""


# ----------------------------------------------------------------------------
# JSON canonique
# ----------------------------------------------------------------------------

def canonique(objet) -> bytes:
    """Forme canonique d'un objet JSON (base de toutes les signatures)."""
    return json.dumps(objet, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sans(objet: dict, *champs) -> dict:
    """Copie de l'objet sans certains champs (par ex. la signature à vérifier)."""
    return {k: v for k, v in objet.items() if k not in champs}


# ----------------------------------------------------------------------------
# Lecture / écriture
# ----------------------------------------------------------------------------

def lire_octets(chemin: str, quoi: str = "fichier") -> bytes:
    try:
        with open(chemin, "rb") as f:
            return f.read()
    except OSError as e:
        raise ErreurVeriVote("%s illisible : %s (%s)" % (quoi, chemin, e.strerror))


def decoder_json(donnees: bytes, quoi: str = "fichier"):
    try:
        return json.loads(donnees.decode("utf-8"))
    except UnicodeDecodeError:
        raise ErreurVeriVote("%s : octets non UTF-8 (fichier tronqué ou binaire ?)" % quoi)
    except json.JSONDecodeError as e:
        raise ErreurVeriVote("%s : JSON invalide (%s, ligne %d colonne %d)"
                             % (quoi, e.msg, e.lineno, e.colno))


def lire_json(chemin: str, quoi: str = "fichier"):
    return decoder_json(lire_octets(chemin, quoi), quoi)


def ecrire_json(chemin: str, objet):
    """Écrit un fichier JSON lisible (clés triées, indenté)."""
    dossier = os.path.dirname(chemin)
    if dossier:
        os.makedirs(dossier, exist_ok=True)
    with open(chemin, "w", encoding="utf-8") as f:
        json.dump(objet, f, sort_keys=True, indent=2, ensure_ascii=False)
        f.write("\n")


# ----------------------------------------------------------------------------
# Validation des champs
# ----------------------------------------------------------------------------

def est_entier(v) -> bool:
    # En Python, True est un int : on l'exclut explicitement.
    return isinstance(v, int) and not isinstance(v, bool)


def exiger_objet(v, champs, quoi: str) -> dict:
    """Vérifie que v est un objet JSON qui contient tous les champs demandés."""
    if not isinstance(v, dict):
        raise ErreurVeriVote("%s : objet JSON attendu" % quoi)
    manquants = [c for c in champs if c not in v]
    if manquants:
        raise ErreurVeriVote("%s : champ(s) manquant(s) : %s" % (quoi, ", ".join(manquants)))
    return v


def exiger_entier(v, quoi: str, mini: int = None, maxi: int = None) -> int:
    """Vérifie que v est un entier dans [mini, maxi]."""
    if not est_entier(v):
        raise ErreurVeriVote("%s : entier attendu" % quoi)
    if mini is not None and v < mini:
        raise ErreurVeriVote("%s : entier hors bornes (trop petit)" % quoi)
    if maxi is not None and v > maxi:
        raise ErreurVeriVote("%s : entier hors bornes (trop grand)" % quoi)
    return v


def exiger_chaine(v, quoi: str) -> str:
    if not isinstance(v, str) or not v:
        raise ErreurVeriVote("%s : chaîne non vide attendue" % quoi)
    return v


def exiger_signature(v, quoi: str, q: int):
    """Une signature DSA-GS est une liste [r, s] d'entiers dans ]0, q[."""
    if not isinstance(v, list) or len(v) != 2:
        raise ErreurVeriVote("%s : signature [r, s] attendue" % quoi)
    exiger_entier(v[0], quoi + " (r)", 1, q - 1)
    exiger_entier(v[1], quoi + " (s)", 1, q - 1)
    return v[0], v[1]


def exiger_hexa(v, quoi: str, nb_octets: int) -> bytes:
    if not isinstance(v, str) or len(v) != 2 * nb_octets:
        raise ErreurVeriVote("%s : %d octets en hexadécimal attendus" % (quoi, nb_octets))
    try:
        return bytes.fromhex(v)
    except ValueError:
        raise ErreurVeriVote("%s : hexadécimal invalide" % quoi)


# ----------------------------------------------------------------------------
# Emplacement des fichiers
# ----------------------------------------------------------------------------

class Chemins:
    """Noms des fichiers d'une élection, à partir de son dossier.

    Fichiers publics : election.json, registre.json, board.jsonl, resultat.json,
    archive.bin, archivage.json.
    Fichiers privés (chacun chez son propriétaire dans la réalité) :
    cles/<électeur>.json, prive/autorite.json, prive/scrutateur_<i>.json,
    prive/archive.json.
    """

    def __init__(self, dossier: str = "data"):
        self.dossier = dossier
        self.election = os.path.join(dossier, "election.json")
        self.registre = os.path.join(dossier, "registre.json")
        self.board = os.path.join(dossier, "board.jsonl")
        self.resultat = os.path.join(dossier, "resultat.json")
        self.archive = os.path.join(dossier, "archive.bin")
        self.archivage = os.path.join(dossier, "archivage.json")
        self.cles = os.path.join(dossier, "cles")
        self.prive = os.path.join(dossier, "prive")
        self.autorite = os.path.join(self.prive, "autorite.json")
        self.cle_archive = os.path.join(self.prive, "archive.json")

    def scrutateur(self, indice: int) -> str:
        return os.path.join(self.prive, "scrutateur_%d.json" % indice)

    def cle_electeur(self, identifiant: str) -> str:
        return os.path.join(self.cles, "%s.json" % identifiant)

    def scrutateurs(self):
        """Fichiers des scrutateurs présents, dans l'ordre de leur indice."""
        resultat, i = [], 1
        while os.path.exists(self.scrutateur(i)):
            resultat.append(self.scrutateur(i))
            i += 1
        return resultat
