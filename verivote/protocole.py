"""Protocole VeriVote-GS : mise en place, inscription, vote, bordereau,
dépouillement et archivage.

Phases (section 6 du sujet) :
  1. mise en place : paramètres, clé de l'élection, clés et certification ;
  2. vote : l'électeur chiffre son choix et signe son bulletin ;
  3. bordereau : fichier à ajout seul, chaîné par HASH-GS ;
  4. dépouillement : produit homomorphe, déchiffrement de g^T, pas de bébé / pas de géant ;
  5. archivage : AES-GS-CTR + clé enveloppée par Rabin-GS ;
  6. audit : voir audit.py.
"""

import os
import random
import time

import libgs15 as gs
from .formats import (Chemins, ErreurVeriVote, canonique, decoder_json, ecrire_json,
                      est_entier, exiger_chaine, exiger_entier, exiger_hexa, exiger_objet,
                      exiger_signature, lire_json, lire_octets, sans)

# Tailles des paramètres (en bits) selon le mode.
MODES = {
    # --demo : paramètres courts, tout s'exécute en quelques secondes.
    "demo": {"bits_p": 128, "bits_blum": 256, "bits_rabin": 128},
    # --production : p sur 1024 bits, Rabin et BBS avec des premiers de 512 bits.
    "production": {"bits_p": 1024, "bits_blum": 1024, "bits_rabin": 512},
}

MAGIC_ARCHIVE = b"VVGS-ARCH1"


# ============================================================================
# ALÉA
# ============================================================================

def graine_role(graine, role: str):
    """Graine propre à un acteur, dérivée d'une graine commune (exécution
    reproductible) ; None = aléa du système (os.urandom)."""
    if graine is None:
        return None
    return ("%s|%s" % (graine, role)).encode("utf-8")


def drbg_pour(election: dict, role: str, graine=None) -> gs.DRBG_GS:
    """DRBG-GS d'un acteur, sur le module BBS public de l'élection."""
    return gs.nouveau_drbg(election["n_drbg"], graine_role(graine, role))


# ============================================================================
# ÉLECTION (election.json)
# ============================================================================

CHAMPS_ELECTION = ("choix", "g", "h", "h_parts", "id", "mode", "n_archive", "n_drbg",
                   "p", "q", "question", "sig_autorite", "y_autorite")


def lire_election(chemin: str):
    """Lit et valide election.json ; renvoie (election, domaine)."""
    e = lire_json(chemin, "election.json")
    exiger_objet(e, CHAMPS_ELECTION, "election.json")
    for champ in ("p", "q", "g", "h", "n_archive", "n_drbg", "y_autorite"):
        exiger_entier(e[champ], "election.json/" + champ, 2)
    exiger_chaine(e["id"], "election.json/id")
    exiger_chaine(e["question"], "election.json/question")
    if (not isinstance(e["choix"], list) or len(e["choix"]) < 2
            or not all(isinstance(c, str) and c for c in e["choix"])
            or len(set(e["choix"])) != len(e["choix"])):
        raise ErreurVeriVote("election.json/choix : au moins deux choix distincts attendus")
    if not isinstance(e["h_parts"], list) or not e["h_parts"]:
        raise ErreurVeriVote("election.json/h_parts : liste non vide attendue")
    for i, hi in enumerate(e["h_parts"]):
        exiger_entier(hi, "election.json/h_parts[%d]" % i, 2)
    exiger_signature(e["sig_autorite"], "election.json/sig_autorite", e["q"])
    return e, gs.Domaine(e["p"], e["q"], e["g"])


def message_election(e: dict) -> bytes:
    return canonique(sans(e, "sig_autorite"))


def verifier_election(e: dict, dom: gs.Domaine):
    """Liste des problèmes de election.json (vide = tout est correct)."""
    problemes = list(gs.verifier_domaine(dom))
    if problemes:
        return problemes  # inutile d'aller plus loin avec un domaine faux
    if not gs.dans_le_groupe(dom, e["y_autorite"]):
        problemes.append("clé publique de l'autorité hors du groupe")
    elif not gs.dsa_verifier(dom, e["y_autorite"], message_election(e), e["sig_autorite"]):
        problemes.append("signature de l'autorité invalide")
    produit = 1
    for i, hi in enumerate(e["h_parts"]):
        if not gs.dans_le_groupe(dom, hi):
            problemes.append("h_parts[%d] hors du groupe" % i)
        produit = (produit * hi) % dom.p
    if produit != e["h"]:
        problemes.append("h différent du produit des parts des scrutateurs")
    if e["n_archive"].bit_length() <= 8 * 24:
        problemes.append("module Rabin d'archive trop petit (M = 24 octets)")
    return problemes


def h0(e: dict) -> bytes:
    """Début de la chaîne du bordereau : h_0 = H("DEBUT" || id de l'élection)."""
    return gs.hash_gs(b"DEBUT" + e["id"].encode("utf-8"))


# ============================================================================
# CLÉS ET REGISTRE DES ÉLECTEURS
# ============================================================================

def message_certification(id_election: str, identifiant: str, y: int) -> bytes:
    return canonique({"election": id_election, "id": identifiant, "y": y})


def generer_cle_electeur(e: dict, dom: gs.Domaine, identifiant: str, graine=None) -> dict:
    """Couple DSA-GS d'un électeur (côté électeur : x ne quitte pas son fichier)."""
    exiger_chaine(identifiant, "identifiant d'électeur")
    drbg = drbg_pour(e, "electeur_%s_cle" % identifiant, graine)
    x, y = gs.dsa_generer_cles(dom, drbg)
    return {"election": e["id"], "id": identifiant, "x": x, "y": y}


def lire_cle_electeur(chemin: str, e: dict, dom: gs.Domaine) -> dict:
    cle = lire_json(chemin, "clé d'électeur")
    exiger_objet(cle, ("election", "id", "x", "y"), "clé d'électeur")
    exiger_chaine(cle["id"], "clé d'électeur/id")
    exiger_entier(cle["x"], "clé d'électeur/x", 2, dom.q - 1)
    if cle["election"] != e["id"]:
        raise ErreurVeriVote("cette clé appartient à une autre élection")
    if gs.exp_mod(dom.g, cle["x"], dom.p) != cle["y"]:
        raise ErreurVeriVote("clé d'électeur incohérente (y != g^x)")
    return cle


def certifier(e: dict, dom: gs.Domaine, x_autorite: int, identifiant: str, y: int) -> dict:
    """Entrée du registre : l'autorité signe (élection, identifiant, clé publique)."""
    sig = gs.dsa_signer(dom, x_autorite, message_certification(e["id"], identifiant, y))
    return {"id": identifiant, "sig": list(sig), "y": y}


def lire_registre(chemin: str, e: dict, dom: gs.Domaine):
    """Lit le registre ; renvoie ({identifiant: y} des électeurs bien certifiés, problèmes)."""
    registre = lire_json(chemin, "registre.json")
    exiger_objet(registre, ("election", "electeurs"), "registre.json")
    problemes, electeurs = [], {}
    if registre["election"] != e["id"]:
        problemes.append("registre d'une autre élection")
        return electeurs, problemes
    if not isinstance(registre["electeurs"], list):
        raise ErreurVeriVote("registre.json/electeurs : liste attendue")
    for i, entree in enumerate(registre["electeurs"]):
        try:
            exiger_objet(entree, ("id", "sig", "y"), "registre[%d]" % i)
            identifiant = exiger_chaine(entree["id"], "registre[%d]/id" % i)
            y = exiger_entier(entree["y"], "registre[%d]/y" % i, 2, dom.p - 1)
            sig = exiger_signature(entree["sig"], "registre[%d]/sig" % i, dom.q)
        except ErreurVeriVote as err:
            problemes.append(str(err))
            continue
        if identifiant in electeurs:
            problemes.append("registre : électeur %s inscrit deux fois" % identifiant)
            continue
        if not gs.dsa_verifier(dom, e["y_autorite"],
                               message_certification(e["id"], identifiant, y), sig):
            problemes.append("registre : certification de %s invalide" % identifiant)
            continue
        electeurs[identifiant] = y
    return electeurs, problemes


def lire_cle_autorite(chemins: Chemins, dom: gs.Domaine, e: dict) -> int:
    cle = lire_json(chemins.autorite, "clé de l'autorité")
    exiger_objet(cle, ("x",), "clé de l'autorité")
    x = exiger_entier(cle["x"], "clé de l'autorité/x", 2, dom.q - 1)
    if gs.exp_mod(dom.g, x, dom.p) != e["y_autorite"]:
        raise ErreurVeriVote("la clé privée ne correspond pas à y_autorite")
    return x


def inscrire(chemins: Chemins, chemin_cle: str):
    """L'autorité certifie un nouvel électeur et l'ajoute au registre."""
    e, dom = lire_election(chemins.election)
    cle = lire_json(chemin_cle, "clé d'électeur")
    exiger_objet(cle, ("election", "id", "y"), "clé d'électeur")
    identifiant = exiger_chaine(cle["id"], "clé d'électeur/id")
    y = exiger_entier(cle["y"], "clé d'électeur/y", 2, dom.p - 1)
    if cle["election"] != e["id"] or not gs.dans_le_groupe(dom, y):
        raise ErreurVeriVote("clé publique refusée (autre élection ou hors du groupe)")
    registre = lire_json(chemins.registre, "registre.json")
    if any(ent.get("id") == identifiant for ent in registre.get("electeurs", [])):
        raise ErreurVeriVote("électeur %s déjà inscrit" % identifiant)
    x_a = lire_cle_autorite(chemins, dom, e)
    registre["electeurs"].append(certifier(e, dom, x_a, identifiant, y))
    ecrire_json(chemins.registre, registre)


# ============================================================================
# PHASE 1 : MISE EN PLACE
# ============================================================================

def setup(chemins: Chemins, question: str, choix, identifiants, mode: str = "demo",
          nb_scrutateurs: int = 3, graine=None, journal=print):
    """Crée l'élection : paramètres, clés, election.json signé, registre certifié.

    Renvoie (election, temps) où temps donne la durée de chaque étape (secondes).
    Les électeurs génèrent ici leurs clés « pour de faux » (simulation sur une
    seule machine) ; la commande keygen permet de le faire séparément.
    """
    if mode not in MODES:
        raise ErreurVeriVote("mode inconnu : %s" % mode)
    if len(set(identifiants)) != len(identifiants):
        raise ErreurVeriVote("identifiants d'électeurs en double")
    if len(choix) < 2 or len(set(choix)) != len(choix):
        raise ErreurVeriVote("il faut au moins deux choix distincts")
    if nb_scrutateurs < 1:
        raise ErreurVeriVote("il faut au moins un scrutateur")
    tailles = MODES[mode]
    if graine is not None:
        random.seed("premiers|%s" % graine)  # recherche de premiers reproductible
    temps = {}

    def chrono(nom, debut):
        temps[nom] = time.perf_counter() - debut
        journal("  %-38s %8.3f s" % (nom, temps[nom]))

    journal("Mise en place (mode %s)" % mode)
    t = time.perf_counter()
    n_drbg = gs.generer_module_blum(tailles["bits_blum"])
    chrono("module de Blum du DRBG (%d bits)" % n_drbg.bit_length(), t)
    drbg_a = gs.nouveau_drbg(n_drbg, graine_role(graine, "autorite"))

    t = time.perf_counter()
    dom = gs.generer_domaine(tailles["bits_p"], drbg_a)
    chrono("premier sûr p (%d bits) et g" % dom.p.bit_length(), t)

    t = time.perf_counter()
    x_a, y_a = gs.dsa_generer_cles(dom, drbg_a)
    chrono("clé DSA-GS de l'autorité", t)

    # Chaque scrutateur tire sa part x_i lui-même : x = somme des x_i n'est
    # jamais connu d'un seul acteur (ni de l'autorité).
    t = time.perf_counter()
    parts, h_parts = [], []
    for i in range(1, nb_scrutateurs + 1):
        drbg_s = gs.nouveau_drbg(n_drbg, graine_role(graine, "scrutateur_%d" % i))
        xi = drbg_s.entier_borne(2, dom.q - 1)
        parts.append(xi)
        h_parts.append(gs.exp_mod(dom.g, xi, dom.p))
    h = 1
    for hi in h_parts:
        h = (h * hi) % dom.p
    chrono("clé ElGamal partagée (%d scrutateurs)" % nb_scrutateurs, t)

    t = time.perf_counter()
    n_archive, p_archive, q_archive = gs.rabin_generer_cles(tailles["bits_rabin"])
    chrono("clé Rabin d'archive (%d bits)" % n_archive.bit_length(), t)

    election = {
        "choix": list(choix), "g": dom.g, "h": h, "h_parts": h_parts,
        "id": drbg_a.octets(8).hex(), "mode": mode, "n_archive": n_archive,
        "n_drbg": n_drbg, "p": dom.p, "q": dom.q, "question": question,
        "y_autorite": y_a,
    }
    election["sig_autorite"] = list(gs.dsa_signer(dom, x_a, message_election(election)))

    os.makedirs(chemins.dossier, exist_ok=True)
    ecrire_json(chemins.election, election)
    ecrire_json(chemins.autorite, {"role": "autorite", "x": x_a, "y": y_a})
    for i, xi in enumerate(parts, start=1):
        ecrire_json(chemins.scrutateur(i), {"indice": i, "h": h_parts[i - 1], "x": xi})
    ecrire_json(chemins.cle_archive, {"n": n_archive, "p": p_archive, "q": q_archive})
    with open(chemins.board, "wb"):
        pass  # bordereau vide

    t = time.perf_counter()
    entrees = []
    for identifiant in identifiants:
        cle = generer_cle_electeur(election, dom, identifiant, graine)
        ecrire_json(chemins.cle_electeur(identifiant), cle)
        entrees.append(certifier(election, dom, x_a, identifiant, cle["y"]))
    ecrire_json(chemins.registre, {"election": election["id"], "electeurs": entrees})
    chrono("clés + certification de %d électeurs" % len(identifiants), t)
    return election, temps


# ============================================================================
# PHASE 2 : VOTE
# ============================================================================

def nb_composantes(e: dict) -> int:
    """Un seul chiffré pour un vote à deux choix (v = 0 ou 1), sinon un par candidat."""
    return 1 if len(e["choix"]) == 2 else len(e["choix"])


def vecteur_vote(e: dict, choix: str):
    """Valeurs v à chiffrer : [indice du choix] pour deux choix, sinon un vecteur 0/1."""
    if choix not in e["choix"]:
        raise ErreurVeriVote("choix inconnu : %s (possibles : %s)" % (choix, ", ".join(e["choix"])))
    indice = e["choix"].index(choix)
    if nb_composantes(e) == 1:
        return [indice]
    return [1 if j == indice else 0 for j in range(len(e["choix"]))]


def un_ou_liste(valeurs):
    """Une valeur seule pour un vote à deux choix, sinon la liste."""
    return valeurs[0] if len(valeurs) == 1 else list(valeurs)


def message_bulletin(id_election: str, electeur: str, a, b) -> bytes:
    """Ce que signe l'électeur : son chiffré, son identité et l'élection (pas de
    rejeu d'un bulletin dans une autre élection)."""
    return canonique({"a": a, "b": b, "election": id_election, "electeur": electeur})


def creer_bulletin(e: dict, dom: gs.Domaine, cle: dict, choix: str, drbg: gs.DRBG_GS) -> dict:
    """Bulletin chiffré (ElGamal-GS) et signé (DSA-GS)."""
    chiffres = [gs.elgamal_chiffrer(dom, e["h"], v, drbg) for v in vecteur_vote(e, choix)]
    a = un_ou_liste([c[0] for c in chiffres])
    b = un_ou_liste([c[1] for c in chiffres])
    sig = gs.dsa_signer(dom, cle["x"], message_bulletin(e["id"], cle["id"], a, b))
    return {"a": a, "b": b, "electeur": cle["id"], "sig": list(sig)}


def composantes(e: dict, dom: gs.Domaine, ligne: dict):
    """Liste des chiffrés (a, b) d'un bulletin, après vérification des bornes et
    de l'appartenance au sous-groupe d'ordre q."""
    k = nb_composantes(e)
    a, b = ligne["a"], ligne["b"]
    if k == 1:
        a, b = [a], [b]
    elif not (isinstance(a, list) and isinstance(b, list) and len(a) == k == len(b)):
        raise ErreurVeriVote("bulletin : %d chiffrés attendus" % k)
    paires = []
    for ai, bi in zip(a, b):
        for valeur, nom in ((ai, "a"), (bi, "b")):
            if not est_entier(valeur):
                raise ErreurVeriVote("chiffré mal formé (%s n'est pas un entier)" % nom)
            if not 1 <= valeur < dom.p:
                raise ErreurVeriVote("entier hors bornes (%s)" % nom)
            if not gs.dans_le_groupe(dom, valeur):
                raise ErreurVeriVote("chiffré hors du groupe (%s^q != 1)" % nom)
        paires.append((ai, bi))
    return paires


def voter(chemins: Chemins, chemin_cle: str, choix: str, graine=None, chemin_election=None,
          chemin_board=None) -> int:
    """Commande vote : chiffre, signe et ajoute le bulletin au bordereau ; renvoie son numéro."""
    e, dom = lire_election(chemin_election or chemins.election)
    problemes = verifier_election(e, dom)
    if problemes:
        raise ErreurVeriVote("élection refusée : " + "; ".join(problemes))
    cle = lire_cle_electeur(chemin_cle, e, dom)
    drbg = drbg_pour(e, "electeur_%s_vote" % cle["id"], graine)
    return ajouter_bulletin(chemin_board or chemins.board, e, creer_bulletin(e, dom, cle, choix, drbg))


# ============================================================================
# PHASE 3 : BORDEREAU (board.jsonl)
# ============================================================================

def lire_lignes(chemin: str):
    """Lignes brutes du bordereau (octets), sans la fin de ligne."""
    donnees = lire_octets(chemin, "board.jsonl")
    lignes = donnees.split(b"\n")
    if lignes and lignes[-1] == b"":
        lignes.pop()
    return lignes


def maillon(h_precedent: bytes, ligne: dict) -> bytes:
    """h_i = H(h_(i-1) || bulletin_i), le bulletin étant la ligne sans le champ h."""
    return gs.hash_gs(h_precedent + canonique(sans(ligne, "h")))


def ajouter_bulletin(chemin_board: str, e: dict, bulletin: dict) -> int:
    """Ajoute un bulletin à la fin du bordereau (fichier à ajout seul)."""
    lignes = lire_lignes(chemin_board) if os.path.exists(chemin_board) else []
    if not lignes:
        h = h0(e)
    else:
        derniere = decoder_json(lignes[-1], "dernière ligne du bordereau")
        if not isinstance(derniere, dict):
            raise ErreurVeriVote("dernière ligne du bordereau invalide")
        h = maillon(exiger_hexa(derniere.get("h"), "dernière ligne/h", 16), derniere)
    ligne = dict(bulletin)
    ligne["num"] = len(lignes)
    ligne["h"] = h.hex()
    with open(chemin_board, "ab") as f:
        f.write(canonique(ligne) + b"\n")
    return ligne["num"]


def valider_bulletin(e: dict, dom: gs.Domaine, electeurs: dict, ligne: dict):
    """Vérifie un bulletin ; renvoie (électeur, chiffrés) ou lève ErreurVeriVote(raison)."""
    exiger_objet(ligne, ("a", "b", "electeur", "num", "sig", "h"), "bulletin")
    electeur = exiger_chaine(ligne["electeur"], "bulletin/electeur")
    if electeur not in electeurs:
        raise ErreurVeriVote("électeur inconnu ou non certifié")
    paires = composantes(e, dom, ligne)
    try:
        sig = exiger_signature(ligne["sig"], "signature", dom.q)
    except ErreurVeriVote:
        raise ErreurVeriVote("signature mal formée")
    message = message_bulletin(e["id"], electeur, ligne["a"], ligne["b"])
    if not gs.dsa_verifier(dom, electeurs[electeur], message, sig):
        raise ErreurVeriVote("signature invalide")
    return electeur, paires


def analyser_bordereau(e: dict, dom: gs.Domaine, electeurs: dict, lignes):
    """Rejoue tout le bordereau : chaîne d'empreintes, numérotation, validité de
    chaque bulletin, et politique anti-doublon (seul le dernier bulletin valide
    d'un électeur compte).

    La chaîne est « recalée » sur l'empreinte écrite dans la ligne après une
    erreur : on signale ainsi chaque altération une seule fois, au bon endroit.
    """
    analyse = {"nb_lignes": len(lignes), "erreurs_chaine": [], "erreurs_numero": [],
               "invalides": [], "remplaces": [], "retenus": {}, "h_final": None}
    h = h0(e)
    for i, brut in enumerate(lignes):
        try:
            ligne = decoder_json(brut, "ligne %d" % i)
            if not isinstance(ligne, dict):
                raise ErreurVeriVote("ligne %d : objet JSON attendu" % i)
        except ErreurVeriVote as err:
            analyse["erreurs_chaine"].append("ligne %d illisible : %s" % (i, err))
            analyse["invalides"].append({"electeur": None, "num": i, "raison": "ligne illisible"})
            h = None
            continue

        # Chaîne d'empreintes.
        h_ligne = None
        try:
            h_ligne = exiger_hexa(ligne.get("h"), "ligne %d/h" % i, 16)
        except ErreurVeriVote as err:
            analyse["erreurs_chaine"].append(str(err))
        if h is not None and h_ligne is not None and h_ligne != h:
            analyse["erreurs_chaine"].append(
                "ligne %d : empreinte du bloc précédent incorrecte (attendue %s..., écrite %s...) : "
                "la ligne %d a été modifiée, ou une ligne a été supprimée, insérée ou déplacée ici"
                % (i, h.hex()[:16], h_ligne.hex()[:16], i - 1))
        base = h_ligne if h_ligne is not None else h
        h = maillon(base, ligne) if base is not None else None

        # Numérotation.
        if ligne.get("num") != i:
            analyse["erreurs_numero"].append("ligne %d : numéro %r au lieu de %d" % (i, ligne.get("num"), i))

        # Validité du bulletin.
        try:
            electeur, paires = valider_bulletin(e, dom, electeurs, ligne)
        except ErreurVeriVote as err:
            nom = ligne.get("electeur") if isinstance(ligne.get("electeur"), str) else None
            analyse["invalides"].append({"electeur": nom, "num": i, "raison": str(err)})
            continue
        if electeur in analyse["retenus"]:
            ancien = analyse["retenus"][electeur][0]
            analyse["remplaces"].append({"electeur": electeur, "num": ancien,
                                         "raison": "doublon : remplacé par le bulletin %d" % i})
        analyse["retenus"][electeur] = (i, paires)
    analyse["h_final"] = h.hex() if h is not None else None
    analyse["exclusions"] = sorted(analyse["invalides"] + analyse["remplaces"],
                                   key=lambda x: x["num"])
    return analyse


# ============================================================================
# PHASE 4 : DÉPOUILLEMENT
# ============================================================================

def produits_homomorphes(e: dict, dom: gs.Domaine, analyse: dict):
    """(A_j, B_j) pour chaque composante, sur les bulletins retenus (dans l'ordre)."""
    retenus = sorted(analyse["retenus"].values(), key=lambda v: v[0])
    return [gs.elgamal_produit(dom, [paires[j] for _, paires in retenus])
            for j in range(nb_composantes(e))]


def comptes_depuis_T(e: dict, T, nb_retenus: int) -> dict:
    if nb_composantes(e) == 1:
        return {e["choix"][0]: nb_retenus - T[0], e["choix"][1]: T[0]}
    return {c: t for c, t in zip(e["choix"], T)}


def depouiller(chemins: Chemins, graine=None, chemin_election=None, chemin_board=None,
               chemin_registre=None, sortie=None):
    """Commande tally : calcule (A, B), fait déchiffrer g^T par les scrutateurs
    (avec preuves de Chaum-Pedersen), retrouve T et publie resultat.json signé."""
    e, dom = lire_election(chemin_election or chemins.election)
    problemes = verifier_election(e, dom)
    if problemes:
        raise ErreurVeriVote("élection refusée : " + "; ".join(problemes))
    electeurs, _ = lire_registre(chemin_registre or chemins.registre, e, dom)
    analyse = analyser_bordereau(e, dom, electeurs, lire_lignes(chemin_board or chemins.board))
    if analyse["erreurs_chaine"] or analyse["erreurs_numero"]:
        premiere = (analyse["erreurs_chaine"] + analyse["erreurs_numero"])[0]
        raise ErreurVeriVote("bordereau altéré, dépouillement refusé : " + premiere)

    nb_retenus = len(analyse["retenus"])
    produits = produits_homomorphes(e, dom, analyse)

    # Déchiffrements partiels : chaque scrutateur calcule D_i = A^(x_i) et prouve
    # que log_g(h_i) = log_A(D_i) sans révéler x_i.
    fichiers = chemins.scrutateurs()
    if len(fichiers) != len(e["h_parts"]):
        raise ErreurVeriVote("%d scrutateur(s) trouvé(s), %d attendu(s)" % (len(fichiers), len(e["h_parts"])))
    dechiffrements = []
    produit_d = [1] * len(produits)
    for indice, fichier in enumerate(fichiers, start=1):
        cle = lire_json(fichier, "clé du scrutateur %d" % indice)
        exiger_objet(cle, ("x",), "clé du scrutateur %d" % indice)
        xi = exiger_entier(cle["x"], "clé du scrutateur %d/x" % indice, 2, dom.q - 1)
        if gs.exp_mod(dom.g, xi, dom.p) != e["h_parts"][indice - 1]:
            raise ErreurVeriVote("la clé du scrutateur %d ne correspond pas à h_parts" % indice)
        drbg = drbg_pour(e, "scrutateur_%d_preuve" % indice, graine)
        valeurs_d, preuves = [], []
        for j, (A, _) in enumerate(produits):
            d = gs.exp_mod(A, xi, dom.p)
            valeurs_d.append(d)
            preuves.append(gs.chaum_pedersen_prouver(dom, xi, A, drbg))
            produit_d[j] = (produit_d[j] * d) % dom.p
        dechiffrements.append({"D": un_ou_liste(valeurs_d), "indice": indice,
                               "preuve": un_ou_liste(preuves)})

    # g^T = B / prod(D_i), puis T par pas de bébé / pas de géant (T <= nb de bulletins).
    T = []
    for j, (_, B) in enumerate(produits):
        c = (B * gs.inverse_mod(produit_d[j], dom.p)) % dom.p
        t = gs.bsgs(c, dom.g, dom.p, nb_retenus)
        if t is None:
            raise ErreurVeriVote("dépouillement impossible : g^T n'est atteint pour aucun T "
                                 "dans [0, %d] (bulletin au contenu invalide ?)" % nb_retenus)
        T.append(t)

    resultat = {
        "election": e["id"],
        "A": un_ou_liste([A for A, _ in produits]),
        "B": un_ou_liste([B for _, B in produits]),
        "T": un_ou_liste(T),
        "comptes": comptes_depuis_T(e, T, nb_retenus),
        "nb_lignes": analyse["nb_lignes"],
        "nb_retenus": nb_retenus,
        "exclusions": analyse["exclusions"],
        "h_board": analyse["h_final"],
        "dechiffrements": dechiffrements,
    }
    x_a = lire_cle_autorite(chemins, dom, e)
    resultat["sig"] = list(gs.dsa_signer(dom, x_a, canonique(resultat)))
    ecrire_json(sortie or chemins.resultat, resultat)
    return resultat


# ============================================================================
# PHASE 5 : ARCHIVAGE
# ============================================================================

def cle_mac(cle: bytes) -> bytes:
    """Clé HMAC dérivée de la clé d'archive (séparation des usages)."""
    return gs.kdf(cle + b"MAC", 16)


def archiver(chemins: Chemins, graine=None):
    """Chiffre bordereau + PV dans archive.bin (AES-GS-CTR + HMAC-GS), enveloppe
    la clé avec Rabin-GS et publie archivage.json signé par l'autorité.

    Format de archive.bin : MAGIC || nonce (8) || chiffré || étiquette HMAC (16).
    """
    e, dom = lire_election(chemins.election)
    problemes = verifier_election(e, dom)
    if problemes:
        raise ErreurVeriVote("élection refusée : " + "; ".join(problemes))
    board = lire_octets(chemins.board, "board.jsonl")
    resultat = lire_octets(chemins.resultat, "resultat.json")
    try:
        contenu = {"board": board.decode("utf-8"), "election": e["id"],
                   "resultat": resultat.decode("utf-8")}
    except UnicodeDecodeError:
        raise ErreurVeriVote("bordereau ou résultat non UTF-8 : archivage refusé")
    x_a = lire_cle_autorite(chemins, dom, e)

    # Clé de 16 octets et nonce issus du DRBG de l'autorité.
    drbg = drbg_pour(e, "autorite_archive", graine)
    cle = drbg.octets(16)
    nonce = drbg.octets(8)
    chiffre = gs.aes_ctr(cle, nonce, canonique(contenu))
    etiquette = gs.hmac_gs(cle_mac(cle), MAGIC_ARCHIVE + nonce + chiffre)
    archive = MAGIC_ARCHIVE + nonce + chiffre + etiquette
    with open(chemins.archive, "wb") as f:
        f.write(archive)

    archivage = {
        "election": e["id"],
        "empreinte_archive": gs.hash_gs_hex(archive),
        "empreinte_board": gs.hash_gs_hex(board),
        "empreinte_resultat": gs.hash_gs_hex(resultat),
        "enveloppe_rabin": gs.rabin_envelopper(cle, e["n_archive"]),
        "taille": len(archive),
    }
    archivage["sig"] = list(gs.dsa_signer(dom, x_a, canonique(archivage)))
    ecrire_json(chemins.archivage, archivage)
    return archivage


def ouvrir_archive(archive: bytes, enveloppe: int, p: int, q: int) -> dict:
    """Déchiffre archive.bin avec la clé privée Rabin (p, q) ; vérifie le HMAC d'abord."""
    entete = len(MAGIC_ARCHIVE)
    if len(archive) < entete + 8 + 16 or not archive.startswith(MAGIC_ARCHIVE):
        raise ErreurVeriVote("archive.bin : format invalide ou tronqué")
    nonce = archive[entete:entete + 8]
    chiffre, etiquette = archive[entete + 8:-16], archive[-16:]
    try:
        cle = gs.rabin_ouvrir(enveloppe, p, q)
    except ValueError as err:
        raise ErreurVeriVote("enveloppe Rabin : %s" % err)
    attendu = gs.hmac_gs(cle_mac(cle), MAGIC_ARCHIVE + nonce + chiffre)
    if not gs.comparer_constant(attendu, etiquette):
        raise ErreurVeriVote("archive.bin : étiquette HMAC invalide (archive modifiée)")
    contenu = decoder_json(gs.aes_ctr(cle, nonce, chiffre), "contenu de l'archive")
    exiger_objet(contenu, ("board", "election", "resultat"), "contenu de l'archive")
    return contenu
