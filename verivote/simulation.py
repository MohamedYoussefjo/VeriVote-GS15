"""Simulation complète d'une élection, avec des événements erronés ou adverses.

Déroulé :
  1. mise en place avec N électeurs ;
  2. votes honnêtes + événements adverses (signature invalide, doublon, chiffré
     hors du groupe, entier hors bornes, électeur inconnu) ;
  3. dépouillement : on vérifie que les comptes publiés sont ceux attendus ;
  4. archivage puis audit complet (doit être OK) ;
  5. altérations après coup sur des copies (bulletin modifié, ligne supprimée,
     lignes permutées, octets tronqués, JSON invalide, PV modifié, archive
     altérée) : l'audit doit échouer à chaque fois, avec le bon diagnostic ;
  6. statistiques de temps par étape.
"""

import json
import os
import shutil
import time

import libgs15 as gs
from . import protocole as P
from .audit import auditer
from .formats import Chemins, ErreurVeriVote, canonique, lire_json

EVENEMENTS = ("signature invalide", "doublon", "chiffré hors du groupe",
              "entier hors bornes", "électeur inconnu")


def _preparer_dossier(dossier: str):
    """Repart d'un dossier vide ; on ne supprime qu'une ancienne simulation."""
    if os.path.exists(dossier):
        if os.listdir(dossier) and not os.path.exists(os.path.join(dossier, "election.json")):
            raise ErreurVeriVote("le dossier %s existe et n'est pas une simulation : choisissez-en un autre" % dossier)
        shutil.rmtree(dossier)
    os.makedirs(dossier)


def _evenement(nom, e, dom, cles, deja_votes, drbg, chemins, attendu, journal):
    """Ajoute au bordereau un bulletin correspondant à l'événement adverse `nom`."""
    electeur = deja_votes[drbg.entier_borne(0, len(deja_votes) - 1)]
    cle = cles[electeur]
    choix = e["choix"][drbg.entier_borne(0, len(e["choix"]) - 1)]

    if nom == "doublon":
        # Vote valide une seconde fois : seul ce dernier bulletin doit compter.
        bulletin = P.creer_bulletin(e, dom, cle, choix, drbg)
        attendu[electeur] = choix
    elif nom == "signature invalide":
        bulletin = P.creer_bulletin(e, dom, cle, choix, drbg)
        r, s = bulletin["sig"]
        bulletin["sig"] = [r, s % (dom.q - 1) + 1]  # s modifié, toujours dans ]0, q[
    elif nom == "électeur inconnu":
        intrus = P.generer_cle_electeur(e, dom, "INTRUS-%d" % drbg.entier_borne(0, 9999))
        bulletin = P.creer_bulletin(e, dom, intrus, choix, drbg)
        electeur = intrus["id"]
    else:
        # Chiffré mal formé, mais correctement signé par un électeur certifié :
        # seule la vérification du groupe ou des bornes peut le rejeter.
        a, b = gs.elgamal_chiffrer(dom, e["h"], 1, drbg)
        if nom == "chiffré hors du groupe":
            a = dom.p - 1        # élément d'ordre 2 : (p-1)^q = -1 != 1
        else:
            b = dom.p + 5        # entier hors de [1, p-1]
        if P.nb_composantes(e) > 1:
            a = [a] * len(e["choix"])
            b = [b] * len(e["choix"])
        sig = gs.dsa_signer(dom, cle["x"], P.message_bulletin(e["id"], electeur, a, b))
        bulletin = {"a": a, "b": b, "electeur": electeur, "sig": list(sig)}
    num = P.ajouter_bulletin(chemins.board, e, bulletin)
    journal("    événement adverse : %-24s (ligne %d, électeur %s)" % (nom, num, electeur))


# ----------------------------------------------------------------------------
# Altérations du bordereau / du PV / de l'archive après publication
# ----------------------------------------------------------------------------

def _lignes(chemin):
    with open(chemin, "rb") as f:
        return f.read().split(b"\n")[:-1]


def _ecrire_lignes(chemin, lignes):
    with open(chemin, "wb") as f:
        f.write(b"".join(l + b"\n" for l in lignes))


def _alt_bulletin_modifie(c: Chemins, dom):
    lignes = _lignes(c.board)
    i = 0  # premier bulletin : toujours un vote honnête, signé et valide
    ligne = json.loads(lignes[i])
    if isinstance(ligne["b"], list):
        ligne["b"][0] = (ligne["b"][0] * dom.g) % dom.p
    else:
        ligne["b"] = (ligne["b"] * dom.g) % dom.p  # reste dans le groupe : vote + 1
    lignes[i] = canonique(ligne)
    _ecrire_lignes(c.board, lignes)
    return "b de la ligne %d multiplié par g (le chiffré reste dans le groupe)" % i


def _alt_ligne_supprimee(c: Chemins, dom):
    lignes = _lignes(c.board)
    i = min(5, len(lignes) - 2)
    del lignes[i]
    _ecrire_lignes(c.board, lignes)
    return "ligne %d supprimée" % i


def _alt_lignes_permutees(c: Chemins, dom):
    lignes = _lignes(c.board)
    i = min(2, len(lignes) - 2)
    lignes[i], lignes[i + 1] = lignes[i + 1], lignes[i]
    _ecrire_lignes(c.board, lignes)
    return "lignes %d et %d permutées" % (i, i + 1)


def _alt_octets_tronques(c: Chemins, dom):
    with open(c.board, "rb") as f:
        donnees = f.read()
    with open(c.board, "wb") as f:
        f.write(donnees[:len(donnees) - 40])
    return "40 derniers octets du bordereau coupés"


def _alt_json_invalide(c: Chemins, dom):
    lignes = _lignes(c.board)
    i = min(1, len(lignes) - 1)
    lignes[i] = lignes[i][:30] + b"#\xff{"
    _ecrire_lignes(c.board, lignes)
    return "ligne %d remplacée par des octets invalides" % i


def _alt_pv_modifie(c: Chemins, dom):
    res = lire_json(c.resultat)
    if isinstance(res["T"], list):
        res["T"][0] += 1
    else:
        res["T"] += 1
    with open(c.resultat, "w", encoding="utf-8") as f:
        json.dump(res, f, sort_keys=True, indent=2)
    return "T augmenté de 1 dans resultat.json"


def _alt_archive(c: Chemins, dom):
    with open(c.archive, "rb") as f:
        donnees = bytearray(f.read())
    donnees[len(donnees) // 2] ^= 0x01
    with open(c.archive, "wb") as f:
        f.write(bytes(donnees))
    return "un bit inversé au milieu de archive.bin"


ALTERATIONS = (
    ("bulletin modifié", _alt_bulletin_modifie),
    ("ligne supprimée", _alt_ligne_supprimee),
    ("lignes permutées", _alt_lignes_permutees),
    ("octets tronqués", _alt_octets_tronques),
    ("JSON invalide", _alt_json_invalide),
    ("PV modifié", _alt_pv_modifie),
    ("archive altérée", _alt_archive),
)


def _copier_election(source: str, destination: str):
    os.makedirs(destination, exist_ok=True)
    for nom in os.listdir(source):
        chemin = os.path.join(source, nom)
        if os.path.isfile(chemin):
            shutil.copy(chemin, destination)
        elif nom in ("prive",):
            shutil.copytree(chemin, os.path.join(destination, nom))


# ----------------------------------------------------------------------------
# Simulation
# ----------------------------------------------------------------------------

def simuler(dossier: str, nb_electeurs: int = 20, taux_erreur: float = 0.05, mode: str = "demo",
            nb_scrutateurs: int = 3, choix=("NON", "OUI"), graine=None, alterations: bool = True,
            journal=print) -> bool:
    """Lance la simulation ; renvoie True si tout s'est déroulé comme prévu."""
    if nb_electeurs < 2:
        raise ErreurVeriVote("au moins 2 électeurs")
    if not 0 <= taux_erreur <= 1:
        raise ErreurVeriVote("le taux d'erreur doit être entre 0 et 1")
    _preparer_dossier(dossier)
    chemins = Chemins(dossier)
    stats = {}
    tout_va_bien = True

    # 1. Mise en place.
    identifiants = ["E%d" % i for i in range(1, nb_electeurs + 1)]
    t = time.perf_counter()
    e, temps_setup = P.setup(chemins, "Approuvez-vous le projet ?", list(choix), identifiants, mode,
                             nb_scrutateurs, graine, journal)
    stats["mise en place (total)"] = time.perf_counter() - t
    e, dom = P.lire_election(chemins.election)
    cles = {i: P.lire_cle_electeur(chemins.cle_electeur(i), e, dom) for i in identifiants}

    # 2. Votes et événements adverses (au moins un de chaque type).
    drbg = P.drbg_pour(e, "simulation", graine)
    nb_evenements = max(len(EVENEMENTS), round(taux_erreur * nb_electeurs))
    positions = {}
    for k in range(nb_evenements):
        apres = drbg.entier_borne(0, nb_electeurs - 1)
        positions.setdefault(apres, []).append(EVENEMENTS[k % len(EVENEMENTS)])
    journal("Vote de %d électeurs avec %d événements adverses" % (nb_electeurs, nb_evenements))
    attendu, deja_votes = {}, []
    t = time.perf_counter()
    nb_bulletins = 0
    for rang, identifiant in enumerate(identifiants):
        choix_electeur = e["choix"][drbg.entier_borne(0, len(e["choix"]) - 1)]
        P.ajouter_bulletin(chemins.board, e, P.creer_bulletin(e, dom, cles[identifiant], choix_electeur, drbg))
        attendu[identifiant] = choix_electeur
        deja_votes.append(identifiant)
        nb_bulletins += 1
        for nom in positions.get(rang, []):
            _evenement(nom, e, dom, cles, deja_votes, drbg, chemins, attendu, journal)
            nb_bulletins += 1
    duree = time.perf_counter() - t
    stats["vote (%d bulletins)" % nb_bulletins] = duree
    journal("  %d bulletins en %.2f s, soit %.1f bulletins/s" % (nb_bulletins, duree, nb_bulletins / duree))

    # 3. Dépouillement et comparaison avec les choix réellement faits.
    t = time.perf_counter()
    resultat = P.depouiller(chemins, graine)
    stats["dépouillement"] = time.perf_counter() - t
    comptes_attendus = {c: 0 for c in e["choix"]}
    for c in attendu.values():
        comptes_attendus[c] += 1
    journal("Dépouillement : %s (%d exclusion(s))" % (
        ", ".join("%s = %d" % kv for kv in sorted(resultat["comptes"].items())), len(resultat["exclusions"])))
    for exclusion in resultat["exclusions"]:
        journal("    exclu : ligne %-3d %-12s %s" % (exclusion["num"], exclusion["electeur"], exclusion["raison"]))
    if resultat["comptes"] == comptes_attendus:
        journal("  -> comptes identiques aux votes réellement exprimés : OK")
    else:
        journal("  -> ERREUR : comptes attendus %s" % comptes_attendus)
        tout_va_bien = False

    # 4. Archivage et audit.
    t = time.perf_counter()
    P.archiver(chemins, graine)
    stats["archivage"] = time.perf_counter() - t
    t = time.perf_counter()
    rapport = auditer(chemins, cle_archive=chemins.cle_archive)
    stats["audit complet"] = time.perf_counter() - t
    journal("Audit de l'élection honnête :")
    rapport.afficher(journal)
    tout_va_bien &= rapport.succes

    # 5. Altérations après coup : chacune doit être détectée.
    if alterations:
        journal("Altérations après publication (chacune sur une copie) :")
        for nom, alterer in ALTERATIONS:
            copie = os.path.join(dossier, "alterations", nom.replace(" ", "_"))
            _copier_election(dossier, copie)
            c = Chemins(copie)
            description = alterer(c, dom)
            rapport_alt = auditer(c, cle_archive=c.cle_archive)
            echecs = rapport_alt.echecs()
            if echecs:
                journal("  [détecté]     %s : %s" % (nom, description))
                for controle, detail in echecs:
                    journal("      ÉCHEC %s : %s" % (controle, detail.split("\n")[0]))
            else:
                journal("  [NON DÉTECTÉ] %s : %s" % (nom, description))
                tout_va_bien = False

    # 6. Statistiques.
    journal("Temps de calcul :")
    for nom, duree in list(temps_setup.items()) + list(stats.items()):
        journal("  %-42s %8.3f s" % (nom, duree))
    journal("Simulation : %s" % ("OK" if tout_va_bien else "PROBLÈME"))
    return tout_va_bien
