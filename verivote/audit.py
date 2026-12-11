"""Phase 6 : audit (gsaudit).

N'importe quel observateur peut rejouer toutes les vérifications avec les seuls
fichiers publics : paramètres et signature de l'élection, certifications du
registre, chaîne du bordereau, signatures des bulletins, exclusions, produit
homomorphe, preuves de déchiffrement, signature du PV et archive.

Chaque contrôle donne OK, ÉCHEC (avec la cause) ou IGNORÉ (fichier ou clé absent).
Un contrôle qui rencontre une entrée invalide est noté ÉCHEC : l'audit ne plante jamais.
"""

import os

import libgs15 as gs
from . import protocole as P
from .formats import (Chemins, ErreurVeriVote, canonique, exiger_objet, lire_json,
                      lire_octets, sans)

OK, ECHEC, IGNORE = "OK", "ÉCHEC", "IGNORÉ"

CHAMPS_RESULTAT = ("A", "B", "T", "comptes", "dechiffrements", "election", "exclusions",
                   "h_board", "nb_lignes", "nb_retenus", "sig")


class Rapport:
    """Liste des contrôles effectués, avec leur statut et leur détail."""

    def __init__(self):
        self.controles = []

    def ajouter(self, nom: str, statut: str, detail: str = ""):
        self.controles.append((nom, statut, detail))

    @property
    def succes(self) -> bool:
        return all(statut != ECHEC for _, statut, _ in self.controles)

    def echecs(self):
        return [(nom, detail) for nom, statut, detail in self.controles if statut == ECHEC]

    def afficher(self, ecrire=print):
        for nom, statut, detail in self.controles:
            ecrire("  [%-6s] %s" % (statut, nom))
            if detail:
                for ligne in detail.split("\n"):
                    ecrire("           %s" % ligne)
        nb_echecs = len(self.echecs())
        if nb_echecs:
            ecrire("VERDICT : ÉCHEC (%d contrôle(s) en échec sur %d)" % (nb_echecs, len(self.controles)))
        else:
            ecrire("VERDICT : OK (%d contrôles)" % len(self.controles))


def _resume(erreurs, maximum: int = 4) -> str:
    texte = "\n".join(erreurs[:maximum])
    if len(erreurs) > maximum:
        texte += "\n... et %d autre(s)" % (len(erreurs) - maximum)
    return texte


def _en_liste(valeur):
    return valeur if isinstance(valeur, list) else [valeur]


def _controle(rapport: Rapport, nom: str, fonction):
    """Exécute un contrôle ; toute exception devient un ÉCHEC avec diagnostic."""
    try:
        statut, detail = fonction()
    except ErreurVeriVote as err:
        statut, detail = ECHEC, str(err)
    except Exception as err:  # entrée adverse imprévue : diagnostic, pas de plantage
        statut, detail = ECHEC, "entrée invalide (%s : %s)" % (type(err).__name__, err)
    rapport.ajouter(nom, statut, detail)
    return statut


def auditer(chemins: Chemins, chemin_election=None, chemin_registre=None, chemin_board=None,
            chemin_resultat=None, chemin_archive=None, chemin_archivage=None,
            cle_archive=None) -> Rapport:
    """Rejoue tous les contrôles et renvoie le rapport."""
    rapport = Rapport()
    chemin_election = chemin_election or chemins.election
    chemin_registre = chemin_registre or chemins.registre
    chemin_board = chemin_board or chemins.board
    chemin_resultat = chemin_resultat or chemins.resultat
    chemin_archive = chemin_archive or chemins.archive
    chemin_archivage = chemin_archivage or chemins.archivage
    etat = {}

    # --- Élection ------------------------------------------------------------
    def lecture_election():
        etat["e"], etat["dom"] = P.lire_election(chemin_election)
        e = etat["e"]
        return OK, "élection %s, p sur %d bits, choix : %s, %d scrutateur(s)" % (
            e["id"], e["p"].bit_length(), " / ".join(e["choix"]), len(e["h_parts"]))

    if _controle(rapport, "election.json : lecture et format", lecture_election) != OK:
        return rapport  # sans l'élection, rien d'autre n'est vérifiable
    e, dom = etat["e"], etat["dom"]

    def parametres():
        problemes = P.verifier_election(e, dom)
        if problemes:
            return ECHEC, "\n".join(problemes)
        return OK, "p, q premiers, p = 2q + 1, g d'ordre q, h = prod h_i, signature valide"

    _controle(rapport, "élection : paramètres et signature de l'autorité", parametres)

    # --- Registre ------------------------------------------------------------
    etat["electeurs"] = {}

    def registre():
        etat["electeurs"], problemes = P.lire_registre(chemin_registre, e, dom)
        if problemes:
            return ECHEC, _resume(problemes)
        return OK, "%d électeurs certifiés par l'autorité" % len(etat["electeurs"])

    _controle(rapport, "registre : certifications des électeurs", registre)

    # --- Bordereau -----------------------------------------------------------
    def lecture_bordereau():
        lignes = P.lire_lignes(chemin_board)
        etat["board"] = lire_octets(chemin_board, "board.jsonl")
        etat["analyse"] = P.analyser_bordereau(e, dom, etat["electeurs"], lignes)
        return OK, "%d ligne(s)" % len(lignes)

    if _controle(rapport, "bordereau : lecture", lecture_bordereau) == OK:
        analyse = etat["analyse"]

        def chaine():
            if analyse["erreurs_chaine"]:
                return ECHEC, _resume(analyse["erreurs_chaine"])
            return OK, "h_i = H(h_(i-1) || bulletin_i) vérifié sur %d lignes depuis h_0" % analyse["nb_lignes"]

        def numerotation():
            if analyse["erreurs_numero"]:
                return ECHEC, _resume(analyse["erreurs_numero"]) + \
                    "\n(une ligne a été supprimée, insérée ou déplacée)"
            return OK, "numéros 0 à %d consécutifs" % (analyse["nb_lignes"] - 1)

        def bulletins():
            raisons = {}
            for inv in analyse["invalides"]:
                raisons[inv["raison"]] = raisons.get(inv["raison"], 0) + 1
            detail = "%d bulletin(s) retenu(s), %d doublon(s) remplacé(s), %d invalide(s)" % (
                len(analyse["retenus"]), len(analyse["remplaces"]), len(analyse["invalides"]))
            if raisons:
                detail += "\n" + "\n".join("%s : %d" % (r, n) for r, n in sorted(raisons.items()))
            # Les bulletins invalides sont normaux (ils sont exclus) : c'est le
            # contrôle des exclusions du PV qui dira si le dépouillement les a écartés.
            return OK, detail

        _controle(rapport, "bordereau : chaîne d'empreintes", chaine)
        _controle(rapport, "bordereau : numérotation des lignes", numerotation)
        _controle(rapport, "bordereau : signatures et appartenance au groupe", bulletins)

    # --- Résultat (procès-verbal) -------------------------------------------
    def lecture_resultat():
        res = lire_json(chemin_resultat, "resultat.json")
        exiger_objet(res, CHAMPS_RESULTAT, "resultat.json")
        if res["election"] != e["id"]:
            return ECHEC, "résultat d'une autre élection"
        etat["resultat"] = res
        etat["resultat_octets"] = lire_octets(chemin_resultat, "resultat.json")
        return OK, "comptes publiés : %s" % ", ".join("%s = %s" % kv for kv in sorted(res["comptes"].items()))

    if os.path.exists(chemin_resultat) and \
            _controle(rapport, "resultat.json : lecture et format", lecture_resultat) == OK:
        res = etat["resultat"]

        def signature_pv():
            if gs.dsa_verifier(dom, e["y_autorite"], canonique(sans(res, "sig")), res["sig"]):
                return OK, "PV signé par l'autorité (non-répudiation)"
            return ECHEC, "signature de l'autorité invalide : PV modifié ou forgé"

        _controle(rapport, "résultat : signature du PV", signature_pv)

        if "analyse" in etat:
            analyse = etat["analyse"]

            def h_board():
                if res["h_board"] == analyse["h_final"]:
                    return OK, "le PV porte sur ce bordereau (h = %s...)" % str(res["h_board"])[:16]
                calculee = (analyse["h_final"][:16] + "...") if analyse["h_final"] else "incalculable"
                return ECHEC, ("empreinte finale du bordereau %s au lieu de %s... publiée dans le PV : "
                               "bordereau modifié, tronqué ou complété après le dépouillement"
                               % (calculee, str(res["h_board"])[:16]))

            def exclusions():
                publiees = {canonique(x) for x in res["exclusions"]}
                recalculees = {canonique(x) for x in analyse["exclusions"]}
                if publiees == recalculees and res["nb_retenus"] == len(analyse["retenus"]):
                    return OK, "%d exclusion(s) publiée(s) et justifiée(s)" % len(publiees)
                manque = [x for x in analyse["exclusions"] if canonique(x) not in publiees]
                en_trop = [x for x in res["exclusions"] if canonique(x) not in recalculees]
                lignes = ["bulletin %s (%s) devrait être exclu : %s" % (x["num"], x["electeur"], x["raison"])
                          for x in manque]
                lignes += ["exclusion non justifiée : %s" % x for x in en_trop]
                if res["nb_retenus"] != len(analyse["retenus"]):
                    lignes.append("nombre de bulletins retenus : %s publié, %d recalculé"
                                  % (res["nb_retenus"], len(analyse["retenus"])))
                return ECHEC, _resume(lignes)

            def produit():
                calcules = P.produits_homomorphes(e, dom, analyse)
                if _en_liste(res["A"]) == [A for A, _ in calcules] and \
                        _en_liste(res["B"]) == [B for _, B in calcules]:
                    return OK, "(A, B) = produit des bulletins retenus"
                return ECHEC, "(A, B) publié différent du produit des bulletins retenus recalculé"

            _controle(rapport, "résultat : empreinte du bordereau (h_board)", h_board)
            _controle(rapport, "résultat : liste des exclusions (anti-doublon)", exclusions)
            _controle(rapport, "résultat : produit homomorphe (A, B)", produit)

        def preuves():
            liste_a = _en_liste(res["A"])
            if len(res["dechiffrements"]) != len(e["h_parts"]):
                return ECHEC, "%d déchiffrement(s) partiel(s) pour %d scrutateur(s)" % (
                    len(res["dechiffrements"]), len(e["h_parts"]))
            erreurs = []
            for i, dech in enumerate(res["dechiffrements"]):
                valeurs_d, liste_preuves = _en_liste(dech["D"]), _en_liste(dech["preuve"])
                if len(valeurs_d) != len(liste_a) or len(liste_preuves) != len(liste_a):
                    erreurs.append("scrutateur %d : nombre de valeurs incorrect" % (i + 1))
                    continue
                for j, (A, d, preuve) in enumerate(zip(liste_a, valeurs_d, liste_preuves)):
                    if not gs.chaum_pedersen_verifier(dom, A, e["h_parts"][i], d, preuve):
                        erreurs.append("scrutateur %d, composante %d : preuve de Chaum-Pedersen invalide"
                                       % (i + 1, j))
            if erreurs:
                return ECHEC, _resume(erreurs)
            return OK, "chaque D_i = A^(x_i) est prouvé (log_g h_i = log_A D_i)"

        def total():
            liste_b, liste_t = _en_liste(res["B"]), _en_liste(res["T"])
            erreurs = []
            for j, (B, T) in enumerate(zip(liste_b, liste_t)):
                produit_d = 1
                for dech in res["dechiffrements"]:
                    produit_d = (produit_d * _en_liste(dech["D"])[j]) % dom.p
                c = (B * gs.inverse_mod(produit_d, dom.p)) % dom.p
                if not (isinstance(T, int) and 0 <= T <= res["nb_retenus"]):
                    erreurs.append("T = %r hors de [0, %s]" % (T, res["nb_retenus"]))
                elif gs.exp_mod(dom.g, T, dom.p) != c:
                    erreurs.append("composante %d : g^T != B / prod(D_i) : total T faux" % j)
            if res["comptes"] != P.comptes_depuis_T(e, liste_t, res["nb_retenus"]):
                erreurs.append("comptes par choix incohérents avec T")
            if erreurs:
                return ECHEC, _resume(erreurs)
            return OK, "g^T = B / prod(D_i), T = %s" % res["T"]

        _controle(rapport, "résultat : preuves de déchiffrement (Chaum-Pedersen)", preuves)
        _controle(rapport, "résultat : total T", total)
    elif not os.path.exists(chemin_resultat):
        rapport.ajouter("resultat.json", IGNORE, "pas encore de dépouillement")

    # --- Archive -------------------------------------------------------------
    if not os.path.exists(chemin_archivage):
        rapport.ajouter("archive", IGNORE, "pas encore d'archivage")
        return rapport

    def lecture_archivage():
        arch = lire_json(chemin_archivage, "archivage.json")
        exiger_objet(arch, ("election", "empreinte_archive", "empreinte_board", "empreinte_resultat",
                            "enveloppe_rabin", "sig", "taille"), "archivage.json")
        etat["archivage"] = arch
        if arch["election"] != e["id"]:
            return ECHEC, "archive d'une autre élection"
        if gs.dsa_verifier(dom, e["y_autorite"], canonique(sans(arch, "sig")), arch["sig"]):
            return OK, "archivage.json signé par l'autorité"
        return ECHEC, "signature de l'autorité invalide"

    if _controle(rapport, "archivage.json : lecture et signature", lecture_archivage) == ECHEC \
            and "archivage" not in etat:
        return rapport
    arch = etat["archivage"]

    def fichier_archive():
        donnees = lire_octets(chemin_archive, "archive.bin")
        etat["archive"] = donnees
        erreurs = []
        if len(donnees) != arch["taille"]:
            erreurs.append("taille %d au lieu de %s" % (len(donnees), arch["taille"]))
        if gs.hash_gs_hex(donnees) != arch["empreinte_archive"]:
            erreurs.append("empreinte de archive.bin différente de celle publiée")
        if erreurs:
            return ECHEC, "\n".join(erreurs) + "\n(archive.bin modifiée ou remplacée)"
        return OK, "empreinte et taille conformes (%d octets)" % len(donnees)

    def contenu_archive():
        erreurs = []
        if "board" in etat and gs.hash_gs_hex(etat["board"]) != arch["empreinte_board"]:
            erreurs.append("le bordereau actuel n'est pas celui qui a été archivé")
        if "resultat_octets" in etat and gs.hash_gs_hex(etat["resultat_octets"]) != arch["empreinte_resultat"]:
            erreurs.append("le PV actuel n'est pas celui qui a été archivé")
        if erreurs:
            return ECHEC, "\n".join(erreurs)
        return OK, "le bordereau et le PV publiés sont ceux de l'archive"

    _controle(rapport, "archive.bin : empreinte et taille", fichier_archive)
    _controle(rapport, "archive : bordereau et PV archivés", contenu_archive)

    if cle_archive is None:
        rapport.ajouter("archive : déchiffrement", IGNORE, "clé d'archive non fournie (--cle-archive)")
        return rapport

    def dechiffrement():
        cle = lire_json(cle_archive, "clé d'archive")
        exiger_objet(cle, ("p", "q"), "clé d'archive")
        contenu = P.ouvrir_archive(etat.get("archive") or lire_octets(chemin_archive), arch["enveloppe_rabin"],
                                   cle["p"], cle["q"])
        erreurs = []
        if contenu["election"] != e["id"]:
            erreurs.append("archive d'une autre élection")
        if "board" in etat and contenu["board"].encode("utf-8") != etat["board"]:
            erreurs.append("bordereau archivé différent du bordereau publié")
        if "resultat_octets" in etat and contenu["resultat"].encode("utf-8") != etat["resultat_octets"]:
            erreurs.append("PV archivé différent du PV publié")
        if erreurs:
            return ECHEC, "\n".join(erreurs)
        return OK, "clé ouverte par Rabin-GS, HMAC valide, contenu identique aux fichiers publiés"

    _controle(rapport, "archive : déchiffrement (Rabin-GS + AES-GS-CTR)", dechiffrement)
    return rapport
