"""Interface en ligne de commande de VeriVote-GS.

    python -m verivote setup    --question "..." --electeurs electeurs.json [--demo | --production]
    python -m verivote keygen   --election data/election.json --id E21
    python -m verivote inscrire --cles data/cles/E21.json
    python -m verivote vote     --election data/election.json --cles data/cles/E1.json --choix OUI
    python -m verivote tally    --election ... --board data/board.jsonl
    python -m verivote archive
    python -m verivote audit    --election ... --board ... --resultat ... --archive ...
    python -m verivote simulate --electeurs 1000 --erreur 0.05

Codes de retour : 0 = succès, 1 = vérification en échec (audit, bordereau
altéré...), 2 = entrée invalide (fichier illisible, JSON invalide, valeur hors
bornes...), 3 = erreur interne inattendue.
"""

import argparse
import os
import sys
import time

from . import protocole as P
from .audit import auditer
from .formats import Chemins, ErreurVeriVote, ecrire_json, lire_json
from .simulation import simuler


def _mode(args) -> str:
    if getattr(args, "production", False):
        return "production"
    if getattr(args, "demo", False):
        return "demo"
    return args.mode


def _ajouter_mode(parser):
    groupe = parser.add_mutually_exclusive_group()
    groupe.add_argument("--demo", action="store_true", help="paramètres courts (rapide, par défaut)")
    groupe.add_argument("--production", action="store_true", help="p sur 1024 bits")
    parser.add_argument("--mode", choices=sorted(P.MODES), default="demo", help=argparse.SUPPRESS)


def _chemins(args) -> Chemins:
    """Le dossier de l'élection est déduit de --election si --dossier n'est pas donné."""
    if getattr(args, "dossier", None):
        return Chemins(args.dossier)
    if getattr(args, "election", None):
        return Chemins(os.path.dirname(args.election) or ".")
    return Chemins("data")


def _identifiants(args):
    if args.electeurs:
        donnees = lire_json(args.electeurs, "liste des électeurs")
        if isinstance(donnees, dict):
            donnees = donnees.get("electeurs")
        if not isinstance(donnees, list) or not all(isinstance(i, str) and i for i in donnees):
            raise ErreurVeriVote("liste des électeurs : liste d'identifiants attendue, ex. [\"E1\", \"E2\"]")
        return donnees
    return ["E%d" % i for i in range(1, args.nb_electeurs + 1)]


# ----------------------------------------------------------------------------
# Commandes
# ----------------------------------------------------------------------------

def cmd_setup(args) -> int:
    chemins = _chemins(args)
    if os.path.exists(chemins.election) and not args.ecraser:
        raise ErreurVeriVote("%s existe déjà (ajouter --ecraser pour recommencer)" % chemins.election)
    identifiants = _identifiants(args)
    election, _ = P.setup(chemins, args.question, args.choix, identifiants, _mode(args),
                          args.scrutateurs, args.graine)
    print("Élection %s créée dans %s (%d électeurs certifiés)" % (election["id"], chemins.dossier, len(identifiants)))
    return 0


def cmd_keygen(args) -> int:
    chemins = _chemins(args)
    e, dom = P.lire_election(args.election or chemins.election)
    t = time.perf_counter()
    cle = P.generer_cle_electeur(e, dom, args.id, args.graine)
    sortie = args.sortie or chemins.cle_electeur(args.id)
    ecrire_json(sortie, cle)
    print("Clé DSA-GS de %s générée en %.3f s -> %s (garder x secret)" % (args.id, time.perf_counter() - t, sortie))
    print("Clé publique y = %d" % cle["y"])
    return 0


def cmd_inscrire(args) -> int:
    chemins = _chemins(args)
    P.inscrire(chemins, args.cles)
    print("Électeur certifié et ajouté à %s" % chemins.registre)
    return 0


def cmd_vote(args) -> int:
    chemins = _chemins(args)
    t = time.perf_counter()
    num = P.voter(chemins, args.cles, args.choix, args.graine, args.election, args.board)
    print("Bulletin ajouté au bordereau (ligne %d) en %.3f s" % (num, time.perf_counter() - t))
    return 0


def cmd_tally(args) -> int:
    chemins = _chemins(args)
    t = time.perf_counter()
    try:
        res = P.depouiller(chemins, args.graine, args.election, args.board, args.registre, args.sortie)
    except ErreurVeriVote as err:
        if "bordereau altéré" in str(err):
            print("ÉCHEC : %s" % err, file=sys.stderr)
            return 1
        raise
    print("Dépouillement en %.3f s : %s" % (time.perf_counter() - t,
                                            ", ".join("%s = %d" % kv for kv in sorted(res["comptes"].items()))))
    print("%d bulletin(s) retenu(s), %d exclusion(s)" % (res["nb_retenus"], len(res["exclusions"])))
    for x in res["exclusions"]:
        print("  ligne %d (%s) : %s" % (x["num"], x["electeur"], x["raison"]))
    print("PV signé -> %s" % (args.sortie or chemins.resultat))
    return 0


def cmd_archive(args) -> int:
    chemins = _chemins(args)
    t = time.perf_counter()
    arch = P.archiver(chemins, args.graine)
    print("Archive %s (%d octets) créée en %.3f s, clé enveloppée par Rabin-GS -> %s"
          % (chemins.archive, arch["taille"], time.perf_counter() - t, chemins.archivage))
    return 0


def cmd_audit(args) -> int:
    chemins = _chemins(args)
    t = time.perf_counter()
    rapport = auditer(chemins, args.election, args.registre, args.board, args.resultat,
                      args.archive, args.archivage, args.cle_archive)
    print("Audit de l'élection (%s) :" % chemins.dossier)
    rapport.afficher()
    print("Durée : %.3f s" % (time.perf_counter() - t))
    return 0 if rapport.succes else 1


def cmd_simulate(args) -> int:
    ok = simuler(args.dossier or os.path.join("data", "simulation"), args.electeurs, args.erreur,
                 _mode(args), args.scrutateurs, args.choix, args.graine, not args.sans_alterations)
    return 0 if ok else 1


# ----------------------------------------------------------------------------
# Analyse des arguments
# ----------------------------------------------------------------------------

def construire_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m verivote",
        description="VeriVote-GS : vote électronique vérifiable (ElGamal homomorphe, DSA-GS, HASH-GS).")
    sous = parser.add_subparsers(dest="commande", metavar="commande")
    sous.required = True

    p = sous.add_parser("setup", help="créer l'élection (paramètres, clés, registre)")
    p.add_argument("--question", required=True)
    p.add_argument("--choix", nargs="+", default=["NON", "OUI"], help="choix possibles (défaut : NON OUI)")
    p.add_argument("--electeurs", help="fichier JSON : liste des identifiants d'électeurs")
    p.add_argument("--nb-electeurs", type=int, default=20, help="sinon : E1..En (défaut 20)")
    p.add_argument("--scrutateurs", type=int, default=3, help="nombre de scrutateurs (défaut 3)")
    p.add_argument("--dossier", default=None, help="dossier de l'élection (défaut data)")
    p.add_argument("--graine", help="graine pour une exécution reproductible")
    p.add_argument("--ecraser", action="store_true", help="remplacer une élection existante")
    _ajouter_mode(p)
    p.set_defaults(fonction=cmd_setup)

    p = sous.add_parser("keygen", help="générer le couple de clés DSA-GS d'un électeur")
    p.add_argument("--election")
    p.add_argument("--id", required=True, help="identifiant de l'électeur")
    p.add_argument("--sortie", help="fichier de clé (défaut data/cles/<id>.json)")
    p.add_argument("--dossier", default=None)
    p.add_argument("--graine")
    p.set_defaults(fonction=cmd_keygen)

    p = sous.add_parser("inscrire", help="certifier un électeur (autorité)")
    p.add_argument("--cles", required=True, help="fichier de clé de l'électeur (seul y est lu)")
    p.add_argument("--dossier", default=None)
    p.set_defaults(fonction=cmd_inscrire, election=None)

    p = sous.add_parser("vote", help="voter : chiffrer, signer, ajouter au bordereau")
    p.add_argument("--election")
    p.add_argument("--cles", required=True)
    p.add_argument("--choix", required=True)
    p.add_argument("--board")
    p.add_argument("--dossier", default=None)
    p.add_argument("--graine")
    p.set_defaults(fonction=cmd_vote)

    p = sous.add_parser("tally", help="dépouiller et publier resultat.json signé")
    p.add_argument("--election")
    p.add_argument("--board")
    p.add_argument("--registre")
    p.add_argument("--sortie")
    p.add_argument("--dossier", default=None)
    p.add_argument("--graine")
    p.set_defaults(fonction=cmd_tally)

    p = sous.add_parser("archive", help="archiver bordereau + PV (AES-GS-CTR + Rabin-GS)")
    p.add_argument("--election")
    p.add_argument("--dossier", default=None)
    p.add_argument("--graine")
    p.set_defaults(fonction=cmd_archive)

    p = sous.add_parser("audit", help="rejouer toutes les vérifications (gsaudit)")
    p.add_argument("--election")
    p.add_argument("--registre")
    p.add_argument("--board")
    p.add_argument("--resultat")
    p.add_argument("--archive")
    p.add_argument("--archivage")
    p.add_argument("--cle-archive", help="clé privée Rabin pour déchiffrer l'archive")
    p.add_argument("--dossier", default=None)
    p.set_defaults(fonction=cmd_audit)

    p = sous.add_parser("simulate", help="simulation complète avec événements adverses")
    p.add_argument("--electeurs", type=int, default=20, help="nombre d'électeurs (défaut 20)")
    p.add_argument("--erreur", type=float, default=0.05, help="proportion d'événements adverses")
    p.add_argument("--scrutateurs", type=int, default=3)
    p.add_argument("--choix", nargs="+", default=["NON", "OUI"])
    p.add_argument("--dossier", default=None, help="défaut data/simulation")
    p.add_argument("--graine")
    p.add_argument("--sans-alterations", action="store_true", help="ne pas tester les altérations")
    _ajouter_mode(p)
    p.set_defaults(fonction=cmd_simulate)
    return parser


def main(argv=None) -> int:
    args = construire_parser().parse_args(argv)
    try:
        return args.fonction(args)
    except ErreurVeriVote as err:
        print("ERREUR : %s" % err, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrompu", file=sys.stderr)
        return 130
    except Exception as err:
        print("ERREUR INTERNE : %s : %s" % (type(err).__name__, err), file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
