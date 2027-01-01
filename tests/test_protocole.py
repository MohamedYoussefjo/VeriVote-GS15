"""Protocole complet : mise en place, vote, dépouillement, archivage, audit,
entrées malveillantes et codes de retour de la CLI."""

import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import os 
import sys 

sys.path.append(os.path.abspath(".."))
from verivote import protocole as P
from verivote.__main__ import main
from verivote.audit import auditer
from verivote.formats import Chemins, ErreurVeriVote


def silencieux(*_):
    pass


class TestProtocole(unittest.TestCase):
    def setUp(self):
        self.dossier = tempfile.mkdtemp(prefix="verivote_")
        self.c = Chemins(self.dossier)

    def tearDown(self):
        shutil.rmtree(self.dossier, ignore_errors=True)

    def _election(self, choix=("NON", "OUI"), n=5):
        P.setup(self.c, "Question ?", list(choix), ["E%d" % i for i in range(1, n + 1)], "demo",
                2, graine="test", journal=silencieux)

    def test_scenario_complet(self):
        self._election()
        votes = {"E1": "OUI", "E2": "NON", "E3": "OUI", "E4": "OUI", "E5": "NON"}
        for i, (electeur, choix) in enumerate(votes.items()):
            P.voter(self.c, self.c.cle_electeur(electeur), choix, graine="v%d" % i)
        P.voter(self.c, self.c.cle_electeur("E5"), "OUI", graine="doublon")  # E5 change d'avis
        res = P.depouiller(self.c, graine="t")
        self.assertEqual(res["comptes"], {"NON": 1, "OUI": 4})
        self.assertEqual(res["nb_retenus"], 5)
        self.assertEqual(len(res["exclusions"]), 1)
        self.assertIn("doublon", res["exclusions"][0]["raison"])
        P.archiver(self.c, graine="a")
        rapport = auditer(self.c, cle_archive=self.c.cle_archive)
        self.assertTrue(rapport.succes, rapport.echecs())

    def test_plusieurs_candidats(self):
        self._election(choix=("A", "B", "C"), n=4)
        for electeur, choix in (("E1", "A"), ("E2", "C"), ("E3", "C"), ("E4", "B")):
            P.voter(self.c, self.c.cle_electeur(electeur), choix)
        res = P.depouiller(self.c)
        self.assertEqual(res["comptes"], {"A": 1, "B": 1, "C": 2})
        self.assertTrue(auditer(self.c).succes)

    def test_bordereau_altere_refuse(self):
        self._election()
        for electeur in ("E1", "E2", "E3"):
            P.voter(self.c, self.c.cle_electeur(electeur), "OUI")
        with open(self.c.board, "rb") as f:
            lignes = f.read().split(b"\n")
        lignes[0], lignes[1] = lignes[1], lignes[0]
        with open(self.c.board, "wb") as f:
            f.write(b"\n".join(lignes))
        with self.assertRaises(ErreurVeriVote):
            P.depouiller(self.c)

    def test_entrees_malveillantes(self):
        self._election()
        # JSON invalide, octets tronqués, entiers hors bornes : diagnostic, pas de plantage.
        with open(self.c.election, "rb") as f:
            original = f.read()
        for contenu in (b"{pas du json", original[:50], b"\xff\xfe\x00", b"[]"):
            with open(self.c.election, "wb") as f:
                f.write(contenu)
            with self.assertRaises(ErreurVeriVote):
                P.lire_election(self.c.election)
            self.assertFalse(auditer(self.c).succes)
        e = json.loads(original)
        e["p"] = -5
        with open(self.c.election, "w") as f:
            json.dump(e, f)
        with self.assertRaises(ErreurVeriVote):
            P.lire_election(self.c.election)

    def test_election_falsifiee(self):
        self._election()
        with open(self.c.election, encoding="utf-8") as f:
            e = json.load(f)
        e["question"] = "Autre question ?"
        with open(self.c.election, "w", encoding="utf-8") as f:
            json.dump(e, f)
        e2, dom = P.lire_election(self.c.election)
        self.assertIn("signature de l'autorité invalide", P.verifier_election(e2, dom))

    def test_cli_codes_retour(self):
        sortie = io.StringIO()
        with redirect_stdout(sortie), redirect_stderr(sortie):
            self.assertEqual(main(["setup", "--question", "Q ?", "--nb-electeurs", "3",
                                   "--dossier", self.dossier, "--graine", "cli", "--ecraser"]), 0)
            self.assertEqual(main(["vote", "--dossier", self.dossier, "--cles",
                                   self.c.cle_electeur("E1"), "--choix", "OUI"]), 0)
            self.assertEqual(main(["vote", "--dossier", self.dossier, "--cles",
                                   self.c.cle_electeur("E2"), "--choix", "PEUT-ETRE"]), 2)
            self.assertEqual(main(["tally", "--dossier", self.dossier]), 0)
            self.assertEqual(main(["archive", "--dossier", self.dossier]), 0)
            self.assertEqual(main(["audit", "--dossier", self.dossier]), 0)
            self.assertEqual(main(["audit", "--dossier", os.path.join(self.dossier, "absent")]), 1)
            self.assertEqual(main(["vote", "--dossier", self.dossier, "--cles", "absent.json",
                                   "--choix", "OUI"]), 2)
            # Bordereau modifié après le dépouillement : l'audit échoue (code 1).
            with open(self.c.board, "ab") as f:
                f.write(b'{"intrus": true}\n')
            self.assertEqual(main(["audit", "--dossier", self.dossier]), 1)


if __name__ == "__main__":
    unittest.main()
