# VeriVote-GS — vote électronique vérifiable (GS15, automne 2026)

Plateforme de vote **homomorphe** : les bulletins sont chiffrés avec ElGamal
exponentiel, jamais déchiffrés un par un ; le dépouillement multiplie les chiffrés
et une seule opération finale révèle `g^T`, où `T` est le total, retrouvé par
pas de bébé / pas de géant. Le bordereau est une chaîne d'empreintes vérifiable
par tous, et un audit rejoue l'ensemble des contrôles.

Toute la cryptographie est codée à la main dans `libgs15.py` (aucune
bibliothèque cryptographique ; seulement `json`, `argparse`, `unittest`,
`os.urandom` et `random` pour la recherche de nombres premiers).

## Arborescence

```
verivote-gs/
├── libgs15.py              socle cryptographique (blocs 1 à 7)
├── verivote/               protocole + application
│   ├── __main__.py         interface en ligne de commande
│   ├── formats.py          JSON canonique, lecture robuste, validation
│   ├── protocole.py        setup, inscription, vote, bordereau, dépouillement, archivage
│   ├── audit.py            gsaudit : rejeu de toutes les vérifications
│   └── simulation.py       élection simulée avec événements adverses
├── tests/                  un module de tests par primitive + protocole
├── attaques/               attaques 1 à 4, analyse Rabin, image ECB/CTR
├── data/                   fichiers d'élection (créés par les commandes)
└── rapport.pdf
```

## Primitives (libgs15.py)

| Bloc | Primitive | Fonctions principales |
|---|---|---|
| 1 | Arithmétique | `entier_vers_octets`, `octets_vers_entier`, `pgcd`, `bezout`, `inverse_mod`, `puissance_mod`, `miller_rabin(n, bases)`, `miller_rabin(n)`, `generer_premier_sur(bits)` |
| 2 | AES-GS-128 | `AESGS128` (chiffrement et déchiffrement), `aes_ctr`, `aes_cbc_chiffrer/dechiffrer`, `aes_ecb_chiffrer` |
| 3 | HASH-GS-128 | `hash_gs` (Matyas-Meyer-Oseas), `bourrage_md`, `hmac_gs` |
| 4 | KDF / DRBG | `kdf`, `DRBG_GS` (BBS modifié, re-semence toutes les 2^16 sorties) |
| 5 | ElGamal-GS | `generer_domaine`, `elgamal_chiffrer`, `elgamal_produit`, `bsgs`, `partager_secret`, `chaum_pedersen_prouver/verifier` |
| 6 | Rabin-GS | `rabin_generer_cles`, `rabin_envelopper`, `rabin_racines`, `rabin_ouvrir` |
| 7 | DSA-GS | `dsa_generer_cles`, `dsa_signer` (nonce déterministe), `dsa_signer_avec_k`, `dsa_verifier` |

## Utilisation

Python 3.8 ou plus, sans dépendance. Toutes les commandes se lancent depuis la
racine du projet ; le dossier de l'élection est `data/` par défaut (`--dossier`
pour en changer).

```bash
# 1. Mise en place : paramètres, clés, election.json signé, registre certifié
python -m verivote setup --question "Approuvez-vous le projet ?" --nb-electeurs 20 --demo
python -m verivote setup --question "..." --electeurs electeurs.json --production   # p sur 1024 bits

# Inscription d'un électeur supplémentaire
python -m verivote keygen --election data/election.json --id E21
python -m verivote inscrire --cles data/cles/E21.json

# 2-3. Vote : chiffrement, signature, ajout au bordereau chaîné
python -m verivote vote --election data/election.json --cles data/cles/E1.json --choix OUI

# 4. Dépouillement : produit homomorphe, déchiffrements partiels prouvés, BSGS, PV signé
python -m verivote tally --election data/election.json --board data/board.jsonl

# 5. Archivage : AES-GS-CTR + HMAC-GS, clé enveloppée par Rabin-GS
python -m verivote archive

# 6. Audit complet (OK / ÉCHEC + cause pour chaque contrôle)
python -m verivote audit --election data/election.json --board data/board.jsonl \
    --resultat data/resultat.json --archive data/archive.bin --cle-archive data/prive/archive.json

# Simulation : N électeurs, événements adverses, altérations, statistiques de temps
python -m verivote simulate --electeurs 1000 --erreur 0.05
python -m verivote simulate --electeurs 20 --production
```

`--graine TEXTE` rend une exécution reproductible (sinon l'aléa vient de `os.urandom`).
Pour plusieurs candidats : `setup --choix A B C` (un chiffré par candidat).

Codes de retour : `0` succès, `1` vérification en échec, `2` entrée invalide
(fichier absent, JSON invalide, valeur hors bornes...), `3` erreur interne.

### Aide de la CLI

```
usage: python -m verivote [-h] commande ...

commandes :
  setup      créer l'élection (paramètres, clés, registre)
  keygen     générer le couple de clés DSA-GS d'un électeur
  inscrire   certifier un électeur (autorité)
  vote       voter : chiffrer, signer, ajouter au bordereau
  tally      dépouiller et publier resultat.json signé
  archive    archiver bordereau + PV (AES-GS-CTR + Rabin-GS)
  audit      rejouer toutes les vérifications (gsaudit)
  simulate   simulation complète avec événements adverses
```

`python -m verivote <commande> -h` détaille les options de chaque commande.

## Fichiers produits

| Fichier | Contenu |
|---|---|
| `election.json` | `choix, g, h, h_parts, id, mode, n_archive, n_drbg, p, q, question, sig_autorite, y_autorite` |
| `registre.json` | électeurs certifiés : `{id, y, sig}` signés par l'autorité |
| `board.jsonl` | une ligne par bulletin : `{a, b, electeur, num, sig, h}` avec `h` = empreinte du bloc précédent |
| `resultat.json` | `A, B, T, comptes, exclusions, h_board, dechiffrements (D_i + preuves), sig` |
| `archive.bin` | `MAGIC ‖ nonce ‖ AES-GS-CTR(bordereau + PV) ‖ HMAC-GS` |
| `archivage.json` | `election, empreinte_archive, empreinte_board, empreinte_resultat, enveloppe_rabin, taille, sig` |
| `cles/`, `prive/` | clés privées (électeurs, autorité, scrutateurs, archive) : à garder séparément |

JSON canonique pour les signatures : clés triées, séparateurs `,` et `:`.

## Tests

```bash
python -m unittest discover -s tests -v
```

Chaque module teste une primitive, avec tous les contrôles de la section 8 du
sujet (GF(2^8)/0x11D, S-box, Rcon, Miller-Rabin sur 221 et 2047, ElGamal avec
p = 23, BSGS, DSA avec k réutilisé, Rabin avec p = 7 et q = 11) et nos vecteurs
de contrôle (AES-GS, HASH-GS, KDF) à comparer entre binômes.

## Attaques

```bash
python attaques/attaque1_nonce_dsa.py          # réutilisation du nonce DSA -> clé privée
python attaques/attaque2_anniversaires.py      # collision sur HASH-GS tronqué à 32 bits
python attaques/attaque3_graine_faible.py      # graine de 2^16 (--bits 20) -> clé, vote, faux bulletin
python attaques/attaque4_bordereau.py          # modification, suppression, permutation, re-chaînage
python attaques/attaque5_rabin_petit_message.py  # Rabin-GS en production : M^2 < n
python attaques/bonus_image_ecb_ctr.py         # image chiffrée en ECB et en CTR
```
