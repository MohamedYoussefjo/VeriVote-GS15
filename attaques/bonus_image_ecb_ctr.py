"""Bonus : image chiffrée en ECB et en CTR avec AES-GS-128.

On dessine une image (le texte « GS15 »), on chiffre ses pixels en ECB puis en
CTR, et on enregistre les trois images dans attaques/sortie/ (format Netpbm PGM,
et BMP pour les ouvrir facilement sous Windows).

Remarque sur le format : en PBM (1 bit par pixel) un bloc de 16 octets couvre
128 pixels, trop large pour que les lettres se voient. On utilise donc le PGM
(1 octet par pixel) : un bloc = 16 pixels, et les lettres sont alignées sur les
blocs. En ECB, deux blocs clairs identiques donnent deux blocs chiffrés
identiques : chaque zone unie devient une texture répétée et le texte reste
lisible. En CTR, l'image chiffrée ressemble à du bruit.

Usage : python attaques/bonus_image_ecb_ctr.py
"""

import os
import struct

from commun import RACINE, gs, titre

ECHELLE = 16                      # un pixel de la police = 16 x 16 pixels = un bloc par ligne
LARGEUR = 16 + 4 * 96 + 0         # marges + 4 caractères (80 px + 16 px d'espace)
HAUTEUR = 7 * ECHELLE + 2 * ECHELLE
NOIR, BLANC = 0, 255

# Police 5 x 7 pour les quatre caractères.
POLICE = {
    "G": ["01110", "10001", "10000", "10111", "10001", "10001", "01110"],
    "S": ["01111", "10000", "10000", "01110", "00001", "00001", "11110"],
    "1": ["00100", "01100", "00100", "00100", "00100", "00100", "01110"],
    "5": ["11111", "10000", "11110", "00001", "00001", "10001", "01110"],
}


def dessiner() -> bytes:
    """Pixels en niveaux de gris, ligne par ligne : texte noir sur fond blanc."""
    pixels = bytearray([BLANC]) * (LARGEUR * HAUTEUR)
    for k, lettre in enumerate("GS15"):
        for ligne, motif in enumerate(POLICE[lettre]):
            for colonne, bit in enumerate(motif):
                if bit != "1":
                    continue
                x0 = ECHELLE + k * 96 + colonne * ECHELLE
                y0 = ECHELLE + ligne * ECHELLE
                for y in range(y0, y0 + ECHELLE):
                    pixels[y * LARGEUR + x0:y * LARGEUR + x0 + ECHELLE] = bytes([NOIR]) * ECHELLE
    return bytes(pixels)


def ecrire_pgm(chemin, pixels: bytes):
    with open(chemin, "wb") as f:
        f.write(b"P5\n%d %d\n255\n" % (LARGEUR, HAUTEUR) + pixels)


def ecrire_bmp(chemin, pixels: bytes):
    """BMP 24 bits en niveaux de gris, rangées de bas en haut."""
    taille_ligne = (3 * LARGEUR + 3) // 4 * 4
    corps = bytearray()
    for y in range(HAUTEUR - 1, -1, -1):
        ligne = b"".join(bytes((v, v, v)) for v in pixels[y * LARGEUR:(y + 1) * LARGEUR])
        corps += ligne + b"\x00" * (taille_ligne - len(ligne))
    entete = struct.pack("<2sIHHI", b"BM", 54 + len(corps), 0, 0, 54)
    dib = struct.pack("<IiiHHIIiiII", 40, LARGEUR, HAUTEUR, 1, 24, 0, len(corps), 2835, 2835, 0, 0)
    with open(chemin, "wb") as f:
        f.write(entete + dib + corps)


def main():
    titre("Bonus : image chiffrée en ECB et en CTR (AES-GS-128)")
    dossier = os.path.join(RACINE, "attaques", "sortie")
    os.makedirs(dossier, exist_ok=True)
    cle, nonce = os.urandom(16), os.urandom(8)
    clair = dessiner()  # LARGEUR * HAUTEUR est multiple de 16 : pas de bourrage en ECB
    versions = {
        "image_claire": clair,
        "image_ecb": gs.aes_ecb_chiffrer(cle, clair),
        "image_ctr": gs.aes_ctr(cle, nonce, clair),
    }
    for nom, donnees in versions.items():
        ecrire_pgm(os.path.join(dossier, nom + ".pgm"), donnees)
        ecrire_bmp(os.path.join(dossier, nom + ".bmp"), donnees)
        blocs = [donnees[i:i + 16] for i in range(0, len(donnees), 16)]
        print("%-13s %5d blocs dont %5d distincts -> %s.pgm / .bmp"
              % (nom, len(blocs), len(set(blocs)), os.path.join("attaques", "sortie", nom)))
    print("""
En ECB, il y a exactement autant de blocs distincts que dans l'image claire
(un pour le blanc, un pour le noir) : le texte se lit sur l'image chiffrée.
En CTR, chaque bloc est chiffré avec un bloc de flux différent : tous les
blocs sont distincts et l'image ne révèle rien. ECB ne doit jamais servir à
chiffrer des données structurées.""")


if __name__ == "__main__":
    main()
