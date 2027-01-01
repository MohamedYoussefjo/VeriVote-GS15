"""libgs15 : socle cryptographique du projet VeriVote-GS (GS15, automne 2026).

Toutes les primitives sont codées à la main, sans bibliothèque cryptographique :

    Bloc 1 : arithmétique (pgcd, Bézout, inverse, exponentiation, Miller-Rabin,
             premiers sûrs, premiers de Blum)
    Bloc 2 : AES-GS-128 (corps 0x11D, S-box et ShiftRows modifiés) ; modes CTR,
             ECB, CBC ; déchiffrement complet
    Bloc 3 : HASH-GS-128 (Matyas-Meyer-Oseas sur AES-GS) et HMAC-GS
    Bloc 4 : KDF-GS (type MGF1) et DRBG-GS (Blum-Blum-Shub modifié)
    Bloc 5 : ElGamal-GS exponentiel (homomorphe), pas de bébé / pas de géant,
             partage additif du secret, preuve de Chaum-Pedersen
    Bloc 6 : Rabin-GS (transport de clé de 16 octets)
    Bloc 7 : DSA-GS (signature à nonce déterministe)

Conventions :
  - les entiers sont convertis en octets en gros-boutiste (poids fort en premier) ;
  - les fonctions lèvent ValueError sur une entrée invalide (jamais de plantage muet).
"""

import os
import random

# ============================================================================
# BLOC 1 : ARITHMÉTIQUE DE BASE
# ============================================================================

# Notre exponentiation modulaire (puissance_mod) est testée contre la fonction
# native ; une fois validée, on utilise pow() pour la vitesse (autorisé par le sujet).
UTILISER_POW_NATIF = True

# Nombre de bases du test de Miller-Rabin quand on ne les donne pas.
NB_BASES_MR = 40


def octets_vers_entier(donnees: bytes) -> int:
    """Octets (gros-boutiste) -> grand entier positif."""
    return int.from_bytes(donnees, "big")


def taille_octets(n: int) -> int:
    """Nombre d'octets nécessaires pour écrire n (au moins 1)."""
    return max(1, (n.bit_length() + 7) // 8)


def entier_vers_octets(n: int, longueur: int = None) -> bytes:
    """Grand entier positif -> octets (gros-boutiste), sur `longueur` octets si donnée."""
    if n < 0:
        raise ValueError("entier négatif")
    if longueur is None:
        longueur = taille_octets(n)
    if n.bit_length() > 8 * longueur:
        raise ValueError("entier trop grand pour %d octets" % longueur)
    return n.to_bytes(longueur, "big")


def pgcd(a: int, b: int) -> int:
    """Plus grand commun diviseur (algorithme d'Euclide)."""
    """ en utilisant PGCD(a,b)=PGCD(b,a mod b)""" 
    a, b = abs(a), abs(b)
    while b:
        a, b = b, a % b
    return a


def bezout(a: int, b: int):
    """Algorithme d'Euclide étendu : renvoie (g, u, v) avec a*u + b*v = g = pgcd(a, b).

    On garde à chaque étape r_i = a*u_i + b*v_i ; quand le reste s'annule, le
    reste précédent est le pgcd.
    """
    r0, r1 = a, b
    u0, u1 = 1, 0
    v0, v1 = 0, 1
    while r1 != 0:
        quotient = r0 // r1
        r0, r1 = r1, r0 - quotient * r1
        u0, u1 = u1, u0 - quotient * u1
        v0, v1 = v1, v0 - quotient * v1
    if r0 < 0:  # pgcd toujours positif
        r0, u0, v0 = -r0, -u0, -v0
    return r0, u0, v0


def inverse_mod(a: int, n: int) -> int:
    """Inverse de a modulo n (ValueError s'il n'existe pas)."""
    if n <= 0:
        raise ValueError("module invalide")
    g, u, _ = bezout(a % n, n)
    if g != 1:
        raise ValueError("%d n'est pas inversible modulo %d" % (a, n))
    return u % n


def puissance_mod(base: int, exposant: int, module: int) -> int:
    """Exponentiation modulaire rapide « carré et multiplication » (de gauche à droite).

    On lit les bits de l'exposant du poids fort au poids faible : on élève au
    carré à chaque bit, et on multiplie par la base quand le bit vaut 1.
    Coût : log2(exposant) carrés et au plus autant de multiplications.
    """
    if module <= 0:
        raise ValueError("module invalide")
    if module == 1:
        return 0
    if exposant < 0:
        base = inverse_mod(base, module)
        exposant = -exposant
    base %= module
    resultat = 1
    for bit in bin(exposant)[2:]:
        resultat = (resultat * resultat) % module
        if bit == "1":
            resultat = (resultat * base) % module
    return resultat


def exp_mod(base: int, exposant: int, module: int) -> int:
    """Exponentiation modulaire utilisée partout dans la bibliothèque."""
    if UTILISER_POW_NATIF:
        return pow(base, exposant, module)
    return puissance_mod(base, exposant, module)


def _crible_eratosthene(limite: int):
    """Liste des nombres premiers inférieurs à `limite`."""
    est_premier = bytearray([1]) * limite
    est_premier[0:2] = b"\x00\x00"
    for i in range(2, int(limite ** 0.5) + 1):
        if est_premier[i]:
            est_premier[i * i::i] = bytearray(len(range(i * i, limite, i)))
    return [i for i in range(limite) if est_premier[i]]


# Petits premiers : division d'essai et crible avant Miller-Rabin.
PETITS_PREMIERS = _crible_eratosthene(5000)


def _temoin_compose(n: int, a: int, d: int, s: int) -> bool:
    """Vrai si la base a prouve que n est composé (n - 1 = 2^s * d, d impair).
    on cherche si l'entier est composé dans la base a ou pas ?  sis x= 1 ou n-1 donc c'est pas composé """
    x = exp_mod(a, d, n)
    if x == 1 or x == n - 1:
        return False
    for _ in range(s - 1):
        x = (x * x) % n
        if x == n - 1:
            return False
    return True


def miller_rabin(n: int, bases=None) -> bool:
    """Test de primalité de Miller-Rabin.
    - miller_rabin(n, bases) : teste exactement les bases données ;
    - miller_rabin(n) : NB_BASES_MR bases (les 12 premiers nombres premiers, qui
      suffisent à prouver la primalité pour n < 3,3e24, puis des bases au hasard).
    Un nombre composé passe une base au hasard avec une probabilité <= 1/4.
    faire des division successives jusqu'a avoir n-1 = 2 puissance s * (nombre impair )
 avec s le nombre de divisions pour avoir le d     """
    if n < 2:
        return False
    if bases is None:
        for petit in PETITS_PREMIERS[:100]:
            if n == petit:
                return True
            if n % petit == 0:
                return False
        bases = list(PETITS_PREMIERS[:12])
        if n > 4:
            bases += [random.randrange(2, n - 1) for _ in range(NB_BASES_MR - 12)]
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    # n - 1 = 2^s * d avec d impair
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in bases:
        a %= n
        if a in (0, 1, n - 1):
            continue  # base sans information
        if _temoin_compose(n, a, d, s):
            return False
    return True


def _crible_progression(depart: int, pas: int, taille: int, residus_interdits):
    """Crible sur la progression depart + pas*j (0 <= j < taille).

    `residus_interdits(pr)` renvoie les valeurs v (mod pr) à éliminer : on élimine
    tous les j tels que depart + pas*j ≡ v (mod pr). Renvoie un bytearray où 1 = garder.
    Beaucoup plus rapide que de tester chaque candidat séparément.
    """
    garder = bytearray([1]) * taille
    for pr in PETITS_PREMIERS[1:]:  # on saute 2 : les candidats sont impairs
        inv_pas = inverse_mod(pas, pr)
        for v in residus_interdits(pr):
            j0 = ((v - depart) * inv_pas) % pr
            garder[j0::pr] = bytearray(len(range(j0, taille, pr)))
    return garder


def generer_premier(bits: int, blum: bool = False) -> int:
    """Nombre premier de exactement `bits` bits ; si blum, premier ≡ 3 (mod 4).
    ici lambda (0,) returne ce tuple donc ooon cherche les nombre avec reste 0 mod pr a degager facile """
    if bits < 8:
        raise ValueError("taille trop petite")
    pas = 4 if blum else 2
    fenetre = 4096
    while True:
        depart = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if blum:
            depart |= 3  # ≡ 3 (mod 4)
        garder = _crible_progression(depart, pas, fenetre, lambda pr: (0,))
        for j in range(fenetre):
            if not garder[j]:
                continue
            n = depart + pas * j
            if n.bit_length() != bits:
                break
            if miller_rabin(n, [2]) and miller_rabin(n):
                return n


def generer_premier_sur(bits: int):
    """Premier sûr (safe prime) : renvoie (p, q) avec p = 2q + 1, p et q premiers, p sur `bits` bits.

    On crible en même temps q et p = 2q + 1 : q est éliminé si q ≡ 0 (mod pr)
    ou si 2q + 1 ≡ 0 (mod pr), c'est-à-dire q ≡ (pr - 1)/2 (mod pr).
    Remarque : q impair donne toujours p ≡ 3 (mod 4).
    """
    if bits < 8:
        raise ValueError("taille trop petite")
    fenetre = 1 << 14
    while True:
        depart = random.getrandbits(bits - 1) | (1 << (bits - 2)) | 1
        garder = _crible_progression(depart, 2, fenetre,
                                     lambda pr: (0, (pr - 1) // 2))
        for j in range(fenetre):
            if not garder[j]:
                continue
            q = depart + 2 * j
            p = 2 * q + 1
            if p.bit_length() != bits:
                break
            # Tests rapides en base 2 d'abord (élimine presque tout), puis complets.
            if not miller_rabin(q, [2]) or not miller_rabin(p, [2]):
                continue
            if miller_rabin(q) and miller_rabin(p):
                return p, q


# ============================================================================
# BLOC 2 : AES-GS-128
# ============================================================================
#
# Différences avec l'AES : corps GF(2^8) défini par 0x11D (au lieu de 0x11B),
# S-box S(x) = rotl8(x^-1, 1) xor 0x5A, ShiftRows avec des décalages 1, 2, 3, 0 car 4 mod 4 est 0 .
# Le reste (MixColumns, cadencement de clé, nombre de tournées) suit l'AES-128.

POLYNOME_GS = 0x11D


def gf_mul(a: int, b: int) -> int:
    """Produit dans GF(2^8) = GF(2)[x] / (x^8 + x^4 + x^3 + x^2 + 1).

    Multiplication « à la main » : on ajoute (xor) a quand le bit de b vaut 1,
    puis on multiplie a par x (décalage) en réduisant par le polynôme si besoin.
    """
    resultat = 0
    while b:
        if b & 1:
            resultat ^= a
        a <<= 1
        if a & 0x100:
            a ^= POLYNOME_GS
        b >>= 1
    return resultat


def gf_puissance(a: int, e: int) -> int:
    resultat = 1
    while e:
        if e & 1:
            resultat = gf_mul(resultat, a)
        a = gf_mul(a, a)
        e >>= 1
    return resultat


def gf_inv(a: int) -> int:
    """Inverse dans GF(2^8) : a^254 (le groupe multiplicatif a 255 éléments) ; 0^-1 := 0."""
    if a == 0:
        return 0
    return gf_puissance(a, 254)


def rotl8(x: int, n: int) -> int:
    """Rotation à gauche d'un octet."""
    n %= 8
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _construire_sbox():
    sbox = [rotl8(gf_inv(x), 1) ^ 0x5A for x in range(256)]
    inverse = [0] * 256
    for x, y in enumerate(sbox):
        inverse[y] = x
    return sbox, inverse


SBOX, INV_SBOX = _construire_sbox()


def _construire_rcon(): # Round constants pour generer des nombres pour eviter que les clés ont un pattern simple ou des relations tres simplés  en ajoutant des nouvelles valuers au key schedule de AES
    """Constantes de tournée : Rcon[1] = 1, Rcon[i+1] = 2 * Rcon[i] dans GF(2^8)/0x11D."""
    rcon = [0, 1]
    for _ in range(9):
        rcon.append(gf_mul(rcon[-1], 2))
    return rcon


RCON = _construire_rcon()  # RCON[1..10]  une pour chaque clé de tourné car on a 10 tourné d'apes MR cogranne 

def _table_mul(c: int):
    """Table des produits par la constante c (accélère MixColumns)."""
    return [gf_mul(c, x) for x in range(256)]


def _inverser_matrice_gf(m):
    """Inverse d'une matrice carrée sur GF(2^8) par élimination de Gauss-Jordan."""
    n = len(m)
    a = [list(ligne) + [1 if i == j else 0 for j in range(n)] for i, ligne in enumerate(m)]
    for col in range(n):
        pivot = next((i for i in range(col, n) if a[i][col]), None)
        if pivot is None:
            raise ValueError("matrice non inversible")
        a[col], a[pivot] = a[pivot], a[col]
        inv = gf_inv(a[col][col])
        a[col] = [gf_mul(inv, x) for x in a[col]]
        for i in range(n):
            if i != col and a[i][col]:
                facteur = a[i][col]
                a[i] = [x ^ gf_mul(facteur, y) for x, y in zip(a[i], a[col])]
    return [ligne[n:] for ligne in a]


def _matrice_circulante(premiere_ligne):
    n = len(premiere_ligne)
    return [[premiere_ligne[(j - i) % n] for j in range(n)] for i in range(n)]


# On ne recopie pas les coefficients de l'AES (0x0E, 0x0B, 0x0D, 0x09) : ils ont
# été calculés pour le corps 0x11B. On inverse la matrice dans notre corps 0x11D.
# Résultat : on retombe sur les mêmes valeurs. En effet, dans le produit des deux
# matrices, tous les termes (2·0E, 3·0B, 0D, 09...) sont de degré < 8 : aucune
# réduction par le polynôme n'intervient, l'identité est vraie dans tout GF(2^8).
# Le test MixColumns(InvMixColumns(x)) = x le vérifie.
MIX = (0x02, 0x03, 0x01, 0x01)
INV_MIX = tuple(_inverser_matrice_gf(_matrice_circulante(MIX))[0])

_MUL_MIX = [_table_mul(c) for c in MIX]
_MUL_INV_MIX = [_table_mul(c) for c in INV_MIX]


def _indices_shiftrows():
    """Permutation de ShiftRows modifié : la ligne r tourne à gauche de (r + 1) mod 4.

    L'état est rangé colonne par colonne : l'octet i est en ligne i % 4, colonne i // 4.
    Après la rotation, la case (r, c) contient l'ancienne case (r, c + décalage).
    """
    directe, inverse = [0] * 16, [0] * 16
    for i in range(16):
        r, c = i % 4, i // 4
        decalage = (r + 1) % 4
        directe[i] = r + 4 * ((c + decalage) % 4)
        inverse[i] = r + 4 * ((c - decalage) % 4)
    return directe, inverse


SHIFT, INV_SHIFT = _indices_shiftrows()


def _melanger_colonnes(etat, tables):
    """MixColumns (ou son inverse) : chaque colonne est multipliée par la matrice
    circulante dont la première ligne est donnée par `tables`."""
    t0, t1, t2, t3 = tables
    sortie = [0] * 16
    for c in (0, 4, 8, 12):
        a0, a1, a2, a3 = etat[c], etat[c + 1], etat[c + 2], etat[c + 3]
        sortie[c] = t0[a0] ^ t1[a1] ^ t2[a2] ^ t3[a3]
        sortie[c + 1] = t3[a0] ^ t0[a1] ^ t1[a2] ^ t2[a3]
        sortie[c + 2] = t2[a0] ^ t3[a1] ^ t0[a2] ^ t1[a3]
        sortie[c + 3] = t1[a0] ^ t2[a1] ^ t3[a2] ^ t0[a3]
    return sortie


def expansion_cle(cle: bytes):
    """Cadencement de clé AES-128 (RotWord, SubWord, Rcon) avec la S-box GS.

    Renvoie 11 clés de tournée de 16 octets, rangées comme l'état (colonne par colonne)."""

    """On effectue les trois opérations spéciales dans cet ordre :
1. RotWord : rotation du mot d'un octet vers la gauche.
2. SubWord : remplacement de chaque octet avec la S-Box.
3. Rcon : XOR du premier octet avec la constante de tour. sinon on utilise directement le mot precedent 
W_i =W_{i-4} XOR SubWord(RotWord(W_{i-1})) XOR  Rcon, si  i % 4 =0
                    OR 
W_i =W_{i-4} XOR W_{i-1}, si  i % 4 different 0
""" 
    if len(cle) != 16:
        raise ValueError("la clé AES-GS-128 fait 16 octets")
    mots = [list(cle[4 * i:4 * i + 4]) for i in range(4)]
    for i in range(4, 44):
        temp = list(mots[i - 1])
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]          # RotWord
            temp = [SBOX[x] for x in temp]      # SubWord
            temp[0] ^= RCON[i // 4]             # Rcon
        mots.append([mots[i - 4][j] ^ temp[j] for j in range(4)])
    return [mots[4 * t] + mots[4 * t + 1] + mots[4 * t + 2] + mots[4 * t + 3]
            for t in range(11)]


class AESGS128:
    """Chiffrement par bloc AES-GS-128 (10 tournées)."""

    def __init__(self, cle: bytes):
        self.cles_tournees = expansion_cle(cle)

    def chiffrer_bloc(self, bloc: bytes) -> bytes:
        if len(bloc) != 16:
            raise ValueError("un bloc fait 16 octets")
        cles = self.cles_tournees
        # Tournée initiale : AddRoundKey.
        etat = [b ^ k for b, k in zip(bloc, cles[0])] 
        # 9 tournées : SubBytes, ShiftRows, MixColumns, AddRoundKey.
        for t in range(1, 10):
            etat = [SBOX[etat[i]] for i in SHIFT]          # SubBytes + ShiftRows
            etat = _melanger_colonnes(etat, _MUL_MIX)      # MixColumns
            etat = [b ^ k for b, k in zip(etat, cles[t])]  # AddRoundKey
        # Tournée finale sans MixColumns.
        etat = [SBOX[etat[i]] for i in SHIFT]
        return bytes(b ^ k for b, k in zip(etat, cles[10]))

    def dechiffrer_bloc(self, bloc: bytes) -> bytes:
        """Déchiffrement complet : opérations inverses dans l'ordre inverse."""
        if len(bloc) != 16:
            raise ValueError("un bloc fait 16 octets")
        cles = self.cles_tournees
        etat = [b ^ k for b, k in zip(bloc, cles[10])]
        etat = [INV_SBOX[etat[i]] for i in INV_SHIFT]  # invShiftRows + invSubBytes
        for t in range(9, 0, -1):
            etat = [b ^ k for b, k in zip(etat, cles[t])]
            etat = _melanger_colonnes(etat, _MUL_INV_MIX)
            etat = [INV_SBOX[etat[i]] for i in INV_SHIFT]
        return bytes(b ^ k for b, k in zip(etat, cles[0]))


def aes_ctr(cle: bytes, nonce: bytes, donnees: bytes) -> bytes:
    """Mode CTR : bloc de flux numéro i = E_k(nonce (8 octets) || i (64 bits)).

    Chiffrer et déchiffrer sont la même opération (xor avec le flux).
    """
    if len(nonce) != 8:
        raise ValueError("le nonce CTR fait 8 octets")
    aes = AESGS128(cle) #generation des clés K0 a k10
    sortie = bytearray()
    for i in range(0, len(donnees), 16):
        flux = aes.chiffrer_bloc(nonce + (i // 16).to_bytes(8, "big")) # concatenation du Nonce avec le compteur selon la valeur i// 16 qu'on converti en 8 bytes avec big endian puis on les chiffre avec notre AES
        morceau = donnees[i:i + 16] 
        sortie += bytes(x ^ y for x, y in zip(morceau, flux)) # on fait le xor du message avec le bloc chiffré 
    return bytes(sortie) #notre resultat final ou message chiffré 


def bourrage_pkcs7(donnees: bytes) -> bytes: # completer les données pour qu'il soit des blocs de 16 octets si on a multiple de 16  (bourrage)
    # on ajoute un bloc entier de 10 10 10 sinon on ajoute le reste a ajouter 
    n = 16 - len(donnees) % 16
    return donnees + bytes([n]) * n


def retirer_pkcs7(donnees: bytes) -> bytes: 
    if not donnees or len(donnees) % 16:
        raise ValueError("longueur invalide")
    n = donnees[-1] # le dernier octet indique combien d'octets de bourrage ont été ajoutés il faut le prendre du coup  (debourrage)
    if not 1 <= n <= 16 or donnees[-n:] != bytes([n]) * n: # Le bourrage doit donc contenir entre 1 et 16 octets.  donc n numero octets ajouté et on met dans cahque octet le numero n
        raise ValueError("bourrage invalide")
    return donnees[:-n]


def aes_ecb_chiffrer(cle: bytes, donnees: bytes) -> bytes:
    """Mode ECB (pour la démonstration de ses défauts uniquement) ; données multiples de 16."""
    if len(donnees) % 16:
        raise ValueError("ECB : longueur non multiple de 16")
    aes = AESGS128(cle)
    return b"".join(aes.chiffrer_bloc(donnees[i:i + 16]) for i in range(0, len(donnees), 16))


def aes_cbc_chiffrer(cle: bytes, iv: bytes, donnees: bytes) -> bytes: # bloc 1 xor avec Iv puis on chiffre on aurea c1 puis c1 xor bloc 2 puis on le chiffre jusqu'a dernier bloc
    """Mode CBC avec bourrage PKCS#7 : C_i = E_k(P_i xor C_{i-1}), C_0 = IV."""
    if len(iv) != 16:
        raise ValueError("l'IV fait 16 octets")
    aes = AESGS128(cle)
    donnees = bourrage_pkcs7(donnees)
    precedent, sortie = iv, bytearray()
    for i in range(0, len(donnees), 16):
        bloc = bytes(x ^ y for x, y in zip(donnees[i:i + 16], precedent))
        precedent = aes.chiffrer_bloc(bloc)
        sortie += precedent
    return bytes(sortie)


def aes_cbc_dechiffrer(cle: bytes, iv: bytes, chiffre: bytes) -> bytes:
    if len(iv) != 16 or len(chiffre) % 16:
        raise ValueError("longueur invalide")
    aes = AESGS128(cle)
    precedent, sortie = iv, bytearray()
    for i in range(0, len(chiffre), 16):
        bloc = chiffre[i:i + 16]
        sortie += bytes(x ^ y for x, y in zip(aes.dechiffrer_bloc(bloc), precedent))
        precedent = bloc
    return retirer_pkcs7(bytes(sortie))


# ============================================================================
# BLOC 3 : HASH-GS-128 (Matyas-Meyer-Oseas)
# ============================================================================

IV_HASH = b"GS15-Hash-128-v1"

 
def bourrage_md(message: bytes) -> bytes: # merkle damgard 
    """Bourrage « MD strengthening » : 0x80, des zéros, puis la longueur en bits sur
    8 octets ; le total est multiple de 16. Un message déjà aligné reçoit un bloc entier."""
    longueur_bits = (8 * len(message)) & 0xFFFFFFFFFFFFFFFF
    bourre = message + b"\x80" # ici on marque le debut du bourrage 
    bourre += b"\x00" * ((8 - len(bourre)) % 16) # le nombre de 0 qu'on va ajouter a la fin 
    return bourre + longueur_bits.to_bytes(8, "big") # ajout finale longuer des bits calculé dans la fin 


def hash_gs(message: bytes) -> bytes:
    """HASH-GS-128 : H_0 = IV, 
    H_i = E_{H_(i-1)}(M_i) xor M_i ; empreinte de 16 octets.
    Le bloc de message est chiffré sous la clé H_(i-1) (construction MMO) : le xor
    final rend la fonction de compression difficile à inverser.
    """
    if isinstance(message, str):
        message = message.encode("utf-8")
    donnees = bourrage_md(message)
    h = IV_HASH
    for i in range(0, len(donnees), 16):
        bloc = donnees[i:i + 16]
        chiffre = AESGS128(h).chiffrer_bloc(bloc)
        h = bytes(x ^ y for x, y in zip(chiffre, bloc))
    return h


def hash_gs_hex(message: bytes) -> str:
    return hash_gs(message).hex()


def hmac_gs(cle: bytes, message: bytes) -> bytes:
    """HMAC-GS = H((K xor opad) || H((K xor ipad) || m)), blocs de 16 octets.  on hash interne puis on concatene et on hash le tout 
    - ipad : constante 0x36 répétée.
    - opad : constante 0x5C répétée  """
    if len(cle) > 16:
        cle = hash_gs(cle)
    cle = cle.ljust(16, b"\x00") # expand pour avoir 16 octets 
    interne = hash_gs(bytes(b ^ 0x36 for b in cle) + message)
    return hash_gs(bytes(b ^ 0x5C for b in cle) + interne)


def comparer_constant(a: bytes, b: bytes) -> bool:
    """Comparaison sans sortie anticipée (évite une fuite par le temps de calcul). sans arreter si on truve une difference 
    car si on fait stop c'est une information qu'il ya une difference """
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


# ============================================================================
# BLOC 4 : KDF-GS ET DRBG-GS ( key derivation function )
# ============================================================================

def kdf(graine: bytes, longueur: int) -> bytes:
    """KDF-GS (type MGF1) : H(graine || 0) || H(graine || 1) || ..., compteur sur 32 bits.
       """
    if longueur < 0:
        raise ValueError("longueur négative")
    sortie = bytearray()
    compteur = 0
    while len(sortie) < longueur:
        sortie += hash_gs(graine + compteur.to_bytes(4, "big"))
        compteur += 1
    return bytes(sortie[:longueur]) #conservation de la longuer demandé si on dépasse 


def generer_module_blum(bits: int) -> int: #utilisé comme  le générateur pseudo-aléatoire Blum Blum Shub (BBS).  
    """p congru  3 mod 4"""
    """Entier de Blum n = p*q avec p ≡ q ≡ 3 (mod 4), de `bits` bits environ."""
    p = generer_premier(bits // 2, blum=True)
    while True:
        q = generer_premier(bits - bits // 2, blum=True)
        if q != p:
            return p * q


class DRBG_GS:
    """Générateur pseudo-aléatoire déterministe : Blum-Blum-Shub modifié.

    État s(i+1) <- s^2(i) mod n ; chaque appel sort l'octet de poids faible de s (le BBS
    d'origine ne sort qu'un bit). Semence s_0 = H(nonce) mod n puis mise a jour de l'etat puis s & 0xFF pour 
    recuperer l'octet du poids plus faible . 
    Re-semence
    automatique toutes les 2^16 sorties ; les compteurs sont gardés (traçabilité).
    """

    INTERVALLE_RESEMENCE = 1 << 16 #QUI EST egale a 2 puissance 16 car on shift gauche donc on ajoute 16 0 a droite de 1 
#drbg = DRBG_GS(77, b"mon_nonce") on declanche directement _init_ initialisation de l'objet  (constructeur )
    def __init__(self, n: int, nonce: bytes): #ici le nonce est la graine number used once 
        if n < 15 or n % 2 == 0:
            raise ValueError("module BBS invalide")
        self.n = n
        self.nb_appels = 0              # nombre total d'octets produits
        self.nb_resemences = 0          # nombre de re-semences
        self.sorties_depuis_semence = 0
        self.journal = []               # trace des (re)semences
        self._semer(nonce)

    def _semer(self, nonce: bytes): #ici ce fait la transofrmation du nonce en etat initiale s0 avec pgcd ( s , n) == 1
        self.nonce = nonce
        s = octets_vers_entier(hash_gs(nonce)) % self.n
        # On évite les états dégénérés (0, 1, ou non premier avec n).
        compteur = 0
        while s < 2 or pgcd(s, self.n) != 1:
            compteur += 1
            s = octets_vers_entier(hash_gs(nonce + compteur.to_bytes(4, "big"))) % self.n # on repete jusqu'a trouvé un etat valide 
        self.s = s
        self.sorties_depuis_semence = 0
        self.journal.append(("semence", self.nb_appels, hash_gs_hex(nonce)))

    def resemer(self, nouveau_nonce: bytes = None):
        """Nouvelle semence. Sans argument, elle est dérivée de l'ancien nonce, du
        compteur et de l'état, ce qui garde le générateur déterministe."""
        # on ffait concaterner anicer nonce + "resemence" + etat actuel + nombre de resemences puis on hash pour avoir le nouveau nonce
        # puis on appele semer pour faire la meme demarche 
        self.nb_resemences += 1
        if nouveau_nonce is None:
            nouveau_nonce = hash_gs(self.nonce + b"resemence"
                                    + self.nb_resemences.to_bytes(8, "big")
                                    + entier_vers_octets(self.s, taille_octets(self.n)))
        self._semer(nouveau_nonce)

    def octet(self) -> int: # produit un seul octet aleatoire a l'appel 
        if self.sorties_depuis_semence >= self.INTERVALLE_RESEMENCE:
            self.resemer()
        self.s = (self.s * self.s) % self.n
        self.nb_appels += 1
        self.sorties_depuis_semence += 1
        return self.s & 0xFF #on recupere les 8 bits de poits le plus faible

    def octets(self, k: int) -> bytes:
        return bytes(self.octet() for _ in range(k)) #generation de K octes souhaités 

    def entier_borne(self, mini: int, maxi: int) -> int:
        """Entier uniforme dans [mini, maxi], par rejet (pas de biais du modulo).
        genereer un entier pseudo aleatoire en tre deux liites comprises"""
        if maxi < mini:
            raise ValueError("intervalle vide")
        etendue = maxi - mini
        if etendue == 0:
            return mini
        bits = etendue.bit_length() #nombre de bits pour representer l'entier 
        nb_octets = (bits + 7) // 8 #car ici pour arrondir veres le haut on fait bits + 8 -1 // 8 qui sera bits + 7 // 8 
        masque = (1 << bits) - 1 # pour conserver que les bits bits de poids plus faibles 
        while True:
            v = octets_vers_entier(self.octets(nb_octets)) & masque
            if v <= etendue:
                return mini + v
 # pour obtenir unformement de s valeurs entre  min et MAX 

def nouveau_drbg(n: int, graine: bytes = None) -> DRBG_GS:
    """DRBG semé par une graine donnée (reproductible) ou par l'aléa du système."""
    if graine is None:
        graine = os.urandom(32)
    return DRBG_GS(n, graine)


# ============================================================================
# BLOC 5 : ELGAMAL-GS HOMOMORPHE ET DÉPOUILLEMENT
# ============================================================================

class Domaine:
    """Paramètres publics communs : p = 2q + 1 premier sûr, g generateur de sous groupe  d'ordre q."""

    def __init__(self, p: int, q: int, g: int):
        self.p, self.q, self.g = p, q, g

    def __repr__(self):
        return "Domaine(p=%d bits)" % self.p.bit_length() #retourne combien de bits pour representer l'entier 


def generer_domaine(bits: int, drbg: DRBG_GS) -> Domaine:
    """Premier sûr p sur `bits` bits et générateur g du sous-groupe d'ordre q.

    g = h^2 mod p pour h tiré au hasard : un carré est dans le sous-groupe des
    résidus quadratiques, d'ordre q premier, donc g != 1 est un générateur.
    """
    p, q = generer_premier_sur(bits)
    while True:
        g = exp_mod(drbg.entier_borne(2, p - 2), 2, p) # on calcule entier generé borné entre 2 , p-2 puis eleve au carré mod p 
        if g != 1:
            return Domaine(p, q, g)


def dans_le_groupe(dom: Domaine, a) -> bool:
    """Vrai si a est un entier du sous-groupe d'ordre q : 1 <= a < p et a^q = 1."""
    return (isinstance(a, int) and not isinstance(a, bool) and 1 <= a < dom.p
            and exp_mod(a, dom.q, dom.p) == 1) #SI ENtier inferieur ou egal a p-1 et lui puissance q mod p si == 1 donc appartement au sous groupe 
  #car g puissance 1 , ... donne tous les elements du sous groupe qui sont inferieure a p et telq ue leurs puissance q mod p donne 1 

def verifier_domaine(dom: Domaine):
    """on verifie si les parametres de notres domaine sont correctes ou pas (adequates)"""
    """Liste des problèmes du domaine (vide si tout va bien)."""
    problemes = []
    if dom.p != 2 * dom.q + 1:
        problemes.append("p != 2q + 1")
    if not miller_rabin(dom.q):
        problemes.append("q n'est pas premier")
    if not miller_rabin(dom.p):
        problemes.append("p n'est pas premier")
    if not dans_le_groupe(dom, dom.g) or dom.g == 1: # SI g == 1 on peut pas avoir les autres elements + si g n'est pas dans le sous groupe donc pas generateur logique 
        problemes.append("g n'engendre pas le sous-groupe d'ordre q")
    return problemes


def elgamal_generer_cles(dom: Domaine, drbg: DRBG_GS):
    """creation des clés privés et publics avec el gamal depuis le domaine et avec notre generateur aléatoire """
    """Clé ElGamal : x dans [2, q-1], h = g^x mod p. Renvoie (x, h)."""
    x = drbg.entier_borne(2, dom.q - 1) #generation de x entre 2 et q -1 aleatoirement 
    return x, exp_mod(dom.g, x, dom.p) # generation de g^x mod p qui est la clé publique 


def elgamal_chiffrer(dom: Domaine, h: int, v: int, drbg: DRBG_GS = None, r: int = None):
    """ but transformer v en deux chiffrés a , b """ 
    """ElGamal exponentiel : (a, b) = (g^r, g^v * h^r) mod p, r dans [1, q-1].
    Le vote v est mis en exposant : le produit de deux chiffrés chiffre la somme.
    """
    if r is None:
        r = drbg.entier_borne(1, dom.q - 1) #generation du nombre aleatoire r comme ca rendre chaque iteration different lors du chifffrement 
    a = exp_mod(dom.g, r, dom.p)
    b = (exp_mod(dom.g, v, dom.p) * exp_mod(h, r, dom.p)) % dom.p #(g^v  * h^r ) mod p 
    return a, b

# ici l'utilité de g expo c'est qu'on dechiffre pas les chiffrés individuellement pour obtenir le resultats 
# on aggrege les chiffrés pour avoir un resultat f si on le dechiffre on obtien notre valeur souhaité 
def elgamal_produit(dom: Domaine, chiffres): #chiffres liste des chiffres de votes qu'on va aggreger 
    """ ici on fait l'aggregation des chiffrés C1 * c2 * c3 """
    """Produit composante par composante : (A, B) = (prod a_i, prod b_i) mod p."""
    A, B = 1, 1
    for a, b in chiffres:
        A = (A * a) % dom.p
        B = (B * b) % dom.p
    return A, B


def elgamal_dechiffrer_exposant(dom: Domaine, x: int, A: int, B: int) -> int:
    """c = B * A^(-x) mod p, qui vaut g^T pas le T qui est le vote totale non chiffrés aggregé donc ici on retourne le c = g^t mod p """
    return (B * exp_mod(inverse_mod(A, dom.p), x, dom.p)) % dom.p 


def bsgs(c: int, g: int, p: int, borne: int, taille_table: int = None):
    """baby step giant step permet d'avoir le nombre totale des votes aprés dechiffrement """ 
    """Pas de bébé / pas de géant : T dans [0, borne] tel que g^T = c (mod p), ou None.
    m = ceil(sqrt(borne + 1)) ; table des g^j (0 <= j < m), puis on teste
    c * g^(-m*i) pour i = 0, 1, ..., m-1. Coût O(m) en temps et en mémoire.
    """
    if borne < 0:
        return None
    m = taille_table
    if m is None:
        m = 1
        while m * m < borne + 1:
            m += 1 # ici m = entiere(racine(borne+1)) pour diviser la recherche en deux parties les pas bébe et les genatbs 
    table = {}
    valeur = 1
    for j in range(m): #on va construire une table de m elements 
        table.setdefault(valeur, j) #ici a chaque indice on met valeur * g mod p cad g^j on ajoute la valeur si elle n'existe pas 
        valeur = (valeur * g) % p
    facteur = exp_mod(inverse_mod(g, p), m, p)  # g^(-m) mod p  car g^T = c et T = im + j donc g^im+j = c donc g^j = c .g^-im
    gamma = c % p # c, c *g^{-m}, c *g^{-2m} ...  i: nombre de pas geants , j : cherché dans table de pas bébé 
    for i in range(m + 1):
        j = table.get(gamma)
        if j is not None and i * m + j <= borne:
            return i * m + j
        gamma = (gamma * facteur) % p
    return None
# si gamme existe dans la table on a eu cbno T = im + j 


def partager_secret(dom: Domaine, nb_parts: int, drbg: DRBG_GS):
    """Partage additif : parts x_i aléatoires, x = somme des x_i mod q.

    Renvoie (parts, h_parts, h) avec h_i = g^(x_i) et h = prod h_i = g^x.
    Aucun scrutateur seul ne connaît x.
    """
    if nb_parts < 1:
        raise ValueError("au moins un scrutateur")
    parts = [drbg.entier_borne(2, dom.q - 1) for _ in range(nb_parts)]
    h_parts = [exp_mod(dom.g, xi, dom.p) for xi in parts]
    h = 1
    for hi in h_parts:
        h = (h * hi) % dom.p
    return parts, h_parts, h


def _defi_chaum_pedersen(dom: Domaine, base2: int, y1: int, y2: int, a1: int, a2: int) -> int:
    taille = taille_octets(dom.p)
    donnees = b"CP-GS15" + b"".join(entier_vers_octets(v % dom.p, taille)
                                    for v in (dom.g, base2, y1, y2, a1, a2))
    return octets_vers_entier(hash_gs(donnees)) % dom.q


def chaum_pedersen_prouver(dom: Domaine, x: int, base2: int, drbg: DRBG_GS):
    """Preuve que log_g(y1) = log_base2(y2) = x, sans révéler x (Fiat-Shamir).

    Engagement a1 = g^w, a2 = base2^w ; défi c = H(...) mod q ; réponse z = w + c*x mod q.
    """
    w = drbg.entier_borne(1, dom.q - 1)
    y1 = exp_mod(dom.g, x, dom.p)
    y2 = exp_mod(base2, x, dom.p)
    a1 = exp_mod(dom.g, w, dom.p)
    a2 = exp_mod(base2, w, dom.p)
    c = _defi_chaum_pedersen(dom, base2, y1, y2, a1, a2)
    z = (w + c * x) % dom.q
    return {"a1": a1, "a2": a2, "z": z}


def chaum_pedersen_verifier(dom: Domaine, base2: int, y1: int, y2: int, preuve) -> bool:
    """Vérifie g^z = a1 * y1^c et base2^z = a2 * y2^c."""
    try:
        a1, a2, z = int(preuve["a1"]), int(preuve["a2"]), int(preuve["z"])
    except (KeyError, TypeError, ValueError):
        return False
    if not (dans_le_groupe(dom, a1) and dans_le_groupe(dom, a2) and 0 <= z < dom.q):
        return False
    c = _defi_chaum_pedersen(dom, base2, y1, y2, a1, a2)
    ok1 = exp_mod(dom.g, z, dom.p) == (a1 * exp_mod(y1, c, dom.p)) % dom.p
    ok2 = exp_mod(base2, z, dom.p) == (a2 * exp_mod(y2, c, dom.p)) % dom.p
    return ok1 and ok2


# ============================================================================
# BLOC 6 : RABIN-GS (TRANSPORT DE CLÉ)
# ============================================================================

REDONDANCE_RABIN = b"\xB7" * 8


def rabin_generer_cles(bits_par_premier: int):
    """Clé Rabin : p, q ≡ 3 (mod 4) ; renvoie (n, p, q)."""
    p = generer_premier(bits_par_premier, blum=True)
    while True:
        q = generer_premier(bits_par_premier, blum=True)
        if q != p:
            return p * q, p, q


def rabin_envelopper(cle: bytes, n: int) -> int:
    """c = M^2 mod n avec M = 0xB7 x 8 || K (redondance de 64 bits)."""
    if len(cle) != 16:
        raise ValueError("la clé transportée fait 16 octets")
    m = octets_vers_entier(REDONDANCE_RABIN + cle)
    if m >= n:
        raise ValueError("module Rabin trop petit")
    return (m * m) % n


def rabin_racines(c: int, p: int, q: int):
    """Les quatre racines carrées de c modulo n = p*q, par le théorème des restes chinois.

    Comme p ≡ 3 (mod 4), m_p = c^((p+1)/4) mod p est une racine modulo p
    (idem pour q). Avec Bézout u*p + v*q = 1, on recolle : r = m_p*v*q + m_q*u*p.
    """
    n = p * q
    mp = exp_mod(c, (p + 1) // 4, p)
    mq = exp_mod(c, (q + 1) // 4, q)
    _, u, v = bezout(p, q)  # u*p + v*q = 1
    r1 = (mp * v * q + mq * u * p) % n
    r2 = (mp * v * q - mq * u * p) % n
    return [r1, n - r1, r2, n - r2]


def rabin_ouvrir(c: int, p: int, q: int) -> bytes:
    """Retrouve K : on garde la racine dont les 8 octets de poids fort valent 0xB7."""
    n = p * q
    if not isinstance(c, int) or not 0 <= c < n:
        raise ValueError("enveloppe hors bornes")
    for r in rabin_racines(c, p, q):
        if (r * r) % n != c:
            continue  # c n'est pas un carré : racine fausse
        if r.bit_length() <= 8 * 24:
            m = entier_vers_octets(r, 24)
            if m[:8] == REDONDANCE_RABIN:
                return m[8:]
    raise ValueError("enveloppe Rabin invalide (aucune racine avec la redondance)")


# ============================================================================
# BLOC 7 : DSA-GS (NONCE DÉTERMINISTE)
# ============================================================================

def dsa_generer_cles(dom: Domaine, drbg: DRBG_GS):
    """Clé de signature : x dans [2, q-1], y = g^x mod p. Renvoie (x, y)."""
    x = drbg.entier_borne(2, dom.q - 1)
    return x, exp_mod(dom.g, x, dom.p)


def dsa_hacher(dom: Domaine, message: bytes) -> int:
    """e = H(m) mod q."""
    return octets_vers_entier(hash_gs(message)) % dom.q


def dsa_nonce(dom: Domaine, x: int, empreinte: bytes, compteur: int) -> int:
    """k = kdf(x || H(m) || compteur32) mod (q - 1) + 1, donc k dans [1, q-1].

    Le nonce dépend de la clé ET du message : même message -> même signature,
    messages différents -> nonces différents (sauf collision de H).
    """
    graine = (entier_vers_octets(x, taille_octets(dom.q)) + empreinte
              + compteur.to_bytes(4, "big"))
    k = octets_vers_entier(kdf(graine, taille_octets(dom.q)))
    return k % (dom.q - 1) + 1


def dsa_signer_avec_k(dom: Domaine, x: int, e: int, k: int):
    """Signature brute avec un nonce imposé (tests et laboratoire d'attaque).

    r = (g^k mod p) mod q ; s = k^-1 (e + x*r) mod q. Renvoie None si r ou s est nul.
    """
    if pgcd(k, dom.q) != 1:
        return None
    r = exp_mod(dom.g, k, dom.p) % dom.q
    if r == 0:
        return None
    s = (inverse_mod(k, dom.q) * (e + x * r)) % dom.q
    if s == 0:
        return None
    return r, s


def dsa_signer(dom: Domaine, x: int, message: bytes):
    """Signature DSA-GS (r, s) à nonce déterministe."""
    empreinte = hash_gs(message)
    e = octets_vers_entier(empreinte) % dom.q
    compteur = 0
    while True:
        k = dsa_nonce(dom, x, empreinte, compteur)
        signature = dsa_signer_avec_k(dom, x, e, k)
        if signature is not None:
            return signature
        compteur += 1  # rejet : on recommence avec le compteur suivant


def dsa_verifier_e(dom: Domaine, y: int, e: int, signature) -> bool:
    """Vérification à partir de e : 0 < r, s < q, w = s^-1, u1 = e*w, u2 = r*w,
    v = (g^u1 * y^u2 mod p) mod q, valide si v = r."""
    try:
        r, s = signature
        r, s = int(r), int(s)
    except (TypeError, ValueError):
        return False
    if not (0 < r < dom.q and 0 < s < dom.q):
        return False
    if not dans_le_groupe(dom, y):
        return False
    w = inverse_mod(s, dom.q)
    u1 = (e * w) % dom.q
    u2 = (r * w) % dom.q
    v = ((exp_mod(dom.g, u1, dom.p) * exp_mod(y, u2, dom.p)) % dom.p) % dom.q
    return v == r


def dsa_verifier(dom: Domaine, y: int, message: bytes, signature) -> bool:
    return dsa_verifier_e(dom, y, dsa_hacher(dom, message), signature)
