# Venom Container Format — Version 3

Spécification binaire précise du format de conteneur chiffré `.vnm`.
Toutes les valeurs multi-octets sont en **little-endian**.
Tous les octets non documentés dans les zones de slots inutilisés sont remplis
d'octets aléatoires cryptographiquement sûrs (deniabilité plausible).

Les formats 1 et 2 ne sont plus pris en charge et sont refusés avec une
erreur explicite : v1 est reconnaissable au marqueur `VNMB` en clair à
l'offset 68 ; v2 est reconnu quand le mot de passe (ou la clé) ouvre un slot
destinataire avec les anciennes AAD (`vnm:pw:v1` / `vnm:key:v1`).

**Principe** : sans le mot de passe caché, un conteneur avec volume caché est
identique à un conteneur sans : même taille, même en-tête extérieur, aucun
marqueur en clair nulle part (slots, en-têtes, slots destinataires).

**Apports du format 3** : chaque slot destinataire est lié à son conteneur et
à son index (AAD), les champs en clair de l'en-tête sont authentifiés, et les
key slots sont repérés par un masque chiffré au lieu d'un compteur en clair.

---

## 1. Vue d'ensemble du fichier

```
Offset          Taille          Description
────────────────────────────────────────────────────────────────────────────────
0               512             En-tête extérieur — primaire
512             512             En-tête caché — backup  (aléatoire si pas de volume caché)
1 024           15 224          Zone destinataires (password slots + key slots)
16 248          N × 32 768      Zone de données (N = capacité totale)
EOF − 1 024     512             En-tête extérieur — backup
EOF − 512       512             En-tête caché — primaire  (aléatoire si pas de volume caché)
────────────────────────────────────────────────────────────────────────────────
```

La queue (tail) fait **toujours** 1 024 octets : la taille du fichier ne dépend
pas de la présence d'un volume caché. Le backup extérieur est à l'extrémité
opposée du primaire (séparation géographique sur le support).

**Volume caché** : il occupe les `h` derniers slots de la zone de données
`[N − h, N)`. Le volume extérieur annonce les `N` slots et voit ces slots comme
de l'espace libre. Il alloue depuis le slot le plus bas, donc n'écrase le volume
caché que lorsqu'il est presque plein — sauf ouverture en mode protégé (§8).

Constantes :

| Constante              | Valeur  | Calcul                                        |
|------------------------|--------:|-----------------------------------------------|
| `HEADER_SIZE`          |     512 | fixe                                          |
| `HEADER_REGION_SIZE`   |   1 024 | fixe (2 × 512)                                |
| `TAIL_SIZE`            |   1 024 | fixe (backup extérieur + primaire caché)      |
| `MAX_PASSWORD_SLOTS`   |       8 | fixe                                          |
| `MAX_KEY_SLOTS`        |       8 | fixe                                          |
| `PW_SLOT_SIZE`         |     168 | 32 + 1 + 135  (bloc scellé Triple de 32 o)    |
| `KEY_SLOT_SIZE`        |   1 735 | 32 + 1 568 + 135                              |
| `RECIPIENT_AREA_SIZE`  |  15 224 | 8 × 168 + 8 × 1 735                           |
| `DATA_AREA_OFFSET`     |  16 248 | 1 024 + 15 224                                |
| `SLOT_SIZE`            |  32 768 | fixe                                          |

Taille minimale d'un fichier conteneur :
`DATA_AREA_OFFSET + 16 × SLOT_SIZE + 1 024 = 16 248 + 524 288 + 1 024 = 541 560 octets`

---

## 2. En-têtes (512 octets)

### 2.1 En-tête extérieur (`[0..512]`, backup `[EOF−1024..EOF−512]`)

```
Offset  Taille  Type        Description
──────────────────────────────────────────────────────────────────────────
0       64      [u8; 64]    nonce du conteneur — aléatoire, fixé à la création,
                            jamais modifié (changé seulement par la rotation
                            de K_master) ; entre dans l'AAD des slots
                            destinataires (§3)
64       1      u8          aléatoire
65       1      u8          kdf_profile_id
                              0 = interactive  (m=65 536 KiB, t=3, p=4)
                              1 = sensitive    (m=262 144 KiB, t=4, p=4)
66       1      u8          num_password_slots  (0–8)
67       1      u8          aléatoire
68     444      bloc scellé seal(K_master, cipher,
                                 b"vnm:header:outer:v3" ‖ en-tête[0..68], corps)
──────────────────────────────────────────────────────────────────────────
```

Les octets 0–67 sont en clair mais **authentifiés** : ils font partie de l'AAD
du corps, toute modification fait échouer le déchiffrement de l'en-tête. Ils
sont lus avant (nombre de password slots à essayer, nonce), puis vérifiés.
Le nombre de key slots n'est plus en clair : les 8 key slots sont toujours
essayés et ceux qui sont occupés sont donnés par `key_slot_mask` (corps).
Le volume extérieur n'étant pas secret, ces champs ne révèlent rien du volume
caché.

### 2.2 En-tête caché (`[EOF−512..EOF]`, backup `[512..1024]`)

Aucun champ en clair : l'en-tête est indiscernable d'octets aléatoires.

```
Offset  Taille  Type        Description
──────────────────────────────────────────────────────────────────────────
0       64      [u8; 64]    sel Argon2id ; bit de poids faible de l'octet 0
                            = kdf_profile (0 interactive, 1 sensitive)
64       4      [u8; 4]     aléatoire
68     444      bloc scellé seal(K_hidden, cipher,
                                 b"vnm:header:hidden:v3" ‖ en-tête[0..68], corps)
──────────────────────────────────────────────────────────────────────────
```

```
K_hidden = Argon2id(mot de passe caché, salt = en-tête[0..64],
                    profile = en-tête[0] & 1)
```

`K_hidden` chiffre le corps de l'en-tête caché et sert de `K_master` pour tous
les slots du volume caché. Le volume caché n'a pas de zone destinataires
(un seul mot de passe).

### 2.3 Bloc scellé de l'en-tête (octets 68–511)

Le bloc scellé (voir §4) remplit exactement les 444 octets :
`body_len = 444 − seal_overhead(cipher)`.

| Cipher               | Nonce(s) | Corps | Tag(s) |
|----------------------|---------:|------:|-------:|
| XChaCha20-Poly1305   | 24       | 404   | 16     |
| Deoxys-II-256        | 15       | 413   | 16     |
| Serpent-256-EAX      | 16       | 412   | 16     |
| Triple               | 55       | 341   | 48     |

### 2.4 Corps de l'en-tête (en clair avant chiffrement)

```
Offset  Taille  Type        Description
──────────────────────────────────────────────────────────────────────────
0        4      [u8; 4]     magic b"VNM3" (chiffré)
4        4      u32 LE      version = 3
8        8      u64 LE      data_area_offset = 16 248
16       8      u64 LE      outer_slots
                              en-tête extérieur : N, capacité totale du fichier
                              en-tête caché     : h, nombre de slots cachés
24       8      u64 LE      hidden_start
                              en-tête extérieur : 0
                              en-tête caché     : N − h, 1er slot caché
32       8      u64 LE      root_slot — slot du répertoire racine
40       8      u64 LE      created_at — timestamp Unix en secondes
48      64      [u8; 64]    label — UTF-8 null-paddé
112     16      [u8; 16]    container_id — identifiant pour l'anti-rollback
128      1      u8          key_slot_mask — bit j = key slot j occupé
                            (en-tête extérieur ; 0 dans l'en-tête caché)
129   body−129  [u8]        zéros
──────────────────────────────────────────────────────────────────────────
```

---

## 3. Zone destinataires (octets 1 024–16 247)

Disposition fixe, jamais réallouée :

```
Offset                  Taille                Description
──────────────────────────────────────────────────────────────────────────
1 024                   8 × 168 = 1 344       8 password slots (voir §3.1)
2 368                   8 × 1 735 = 13 880    8 hybrid key slots (voir §3.2)
──────────────────────────────────────────────────────────────────────────
Total                   15 224 octets
```

Les slots inutilisés et les octets de remplissage sont aléatoires.

**Liaison des slots** : l'AAD de chaque slot contient le nonce du conteneur
(en-tête extérieur `[0..64]`) et l'index du slot :

```
aad_slot(label, i) = label ‖ nonce_conteneur (64 B) ‖ i (1 octet)
```

Un slot copié depuis un autre conteneur, ou déplacé à un autre index, ne se
déchiffre plus. Les password slots sont contigus (0..n) ; un key slot retiré
est remplacé par des octets aléatoires sans déplacer les autres (ils sont liés
à leur index), et son index pourra être réutilisé.

### 3.1 Password slot (168 octets)

Chaque slot chiffre `K_master` avec une clé dérivée du mot de passe.
**Les password slots utilisent toujours le cipher Triple**, quel que soit le
cipher du conteneur.

```
Offset  Taille  Type         Description
──────────────────────────────────────────────────────────────────────────
0       32      [u8; 32]     salt Argon2id (aléatoire, unique par slot)
32       1      u8           kdf_profile_id (0=interactive, 1=sensitive)
33     135      bloc scellé  K_master chiffré avec Triple (55+32+48)
──────────────────────────────────────────────────────────────────────────
```

```
slot_key = Argon2id(password, salt=slot[0..32], profile=slot[32])
K_master = open(slot_key, Triple, aad=aad_slot(b"vnm:pw:v3", i), slot[33..168])
```

### 3.2 Hybrid key slot (1 735 octets)

Chaque slot chiffre `K_master` avec une clé hybride X25519 + ML-KEM-1024.
Aucun fingerprint en clair : tous les slots sont testés à l'aveugle
(anonymat des destinataires).

```
Offset  Taille  Type         Description
──────────────────────────────────────────────────────────────────────────
0       32      [u8; 32]     x25519_eph_pk — clé publique éphémère X25519
32    1 568     [u8; 1568]   mlkem_ct — chiffré ML-KEM-1024
1 600   E       bloc scellé  K_master chiffré avec le cipher du conteneur
1 600+E 135−E   [u8]         aléatoire
──────────────────────────────────────────────────────────────────────────
```

Dérivation de la clé de slot :
```
x25519_shared = ECDH(x25519_eph_pk, x25519_sk_recipient)
mlkem_ss      = ML-KEM-1024.Decapsulate(mlkem_seed, mlkem_ct)
hybrid_key    = BLAKE3_derive_key(
    context  = "venom:hybrid:v1",
    material = x25519_shared (32 B)
             ‖ mlkem_ss      (32 B)
             ‖ x25519_eph_pk (32 B)
             ‖ mlkem_ct      (1568 B)
)
Pour chaque cipher {XChaCha20-Poly1305, Deoxys-II-256, Serpent-256-EAX, Triple} :
  E = seal_overhead(cipher) + 32
  K_master = open(hybrid_key, cipher, aad=aad_slot(b"vnm:key:v3", j), slot[1600..1600+E])
  Si succès → cipher découvert
```

### 3.3 Révocation et rotation de K_master

Retirer un destinataire efface son slot, mais celui qui a déjà ouvert le
conteneur connaît `K_master` et pourrait lire une copie modifiée plus tard.
`VnmContainer::rotate_master_key(keep)` révoque pour de bon :

1. copie brute du fichier à côté (`.<nom>.rotate.tmp`, même système de
   fichiers) ;
2. nouvelle `K_master`, tous les slots utilisés du volume extérieur
   rechiffrés avec les nouvelles clés de slot, bloc d'allocation réécrit
   (génération + 1, racine Merkle recalculée) ;
3. zone destinataires réécrite : octets aléatoires puis uniquement les
   destinataires de `keep` (mots de passe et/ou clés publiques, redonnés par
   l'appelant), liés à un **nouveau** nonce de conteneur ;
4. en-têtes extérieurs réécrits, fsync, puis `rename` atomique sur l'original.

Les zones libres et le volume caché éventuel sont copiés tels quels (le volume
caché garde sa propre clé). Il faut l'espace disque d'une copie du conteneur.
Un destinataire révoqué qui a gardé une copie de l'ancien fichier peut
toujours lire ce qu'elle contenait, mais rien de ce qui est écrit ensuite.

---

## 4. Blocs chiffrés

### 4.1 Bloc scellé (tout le conteneur)

Aucun marqueur : le bloc est indiscernable d'octets aléatoires.

```
Offset  Taille        Description
──────────────────────────────────────────────────────────────────────────
0        nonce_len    nonce(s) aléatoire(s) (taille selon cipher)
N        P            ciphertext (P = taille du plaintext)
N+P      tag_len      tag(s) AEAD
──────────────────────────────────────────────────────────────────────────
```

| Cipher               | Nonce | Tag(s) | `seal_overhead` |
|----------------------|------:|-------:|----------------:|
| XChaCha20-Poly1305   | 24 B  | 16 B   | 40 B            |
| Deoxys-II-256        | 15 B  | 16 B   | 31 B            |
| Serpent-256-EAX      | 16 B  | 16 B   | 32 B            |
| Triple               | 55 B  | 48 B   | 103 B           |

### 4.2 Bloc VNMB (fichiers de clés uniquement)

Les fichiers `.key` (§6) gardent l'enveloppe VNMB : `b"VNMB"` + version u32 LE = 1
+ bloc scellé (overhead = 8 + `seal_overhead`).

---

## 5. Zone de données (à partir de l'offset 16 248)

### 5.1 Slot de données (32 768 octets)

Un slot est un bloc scellé qui remplit exactement les 32 768 octets :

```
slot = seal(slot_key, cipher, aad = slot_index u64 LE,
            len u32 LE ‖ plaintext ‖ zéros)
taille du clair chiffré = 32 768 − seal_overhead(cipher)
```

La longueur est **à l'intérieur** du chiffré : un slot utilisé ne se distingue
pas d'un slot libre (aléatoire). Capacité utile garantie quel que soit le cipher :
`SLOT_PAYLOAD_CAPACITY = 32 768 − 4 − 103 = 32 661 octets`.

**Clé de chiffrement par slot** (isolation des clés) :
```
slot_key[32] = BLAKE3_derive_key("venom:slot:v1", K_master[32] ‖ slot_index_le8[8])
```
Chaque slot utilise une clé unique dérivée de `K_master` et de son index. Compromettre
la clé d'un slot n'expose ni `K_master` ni les clés des autres slots.

**AAD** : `slot_index as u64 LE` (8 octets) — deuxième couche de liaison au slot,
indépendante de la dérivation de clé (protection contre le déplacement).

Index des slots réservés :
- Slot 0 : bloc d'allocation du volume extérieur
- Slot 1 : répertoire racine du volume extérieur
- `hidden_start + 1` : répertoire racine du volume caché
- Dernier slot du fichier (`N − 1`) : bloc d'allocation du volume caché

Les slots libérés sont **écrasés avec des octets aléatoires** (forward secrecy).

### 5.2 Bloc d'allocation (slot 0 pour l'extérieur, N−1 pour le caché)

```
Offset  Taille  Type        Description
──────────────────────────────────────────────────────────────────────────
0        8      u64 LE      n — nombre total de slots du volume
8        8      u64 LE      génération (anti-rollback, +1 à chaque sauvegarde)
16      32      [u8; 32]    racine Merkle BLAKE3 des slots utilisés
                            (tout à zéro = pas encore calculée)
48      ⌈n/8⌉   [u8]        bitmap : bit i = 1 → slot (slot_start + i) est LIBRE
──────────────────────────────────────────────────────────────────────────
```

Le bit i du byte k correspond au slot `slot_start + k×8 + i`. Pour le volume
extérieur, les slots du volume caché sont toujours marqués libres, y compris
après une session en mode protégé.

### 5.3 Nœuds du système de fichiers (MessagePack)

Le plaintext de chaque slot de données (sauf le slot d'allocation) est un
objet **MessagePack** (`rmp-serde`, format `to_vec_named`) représentant un
des quatre types suivants :

Constantes du système de fichiers :

| Constante           | Valeur  | Description                                     |
|---------------------|--------:|-------------------------------------------------|
| `CHUNK_SIZE`        |  30 000 | octets de données utiles par slot               |
| `MAX_DIRECT_SLOTS`  |     256 | ids de slots max dans le slot tête (~7,7 Mo)    |
| `MAX_INDEX_SLOTS`   |   3 000 | ids de slots max par `FileIndexBlock` (~90 Mo)  |

---

#### Répertoire (`VaultNode::Directory`)

```json
{
  "Directory": {
    "kind": "directory",
    "entries": [
      { "name": "fichier.txt", "slot": 42, "kind": "file" },
      { "name": "sous-dossier", "slot": 7,  "kind": "directory" }
    ],
    "next": 93
  }
}
```

Un répertoire est une chaîne de blocs : le premier est au slot du répertoire
(son identité), les suivants sont reliés par `next` (absent ou `null` sur le
dernier). Un bloc est rempli jusqu'à ~32 Ko sérialisés avant d'en ouvrir un
nouveau ; un bloc autre que le premier qui devient vide est retiré de la chaîne
et libéré.

---

#### Fichier — slot tête (`VaultNode::File`, kind=`"file"`)

Contient les métadonnées du fichier, l'index ordonné des slots de continuation,
et les données du chunk 0 en ligne.

```json
{
  "File": {
    "kind":        "file",
    "total_size":  123456,
    "data_slots":  [17, 23, 41, 58],
    "index_chain": null,
    "data":        "<chunk 0, ≤ 30 000 octets>"
  }
}
```

- `data_slots` : ids physiques des slots de continuation, dans l'ordre
  (chunk 1 = `data_slots[0]`, chunk 2 = `data_slots[1]`, …).
  Contient jusqu'à `MAX_DIRECT_SLOTS` entrées (fichiers ≤ ~7,7 Mo). La tête
  contient déjà jusqu'à 30 000 octets de données : il ne reste que ~2,6 Ko pour
  les ids (9 octets au pire chacun en MessagePack).
- `index_chain` : slot d'un `FileIndexBlock` si `data_slots` est saturé,
  `null` sinon.
- `data` : octets du chunk 0 en ligne (≤ `CHUNK_SIZE`).

---

#### Fichier — chunk de continuation (`VaultNode::FileData`, kind=`"file_data"`)

Contient uniquement les données brutes d'un chunk (chunks 1, 2, …).
Aucun pointeur — l'index est dans le slot tête.

```json
{
  "FileData": {
    "kind": "file_data",
    "data": "<chunk N, ≤ 30 000 octets>"
  }
}
```

---

#### Fichier — index overflow (`VaultNode::FileIndex`, kind=`"file_index"`)

Utilisé uniquement pour les fichiers dépassant `MAX_DIRECT_SLOTS + 1` chunks
(≈ 7,7 Mo). Peut chaîner pour supporter des fichiers arbitrairement grands.

```json
{
  "FileIndex": {
    "kind":       "file_index",
    "slot_ids":   [102, 107, 115, 122],
    "next_index": null
  }
}
```

- `slot_ids` : ids des chunks suivants dans l'ordre (≤ `MAX_INDEX_SLOTS`).
- `next_index` : slot du prochain `FileIndexBlock`, ou `null`.

---

#### Structure complète d'un fichier

```
Slot tête (VaultNode::File)
  ├── data          → chunk 0 (inline, ≤ 30 KB)
  ├── data_slots    → [slot_A, slot_B, …]  (chunks 1..MAX_DIRECT_SLOTS)
  └── index_chain ──→ FileIndexBlock
                         ├── slot_ids  → [slot_X, slot_Y, …] (chunks suivants)
                         └── next_index ──→ FileIndexBlock → …

Chaque slot_A / slot_X pointe vers un VaultNode::FileData
  └── data → chunk N (≤ 30 KB)
```

Capacité par niveau d'index :

| Niveau                       | Chunks supplémentaires | Taille fichier max cumulée |
|------------------------------|----------------------:|---------------------------|
| Inline dans tête (chunk 0)   |                     1 | 30 Ko                      |
| `data_slots` dans tête       |               256     | ~7,7 Mo                    |
| 1 `FileIndexBlock`           |             3 000     | ~98 Mo                     |
| N `FileIndexBlock` chaînés   |        N × 3 000      | illimité (1 Go ≈ 12 blocs) |

La chaîne d'index est lue en entier à l'ouverture du fichier ; l'accès à un
chunk est ensuite en O(1).

---

## 6. Fichiers de clés

### 6.1 Fichier `.key` non protégé (1 785 octets)

```
Offset   Taille  Type        Description
──────────────────────────────────────────────────────────────────────────
0          4     [u8; 4]     magic b"VKEY"
4          4     u32 LE      version = 1
8          8     u64 LE      created_at (timestamp Unix)
16        64     [u8; 64]    label UTF-8 null-paddé
80         8     [u8; 8]     fingerprint = BLAKE3(x25519_pk ‖ mlkem_ek)[0..8]
88        32     [u8; 32]    x25519_pk — clé publique X25519
120     1 568     [u8; 1568]  mlkem_ek — clé d'encapsulation ML-KEM-1024
1 688      1     u8          protected = 0
1 689     32     [u8; 32]    x25519_sk — scalaire privé X25519 (en clair)
1 721     64     [u8; 64]    mlkem_seed — graine 64 octets pour régénérer la paire ML-KEM
──────────────────────────────────────────────────────────────────────────
Total  1 785 octets
```

### 6.2 Fichier `.key` protégé par phrase secrète (1 898 octets)

```
Offset   Taille  Type        Description
──────────────────────────────────────────────────────────────────────────
0       1 688    —           identique au format non protégé (§6.1, octets 0–1687)
1 688      1     u8          protected = 1
1 689     64     [u8; 64]    argon2_salt (aléatoire)
1 753      1     u8          kdf_profile (0=interactive, 1=sensitive)
1 754    144     VNMB block  AEAD(derived_key, XChaCha20-Poly1305,
                               aad = b"vnm:key:protect:v2" ‖ bytes[0..1754],
                               plaintext = x25519_sk(32) ‖ mlkem_seed(64))
                             32 (VNMB header) + 96 (plaintext) + 16 (tag) = 144
──────────────────────────────────────────────────────────────────────────
Total  1 898 octets
```

Dérivation de la clé de protection :
```
derived_key = Argon2id(passphrase, salt=bytes[1689..1753], profile=bytes[1753])
```

Les fichiers protégés écrits par cette version ont `version = 2` (octets 4–7)
et une AAD qui couvre tout l'en-tête public (label, fingerprint, clés
publiques, sel, profil) : modifier l'un d'eux fait échouer la phrase secrète.
Les fichiers `version = 1` restent lisibles (AAD `b"vnm:key:protect:v1"`).

Les fichiers contenant une clé privée sont créés directement en mode 0600
(fichier temporaire dans le même dossier, fsync, puis `rename`).

### 6.3 Fichier `.pub` — clé publique seule (1 688 octets)

```
Offset   Taille  Type        Description
──────────────────────────────────────────────────────────────────────────
0          4     [u8; 4]     magic b"VPUB"
4          4     u32 LE      version = 1
8          8     u64 LE      created_at (timestamp Unix)
16        64     [u8; 64]    label UTF-8 null-paddé
80         8     [u8; 8]     fingerprint = BLAKE3(x25519_pk ‖ mlkem_ek)[0..8]
88        32     [u8; 32]    x25519_pk
120     1 568     [u8; 1568]  mlkem_ek
──────────────────────────────────────────────────────────────────────────
Total  1 688 octets
```

---

## 7. Détails cryptographiques

### 7.1 KDF — Argon2id

| Profil        | Mémoire     | Itérations | Parallélisme | Sortie |
|---------------|------------:|----------:|-------------:|-------:|
| `interactive` | 65 536 KiB  |         3 |            4 |   32 B |
| `sensitive`   | 262 144 KiB |         4 |            4 |   32 B |

Algorithme : Argon2id, version 0x13 (NIST SP 800-232).

### 7.2 Chiffrement authentifié (AEAD)

| ID | Algorithme                          | Nonce    | Tag    | Overhead scellé |
|---:|-------------------------------------|:--------:|:------:|:---------------:|
| 0  | XChaCha20-Poly1305 (défaut)         | 192 bit  | 16 B   | 40 B            |
| 1  | Deoxys-II-256                       | 120 bit  | 16 B   | 31 B            |
| 2  | Serpent-256-EAX (CTR + OMAC)        | 128 bit  | 16 B   | 32 B            |
| 3  | **Triple** (voir §7.3)              | 55 B (3×)| 48 B   | 103 B           |

Le nonce est généré aléatoirement à chaque écriture (non incrémental).
Le cipher n'est **jamais stocké** : il est découvert à l'ouverture par sondage
AEAD sur les quatre valeurs.

**Serpent-256-EAX** : EAX est un mode AEAD composé de CTR + OMAC. OMAC (= CMAC)
est un MAC basé sur Serpent — la sécurité de l'authentification repose entièrement
sur Serpent, sans primitive mathématique externe. La clé Serpent est 256 bits via
un newtype `Serpent256` imposant `KeySize = U32` au lieu du `U16` par défaut du crate.

### 7.3 Cipher Triple — détails

Le cipher Triple (ID=3) applique trois couches de chiffrement EAX successives.
Chaque couche utilise un mode AEAD indépendant avec sa propre clé dérivée et son
propre tag 16 B — trois authentifications indépendantes par bloc.

**Clés dérivées de K_master via BLAKE3 `derive_key()` :**

| Couche | Algorithme         | Clé  | Nonce |
|--------|--------------------|-----:|------:|
| 1      | XChaCha20-Poly1305 | 32 B | 24 B  |
| 2      | Deoxys-II-256      | 32 B | 15 B  |
| 3      | Serpent-256-EAX    | 32 B | 16 B  |

```
K1 = BLAKE3_derive_key("venom:triple:xchacha20", K_master) — 32 B
K2 = BLAKE3_derive_key("venom:triple:deoxys",    K_master) — 32 B
K3 = BLAKE3_derive_key("venom:triple:serpent",   K_master) — 32 B
```

**Bloc scellé Triple :**

```
[0..24]   nonce1 — 24 B (XChaCha20-Poly1305)
[24..39]  nonce2 — 15 B (Deoxys-II-256)
[39..55]  nonce3 — 16 B (Serpent-256-EAX)
[55..]    encrypt3(encrypt2(encrypt1(P))) + tag1(16) + tag2(16) + tag3(16)
```

Overhead total : 55 (nonces) + 48 (tags) = **103 B** par plaintext
(111 B avec l'enveloppe VNMB des fichiers de clés).
`body_len(Triple)` = 444 − 103 = **341 B** (tient dans le header 512 B).

### 7.4 KEM hybride — X25519 + ML-KEM-1024

Tailles des composants :

| Composant          | Taille  | Description                             |
|--------------------|--------:|-----------------------------------------|
| X25519 sk          |    32 B | scalaire secret                         |
| X25519 pk          |    32 B | point public                            |
| ML-KEM-1024 seed   |    64 B | graine → régénère la paire complète     |
| ML-KEM-1024 ek     | 1 568 B | clé d'encapsulation (publique)          |
| ML-KEM-1024 ct     | 1 568 B | chiffré KEM                            |
| shared secret      |    32 B | BLAKE3_derive_key des deux secrets      |

Combinaison des secrets partagés :
```
hybrid_key = BLAKE3_derive_key(
    context  = "venom:hybrid:v1",        ← séparation de domaine au niveau de l'IV BLAKE3
    material = x25519_shared  (32 B)
             ‖ mlkem_ss       (32 B)
             ‖ x25519_eph_pk  (32 B, lie le chiffré X25519)
             ‖ mlkem_ct       (1568 B, lie le chiffré KEM)
)
```

Sécurité : le conteneur reste sécurisé si **l'un des deux** algorithmes
tient (X25519 contre l'attaquant classique, ML-KEM-1024 contre le quantique).

### 7.5 Dérivation de clé par slot

Chaque slot de données est chiffré avec une clé dérivée, pas directement avec `K_master` :

```
slot_key[32] = BLAKE3_derive_key("venom:slot:v1", K_master[32] ‖ slot_index_le8[8])
```

**Propriétés :**
- Isolation : la clé de chaque slot est unique — une faiblesse théorique au niveau
  du cipher sur un slot n'expose ni `K_master` ni les autres slots
- `slot_index` est aussi présent en AAD (deux couches de liaison indépendantes)
- BLAKE3 à ~5 GB/s : overhead négligeable

### 7.6 Arbre de Merkle BLAKE3

Un arbre de Merkle sur les octets chiffrés bruts de tous les slots utilisés
est calculé à la fermeture et vérifié à l'ouverture. Détecte toute modification
ou suppression de slot entre deux montages, avant que le moindre fichier soit accessible.

```
leaf[i] = BLAKE3_derive_key("venom:merkle:leaf:v1",
              slot_index_le8[8] ‖ raw_slot_32kb[32768])

node     = BLAKE3_derive_key("venom:merkle:node:v1", left[32] ‖ right[32])
```

Arbre binaire bottom-up ; un nœud impair à chaque niveau est propagé inchangé.
La **racine** est stockée dans le bloc d'allocation (aux côtés de la bitmap et du
compteur de génération), chiffrée avec `slot_key(alloc_slot)`.

Racine nulle `[0;32]` → pas encore calculée (bootstrap au premier `flush()`).

### 7.7 Fingerprint (fichiers de clés uniquement)

```
fingerprint[8] = BLAKE3(x25519_pk ‖ mlkem_ek)[0..8]
```

Le fingerprint est stocké dans les fichiers `.key` et `.pub` pour l'interface
utilisateur (identification d'une clé dans le gestionnaire). Il n'est **pas**
présent dans les slots destinataires du conteneur — les slots sont testés à
l'aveugle pour préserver l'anonymat des destinataires.

---

## 8. Procédure d'ouverture

```
0. Si en-tête[68..72] = b"VNMB" → conteneur v1, refusé (InvalidFormat).

1. Lire num_password_slots et le nonce du conteneur dans l'en-tête [0..512]
   et dans le backup EOF-1024 (si les deux copies diffèrent, les deux nonces
   sont essayés et le plus grand compteur est pris ; ils sont vérifiés à
   l'étape 3).

2. Récupérer K_master depuis les slots :
   a. Pour chaque password slot i < num_password_slots, offset (1024 + i×168) :
        slot_key = Argon2id(password, salt=slot[0..32], profile=slot[32])
        K_master = open(slot_key, Triple, aad=aad_slot(b"vnm:pw:v3", i), slot[33..168])
   b. Pour chacun des 8 key slots j, offset (2368 + j×1735) :
        shared_secret = ML-KEM-Decaps + X25519
        Pour chaque cipher : K_master = open(shared_secret, cipher, aad=aad_slot(b"vnm:key:v3", j), …)
   Si un slot s'ouvre avec l'AAD v2 (b"vnm:pw:v1" / b"vnm:key:v1") →
   conteneur v2, refusé (InvalidFormat).

3. Déchiffrer l'en-tête extérieur avec K_master :
   Pour chaque copie {[0..512], [EOF-1024..EOF-512]} :
     Pour chaque cipher {XChaCha20, DeoxysII, Serpent-EAX, Triple} :
       corps = open(K_master, cipher, b"vnm:header:outer:v3" ‖ en-tête[0..68], en-tête[68..512])
       Si succès → cipher du conteneur découvert

4. Charger le bloc d'allocation (slot 0) : bitmap + génération + racine Merkle.
   Si racine ≠ [0;32] : recalculer la racine sur les slots utilisés et comparer
   (MerkleIntegrityFailure si différente). Vérification anti-rollback.

5. Accès aux slots : DATA_AREA_OFFSET + slot_index × SLOT_SIZE,
   déchiffrement avec slot_key(slot_index).
```

Si le mot de passe n'ouvre pas le volume extérieur, essai du volume caché :
```
1. Pour chaque copie distincte {[EOF-512..EOF], [512..1024]} (le backup est
   sauté s'il est identique au primaire) :
     K_hidden = Argon2id(password, salt=hdr[0..64], profile=hdr[0] & 1)
     Pour chaque cipher : corps = open(K_hidden, cipher, b"vnm:header:hidden:v3" ‖ hdr[0..68], hdr[68..512])
2. Si succès : slots du volume caché = [hidden_start .. hidden_start + outer_slots)
```

**Mode protégé** (`VnmContainer::open_protected(chemin, credential, mot_de_passe_caché)`) :
ouvre le volume extérieur, puis l'en-tête caché avec le mot de passe caché. Si
un slot du volume caché est déjà utilisé par le volume extérieur, l'ouverture
échoue (volume caché déjà écrasé). Sinon les slots cachés sont retirés de
l'allocateur pour la session, mais restent marqués libres sur disque.

---

## 9. Sémantique d'écriture (driver FUSE)

Cette section décrit le comportement observable lors d'une copie de fichier
dans un conteneur monté. Elle ne fait pas partie du format binaire mais
est nécessaire pour comprendre quand les données sont physiquement sur disque.

### 9.1 Cycle de vie d'un fichier en écriture

```
Opération FUSE       Disque              RAM (cache)
─────────────────────────────────────────────────────────────────
create()             slot tête créé ✓    cache vide
write(chunk 0)       —                   cache[0] = données, dirty
write(chunk 1..N)    —                   cache[1..N] = données, dirty
                                         ↑ tant que dirty_cont ≤ 128
─────────────────────────────────────────────────────────────────
seuil dépassé        chunks anciens      dirty count ≤ 128 chunks
(write-through)      écrits sur disque ✓
─────────────────────────────────────────────────────────────────
close() / flush()    chunks dirty ✓      cache vidé
                     slot tête mis
                     à jour (index) ✓
─────────────────────────────────────────────────────────────────
```

### 9.2 Garanties

| Propriété | Valeur |
|-----------|--------|
| RAM max par fichier ouvert | `MAX_CACHE_CHUNKS × CHUNK_SIZE` ≈ **7,7 Mo** |
| Seuil write-through | `WRITE_THROUGH_THRESHOLD` = **128 chunks** ≈ 3,8 Mo dirty |
| Données visibles dans l'index | uniquement après `close()` (slot tête mis à jour) |
| Perte en cas de crash avant `close()` | chunks écrits par write-through sont sur disque ; chunk 0 et l'index tête sont perdus |

### 9.3 État du volume et plantages

Le bloc d'allocation (bitmap, génération, racine Merkle) est le point de
validation du volume. Il est écrit :

| Moment | Écriture | `fsync` |
|--------|----------|---------|
| Fermeture d'un fichier, au plus toutes les 2 s (`checkpoint`) | oui | non |
| `fsync(2)` sur un fichier | oui | avant et après |
| Démontage | oui | avant et après |

La racine Merkle est recalculée à partir des feuilles gardées en mémoire
(chaque écriture met à jour la feuille de son slot) : aucune relecture du
disque après le montage. Le montage, lui, relit et hache chaque slot utilisé
une fois pour vérifier la racine stockée.

Après un plantage, l'ouverture normale refuse un volume incohérent :
`AllocationBlockCorrupted` (bloc d'allocation déchiré) ou
`MerkleIntegrityFailure` (écritures après le dernier point de validation).
`VnmContainer::open_recover` répare : il parcourt l'arborescence depuis la
racine, garde tous les slots atteignables, libère les autres (y compris les
chunks orphelins d'un write-through interrompu), recalcule la racine Merkle et
réécrit l'état. Cette ouverture accepte le volume tel qu'il est sur disque :
elle ne doit servir qu'après un plantage.

Le slot tête (qui contient `total_size` et l'index `data_slots` complet) est
écrit en dernier, lors du `flush()` du fichier. Tant qu'il n'est pas mis à
jour, le fichier apparaît avec son ancienne taille. Les slots sont réécrits en
place : un plantage au milieu de l'écriture d'un slot rend ce slot illisible
(l'AEAD échoue), sans toucher aux autres.
