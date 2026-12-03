# TODO — revue de venom (3 décembre 2026)

Revue faite sur le commit 69decc4. Les 35 tests existants passent (21 + 14).
Les points marqués **[confirmé]** ont été vérifiés par exécution, les autres
viennent de la lecture du code et restent à tester.

## 1. Gros fichiers et gros dossiers (priorité haute) — FAIT

- [x] Fichiers de 32 Mo et plus : `MAX_DIRECT_SLOTS` (4 000) ne tenait pas
  compte des 30 000 octets de données déjà présents dans le bloc de tête
  (place pour ~900 identifiants seulement). Ramené à 256 et
  `MAX_INDEX_SLOTS` à 3 000 (pire cas MessagePack 9 octets/id). La chaîne
  d'index existante suffit, pas besoin d'indirection double : 1 Go = 12
  blocs d'index. Format inchangé, conteneurs existants lisibles.
- [x] Dossiers de plus de 673 fichiers : `DirectoryBlock` gagne un champ
  `next` optionnel (absent = ancien format), répertoire chaîné sur
  plusieurs slots via `VnmContainer::dir_entries / dir_add / dir_remove /
  dir_free`. Les blocs vidés (sauf le premier) sont libérés.
- [x] Corrigé en passant : `op_unlink` et `rename` (écrasement) ne
  libéraient pas les slots de données listés dans la chaîne d'index (fuite) ;
  `truncate` sans handle ouvert perdait les données référencées par la chaîne
  d'index et fuyait leurs slots.
- [x] `SLOT_PAYLOAD_CAPACITY` corrigé (`SLOT_SIZE - 4 - 111`).
- [x] Tests : 40 Mo XChaCha et Triple, fichier sur plusieurs blocs d'index,
  réduction de taille, 2 000 fichiers, rmdir d'un gros dossier ; 1 Go et
  10 000 fichiers en `#[ignore]` (`cargo test --release -- --ignored`).
  Vérifié aussi en vrai montage FUSE (copie 64 Mo, 1 500 fichiers,
  démontage/remontage).
- [ ] La suite de tests en debug prend ~4 min (40 Mo en Triple non
  optimisé). Piste : `[profile.dev.package."*"] opt-level = 3`. La CI
  contourne le problème en lançant les tests en release.

## 2. Volume caché détectable sans mot de passe (priorité haute) — FAIT

Format v2, sans lecture des conteneurs v1 (refusés avec un message clair).

- [x] Taille de fichier identique avec ou sans volume caché (queue toujours de
  1 024 octets).
- [x] Aucun marqueur en clair : nouveaux blocs « scellés » (nonce + chiffré +
  tag) pour tout le conteneur ; l'enveloppe `VNMB` ne sert plus qu'aux
  fichiers `.key`, qui restent compatibles.
- [x] Slots de taille fixe, longueur chiffrée : un slot utilisé ne se distingue
  plus d'un slot libre (le point « à vérifier » était bien une fuite).
- [x] En-tête caché sans aucun champ en clair (profil KDF dans le bit de poids
  faible du sel) ; remplissage aléatoire des slots destinataires.
- [x] L'en-tête externe annonce toute la capacité ; le volume caché occupe les
  derniers slots.
- [x] Mode protégé `VnmContainer::open_protected` : les slots cachés sont
  retirés de l'allocateur pour la session, jamais marqués sur disque ;
  détecte un volume caché déjà écrasé.
- [x] SECURITY.md, README, FORMAT.md, STATUS.md mis à jour.
- [x] Tests `tests/deniability_tests.rs` (8) : taille, capacité annoncée,
  absence de marqueur, entropie de chaque slot, mode protégé.
- [x] GUI/FFI : ni création de volume caché ni montage protégé ne sont
  exposés. → Fait en section 5.
- [ ] `rollback.json` garde l'identifiant du volume caché après son montage :
  trace locale de son existence.

## 3. Performances et robustesse des écritures — FAIT

- [x] Lenteur non reproduite en release : 200 Mo écrits en 0,23 s, montage
  avec vérification Merkle 0,16 s, 2 000 petits fichiers en 1 s. Les 688 s
  venaient sans doute des tests en debug. Le Merkle n'était recalculé qu'au
  démontage, pas à chaque flush.
- [x] Merkle incrémental : feuilles en mémoire, mises à jour à chaque
  écriture ; la racine se recalcule sans relire le disque. Le montage relit
  toujours tout (c'est la vérification). Commentaire « O(1) » corrigé.
- [x] **Perte de données silencieuse après un plantage (constatée)** : le
  bitmap n'était écrit qu'au démontage ; après un `kill -9`, les slots écrits
  pendant la session étaient marqués libres et réutilisés par les écritures
  suivantes. Désormais : point de sauvegarde à la fermeture d'un fichier
  (au plus toutes les 2 s), `fsync(2)` et démontage durables (`sync_data`
  avant et après le bloc d'allocation).
- [x] Bloc d'allocation illisible : n'est plus traité comme « tout libre »
  (`AllocationBlockCorrupted`). `VnmContainer::open_recover` reconstruit
  l'allocation depuis l'arborescence (sert aussi de fsck : libère les
  orphelins) et répare un Merkle incohérent après plantage.
- [x] `free_slot` / `free_node` renvoient l'erreur de `wipe` (EIO côté FUSE).
- [x] `SLOT_PAYLOAD_CAPACITY` corrigé (fait en section 1).
- [x] Mauvais mot de passe : en v2, 1 Argon2 par password slot utilisé
  (en général 1) + 1 pour l'en-tête caché (le backup identique est sauté).
  Jusqu'à 8 + 2 au pire ; acceptable.
- [ ] Écriture des slots en place : un plantage au milieu d'un slot le rend
  illisible. Copie sur écriture à envisager (grosse refonte).
- [x] `open_recover` non exposé dans la GUI / le FFI. → Fait en section 5
  (option « Repair » au montage, `vnm_container_open_ex(recover)`).

## 4. Sécurité

- [x] Révoquer un destinataire ne change pas `K_master` : celui qui l'a déjà
  extraite garde l'accès. → `rotate_master_key(keep)` : nouvelle `K_master`,
  données rechiffrées sur une copie remplacée atomiquement, seuls les
  destinataires listés sont gardés (Rust seulement, pas encore dans la GUI).
- [x] AAD des slots destinataires constante : la lier au conteneur et à
  l'index du slot. → Format v3 : AAD = label ‖ nonce du conteneur ‖ index ;
  v2 refusé avec un message clair.
- [x] Champs d'en-tête en clair non authentifiés. → Préfixe en clair dans
  l'AAD de l'en-tête ; nombre de key slots remplacé par un masque chiffré.
- [x] Sel de 64 octets de l'en-tête externe : documenté comme aléatoire
  (format v2) ; c'est le nonce du conteneur en v3.
- [x] Fichiers `.key` : écrits puis passés en `chmod 600`, donc brièvement
  lisibles selon l'umask. → Créés directement en 0600 (temporaire + rename).
- [x] En-tête public d'une clé protégée non authentifié. → AAD v2 =
  label ‖ en-tête public ; les fichiers v1 restent lisibles.
- [x] Mémoire : `TripleKeys`, clés de slot, `as_array_32`, textes clairs et
  secrets intermédiaires (X25519, ML-KEM) non effacés.
- [x] Échec de `mlock` ignoré ; pas de `MADV_DONTDUMP`. → Avertissement +
  `is_locked()`, `MADV_DONTDUMP`, une page par valeur verrouillée (munlock
  libérait aussi les autres clés de la même page).
- [x] Côté Qt, les mots de passe restent dans des `QString` jamais effacées.
  → Champs vidés après lecture, copies écrasées (au mieux).
- [x] Anti-rollback : `rollback.json` écrit de façon non atomique ; un
  fichier illisible fait perdre silencieusement toutes les références.
  → Verrou + relecture + rename atomique ; fichier illisible = erreur. Les
  tests anti-rollback ne sont plus instables.
- [x] `HOME` n'existe pas sous Windows (rollback, magasin de clés). →
  `paths::config_dir()` (`VENOM_CONFIG_DIR`, `XDG_CONFIG_HOME`, `HOME`,
  `APPDATA`), utilisé aussi par la FFI et la GUI.
- [x] Dépendances crypto en versions RC (`chacha20poly1305 0.11.0-rc.3`,
  `eax`, `deoxys`) : passées aux versions stables (0.11.0, 0.6.1, 0.2.1).

## 5. FFI et GUI

- [x] **[confirmé]** `cargo clippy --workspace --all-targets` échoue : 14
  erreurs dans `vnmcore-ffi`. → Fonctions `unsafe extern "C"` avec contrat
  de sûreté ; clippy propre sur tout le workspace (Linux et cible Windows).
- [x] `cstr()` renvoie un `&'static str` : durée de vie mensongère. →
  `unsafe fn cstr<'a>`.
- [x] `size_mb * 1024 * 1024` peut déborder. → `checked_mul`, erreur claire.
- [x] `~/.config` codé en dur alors que la doc parle de `XDG_CONFIG_HOME`
  (fait en section 4 : `paths::config_dir`).
- [x] `on_mounted` est émis avant que le montage FUSE ait réussi. →
  `driver::mount_with` : monte d'abord (`fuser::Session::new`), puis le
  callback ; en cas d'échec seul `on_error` est appelé.
- [x] `mountWithPassword` et `mountWithKey` dupliquent 20 lignes. →
  `VenomCore::mount(MountRequest)` ; l'ouverture (KDF) se fait aussi dans le
  thread du montage, la fenêtre ne gèle plus. `vaultPath` des volumes montés
  enfin rempli.
- [x] `vnm_unmount` renvoie toujours `false` sous Windows. →
  `winfsp::unmount(mountpoint)`.
- [x] `winfsp.rs` ne compile plus. → Moteur `op_*` extrait dans
  `fs/engine.rs`, partagé par FUSE et WinFSP ; `winfsp.rs` réécrit sur
  l'API réelle de `winfsp 0.13` (l'ancien code ne la suivait pas). Vérifié
  par `cargo clippy --target x86_64-pc-windows-msvc` (voir STATUS.md), mais
  **jamais exécuté sous Windows**.
- [x] GUI : volume caché à la création, montage en mode protégé, réparation
  (`open_recover`), révocation (`rotate_master_key`) ; FFI
  `vnm_container_create_ex`, `vnm_container_open_ex`,
  `vnm_container_rotate_master_key`.
- [x] En passant : `statfs` comptait en blocs de 4 Kio au lieu de slots
  (`df` affichait 8 Mo pour 64 Mo).

## 6. Propreté, documentation, CI

- [x] `create()` : bloc de commentaires de réflexion et code mort retirés
  (`encode_header_with_password`, version 3).
- [x] Documentation incohérente : tailles de slots 176/192/113, offsets
  16376 contre 16632, 43 tests annoncés pour 35 réels. → Offsets et tailles
  vérifiés contre le code (168 / 1 735 / 16 248 / 32 661) ; surcoût par
  cipher du README aligné sur FORMAT.md ; nombres de tests à jour ;
  BUILD.md (dossier, ciphers, format v3, dépendances) ; chemins `~/.config`
  codés en dur remplacés.
- [x] Ajouter une CI GitHub Actions : build, tests, clippy, `cargo audit`.
  → `.github/workflows/ci.yml` (+ vérification Windows et build Qt).
  `cargo audit` a trouvé, corrigés : `ctutils` 0.4.2 (comparaisons non
  constantes en temps, dans la chaîne RustCrypto), `curve25519-dalek` 4.1.3
  (→ `x25519-dalek` 3), `fuser` 0.14 unsound (→ 0.19, adaptateur porté),
  `anyhow` unsound, `chacha20` / `der` yanked.
- [x] Premier passage de la CI : la compilation Qt échouait (libfuse3 exigé
  par CMake alors que fuser 0.19 n'en a plus besoin ; bibliothèque Rust non
  déclarée comme produite par l'étape cargo, donc introuvable pour Ninja
  sur un dépôt neuf). Corrigé ; `actions/checkout` v5. Les quatre jobs
  passent.

## Bilan

Les six sections de la revue sont traitées (commits du 3 décembre 2026,
format v3, CI verte). Restent ouverts, du plus important au moins important :

1. **Écriture des slots en place** (section 3) : un plantage au milieu d'une
   écriture rend le slot illisible. Demande une copie sur écriture (grosse
   refonte du format).
2. **`rollback.json` garde l'identifiant du volume caché** (section 2) après
   son montage : trace locale de son existence.
3. **WinFSP jamais exécuté sous Windows** (section 5) : compile et passe
   clippy, aucun montage réel testé.
4. **Tests lents en debug** (section 1) : la CI les lance en release ; en
   local, `[profile.dev.package."*"] opt-level = 3` reste à essayer.
