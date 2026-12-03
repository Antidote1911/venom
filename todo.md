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
  optimisé). Piste : `[profile.dev.package."*"] opt-level = 3`.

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
- [ ] GUI/FFI : ni création de volume caché ni montage protégé ne sont
  exposés.
- [ ] `rollback.json` garde l'identifiant du volume caché après son montage :
  trace locale de son existence.

## 3. Performances et robustesse des écritures

- [ ] **[confirmé : lenteur]** Les écritures sont très lentes (688 s pour
  les trois sondes). Cause probable, non mesurée : recalcul complet de
  l'arbre de Merkle (lecture de tous les slots utilisés) à chaque flush et à
  chaque montage, alors que le commentaire annonce O(1).
  → Mise à jour incrémentale du chemin feuille → racine ; corriger le
  commentaire.
- [ ] Aucun `fsync` ni écriture atomique : une coupure pendant un flush peut
  corrompre le conteneur.
- [ ] `free_slot` ignore l'erreur de `wipe`.
- [ ] `SLOT_PAYLOAD_CAPACITY = SLOT_SIZE - 36` est faux : le surcoût réel est
  de 52 octets (48 + 4), 115 en Triple (111 + 4).
- [ ] Un mauvais mot de passe coûte jusqu'à 8 Argon2, plus ceux du volume
  caché.

## 4. Sécurité

- [ ] Révoquer un destinataire ne change pas `K_master` : celui qui l'a déjà
  extraite garde l'accès. → Rotation de `K_master` à la révocation.
- [ ] AAD des slots destinataires constante : la lier au conteneur et à
  l'index du slot.
- [ ] Champs d'en-tête en clair non authentifiés.
- [x] Sel de 64 octets de l'en-tête externe : documenté comme aléatoire
  (format v2).
- [ ] Fichiers `.key` : écrits puis passés en `chmod 600`, donc brièvement
  lisibles selon l'umask. → Les créer directement en 0600.
- [ ] En-tête public d'une clé protégée non authentifié. → Le mettre en AAD
  (`PROTECT_AAD` est constante).
- [ ] Mémoire : `TripleKeys`, clés de slot, `as_array_32`, textes clairs et
  secrets intermédiaires (X25519, ML-KEM) non effacés.
- [ ] Échec de `mlock` ignoré ; pas de `MADV_DONTDUMP`.
- [ ] Côté Qt, les mots de passe restent dans des `QString` jamais effacées.
- [ ] Anti-rollback : `rollback.json` écrit de façon non atomique ; un
  fichier illisible fait perdre silencieusement toutes les références.
  Conséquence visible : les tests anti-rollback (`rollback_detected_…`,
  `reset_rollback_…`) échouent de temps en temps quand les tests tournent en
  parallèle, car ils partagent `~/.config/venom/rollback.json`.
- [ ] `HOME` n'existe pas sous Windows (rollback, magasin de clés).
- [ ] Dépendances crypto en versions RC (`chacha20poly1305 0.11.0-rc.3`,
  `eax`, `deoxys`) : passer à des versions stables ou épingler précisément.

## 5. FFI et GUI

- [ ] **[confirmé]** `cargo clippy --workspace --all-targets` échoue : 14
  erreurs dans `vnmcore-ffi` (fonctions publiques qui déréférencent des
  pointeurs bruts sans être `unsafe`).
- [ ] `cstr()` renvoie un `&'static str` : durée de vie mensongère.
- [ ] `size_mb * 1024 * 1024` peut déborder.
- [ ] `~/.config` codé en dur alors que la doc parle de `XDG_CONFIG_HOME`.
- [ ] `on_mounted` est émis avant que le montage FUSE ait réussi :
  l'interface affiche « monté » puis une erreur.
- [ ] `mountWithPassword` et `mountWithKey` dupliquent 20 lignes de
  connexions de signaux.
- [ ] `vnm_unmount` renvoie toujours `false` sous Windows.
- [ ] `winfsp.rs` ne compile plus : il utilise `FileBlock.next_slot`, ancien
  format de fichier (avant `data_slots` / `index_chain`). Les accès aux
  dossiers ont été portés sur le chaînage, pas la partie fichiers.

## 6. Propreté, documentation, CI

- [x] `create()` : bloc de commentaires de réflexion et code mort retirés
  (`encode_header_with_password`, version 3).
- [ ] Documentation incohérente : tailles de slots 176/192/113, offsets
  16376 contre 16632, 43 tests annoncés pour 35 réels.
- [ ] Ajouter une CI GitHub Actions : build, tests, clippy, `cargo audit`.

## Ordre conseillé

1. Section 1 (gros fichiers, gros dossiers) : c'est ce qui casse à l'usage.
2. Section 2 (volume caché).
3. Section 3 (Merkle incrémental, `fsync`, écritures atomiques).
4. Section 4 (rotation de `K_master`, AAD liées, effacement mémoire).
5. Sections 5 et 6.

Les étapes 1 à 4 changent le format sur disque : les regrouper dans une
seule version de format (v2), avec lecture des conteneurs v1 pour migrer.
