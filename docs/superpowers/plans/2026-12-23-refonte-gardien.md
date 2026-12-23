# Refonte « le gardien » et filtre de fichiers sensibles : plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Livrer la version 1.9.0 : popup, options, guide et icônes « gardien », états visibles, et un filtre de fichiers sensibles qui ne bloque plus les fichiers banals.

**Architecture:** La logique décidable sort des pages dans trois fichiers purs, testés sous Node : `filtre.js`, `etat.js`, `suivi.js`. `background.js` enregistre l'avancement et les échecs dans `storage.local`. Le popup et les options ne font que lire `storage.local`, appeler `etat.js` et dessiner avec `pixels.js` et `theme.css`.

**Tech Stack:** JavaScript sans module ni dépendance, WebExtension MV3 Firefox ≥ 142, tests `node --test`.

**Spec:** `docs/superpowers/specs/2026-12-23-refonte-gardien-design.md`

## Global Constraints

- Aucune dépendance, aucune étape de construction, aucune nouvelle permission.
- Chaque fichier expose un objet global et `module.exports`, comme l'existant.
- Aucun `innerHTML` ; tout texte variable passe par `textContent`.
- 8 langues complètes : de, en, es, fr, it, pl, pt, ru. Tutoiement en français. Aucune tournure qui s'accorde avec un nombre.
- Aucun texte sous 17 px. Texte à 4,5:1 au moins. Couleurs : tableau « Style » de la spec.
- Les données existantes (`scan_history`, `vt_api_key_enc`, `darkMode`, `lookup_only`, `scanning_enabled`) restent lisibles.
- Les seuils de verdict ne changent pas : dangereux à partir de 10 %, suspect au-dessus de 0.

## Précisions apportées à la spec

- **Alerte consultée.** Une entrée enregistrée par la nouvelle version porte `seen: false`. Les anciennes n'ont pas ce champ et comptent donc comme consultées : la date de mise à jour devient inutile.
- **Dernier fichier dangereux déjà consulté.** Le gardien ne peut pas dire « Rien à signaler » juste au-dessus. Quand aucune alerte n'est en attente, l'état suit le verdict du dernier fichier, sans bouton.
- **Cause `source`.** L'extension relit le fichier depuis son adresse d'origine ; si le site refuse, la cause est distincte d'une panne réseau.
- **Empreinte non vérifiable.** Aujourd'hui, une erreur réseau pendant la recherche par empreinte est annoncée comme « inconnu ». Quand l'envoi est interdit ou impossible, c'est désormais un échec.

- **Dernier fichier non envoyé.** Un état de plus, `non_envoye` : sourire et dire « Rien à signaler » pour un fichier jamais vérifié serait faux.
- **Fermeture de l'arrière-plan.** Constaté dans Firefox 162 : le script est fermé après 30 s sans événement, même pendant une requête. Une analyse en cours le maintient désormais éveillé, et si Firefox le ferme quand même, l'analyse est retrouvée au réveil.

## Le filtre

Le filtre d'origine cherche ses mots n'importe où dans le nom : `id` bloque `video.mp4`. Règles retenues :

1. **Un programme n'est jamais bloqué** (`exe msi msix appx bat cmd com scr pif ps1 vbs vbe js jse wsf hta jar apk xapk dmg pkg deb rpm appimage sh run xpi crx dll`). Ce n'est pas un document personnel, et `facture.pdf.exe` est justement un piège classique qu'il faut analyser.
2. **Une extension de secret est toujours bloquée** (`kdbx kdb p12 pfx pem ppk jks keystore ovpn env wallet 1pux`).
3. **Mots entiers.** Le nom est découpé sur les séparateurs, les changements de casse et entre lettres et chiffres, sans accents.
4. **Deux niveaux.** Les mots francs (`iban`, `passeport`, `bancaire`, `privé`) bloquent tous les autres types. Les mots ambigus (`id`, `card`, `account`, `health`) ne bloquent que les documents et les images, pas les archives, vidéos, sons ou icônes.
5. **Les 8 langues de l'interface**, plus seulement le français et l'anglais.

## Review Focus

- Nom de fichier en cyrillique ou avec accents décomposés (macOS) : reconnu comme les autres.
- Nom très long sans espace : tronqué dans la liste, coupé proprement dans la bulle, sans débordement.
- Deux téléchargements qui finissent en même temps : les deux apparaissent dans l'historique.
- Firefox ferme le script d'arrière-plan pendant une analyse : le fichier finit en « analyse interrompue », pas en analyse éternelle.
- Historique d'une ancienne version (sans `id`, `seen`, avec `totalEngines: 0`) : affiché sans erreur ni fausse alerte.

---

### Task 1: Filtre de fichiers sensibles

**Files:** Create `filtre.js`, `tests/filtre.test.js`. Modify `background.js`, `manifest.json`.

**Interfaces — Produces:** `VTFiltre.motSensible(nom: string): string | null` (le mot ou l'extension reconnu, tel qu'à afficher ; `null` si rien).

- [x] Écrire les tests, les voir échouer.
  - `null` : `video-tuto.mp4`, `android-studio.exe`, `guide.pdf`, `nvidia-driver.exe`, `facture.pdf.exe`, `invoice_2026.js`, `Hybride.pdf`, `comics.cbz`, `cb750-manual.pdf`, `CVE-2026-1234.pdf`, `id3-tag-editor.zip`, `LICENSE.txt`, `card-game.zip`, `end-credits.mp4`, `Steuerung.pdf`, `scribe.pdf`, `taxi.png`, `''`, `undefined`.
  - non `null` : `releve_bancaire_novembre.pdf`, `carte-identite.jpg`, `Carte d'identité.pdf`, `CarteIdentite.png`, `RIB_2026.pdf`, `RIB2026.pdf`, `facture 12.pdf`, `passport.png`, `declaration_2026.pdf`, `ID_front.jpg`, `id1.png`, `private.zip`, `mes-factures.zip`, `coffre.kdbx`, `.env`, `Kontoauszug_Mai.pdf`, `Personalausweis.jpg`, `Gehaltsabrechnung.pdf`, `nómina-enero.pdf`, `busta paga.pdf`, `dowód osobisty.jpg`, `паспорт.jpg`, `счёт.pdf`.
  - formes composée et décomposée de `santé.pdf` : même résultat.
- [x] Implémenter, brancher dans `background.js` à la place de `SENSITIVE_KEYWORDS` et `containsSensitiveKeywords`, charger avant `background.js`.
- [x] `node --test tests/` : tout passe. Commit.

### Task 2: Verdict et état du gardien

**Files:** Create `etat.js`, `tests/etat.test.js`.

**Interfaces — Produces:**
- `VTEtat.classer(entree): 'danger' | 'suspect' | 'ok' | 'non_envoye' | 'non_verifie'`
- `VTEtat.choisir({ cle: boolean, surveille: boolean, historique: Array, actifs: Array }): { etat, entree, nouvelle: boolean, actifs: number }`, `etat` parmi `cle danger pause scan suspect echec vide ok`.

- [x] Tests : 0/0 → `non_verifie` ; 1/70 et 6/70 → `suspect` ; 7/70 → `danger` ; 0/70 → `ok` ; `skipped` sans `reason` → `non_envoye` ; `reason: 'failed'` → `non_verifie` ; ordre de priorité, un test par paire voisine ; danger non vu plus ancien qu'un fichier sain → `danger` avec cette entrée ; danger vu en tête → `danger`, `nouvelle: false` ; ancienne entrée dangereuse sans `seen`, suivie d'un fichier sain → `ok`.
- [x] Implémenter. Tests verts. Commit.

### Task 3: Historique et suivi des analyses

**Files:** Create `suivi.js`, `tests/faux-navigateur.js`, `tests/historique.test.js`, `tests/suivi.test.js`. Modify `history.js`.

**Interfaces — Produces:**
- `scanHistory.save(resultat)` : ajoute `id: string`, `seen: false`, garde `cause` et `keyword` ; les écritures simultanées se suivent.
- `scanHistory.marquerVue(id): Promise<void>`
- `suivi.debut(idTelechargement, filename)`, `suivi.fin(idTelechargement)`, `suivi.liste(): Promise<Array<{id, filename, startedAt}>>`, `suivi.interrompus(): Promise<Array>` qui retire et renvoie les analyses d'une session précédente sans `vt_poll_*` associé. Clés `vt_active_<id>`.

- [x] Tests : deux `save` simultanés → deux entrées ; 21 entrées → 20 ; `marquerVue` ne touche que son entrée ; une analyse de la session courante n'est pas « interrompue » ; une analyse d'une autre session l'est, sauf si un `vt_poll_*` porte le même `itemMeta.id`.
- [x] Implémenter. Tests verts. Commit.

### Task 4: Arrière-plan

**Files:** Modify `background.js`, `utils.js`, `manifest.json`. Create `tests/background.test.js`.

**Interfaces — Consumes:** tâches 1 à 3. **Produces:** entrées `{skipped: true, reason: 'failed', cause}`, `cause` parmi `source network timeout auth quota empty interrupted server` ; message `{type: 'vt_reveil'}` accepté ; `VTUtils.t(cle, valeurs?)`.

- [x] Tests, avec `fetch` et `browser` simulés : fichier connu → verdict, suivi vidé ; site qui refuse → `source` ; fichier vide → `empty` ; envoi 401 → `auth`, 429 → `quota`, 413 → `too_large`, 500 → `server` ; réseau coupé pendant l'envoi → `network` ; vérification seule et recherche en panne → `network`, jamais `lookup_only` ; envoi accepté → suivi conservé et alarme créée ; nom sensible → aucune requête réseau ; clé absente → rien dans l'historique.
- [x] Une seule fonction `echec(meta, cause)` notifie et enregistre. `VTEtat.classer` remplace les trois calculs de verdict des notifications.
- [x] Tests verts. Commit.

### Task 5: Style, dessins, polices et icônes

**Files:** Create `theme.css`, `pixels.js`, `fonts/*`, `tests/pixels.test.js`. Replace `icons/*.png`. Delete `icons.js`.

**Interfaces — Produces:** `VTPixels.icone(nom, taille): SVGElement`, `VTPixels.gardien(humeur, echelle, libelle): SVGElement`, `VTPixels.grilleTete(humeur): string[]` ; classes CSS communes.

- [x] Test : chaque grille est rectangulaire (gardien 16 × 19, tête 16 × 16, icônes 9 × 9, engrenage 11 × 11).
- [x] Implémenter, générer les PNG 48 et 128 actifs et en pause. Tests verts. Commit.

### Task 6: Langues

**Files:** Modify `_locales/*/messages.json`. Create `tests/langues.test.js`.

- [x] Tests : mêmes clés et mêmes valeurs à insérer dans les 8 langues ; toute clé utilisée dans le code existe ; toute clé définie est utilisée ; aucun message vide.
- [x] Écrire les chaînes. Commit avec les tâches 7 et 8, dont elles dépendent.

### Task 7: Popup

**Files:** Rewrite `popup.html`, `popup.css`, `popup.js`.

- [x] Scène, liste, dépliant, vidage confirmé dans la bulle, mise à jour en direct qui garde les lignes ouvertes et le focus.
- [x] Captures dans chaque état, clair et sombre, en fr, de et ru : aucun débordement.

### Task 8: Options et guide

**Files:** Rewrite `options.html`, `options.css`, `options.js`. Create `cle.js`, `guide.js`.

**Interfaces — Produces:** `VTCle.valider(valeur): Promise<{enregistree: boolean, verifiee: boolean, message: string}>`, `message` étant une clé de langue.

- [x] Options : clé, fichiers inconnus, thème, état du gardien. Guide en trois étapes, ouvert par `first_install`.
- [x] Captures larges et étroites, clair et sombre, en fr, de et ru.

### Task 9: Vérification et livraison

**Files:** Modify `README.md`, `manifest.json` (1.9.0), la spec (précisions ci-dessus).

- [x] `node --test tests/`, `web-ext lint`.
- [x] Extension chargée dans un vrai Firefox : guide, clé, téléchargement réel, verdict affiché. VirusTotal est simulé, faute de clé.
- [x] Revue du diff complet. Commit et push.
