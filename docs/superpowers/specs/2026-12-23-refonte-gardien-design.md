# Refonte de l'interface : le gardien

Date : 23 décembre 2026. Statut : validé et réalisé en version 1.9.0.
Maquettes : <https://claude.ai/artifact/LUNvqoUv9QMziHu21PEvx8> (page « Le gardien », lien privé).

## Intention

Quand on ouvre le popup, on doit savoir en une seconde si le dernier fichier est sûr et si la surveillance tourne. Aujourd'hui, un fichier à 41 détections ressemble presque à un fichier sain, et un scan en cours, une erreur ou une clé manquante ne se voient pas du tout.

La refonte garde le pixel art orange et blanc, orange et noir, et le pousse plus loin : un personnage, le gardien, change d'expression et de décor selon la situation, et dit en une phrase ce qui se passe et quoi faire.

## Ce qui est décidé

Choisi par le mainteneur :

- garder le pixel art ;
- la piste C, « Le gardien », pour le popup.

Proposé ici puis validé le même jour : tout le reste, y compris les points marqués **[proposition]**, et la correction du filtre de fichiers sensibles. Les précisions apportées pendant la réalisation sont dans le plan, `docs/superpowers/plans/2026-12-23-refonte-gardien.md`.

## Objectifs

- Popup, page d'options et guide de premier lancement dans le même style.
- Tous les états visibles dans le popup : danger, suspect, analyse en cours, échec, rien à signaler, premier usage, pause, clé manquante.
- Ne plus jamais afficher en vert un fichier qui n'a pas été vérifié.
- Les 8 langues restent complètes, en clair et en sombre.

## Hors périmètre

- Les seuils de verdict : dangereux à partir de 10 % de détections, suspect au-dessus de 0. Inchangés.
- Le circuit de vérification (cache, empreinte, envoi, attente du verdict), les limites de l'API et les permissions. Inchangés.
- Un bouton « Réessayer » après un échec.

## À éviter

- Un gardien bavard ou des blagues dans un moment de danger. Il énonce le fait, puis l'action.
- Une animation permanente. Seule la barre d'analyse bouge.
- Un chiffre ambigu. C'est ce qui a éliminé Pixelify Sans (7 lu comme 1) et Handjet en gras (0 lu comme 8).

## Approches envisagées

| Piste | Principe | Pourquoi oui, pourquoi non |
|---|---|---|
| A. Tableau des scores | Liste compacte, le fichier dangereux en bloc rouge | La plus rapide à lire, peu de personnalité |
| B. Inventaire | Grille de 20 cases | Ludique, mais les noms sont cachés avant le clic |
| **C. Gardien** (retenue) | Personnage, phrase, puis liste | Répond tout de suite à la question ; prend environ un tiers de la hauteur |

## Le popup

500 × 600 px. En haut, la scène ; en dessous, la liste qui défile.

### La scène

Hauteur minimale de 228 px, qui grandit si le texte est long (russe, allemand). Elle contient le nom de l'extension, les boutons pause et options, le gardien et sa bulle : un titre, une phrase, et au plus un bouton.

Un seul état est affiché. Le premier qui correspond, dans cet ordre, l'emporte :

| Priorité | État | Condition | Décor | Titre | Bouton |
|---|---|---|---|---|---|
| 1 | `cle` | aucune clé API | jaune | Il manque ta clé API | Ajouter ma clé |
| 2 | `danger` | un fichier dangereux pas encore consulté | rouge | Ne l'ouvre pas | Voir le détail |
| 3 | `pause` | surveillance en pause | brun | Surveillance en pause | Reprendre |
| 4 | `scan` | au moins une analyse en cours | orange | Analyse de {fichier} | aucun, barre animée |
| 5 | `suspect` | un fichier suspect pas encore consulté | jaune | Vérifie avant de l'ouvrir | Voir le détail |
| 6 | `echec` | le dernier fichier n'a pas pu être vérifié | brun | Fichier pas vérifié | aucun |
| 7 | `non_envoye` | le dernier fichier n'a pas été envoyé | orange | Fichier pas envoyé | aucun |
| 8 | `vide` | historique vide | orange | Prêt à surveiller | aucun |
| 9 | `ok` | sinon | orange | Rien à signaler | aucun |

**[proposition]** Une alerte reste affichée tant que son détail n'a pas été ouvert, par le bouton ou en dépliant la ligne. Elle ne disparaît donc pas parce qu'un autre fichier sain est arrivé ensuite. S'il y en a plusieurs, le gardien montre la plus récente, puis la suivante.

Si plusieurs analyses sont en cours, le titre devient « Analyse de {n} fichiers ».

Le nom du fichier a sa propre ligne dans la bulle, sous le titre. Il est coupé s'il est trop long, et la phrase reste traduisible sans accord.

### La liste

Une ligne par fichier : pastille de verdict, nom, verdict et âge (« Suspect, hier »), score à droite. L'âge est calculé avec `Intl.RelativeTimeFormat`, donc sans chaîne à traduire ; la date complète reste en infobulle.

| Verdict | Pastille | Texte |
|---|---|---|
| dangereux | crâne sur rouge | Dangereux |
| suspect | panneau sur jaune | Suspect |
| 0 détection | coche sur vert | Rien détecté |
| non envoyé | cadenas sur pêche | Pas envoyé, nom sensible / inconnu / trop gros |
| non vérifié | point d'interrogation sur pêche | Pas vérifié, {cause} |

« Rien détecté » remplace « Fichier sûr » : zéro détection n'est pas une garantie. Les notifications suivent le même vocabulaire.

Une ligne se déplie au clic et montre :

- **un carré par antivirus**, 35 par rangée, allumé s'il signale le fichier (rouge si dangereux, jaune si suspect). Seuls les résultats `malicious` allument un carré, comme pour le score ;
- « Signalé par {n} antivirus sur {total} » ;
- la liste des antivirus qui signalent le fichier et le nom donné. **[proposition]** Les dizaines d'antivirus qui n'ont rien trouvé ne sont plus listés : ils restent dans le rapport complet ;
- le lien vers le rapport VirusTotal.

Pour un fichier non envoyé ou non vérifié, le dépliant explique pourquoi en une phrase.

« Vider l'historique » passe de l'en-tête au bas de la liste. La confirmation s'affiche dans la bulle du gardien, plus dans une boîte de dialogue du navigateur.

Le popup se met à jour en direct (`storage.onChanged`) s'il reste ouvert pendant une analyse.

## Les options

En haut, le gardien résume : « Tout est prêt », « Il manque ta clé API » ou « Surveillance en pause ». En dessous, les trois réglages, puis une colonne d'informations (limites du compte gratuit, données, code source) qui passe sous les réglages quand la fenêtre est étroite.

1. **Clé API.** Enregistrée : « Elle se termine par 3f9a », avec Remplacer et Supprimer. **[proposition]** On n'affiche plus que les 4 derniers caractères, contre 16 aujourd'hui. Absente : le lien pour l'obtenir, le champ, Enregistrer. La validation actuelle et ses messages d'erreur sont conservés ; ils s'affichent sous le champ et restent jusqu'à la saisie suivante. La suppression se confirme dans la bulle.
2. **Fichiers inconnus de VirusTotal.** L'interrupteur « Mode vérification seule » devient un choix entre « Les envoyer pour analyse » et « Ne jamais les envoyer », avec la conséquence écrite dessous. Même réglage enregistré (`lookup_only`), les choix existants sont conservés.
3. **Thème.** Clair ou sombre, deux choix au lieu d'un interrupteur.

## Le guide de premier lancement

Il remplace les bulles posées par-dessus la page d'options. Quatre écrans pleine page, où l'on fait la chose au lieu de la lire :

1. **La clé** : les trois étapes et le champ. « Vérifier la clé » la valide pour de bon avant d'avancer.
2. **L'avertissement sur les données**, décor rouge et gardien en alerte : les fichiers envoyés deviennent publics, le filtre peut se tromper, la surveillance peut être mise en pause. On avance avec « J'ai compris ».
3. **Les fichiers inconnus** : le même choix que dans les options. Rien n'est coché d'avance : sans choix, « Continuer » affiche « Choisis une des deux options » au lieu d'avancer.
4. **C'est prêt** : comment ouvrir le popup et mettre en pause, puis le thème.

« Passer le guide » reste possible et laisse les réglages par défaut. Depuis la première étape, il mène d'abord à l'avertissement : par défaut les fichiers inconnus sont envoyés, donc rendus publics, et personne ne doit l'apprendre après coup. Le guide s'ouvre toujours via `first_install`.

L'avertissement était réduit à une ligne dans la première version de ce document. Il a été rétabli à la demande du mainteneur, avec l'encart rouge de la page d'options.

## L'icône

**[proposition]** L'icône actuelle est un rond bleu « VT », sans lien avec l'interface. Elle devient la tête du gardien, éveillée ou endormie en pause. La grille de 16 × 16 donne des pixels nets à 16, 32, 48 et 128 px. Elle sert aussi aux notifications. Si le mainteneur préfère garder l'icône connue sur le catalogue Mozilla, cette partie se retire sans toucher au reste.

## Style

| Jeton | Clair | Sombre |
|---|---|---|
| fond | `#ffffff` | `#140a02` |
| fond doux | `#fff2e3` | `#241305` |
| trait | `#ffd9b3` | `#4a2a0c` |
| encre | `#2b1704` | `#ffe3c2` |
| encre douce | `#7d4f22` | `#cfa070` |
| orange / mur | `#ff7a00` / `#d96200` | `#ff8c1f` / `#c96200` |
| texte sur orange | `#2b1704` | `#140a02` |
| rouge / mur | `#c62828` / `#8e1717` | `#cf2e2e` / `#7d1414` |
| jaune / mur | `#ffc21a` / `#e39a00` | idem |
| brun / mur | `#6b5138` / `#543d28` | idem |
| vert | `#2fb457` | `#35d465` |
| texte rouge | `#c62828` | `#ff8a7d` |

- Le texte sur orange passe du blanc au brun foncé, pour le contraste.
- Aucune ombre, aucun arrondi. Les coins sont crantés de 4 px (`clip-path`).
- Police : **Jersey 10** pour l'alphabet latin, **Handjet** (graisse 800) pour le cyrillique. Licence OFL, embarquées dans `fonts/` avec leurs licences (environ 30 Ko). Aucun texte sous 17 px. Pas de gras simulé.
- Tutoiement en français, comme aujourd'hui. Phrases courtes, sans capitales forcées ni préfixe du type « [ERREUR] ».

### Accessibilité

Vrais boutons et vrais champs, focus visible, `aria-expanded` sur les lignes, bulle en `aria-live="polite"`, gardien décoratif, puisque la bulle dit la même chose. Texte à 4,5:1 au moins. La couleur n'est jamais seule à porter le verdict. L'animation s'arrête avec `prefers-reduced-motion`.

## Changements techniques

Le projet n'a ni dépendance ni étape de construction, et ça reste vrai.

| Fichier | Changement |
|---|---|
| `theme.css` (nouveau) | jetons, polices, coins crantés, boutons ; partagé par les deux pages |
| `pixels.js` (nouveau) | grilles et rendu SVG du gardien et des icônes ; remplace `icons.js` |
| `etat.js` (nouveau) | fonction pure : données enregistrées → état du gardien ; et classement d'un résultat en verdict |
| `popup.*`, `options.*` | réécrits |
| `history.js` | accepte les échecs |
| `background.js` | suit les analyses en cours, enregistre les échecs |
| `utils.js` | `t()` accepte des valeurs (nom de fichier, nombre) |
| `_locales/*` | nouvelles chaînes, retrait des inutilisées |
| `icons/*`, `manifest.json`, `README.md` | icônes, version 1.9.0, présentation |

**Analyses en cours.** Une entrée `vt_active_<id du téléchargement>` `{filename, startedAt}` est créée au début de la vérification et retirée à la fin, quelle que soit l'issue. Si l'analyse passe en attente de verdict (`vt_poll_*`), l'entrée reste jusqu'au verdict. Au démarrage de l'extension, une entrée sans attente associée est une analyse interrompue : elle est retirée et enregistrée comme échec.

**Échecs.** Toute sortie en erreur qui n'envoie aujourd'hui qu'une notification passe par une seule fonction, qui notifie et ajoute à l'historique `{skipped: true, reason: 'failed', cause}`. Causes : `network`, `timeout`, `auth`, `quota`, `empty`, `interrupted`, `server`. Deux cas gardent leur propre traitement : un fichier trop gros reste « Pas envoyé, trop gros » (`too_large`, y compris au-delà de 512 Mo et sur un refus 413 de VirusTotal), et l'absence de clé a son propre état.

**Résultat sans moteur.** `totalEngines === 0` est classé « Pas vérifié », y compris pour les anciennes entrées et pour le titre des notifications.

**Alertes consultées.** Un champ `seen: true` est posé sur l'entrée de l'historique à l'ouverture de son détail. Les entrées d'avant la mise à jour sont considérées comme consultées, pour ne pas ressortir de vieilles alertes : on enregistre la date de mise à jour et on ignore ce qui la précède.

**Pluriels.** Le russe et le polonais ont plusieurs formes. Chaque langue emploie une tournure qui ne s'accorde pas avec le nombre : « Signalé par 1 antivirus sur 70 », « Обнаружений: 41 из 70 ».

**Compatibilité.** L'historique, la clé, le thème et le mode vérification seule existants sont repris tels quels.

## Vérification

- `node --test`, sans dépendance : ordre de priorité des états, classement des verdicts (0/0, 1/70, 7/70, anciennes entrées), alertes consultées, cycle de vie d'une analyse, un échec par cause.
- Contrôle que les 8 fichiers de langue ont les mêmes clés et qu'aucune clé utilisée ne manque.
- Captures du popup et des options dans chaque état, en clair et en sombre, en français, allemand et russe, pour repérer les débordements.
- `web-ext lint`.
- Essai réel dans Firefox par le mainteneur : la capture automatique tourne sous Chromium, pas sous Firefox.

## Laissé au développeur

Le découpage interne des fichiers, le nom des classes et des clés de langue, la façon de générer les PNG, et la formulation exacte des chaînes hors français.

## Annexe : les grilles

`K` encre, `F` blanc, `P` ombre pêche `#ffc48a`, `A` orange `#ff7a00`, `.` transparent.

Corps, 16 × 19. Les lignes `x` reçoivent les 6 lignes du visage. L'icône reprend les 16 premières lignes.

```
.......KK.......
.KKKKKKAAKKKKKK.
KAAAAAAAAAAAAAAK
KAAAAAAAAAAAAAAK
KxxxxxxxxxxxxPPK   × 6
KFFFFFFFFFFFFPPK
.KFFFFFFFFFFPPK.
..KFFFFFFFFPPK..
...KFFFFFFPPK...
....KFFFFPPK....
.....KKKKKK.....
.....KK..KK.....
.....KK..KK.....
....KKK..KKK....
```

Visages, 12 × 6 :

```
ok            danger        suspect       echec         scan          pause         cle
FFFFFFFFFFFF  FKKFFFFFFKKF  FFKKFFFFFFFF  FFFFFFFFFFFF  FFFFFFFFFFFF  FFFFFFFFFFFF  FFFFFFFFFFFF
FFKKFFFFKKFF  FFKKFFFFKKFF  FFFFFFFFKKFF  FFKKFFFFKKFF  FFFFKKFFFKKF  FFFFFFFFFFFF  FFKKFFFFKKFF
FFKKFFFFKKFF  FFKKFFFFKKFF  FFKKFFFFKKFF  FFKKFFFFKKFF  FFFFKKFFFKKF  FKKKFFFFKKKF  FFKKFFFFKKFF
FFFFFFFFFFFF  FFFFFFFFFFFF  FFKKFFFFKKFF  FFFFFFFFFFFF  FFFFFFFFFFFF  FFFFFFFFFFFF  FFFFFFFFFFFF
FFKFFFFFFKFF  FFFFKKKKFFFF  FFFFFFFFFFFF  FFFKKFFKKFFF  FFFFFFFFFFFF  FFFFFFFFFFFF  FFFKKKKKKFFF
FFFKKKKKKFFF  FFFFKKKKFFFF  FFFFKKKKKFFF  FFKFFKKFFKFF  FFFFFKKKKFFF  FFFFFKKFFFFF  FFKFFFFFFKFF
```

`vide` reprend le visage `ok`. Pictogrammes, 9 × 9 (engrenage : 11 × 11) :

```
coche      crâne      panneau    cadenas    question   pause      lecture    engrenage
.........  .KKKKKKK.  ....K....  ..KKKKK..  ..KKKKK..  .........  .KK......  ....KKK....
........K  KKKKKKKKK  ...KKK...  ..K...K..  .KK...KK.  .KKK.KKK.  .KKKK....  .KK.KKK.KK.
.......KK  K..KKK..K  ...K.K...  ..K...K..  ......KK.  .KKK.KKK.  .KKKKKK..  .KKKKKKKKK.
K.....KK.  K..KKK..K  ..KK.KK..  KKKKKKKKK  .....KK..  .KKK.KKK.  .KKKKKKK.  ..KKK.KKK..
KK...KK..  KKKK.KKKK  ..KK.KK..  KKKK.KKKK  ....KK...  .KKK.KKK.  .KKKKKKKK  KKKK...KKKK
.KK.KK...  .KKKKKKK.  .KKKKKKK.  KKKK.KKKK  ....KK...  .KKK.KKK.  .KKKKKKK.  KKK.....KKK
..KKK....  .K.K.K.K.  .KKK.KKK.  KKKKKKKKK  .........  .KKK.KKK.  .KKKKKK..  KKKK...KKKK
...K.....  .K.K.K.K.  KKKKKKKKK  KKKKKKKKK  ....KK...  .KKK.KKK.  .KKKK....  ..KKK.KKK..
.........  .........  .........  .........  ....KK...  .........  .KK......  .KKKKKKKKK.
                                                                             .KK.KKK.KK.
                                                                             ....KKK....
```
