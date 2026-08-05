# Branche `alpha` — correction du scan sur les mauvais octets

> ## ⛔ VERDICT : l'approche ne fonctionne pas. Ne pas fusionner.
>
> `webRequest.filterResponseData()` **ne peut pas observer un téléchargement**.
> Vérifié en Firefox réel sur trois fichiers distincts. Le reste de ce document
> décrit l'expérience et ce qu'elle a appris ; voir « Résultat de l'essai réel »
> pour la démonstration.
>
> Ce qui reste valable et réutilisable : `sha256.js` (SHA-256 incrémental,
> conforme sur 424 cas) et le constat de départ, qui lui est bien réel.

Branche expérimentale, partie de `main`.

## Le problème corrigé

L'extension ne lisait pas le fichier téléchargé : elle **re-téléchargeait
l'URL** (`fetch(url, {credentials: 'include'})`) et analysait cette seconde
réponse.

Conséquence : rien ne garantissait que les octets analysés soient ceux écrits
sur le disque. Un serveur pouvait servir un malware au navigateur, puis un
fichier propre à la requête de l'extension — détectable par le timing, le
`Referer`, l'absence de jeton à usage unique, ou simplement en servant deux
contenus différents. L'utilisateur voyait « fichier sain » pour un fichier
jamais analysé.

Le re-téléchargement rejouait aussi la requête **avec les cookies de
l'utilisateur, vers n'importe quel domaine** (`<all_urls>`).

## L'approche

Hacher les octets **pendant** leur descente vers le disque, via
`webRequest.filterResponseData()` (spécifique à Firefox). Le hash porte alors,
par construction, sur le fichier réel. Plus aucune seconde requête.

- `sha256.js` — SHA-256 incrémental. WebCrypto ne sait pas hacher en flux
  (`digest()` exige le message entier) ; il fallait une implémentation
  `update()`/`digest()`. Conforme à `node:crypto` sur 424 cas, y compris
  au-delà de 512 Mio où la longueur déborde un entier 32 bits.
- `downloadCapture.js` — interception en deux temps, détection des
  téléchargements, bufferisation plafonnée, corrélation avec
  `downloads.onChanged`.
- `background.js` — le re-téléchargement a disparu.

### Effets de bord favorables

- **Mémoire** : le hachage coûte désormais 64 octets quelle que soit la taille
  du fichier. L'ancien code bufferisait le blob entier (jusqu'à 512 Mo) puis le
  dupliquait via `arrayBuffer()`, soit ~1 Go de pointe. La limite de 512 Mo
  au-delà de laquelle un fichier n'était plus vérifié du tout disparaît.
- **CSP** : `connect-src` passe de `https://www.virustotal.com https://*` à
  `https://www.virustotal.com` seul. Le `https://*` rendait la restriction
  décorative ; l'extension ne joignant plus que VirusTotal, il devient inutile.

### Ce qui est refusé volontairement

Quand aucun flux n'a pu être observé (fichier servi depuis le cache HTTP,
reprise de téléchargement, source non-HTTP), l'extension affiche **« Fichier
non vérifié »** et n'analyse rien. Elle ne retombe **jamais** sur le
re-téléchargement : un verdict « sain » calculé sur d'autres octets serait pire
que pas de verdict du tout.

## Ce qui est testé, et ce qui ne l'est pas

`node tests/sha256.test.js` (424 cas, `VT_SLOW=1` pour le cas > 512 Mio)
`node tests/downloadCapture.test.js` (48 cas)

Les tests de capture s'appuient sur un `StreamFilter` **simulé**. Ils valident
la logique de l'extension — intégrité du pass-through, exactitude du hash,
plafonds mémoire, corrélation, comportement en échec — mais **pas** le
comportement réel de l'API Firefox.

Un bug trouvé par ces tests mérite d'être signalé : `_fail()` déconnectait le
filtre *avant* que le chunk en cours soit réécrit, ce qui faisait **arriver le
fichier tronqué sur le disque**. L'ordre lecture → réécriture → abandon est
maintenant impératif et commenté comme tel dans `downloadCapture.js`.

## Incident du premier essai réel : « Invalid request ID »

La première version accrochait le filtre dans `onHeadersReceived`. En Firefox
réel, une ISO Debian a donné :

```
[Capture] Capture abandonnée (…debian-13.1.0-amd64-netinst.iso) : Invalid request ID
Download event: { error: {…}, id: 2 }   →   current: "interrupted"
```

`onHeadersReceived` tombe à l'instant précis où Firefox déroute la réponse vers
le gestionnaire de téléchargements : le `StreamFilter` n'arrive plus à
s'accrocher au canal, et **le téléchargement lui-même a été interrompu**.

D'où l'architecture actuelle, en deux temps :

1. `onBeforeRequest` — le filtre est accroché **avant** toute décision de
   déroutage ou de lecture du cache. Il ne hache rien, il attend.
2. `onHeadersReceived` — soit c'est un téléchargement et le hachage démarre,
   soit on se retire (`disconnect()`) avant le moindre octet de corps.

Effet secondaire attendu : un filtre posé dès `onBeforeRequest` est aussi créé
avant la tentative de lecture du cache HTTP, ce qui devrait couvrir les
fichiers servis depuis le cache — le cas de l'image qui remontait
« non vérifié ».

Le périmètre est passé de `main_frame + sub_frame + other` à
`main_frame + other` : les sous-cadres ne produisent pas de téléchargements et
n'ont pas à supporter un filtre.

## Protocole de test manuel (à faire dans Firefox)

`about:debugging` → « Charger un module temporaire » → `manifest.json`.

Vérifier dans l'ordre :

0. **Le téléchargement aboutit-il seulement ?** Reprendre l'ISO Debian qui
   s'était interrompue. Elle doit aller à son terme, sans `Invalid request ID`
   dans la console. C'est le préalable à tout le reste.
1. **Intégrité.** Comparer le SHA-256 officiel de cette ISO à celui affiché par
   l'extension. **S'ils diffèrent, tout le reste est sans objet.** Vérifier
   aussi que le fichier s'ouvre correctement.
2. **Réponses compressées.** Télécharger un fichier servi avec
   `Content-Encoding: gzip`. C'est l'hypothèse la plus fragile du dispositif :
   le code suppose que `StreamFilter` délivre les octets **après** décodage,
   donc identiques à ceux écrits sur le disque. Si le hash diverge ici,
   il faut traiter le cas explicitement.
3. **Navigation intacte.** Naviguer normalement une dizaine de minutes. Le
   filtre ne doit s'attacher qu'aux téléchargements ; aucune page ne doit
   blanchir, ralentir ou se tronquer.
4. **Gros fichier** (> 32 Mo) : hash calculé, pas d'upload, mémoire stable.
5. **Formes de téléchargement** : clic sur lien, « Enregistrer la cible sous »,
   lien avec attribut `download`, téléchargement après redirection,
   téléchargement depuis un onglet privé.
6. **Cas « non vérifié »** : re-télécharger un fichier déjà en cache HTTP
   (Ctrl+clic sur le même lien) — doit afficher « non vérifié », pas un faux
   « sain ».
7. **Annulation / coupure réseau** en cours de téléchargement : pas de verdict,
   pas de fuite mémoire (`about:memory`).

## Résultat de l'essai réel : la voie est fermée

Trois fichiers testés en Firefox — une ISO Debian, un asset GitHub
(`7z2602-x64.exe`) via son URL signée, et le lien `github.com` qui y redirige.
Résultat identique à chaque fois, avec le filtre pourtant accroché dès
`onBeforeRequest` :

```
Conclusion : une capture existait mais a ÉCHOUÉ : « Invalid request ID »
             (état capturing, 0 chunks, 0 octets)
```

`état capturing, 0 chunks` est la preuve. Toute la chaîne a fonctionné :

1. `onBeforeRequest` — filtre créé, au plus tôt possible ;
2. `onHeadersReceived` — réponse correctement identifiée comme téléchargement,
   décision `CAPTURER`, filtre armé ;
3. **aucun octet n'arrive jamais**, puis `Invalid request ID`.

Quand Firefox confie une réponse à son gestionnaire de téléchargements, le
canal quitte le circuit `webRequest` et le `StreamFilter` est invalidé. Les
octets ne transitent jamais par l'extension. Aucun déplacement d'écouteur ne
peut y remédier : le filtre est déjà posé au premier point possible du cycle de
vie.

Preuve a contrario, cohérente : la navigation ordinaire n'est pas affectée. Les
pages, elles, passent bien par le filtre — qui s'en retire proprement. Ce qui
échoue est exactement, et seulement, ce qui devient un téléchargement.

### Pistes pour la suite (non explorées)

- **Hôte de messagerie native** — un petit programme local lit le fichier sur
  le disque et le hache. Correct et complet, mais ce n'est plus une simple
  extension : l'utilisateur doit installer un binaire, et la distribution AMO
  s'en trouve nettement compliquée.
- **Assumer le re-téléchargement, mais cesser de mentir** — garder le
  mécanisme actuel de `main` et corriger le *discours* de l'interface :
  « vérification de ce que sert l'URL », et non « votre fichier est sain ». Ne
  coûte rien, ne corrige pas la faille, mais supprime la fausse assurance qui
  en était le vrai danger.
- **Vérification manuelle** — l'utilisateur dépose le fichier dans la page
  d'options. Exact, mais plus automatique.

## Limite structurelle : ce que webRequest ne verra jamais

L'approche ne peut hacher que ce qui **transite par le réseau**. Deux familles
de téléchargements en découlent :

- **Ce qui déclenche une vraie requête** — clic sur un lien de fichier,
  installeur, archive, document. C'est capturable, et c'est précisément ce qui
  intéresse un antivirus.
- **Ce qui n'en déclenche aucune** — « Enregistrer l'image sous… » sur une
  image déjà affichée (les octets viennent du cache), `blob:`, `data:`, reprise
  d'un téléchargement. Rien à intercepter : ces fichiers resteront
  « non vérifiés », quoi qu'on fasse côté `webRequest`.

Un diagnostic (`downloadCapture.diagnose()`, `VT_CAPTURE_DEBUG`) journalise le
type de chaque requête vue et permet de distinguer, pour un téléchargement non
capturé, « aucune requête réseau » de « requête hors périmètre ». **À retirer
avant publication.**

## Points ouverts

- **Permissions.** `webRequest`, `webRequestBlocking` et
  `webRequestFilterResponse` sont scrutées de près par les relecteurs AMO. La
  justification est solide, mais la revue sera plus longue.
- **Bruit potentiel.** Si beaucoup de téléchargements légitimes retombent en
  « non vérifié », il faudra affiner la détection dans `_looksLikeDownload()`
  plutôt que réintroduire le re-téléchargement.
- **Fichiers sensibles.** Leurs octets transitent brièvement en mémoire avant
  d'être jetés par `discardFor()` — jamais hachés, jamais envoyés, jamais
  écrits. C'est une légère régression face à l'ancien code, qui les écartait
  avant de télécharger quoi que ce soit. Les filtrer dès `onHeadersReceived`
  supposerait d'appliquer la liste de mots-clés au nom deviné depuis
  `Content-Disposition`, avec le risque d'un « non vérifié » trompeur.
- Les constats 3 à 22 de la revue de sécurité restent entiers sur cette
  branche, en particulier le filtre de fichiers sensibles (constat n°4) qui
  bloque `video.mp4` ou `guide.pdf` sur le mot-clé `id`.
