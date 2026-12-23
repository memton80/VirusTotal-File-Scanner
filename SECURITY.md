# Politique de sécurité

*[English version below](#security-policy)*

VirusTotal File Scanner s'occupe de vos téléchargements et de votre clé API. Si vous trouvez une faille, dites-le-nous en privé : elle pourra être corrigée avant d'être exploitée.

## Signaler une faille

**N'ouvrez pas d'issue publique pour une faille de sécurité.** Elle serait visible par tous avant le correctif.

1. Ouvrez l'onglet [Security](https://github.com/memton80/VirusTotal-File-Scanner/security) du dépôt.
2. Cliquez sur « Report a vulnerability ».
3. Décrivez le problème. Seuls le mainteneur et vous y aurez accès.

Pour aller plus vite, indiquez :

- la version de l'extension et celle de Firefox ;
- les étapes pour reproduire le problème ;
- ce qu'une personne malveillante pourrait en faire.

**Ne joignez jamais votre clé API ni un document personnel**, même dans un signalement privé.

## Ce que vous pouvez attendre

- Vous êtes tenu au courant de l'avancement de la correction.
- Votre découverte vous est créditée publiquement une fois la faille corrigée, sauf si vous préférez rester anonyme.

En échange, merci de ne rien publier avant la sortie du correctif.

## Versions suivies

Les correctifs sont publiés dans la dernière version disponible sur le [catalogue de Firefox](https://addons.mozilla.org/fr/firefox/addon/virustotal-file-scanner/). Vérifiez que le problème existe toujours dans celle-ci avant de le signaler.

## Ce que l'extension protège, et ses limites

- **Votre clé API** est chiffrée sur votre ordinateur et n'est transmise qu'à VirusTotal. Une personne qui contrôle entièrement votre session ou votre profil Firefox peut malgré tout la retrouver.
- **Vos fichiers** ne sont envoyés que s'ils sont inconnus de VirusTotal, et un réglage permet de l'interdire. Un fichier envoyé devient public.
- **Vos documents personnels** sont reconnus à leur nom. Ce filtre réduit les risques, il ne les supprime pas.
- **Vos données** ne servent à aucune statistique ni à aucun suivi. L'extension contacte VirusTotal, et le site d'où vient le fichier pour le relire.

## Faille ou simple problème ?

| À signaler en privé | À signaler dans les [issues](https://github.com/memton80/VirusTotal-File-Scanner/issues) |
|---|---|
| La clé API peut être lue ou transmise ailleurs | Un nom de fichier mal reconnu par le filtre |
| Un fichier est envoyé malgré « Ne jamais les envoyer » | Un fichier sain signalé par un antivirus |
| Un site ou un nom de fichier peut faire exécuter du code | Un affichage incorrect, une traduction à corriger |
| Un fichier dangereux est affiché comme sûr | Une analyse qui échoue ou qui tarde |

Une faille dans VirusTotal ou dans Firefox se signale directement à leurs équipes.

---

# Security policy

VirusTotal File Scanner handles your downloads and your API key. If you find a vulnerability, tell us privately so it can be fixed before it is exploited.

## Reporting a vulnerability

**Do not open a public issue for a security vulnerability.** Everyone would see it before the fix.

1. Open the repository's [Security](https://github.com/memton80/VirusTotal-File-Scanner/security) tab.
2. Click "Report a vulnerability".
3. Describe the problem. Only you and the maintainer can see it.

To speed things up, include:

- the extension version and the Firefox version;
- the steps to reproduce the problem;
- what a malicious person could do with it.

**Never attach your API key or a personal document**, even in a private report.

## What to expect

- You are kept informed while the fix is being prepared.
- You are publicly credited once the vulnerability is fixed, unless you prefer to stay anonymous.

In return, please publish nothing until the fix is released.

## Supported versions

Fixes are released in the latest version available on [Firefox Add-ons](https://addons.mozilla.org/en-US/firefox/addon/virustotal-file-scanner/). Please check that the problem still exists there before reporting it.

## What the extension protects, and its limits

- **Your API key** is encrypted on your computer and only sent to VirusTotal. Someone with full control of your session or Firefox profile can still recover it.
- **Your files** are only sent if VirusTotal doesn't know them, and a setting can forbid it. A file that is sent becomes public.
- **Your personal documents** are recognised by their name. This filter reduces the risk, it doesn't remove it.
- **Your data** is never used for statistics or tracking. The extension contacts VirusTotal, and the site a file came from in order to read it again.

## Vulnerability or ordinary problem?

| Report privately | Report in the [issues](https://github.com/memton80/VirusTotal-File-Scanner/issues) |
|---|---|
| The API key can be read or sent elsewhere | A file name the filter gets wrong |
| A file is sent despite "Never send them" | A clean file flagged by an antivirus |
| A site or a file name can make code run | A display problem or a translation to fix |
| A dangerous file is shown as safe | A check that fails or takes too long |

A vulnerability in VirusTotal or Firefox should be reported directly to their teams.
