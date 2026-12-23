# Participer

Les [issues](https://github.com/memton80/VirusTotal-File-Scanner/issues) et les pull requests sont les bienvenues.

## Développement

Aucune dépendance, aucune étape de construction. Pour essayer une modification, ouvrez `about:debugging` dans Firefox et chargez `manifest.json` comme module temporaire. Les tests se lancent avec Node 22 ou plus récent :

```bash
node --test tests/*.test.js
```

Les polices [Jersey 10](https://github.com/scfried/soft-type-jersey) et [Handjet](https://github.com/rosettatype/Handjet) sont distribuées sous licence SIL OFL 1.1.
