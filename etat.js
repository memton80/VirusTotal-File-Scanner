// === État - Verdict d'un fichier, et ce que le gardien doit montrer ===
// Fonctions pures : aucune lecture de stockage, aucun affichage.

const VTEtat = {
  // Clés de langue : [libellé court, phrase d'explication]
  CAUSES: {
    source: ['causeSource', 'causeSourceHelp'],
    network: ['causeNetwork', 'causeNetworkHelp'],
    timeout: ['causeTimeout', 'causeTimeoutHelp'],
    auth: ['causeAuth', 'causeAuthHelp'],
    quota: ['causeQuota', 'causeQuotaHelp'],
    empty: ['causeEmpty', 'causeEmptyHelp'],
    interrupted: ['causeInterrupted', 'causeInterruptedHelp'],
    server: ['causeServer', 'causeServerHelp'],
    noresult: ['causeNoResult', 'causeNoResultHelp']
  },
  RAISONS: {
    sensitive: ['reasonSensitive', 'reasonSensitiveHelp'],
    lookup_only: ['reasonUnknown', 'reasonUnknownHelp'],
    too_large: ['reasonTooLarge', 'reasonTooLargeHelp']
  },

  // Pourquoi un fichier n'est pas vérifié. Les anciennes entrées sans moteur
  // n'ont pas de cause : VirusTotal n'avait pas donné de résultat.
  cause(entree) {
    return Object.hasOwn(this.CAUSES, entree.cause) ? this.CAUSES[entree.cause] : this.CAUSES.noresult;
  },

  // Pourquoi un fichier n'a pas été envoyé. Avant la 1.8.9, le nom sensible
  // était la seule raison possible et n'était pas précisé.
  raison(entree) {
    return Object.hasOwn(this.RAISONS, entree.reason) ? this.RAISONS[entree.reason] : this.RAISONS.sensitive;
  },

  // Verdict d'une entrée de l'historique.
  // Sans moteur, il n'y a pas de verdict : ce n'est jamais « ok ».
  classer(entree) {
    if (!entree) return 'non_verifie';
    if (entree.skipped) return entree.reason === 'failed' ? 'non_verifie' : 'non_envoye';
    const total = Number(entree.totalEngines) || 0;
    const detections = Number(entree.detections) || 0;
    if (total <= 0) return 'non_verifie';
    if (detections / total >= 0.1) return 'danger';
    return detections > 0 ? 'suspect' : 'ok';
  },

  // Le premier état qui correspond l'emporte. `nouvelle` indique une alerte
  // pas encore consultée. Les entrées d'avant la version 1.9 n'ont pas de
  // champ `seen` et comptent comme consultées.
  choisir({ cle, surveille, historique, actifs }) {
    const etat = (nom, entree = null, nouvelle = false) => ({ etat: nom, entree, nouvelle, actifs: actifs.length });
    const alerte = verdict => historique.find(e => e.seen === false && this.classer(e) === verdict);

    if (!cle) return etat('cle');
    const danger = alerte('danger');
    if (danger) return etat('danger', danger, true);
    if (!surveille) return etat('pause');
    if (actifs.length) return etat('scan', actifs[0]);
    const suspect = alerte('suspect');
    if (suspect) return etat('suspect', suspect, true);

    const dernier = historique[0];
    if (!dernier) return etat('vide');
    const verdict = this.classer(dernier);
    if (verdict === 'non_verifie') return etat('echec', dernier);
    return etat(verdict, dernier);
  }
};

// Export pour les tests
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { VTEtat };
}
