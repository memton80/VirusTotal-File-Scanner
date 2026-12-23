// === History - Gestion de l'historique des scans ===

const scanHistory = {
  MAX_HISTORY: 20,

  // Lire puis réécrire la liste n'est pas atomique : les écritures se suivent,
  // sinon deux fichiers qui finissent ensemble s'effacent l'un l'autre.
  _file: Promise.resolve(),

  _modifier(changement) {
    const ecrire = async () => {
      const s = await browser.storage.local.get('scan_history');
      const history = changement(Array.isArray(s.scan_history) ? s.scan_history : []);
      if (history) await browser.storage.local.set({ scan_history: history });
    };
    // Le verrou couvre aussi le popup, qui écrit depuis une autre page
    const verrou = globalThis.navigator?.locks;
    const tache = this._file.then(() => (verrou ? verrou.request('vt_scan_history', ecrire) : ecrire()));
    this._file = tache.catch(() => {});
    return tache;
  },

  async save(result) {
    try {
      const entree = {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        filename: VTUtils.sanitizeFilename(VTUtils.extractFilename(result.filename)),
        detections: VTUtils.sanitizeNumber(result.detections, 0),
        totalEngines: VTUtils.sanitizeNumber(result.totalEngines, 0),
        sha256: (result.sha256 && /^[a-f0-9]{64}$/i.test(result.sha256)) ? result.sha256 : null,
        timestamp: Date.now(),
        perEngine: result.perEngine || null,
        skipped: result.skipped || false,
        reason: result.reason || null,
        cause: result.cause || null,       // pourquoi la vérification a échoué
        keyword: result.keyword || null,   // mot reconnu par le filtre
        seen: false
      };
      await this._modifier(history => [entree, ...history].slice(0, this.MAX_HISTORY));
    } catch (err) {
      console.error("[History] Erreur sauvegarde:", err);
    }
  },

  // L'alerte de cette entrée a été consultée
  async marquerVue(id) {
    if (!id) return;
    await this._modifier(history => {
      const entree = history.find(e => e.id === id);
      if (!entree || entree.seen) return null;
      entree.seen = true;
      return history;
    });
  },

  async getAll() {
    try {
      const s = await browser.storage.local.get('scan_history');
      return Array.isArray(s.scan_history) ? s.scan_history : [];
    } catch (err) {
      console.error("[History] Erreur récupération:", err);
      return [];
    }
  },

  async clear() {
    // last_scan_result : écrit par les versions d'avant la 1.9
    await this._modifier(() => []);
    await browser.storage.local.remove('last_scan_result');
  }
};

// Export pour les tests
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { scanHistory };
}
