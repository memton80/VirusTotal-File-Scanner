// === Suivi - Analyses en cours, pour que le popup puisse les montrer ===
// Une clé de stockage par analyse, créée au début et retirée à la fin.

const suivi = {
  PREFIXE: 'vt_active_',

  // Change à chaque démarrage du script d'arrière-plan : une analyse qui porte
  // une autre session a été coupée par la fermeture du script.
  session: `${Date.now()}-${Math.random().toString(36).slice(2)}`,

  async debut(id, filename) {
    await browser.storage.local.set({
      [this.PREFIXE + id]: { id, filename, startedAt: Date.now(), session: this.session }
    });
  },

  async fin(id) {
    await browser.storage.local.remove(this.PREFIXE + id);
  },

  async liste() {
    const tout = await browser.storage.local.get();
    return Object.keys(tout).filter(cle => cle.startsWith(this.PREFIXE)).map(cle => tout[cle])
      .sort((a, b) => b.startedAt - a.startedAt);
  },

  // Retire et renvoie les analyses coupées. Celles qui attendent un verdict
  // (vt_poll_*) continuent : leur alarme survit à la fermeture du script.
  async interrompus() {
    const tout = await browser.storage.local.get();
    const enAttente = new Set(Object.keys(tout).filter(cle => cle.startsWith('vt_poll_'))
      .map(cle => tout[cle]?.itemMeta?.id));
    const coupees = Object.keys(tout).filter(cle => cle.startsWith(this.PREFIXE))
      .map(cle => tout[cle]).filter(a => a.session !== this.session && !enAttente.has(a.id));
    await browser.storage.local.remove(coupees.map(a => this.PREFIXE + a.id));
    return coupees;
  }
};

// Export pour les tests
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { suivi };
}
