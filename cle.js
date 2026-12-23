// === Clé - Vérification de la clé API auprès de VirusTotal ===
// Partagé par la page d'options et le guide de premier lancement.

const VTCle = {
  // `message` est une clé de langue. Une clé n'est refusée que si VirusTotal
  // la refuse : s'il est injoignable, on l'enregistre en le disant.
  async valider(valeur) {
    const cle = String(valeur || '').replace(/\s+/g, '');
    const refus = message => ({ enregistree: false, verifiee: false, message });
    if (!cle) return refus('errorApiKeyEmpty');
    if (!VTUtils.isValidApiKey(cle)) return refus('errorApiKeyInvalid');

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 10000);
    let verifiee = false;
    try {
      const r = await fetch('https://www.virustotal.com/api/v3/users/current', {
        headers: { 'x-apikey': cle },
        signal: controller.signal
      });
      if (r.status === 401) return refus('errorApiKeyUnauthorized');
      if (r.status === 403) return refus('errorApiKeyForbidden');
      verifiee = r.ok;
    } catch (e) {
      console.warn('[Clé] Vérification impossible:', e);
      if (e.name === 'AbortError') return refus('errorApiKeyTimeout');
    } finally {
      clearTimeout(timeoutId);
    }

    await VTUtils.setApiKey(cle);
    return { enregistree: true, verifiee, message: verifiee ? 'keyVerified' : 'keyUnverified' };
  }
};

// Export pour les tests
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { VTCle };
}
