// Un `browser` minimal en mémoire, pour exécuter les scripts de l'extension sous Node.
const copie = v => (v === undefined ? undefined : JSON.parse(JSON.stringify(v)));
const evenement = () => {
  const ecouteurs = [];
  return { addListener: f => ecouteurs.push(f), emettre: (...a) => Promise.all(ecouteurs.map(f => f(...a))) };
};

function fauxNavigateur(donnees = {}) {
  const pause = () => new Promise(r => setImmediate(r)); // le vrai stockage est asynchrone
  const notifications = [];
  const alarmes = [];
  const compteurs = { maintien: 0 };
  return {
    donnees, alarmes, compteurs, envoyees: notifications,
    storage: {
      onChanged: evenement(),
      local: {
        async get(cles) {
          await pause();
          if (cles === undefined || cles === null) return copie(donnees);
          const r = {};
          for (const c of [].concat(cles)) if (c in donnees) r[c] = copie(donnees[c]);
          return r;
        },
        async set(o) { await pause(); Object.assign(donnees, copie(o)); },
        async remove(cles) { await pause(); for (const c of [].concat(cles)) delete donnees[c]; }
      }
    },
    i18n: { getMessage: (cle, valeurs) => [cle, ...[].concat(valeurs ?? [])].join('|'), getUILanguage: () => 'fr' },
    notifications: { create: async (id, o) => { notifications.push({ id, ...o }); } },
    alarms: { onAlarm: evenement(), create: (nom, o) => alarmes.push({ nom, ...o }) },
    downloads: { onChanged: evenement(), search: async () => [] },
    action: { setIcon: async () => {}, setTitle: async () => {} },
    runtime: {
      onInstalled: evenement(), onMessage: evenement(), openOptionsPage: async () => {},
      getPlatformInfo: async () => { compteurs.maintien++; return {}; },
      getURL: x => x, getManifest: () => ({ version: 'test' })
    }
  };
}

module.exports = { fauxNavigateur };
