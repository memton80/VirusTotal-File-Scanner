// === Guide de premier lancement ===
// Trois étapes où l'on règle vraiment l'extension : la clé, l'envoi, le thème.

const VTGuide = (() => {
  const $ = id => document.getElementById(id);
  const HUMEURS = ['cle', 'scan', 'ok'];
  const SUITES = ['guideCheckKey', 'guideNext', 'guideFinish'];
  const radio = nom => document.querySelector(`input[name="${nom}"]:checked`)?.value;

  let etape = 1;
  let cleAcquise = false;
  let terminer = () => {};

  function message(cle, ton = 'erreur') {
    $('guide-message').textContent = cle ? VTUtils.t(cle) : '';
    $('guide-message').hidden = !cle;
    $('guide-message').dataset.ton = ton;
  }

  function afficher(n) {
    etape = n;
    for (const i of [1, 2, 3]) $(`guide-${i}`).hidden = i !== n;
    $('guide-etape').textContent = VTUtils.t('guideStep', [n, 3]);
    $('guide-gardien').replaceChildren(VTPixels.gardien(HUMEURS[n - 1], 17));
    $('guide-suite').textContent = VTUtils.t(n === 1 && cleAcquise ? 'guideNext' : SUITES[n - 1]);
    $('guide-retour').hidden = n === 1;
    message('');
    $(`guide-${n}`).querySelector('h1').focus();
  }

  async function verifierCle() {
    const champ = $('guide-cle');
    // Clé déjà enregistrée, et rien de nouveau à vérifier
    if (cleAcquise && !champ.value.trim()) return afficher(2);

    const suite = $('guide-suite');
    suite.disabled = true;
    suite.textContent = VTUtils.t('btnValidating');
    message('');
    const r = await VTCle.valider(champ.value);
    suite.disabled = false;
    champ.setAttribute('aria-invalid', String(!r.enregistree));

    if (r.enregistree) {
      cleAcquise = true;
      champ.value = '';
      if (r.verifiee) return afficher(2);
    }
    suite.textContent = VTUtils.t(r.enregistree ? 'guideNext' : 'guideCheckKey');
    message(r.message, r.enregistree ? 'info' : 'erreur');
    if (!r.enregistree) champ.focus();
  }

  async function suivant() {
    if (etape === 1) return verifierCle();
    if (etape === 2) {
      const choix = radio('guide-envoi');
      if (!choix) return message('guideChoose');
      await VTUtils.setLookupOnlyState(choix === 'jamais');
      return afficher(3);
    }
    return fermer();
  }

  async function fermer() {
    await browser.storage.local.set({ first_install: false });
    $('guide').hidden = true;
    terminer();
  }

  // `surFin` est appelé quand le guide est terminé ou passé.
  async function ouvrir(surFin) {
    terminer = surFin;
    cleAcquise = !!(await VTUtils.getApiKey());
    const lancer = e => {
      e?.preventDefault();
      suivant().catch(err => {
        console.error('[Guide]', err);
        $('guide-suite').disabled = false;
        message('errorSave');
      });
    };
    $('guide-suite').addEventListener('click', lancer);
    for (const i of [1, 2, 3]) $(`guide-${i}`).addEventListener('submit', lancer);
    $('guide-retour').addEventListener('click', () => afficher(etape - 1));
    $('guide-passer').addEventListener('click', fermer);
    $('guide-2').addEventListener('change', () => message(''));
    $('guide').hidden = false;
    afficher(1);
  }

  return { ouvrir };
})();
