// === Guide de premier lancement ===
// Quatre étapes : la clé, l'avertissement sur les données, l'envoi, le thème.
// L'avertissement est montré même à qui passe le guide : par défaut, les
// fichiers inconnus sont envoyés, donc rendus publics.

const VTGuide = (() => {
  const $ = id => document.getElementById(id);
  // [humeur, décor, bouton] de chaque étape
  const ETAPES = [
    ['cle', 'orange', 'guideCheckKey'],
    ['danger', 'rouge', 'guideUnderstood'],
    ['scan', 'orange', 'guideNext'],
    ['ok', 'orange', 'guideFinish']
  ];
  const radio = nom => document.querySelector(`input[name="${nom}"]:checked`)?.value;

  let etape = 1;
  let cleAcquise = false;
  let abrege = false; // guide passé : il ne reste que l'avertissement
  let terminer = () => {};

  function message(cle, ton = 'erreur') {
    $('guide-message').textContent = cle ? VTUtils.t(cle) : '';
    $('guide-message').hidden = !cle;
    $('guide-message').dataset.ton = ton;
  }

  function afficher(n) {
    etape = n;
    const [humeur, decor, suite] = ETAPES[n - 1];
    ETAPES.forEach((_, i) => { $(`guide-${i + 1}`).hidden = i + 1 !== n; });
    $('guide-etape').textContent = VTUtils.t('guideStep', [n, ETAPES.length]);
    $('guide-scene').dataset.decor = decor;
    $('guide-gardien').replaceChildren(VTPixels.gardien(humeur, 17));
    $('guide-suite').textContent = VTUtils.t(n === 1 && cleAcquise ? 'guideNext' : suite);
    $('guide-suite').classList.toggle('danger', decor === 'rouge');
    $('guide-retour').hidden = n === 1;
    $('guide-passer').hidden = n === 2;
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
    if (etape === 2) return abrege ? fermer() : afficher(3);
    if (etape === 3) {
      const choix = radio('guide-envoi');
      if (!choix) return message('guideChoose');
      await VTUtils.setLookupOnlyState(choix === 'jamais');
      return afficher(4);
    }
    return fermer();
  }

  function passer() {
    if (etape > 2) return fermer();
    abrege = true;
    return afficher(2);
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
    ETAPES.forEach((_, i) => $(`guide-${i + 1}`).addEventListener('submit', lancer));
    $('guide-retour').addEventListener('click', () => { abrege = false; afficher(etape - 1); });
    $('guide-passer').addEventListener('click', passer);
    $('guide-3').addEventListener('change', () => message(''));
    for (const el of $('guide-2').querySelectorAll('[data-icone]')) el.append(VTPixels.icone(el.dataset.icone, 3));
    $('guide').hidden = false;
    afficher(1);
  }

  return { ouvrir };
})();
