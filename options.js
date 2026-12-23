// === Options - Page de configuration ===

(() => {
  const $ = id => document.getElementById(id);
  const t = (cle, valeurs) => VTUtils.t(cle, valeurs);
  const cocher = (nom, valeur) => {
    document.querySelector(`input[name="${nom}"][value="${valeur}"]`).checked = true;
  };
  const surChoix = (nom, action) => {
    for (const el of document.querySelectorAll(`input[name="${nom}"]`)) {
      el.addEventListener('change', () => action(el.value));
    }
  };

  let remplacement = false;  // la clé existe, mais on en saisit une autre
  let suppression = false;   // « Supprimer la clé ? » est affiché

  function bouton(texte, action, classe = 'bouton cran') {
    const el = document.createElement('button');
    el.type = 'button';
    el.className = classe;
    el.textContent = texte;
    el.addEventListener('click', action);
    return el;
  }

  // === Le gardien résume l'état de l'extension ===
  function dessinerScene(cle, surveille) {
    let vue;
    if (suppression) vue = ['orange', 'suspect', 'confirmDeleteTitle', 'confirmDeleteText'];
    else if (!cle) vue = ['jaune', 'cle', 'stateKeyTitle', 'stateKeyText'];
    else if (!surveille) vue = ['brun', 'pause', 'statePauseTitle', 'statePauseText'];
    else vue = ['orange', 'ok', 'optReadyTitle', 'optReadyText'];

    const [decor, humeur, titre, texte] = vue;
    $('scene').dataset.decor = decor;
    $('gardien').replaceChildren(VTPixels.gardien(humeur, 9));
    $('titre').textContent = t(titre);
    $('texte').textContent = t(texte);

    const actions = [];
    if (suppression) {
      actions.push(bouton(t('btnDelete'), supprimer, 'bouton danger cran'));
      actions.push(bouton(t('btnCancel'), () => demanderSuppression(false), 'lien'));
    } else if (cle && !surveille) {
      actions.push(bouton(t('btnResumeShort'), () => VTUtils.setScanningState(true)));
    }
    // Un rafraîchissement ne doit pas faire perdre le focus
    const place = [...$('actions').children].indexOf(document.activeElement);
    $('actions').replaceChildren(...actions);
    actions[place]?.focus();
  }

  // === Clé API ===
  function message(cle, ton = 'info') {
    $('cle-message').textContent = cle ? t(cle) : '';
    $('cle-message').hidden = !cle;
    $('cle-message').dataset.ton = ton;
  }

  async function enregistrer(e) {
    e.preventDefault();
    const [champ, valider] = [$('cle'), $('cle-valider')];
    valider.disabled = true;
    valider.textContent = t('btnValidating');
    message('');
    try {
      const r = await VTCle.valider(champ.value);
      champ.setAttribute('aria-invalid', String(!r.enregistree));
      if (r.enregistree) {
        champ.value = '';
        remplacement = false;
        await actualiser();
        $('cle-remplacer').focus();
      } else {
        champ.focus();
      }
      message(r.message, r.enregistree ? 'info' : 'erreur');
    } catch (err) {
      console.error('[Options] Enregistrement impossible:', err);
      message('errorSave', 'erreur');
    } finally {
      valider.disabled = false;
      valider.textContent = t('btnSaveKey');
    }
  }

  async function demanderRemplacement(oui) {
    remplacement = oui;
    $('cle').value = '';
    $('cle').removeAttribute('aria-invalid');
    message('');
    await actualiser();
    $(oui ? 'cle' : 'cle-remplacer').focus();
  }

  async function demanderSuppression(oui) {
    suppression = oui;
    message('');
    await actualiser();
    if (oui) $('actions').lastElementChild.focus();
    else $('cle-supprimer').focus();
  }

  async function supprimer() {
    suppression = remplacement = false;
    await VTUtils.clearApiKey();
    await actualiser();
    message('keyDeleted');
    $('cle').focus();
  }

  // === Lecture et affichage ===
  // Si une lecture plus récente démarre entre-temps, c'est elle qui dessine
  let enCours;
  function actualiser() {
    const appel = lireEtDessiner(() => appel === enCours);
    return (enCours = appel);
  }

  async function lireEtDessiner(aJour) {
    const [cle, surveille, jamais, sombre] = await Promise.all([
      VTUtils.getApiKey(), VTUtils.isScanningEnabled(), VTUtils.isLookupOnlyEnabled(), VTUtils.loadTheme()
    ]);
    if (!aJour()) return enCours;
    if (!cle) suppression = remplacement = false;

    dessinerScene(cle, surveille);
    $('cle-enregistree').hidden = !cle || remplacement;
    $('cle-form').hidden = !!cle && !remplacement;
    $('cle-annuler').hidden = !remplacement;
    if (cle) $('cle-resume').textContent = t('keySaved', cle.slice(-4));
    cocher('envoi', jamais ? 'jamais' : 'envoyer');
    cocher('theme', sombre ? 'sombre' : 'clair');
    cocher('guide-theme', sombre ? 'sombre' : 'clair');
  }

  async function demarrer() {
    document.documentElement.lang = browser.i18n.getUILanguage();
    VTUtils.translatePage();

    $('cle-form').addEventListener('submit', enregistrer);
    $('cle-remplacer').addEventListener('click', () => demanderRemplacement(true));
    $('cle-annuler').addEventListener('click', () => demanderRemplacement(false));
    $('cle-supprimer').addEventListener('click', () => demanderSuppression(true));
    surChoix('envoi', valeur => VTUtils.setLookupOnlyState(valeur === 'jamais'));
    surChoix('theme', valeur => VTUtils.setTheme(valeur === 'sombre'));
    surChoix('guide-theme', valeur => VTUtils.setTheme(valeur === 'sombre'));

    await actualiser();
    browser.storage.onChanged.addListener(changements => {
      const utiles = ['vt_api_key', 'vt_api_key_enc', 'scanning_enabled', 'lookup_only', 'darkMode'];
      if (utiles.some(c => c in changements)) actualiser().catch(e => console.error('[Options]', e));
    });

    const { first_install: premier } = await browser.storage.local.get('first_install');
    if (premier === true) await VTGuide.ouvrir(() => { $('page').hidden = false; });
    else $('page').hidden = false;
  }

  demarrer().catch(e => {
    console.error('[Options] Démarrage impossible:', e);
    $('page').hidden = false;
  });
})();
