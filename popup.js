// === Popup - Le gardien et l'historique ===
// Cette page ne fait que lire le stockage et le dessiner. Elle se redessine
// quand le stockage change, donc un verdict qui tombe s'affiche tout seul.

(() => {
  const $ = id => document.getElementById(id);
  const t = (cle, valeurs) => VTUtils.t(cle, valeurs);

  // Décor, humeur du gardien et textes de chaque état
  const ETATS = {
    cle: { decor: 'jaune', humeur: 'cle', titre: 'stateKeyTitle', texte: () => t('stateKeyText') },
    danger: { decor: 'rouge', humeur: 'danger', titre: 'stateDangerTitle', texte: signalement },
    pause: { decor: 'brun', humeur: 'pause', titre: 'statePauseTitle', texte: () => t('statePauseText') },
    scan: { decor: 'orange', humeur: 'scan', titre: 'stateScanTitle', texte: () => t('stateScanText') },
    suspect: { decor: 'jaune', humeur: 'suspect', titre: 'stateSuspectTitle', texte: signalement },
    echec: { decor: 'brun', humeur: 'echec', titre: 'stateFailedTitle', texte: e => t(VTEtat.cause(e)[1]) },
    non_envoye: { decor: 'orange', humeur: 'scan', titre: 'stateNotSentTitle', texte: e => t(VTEtat.raison(e)[1]) },
    vide: { decor: 'orange', humeur: 'ok', titre: 'stateEmptyTitle', texte: () => t('stateEmptyText') },
    ok: { decor: 'orange', humeur: 'ok', titre: 'stateOkTitle', texte: () => t('stateOkText') }
  };
  const VERDICTS = {
    danger: 'verdictDanger',
    suspect: 'verdictSuspect',
    ok: 'verdictClean',
    non_envoye: 'verdictNotSent',
    non_verifie: 'verdictNotChecked'
  };

  const ouvertes = new Set();   // lignes dépliées
  let confirmation = false;     // « Vider l'historique ? » est affiché
  let historique = [];

  function signalement(entree) {
    return t('detectionCount', [entree.detections, entree.totalEngines]);
  }

  function element(balise, classe, texte) {
    const el = document.createElement(balise);
    if (classe) el.className = classe;
    if (texte !== undefined) el.textContent = texte;
    return el;
  }

  function bouton(texte, action, classe = 'bouton cran') {
    const el = element('button', classe, texte);
    el.type = 'button';
    el.addEventListener('click', action);
    return el;
  }

  // Les entrées d'avant la 1.9 n'ont pas d'identifiant
  const cleDe = entree => entree.id || `${entree.timestamp}-${entree.filename}`;

  // === Âge : « il y a 2 min », « hier » ===
  const relatif = new Intl.RelativeTimeFormat(browser.i18n.getUILanguage(), { numeric: 'auto', style: 'short' });
  function age(timestamp) {
    const secondes = Math.max(0, (Date.now() - timestamp) / 1000);
    if (!Number.isFinite(secondes)) return '';
    if (secondes < 60) return relatif.format(0, 'second');
    if (secondes < 3600) return relatif.format(-Math.floor(secondes / 60), 'minute');
    // Par jour de calendrier : un fichier de 23 h est « hier » dès minuit
    const minuit = new Date().setHours(0, 0, 0, 0);
    if (timestamp >= minuit) return relatif.format(-Math.floor(secondes / 3600), 'hour');
    return relatif.format(-Math.ceil((minuit - timestamp) / 86400000), 'day');
  }

  // === Le gardien ===
  function dessinerScene({ etat, entree, nouvelle, actifs }, enPause) {
    const modele = ETATS[etat];
    const boutonPause = $('pause');
    boutonPause.replaceChildren(VTPixels.icone(enPause ? 'lecture' : 'pause'));
    boutonPause.title = t(enPause ? 'btnResume' : 'btnPause');
    boutonPause.setAttribute('aria-label', boutonPause.title);

    if (confirmation) return dessinerConfirmation();

    $('scene').dataset.decor = modele.decor;
    $('gardien').replaceChildren(VTPixels.gardien(modele.humeur));

    const nomme = entree && actifs < 2;
    ecrire('titre', t(modele.titre));
    ecrire('fichier', nomme || (entree && etat !== 'scan') ? entree.filename : '');
    ecrire('texte', etat === 'scan' && !nomme ? t('stateScanMany', actifs) : modele.texte(entree));
    $('progres').hidden = etat !== 'scan';

    const actions = [];
    if (etat === 'cle') actions.push(bouton(t('btnAddKey'), ouvrirOptions));
    if (etat === 'pause') actions.push(bouton(t('btnResumeShort'), basculerPause));
    if (nouvelle) actions.push(bouton(t('btnShowDetail'), () => ouvrir(entree)));
    remplacerActions(actions);
  }

  function dessinerConfirmation() {
    $('scene').dataset.decor = 'orange';
    $('gardien').replaceChildren(VTPixels.gardien('suspect'));
    ecrire('titre', t('confirmClearTitle'));
    ecrire('fichier', '');
    ecrire('texte', t('confirmClearText'));
    $('progres').hidden = true;
    remplacerActions([
      bouton(t('btnClear'), vider, 'bouton danger cran'),
      bouton(t('btnCancel'), () => demanderConfirmation(false), 'lien')
    ]);
  }

  // Ne touche au texte que s'il change : la bulle est lue à voix haute
  function ecrire(id, texte) {
    const el = $(id);
    if (el.textContent !== texte) el.textContent = texte;
    el.hidden = !texte;
    if (id === 'fichier') el.title = texte;
  }

  function remplacerActions(boutons) {
    const zone = $('actions');
    // Même place, pas premier bouton : « Annuler » ne doit pas devenir « Vider »
    const place = [...zone.children].indexOf(document.activeElement);
    zone.replaceChildren(...boutons);
    boutons[place]?.focus();
  }

  // === L'historique ===
  function dessinerListe() {
    const focus = document.activeElement?.closest?.('.ligne')?.dataset.cle;
    $('liste').replaceChildren(...historique.map(dessinerLigne));
    $('vide').hidden = historique.length > 0;
    $('vider').hidden = historique.length === 0;
    if (focus) ligneDe(focus)?.querySelector('button').focus();
  }

  const ligneDe = cle => [...$('liste').children].find(li => li.dataset.cle === cle);

  function dessinerLigne(entree) {
    const cle = cleDe(entree);
    const verdict = VTEtat.classer(entree);
    const ouverte = ouvertes.has(cle);

    const li = element('li', 'ligne');
    li.dataset.cle = cle;
    li.toggleAttribute('data-ouverte', ouverte);

    const resume = bouton(undefined, () => basculer(entree), 'resume');
    resume.setAttribute('aria-expanded', String(ouverte));

    const pastille = element('span', 'pastille');
    pastille.dataset.verdict = verdict;
    pastille.append(VTPixels.icone(verdict));

    const noms = element('span', 'noms');
    const nom = element('span', 'nom', entree.filename);
    nom.title = entree.filename;
    const precisions = [t(VERDICTS[verdict])];
    if (verdict === 'non_envoye') precisions.push(t(VTEtat.raison(entree)[0]));
    if (verdict === 'non_verifie') precisions.push(t(VTEtat.cause(entree)[0]));
    precisions.push(age(entree.timestamp));
    const sous = element('span', 'sous', precisions.filter(Boolean).join(', '));
    if (entree.timestamp) sous.title = new Date(entree.timestamp).toLocaleString(browser.i18n.getUILanguage());
    noms.append(nom, sous);

    resume.append(pastille, noms);
    if (!['non_envoye', 'non_verifie'].includes(verdict)) {
      resume.append(element('span', 'score', `${entree.detections}/${entree.totalEngines}`));
    }
    li.append(resume);
    if (ouverte) li.append(dessinerDetail(entree, verdict));
    return li;
  }

  function dessinerDetail(entree, verdict) {
    const detail = element('div', 'detail');

    if (verdict === 'non_envoye') {
      detail.append(element('p', '', t(VTEtat.raison(entree)[1])));
      if (entree.keyword) detail.append(element('p', '', t('reasonSensitiveWord', entree.keyword)));
    } else if (verdict === 'non_verifie') {
      detail.append(element('p', '', t(VTEtat.cause(entree)[1])));
    } else {
      const carres = element('div', 'moteurs');
      carres.dataset.verdict = verdict;
      carres.setAttribute('aria-hidden', 'true');
      for (let i = 0; i < Math.min(entree.totalEngines, 140); i++) {
        carres.append(element('i', i < entree.detections ? 'touche' : ''));
      }
      detail.append(carres, element('p', '', signalement(entree)));
      if (/^[a-f0-9]{64}$/i.test(entree.sha256 || '')) detail.append(lienRapport(entree.sha256));

      const trouvailles = element('dl', 'trouvailles');
      for (const [moteur, r] of Object.entries(entree.perEngine || {})) {
        if (r?.category !== 'malicious') continue;
        trouvailles.append(element('dt', '', moteur), element('dd', '', String(r.result || '').slice(0, 100)));
      }
      if (trouvailles.children.length) detail.append(trouvailles);
    }

    return detail;
  }

  function lienRapport(sha256) {
    const p = element('p');
    const lien = element('a', '', t('linkReport'));
    lien.href = `https://www.virustotal.com/gui/file/${sha256}`;
    lien.target = '_blank';
    lien.rel = 'noopener noreferrer';
    p.append(lien);
    return p;
  }

  // === Actions ===
  function basculer(entree) {
    const cle = cleDe(entree);
    if (ouvertes.has(cle)) {
      ouvertes.delete(cle);
      dessinerListe();
    } else {
      ouvrir(entree);
    }
  }

  function ouvrir(entree) {
    const cle = cleDe(entree);
    ouvertes.add(cle);
    dessinerListe();
    const li = ligneDe(cle);
    li?.scrollIntoView({ block: 'nearest' });
    li?.querySelector('button').focus();
    scanHistory.marquerVue(entree.id).catch(e => console.error('[Popup]', e));
  }

  async function basculerPause() {
    await VTUtils.setScanningState(!(await VTUtils.isScanningEnabled()));
    await actualiser();
  }

  async function demanderConfirmation(oui) {
    confirmation = oui;
    await actualiser();
    if (oui) $('actions').lastElementChild.focus();
    else $('vider').focus();
  }

  async function vider() {
    confirmation = false;
    ouvertes.clear();
    await scanHistory.clear();
    await actualiser();
    $('pause').focus();
  }

  function ouvrirOptions() {
    browser.runtime.openOptionsPage();
    window.close();
  }

  // === Lecture et affichage ===
  let dernierHistorique = null;
  // Si une lecture plus récente démarre entre-temps, c'est elle qui dessine
  let enCours;
  function actualiser() {
    const appel = lireEtDessiner(() => appel === enCours);
    return (enCours = appel);
  }

  async function lireEtDessiner(aJour) {
    const [cle, surveille, liste, actifs] = await Promise.all([
      VTUtils.getApiKey(), VTUtils.isScanningEnabled(), scanHistory.getAll(), suivi.liste()
    ]);
    if (!aJour()) return enCours;
    historique = liste;
    if (!historique.length) confirmation = false;
    dessinerScene(VTEtat.choisir({ cle: !!cle, surveille, historique, actifs }), !surveille);

    // Redessiner la liste ferait perdre la position : seulement si elle change
    const empreinte = JSON.stringify(historique.map(cleDe));
    if (empreinte !== dernierHistorique) {
      dernierHistorique = empreinte;
      dessinerListe();
    }
  }

  async function demarrer() {
    document.documentElement.lang = browser.i18n.getUILanguage();
    VTUtils.translatePage();
    await VTUtils.loadTheme();

    $('options').append(VTPixels.icone('options'));
    $('options').setAttribute('aria-label', $('options').title);
    $('options').addEventListener('click', ouvrirOptions);
    $('pause').addEventListener('click', basculerPause);
    $('vider').addEventListener('click', () => demanderConfirmation(true));
    document.addEventListener('keydown', e => {
      if (e.key === 'Escape' && confirmation) {
        e.preventDefault(); // sinon Firefox ferme le popup
        demanderConfirmation(false);
      }
    });

    await actualiser();
    browser.storage.onChanged.addListener(() => actualiser().catch(e => console.error('[Popup]', e)));
    // Réveille l'arrière-plan, qui range alors les analyses coupées
    browser.runtime.sendMessage({ type: 'vt_reveil' }).catch(() => {});
  }

  demarrer().catch(e => {
    console.error('[Popup] Démarrage impossible:', e);
    ecrire('titre', VTUtils.t('errorLoad'));
  });
})();
