// === Capture des octets réels d'un téléchargement ===
//
// PROBLÈME RÉSOLU
// L'ancien code re-téléchargeait l'URL (`fetch(url, {credentials:'include'})`)
// pour obtenir le fichier à analyser. Deux failles :
//   1. Rien ne garantit que la seconde réponse contienne les mêmes octets que
//      la première. Un serveur peut servir le malware au navigateur puis un
//      fichier propre à l'extension. Verdict « sain » sur un fichier jamais vu.
//   2. La requête était rejouée avec les cookies de l'utilisateur, vers
//      n'importe quel domaine (<all_urls>).
//
// SOLUTION
// On observe le flux de la réponse pendant qu'il descend vers le disque, via
// webRequest.filterResponseData(). Les octets hachés sont, par construction,
// ceux que Firefox écrit dans le fichier. Aucune seconde requête.
//
// GARANTIE DE NON-RÉGRESSION DU TÉLÉCHARGEMENT
// Le filtre est un pass-through strict : chaque chunk reçu est réécrit tel
// quel, immédiatement, y compris si notre propre code lève une exception. En
// cas d'erreur on se débranche (disconnect()) et le reste du flux continue
// sans nous. Un bug ici ne doit jamais corrompre un fichier de l'utilisateur.
//
// HYPOTHÈSE À VALIDER EN CONDITIONS RÉELLES
// StreamFilter délivre les données APRÈS décodage du Content-Encoding
// (gzip/br), ce qui correspond à ce que Firefox écrit sur le disque. Si un jour
// ce n'était pas le cas, le hash divergerait sur les réponses compressées —
// c'est le premier point à vérifier lors d'un test manuel.

const VT_CAPTURE_MAX_BUFFER = 32 * 1024 * 1024;   // limite d'upload VirusTotal
const VT_CAPTURE_TOTAL_BUDGET = 64 * 1024 * 1024; // plafond mémoire tous téléchargements confondus
const VT_CAPTURE_TTL_MS = 10 * 60 * 1000;
const VT_CAPTURE_MAX_ENTRIES = 24;

// Types MIME que Firefox affiche lui-même : ce ne sont pas des téléchargements.
const VT_INLINE_MIME = /^(?:text\/|image\/|audio\/|video\/|font\/|application\/(?:xhtml\+xml|xml|json|javascript|ecmascript|pdf|rss\+xml|atom\+xml)\b)/i;

// Diagnostic de branche alpha : journalise le type de chaque requête vue, pour
// pouvoir répondre à « pourquoi ce téléchargement n'a-t-il pas été capturé ? ».
// À retirer avant toute publication.
const VT_CAPTURE_DEBUG = true;
const VT_CAPTURE_RECENT_MAX = 400;
const VT_CAPTURE_TRACE_MAX = 1200;
const VT_CAPTURE_FINISHED_MAX = 20;

// Raccourcit une URL pour les journaux sans la rendre méconnaissable :
// les URL signées (GitHub, S3) font plusieurs centaines de caractères.
function vtShortUrl(url) {
  if (typeof url !== 'string') return String(url);
  if (url.length <= 120) return url;
  return `${url.slice(0, 90)}…[+${url.length - 120}]…${url.slice(-30)}`;
}

const downloadCapture = {
  _byRequestId: new Map(),
  _totalBuffered: 0,
  // Traces d'événements, toutes requêtes confondues.
  _trace: [],
  // Captures terminées ou échouées, conservées pour le diagnostic a posteriori.
  _finished: [],
  _api: null,
  _recent: [],

  _t(requestId, event, extra) {
    if (!VT_CAPTURE_DEBUG) return;
    const rec = { t: Date.now(), requestId, event, ...(extra || {}) };
    this._trace.push(rec);
    if (this._trace.length > VT_CAPTURE_TRACE_MAX) this._trace.shift();
    console.debug(`[Capture:${requestId}] ${event}`, extra || '');
  },

  // `api` injectable pour les tests hors navigateur.
  start(api) {
    this._api = api || (typeof browser !== 'undefined' ? browser.webRequest : null);
    if (!this._api || typeof this._api.filterResponseData !== 'function') {
      console.warn('[Capture] webRequest.filterResponseData indisponible — les téléchargements seront signalés non vérifiés');
      return false;
    }

    const filter = { urls: ['http://*/*', 'https://*/*'], types: ['main_frame', 'other'] };

    // DEUX TEMPS — l'ordre compte, et une version précédente s'y est cassé les
    // dents. Le filtre était créé dans onHeadersReceived, c'est-à-dire à
    // l'instant précis où Firefox déroute la réponse vers le gestionnaire de
    // téléchargements. Le StreamFilter n'arrivait plus à s'accrocher au canal :
    // « Invalid request ID », et le téléchargement finissait « interrupted ».
    //
    // On accroche donc dès onBeforeRequest, avant toute décision de déroutage
    // ou de lecture du cache, puis on décide seulement aux en-têtes s'il faut
    // hacher ou se retirer.
    this._api.onBeforeRequest.addListener(
      (details) => this._onBeforeRequest(details),
      filter,
      ['blocking']
    );

    this._api.onHeadersReceived.addListener(
      (details) => this._onHeadersReceived(details),
      filter,
      ['blocking', 'responseHeaders']
    );

    // Observateur passif, tous types confondus : il ne filtre rien et ne
    // ralentit rien, il note seulement quelles requêtes Firefox a émises. Sans
    // lui, un téléchargement non capturé est indiscernable d'une requête qui
    // n'a jamais eu lieu.
    if (VT_CAPTURE_DEBUG) {
      const all = { urls: ['http://*/*', 'https://*/*'] };

      this._api.onBeforeRequest.addListener((d) => {
        this._recent.push({ url: d.url, type: d.type, requestId: d.requestId });
        if (this._recent.length > VT_CAPTURE_RECENT_MAX) this._recent.shift();
      }, all);

      // Cycle de vie complet. Chaque écouteur est facultatif : le banc d'essai
      // hors navigateur n'en fournit qu'une partie.
      const watch = (name, extract) => {
        const ev = this._api[name];
        if (!ev || typeof ev.addListener !== 'function') return;
        ev.addListener((d) => {
          try { this._t(d.requestId, name, extract(d)); } catch (e) { /* jamais bloquer */ }
        }, all);
      };

      watch('onBeforeRedirect', (d) => ({
        de: vtShortUrl(d.url), vers: vtShortUrl(d.redirectUrl), code: d.statusCode
      }));
      watch('onResponseStarted', (d) => ({
        code: d.statusCode, depuisCache: d.fromCache, type: d.type
      }));
      watch('onCompleted', (d) => ({ code: d.statusCode, depuisCache: d.fromCache }));
      watch('onErrorOccurred', (d) => ({ erreur: d.error }));
    }

    console.log('[Capture] Interception des téléchargements active');
    return true;
  },

  // Pourquoi ce téléchargement n'a-t-il pas été capturé ?
  diagnose(item) {
    if (!VT_CAPTURE_DEBUG) return 'diagnostic désactivé';

    const wanted = [item.finalUrl, item.url].filter(Boolean);
    const vues = this._recent.filter((r) => wanted.includes(r.url));
    const archivees = this._finished.filter((c) => wanted.includes(c.url));
    const vivantes = [...this._byRequestId.values()].filter((c) => wanted.includes(c.url));

    if (archivees.length) {
      const c = archivees[archivees.length - 1];
      if (c.failed) {
        return `une capture existait mais a ÉCHOUÉ : « ${c.error} » `
          + `(état ${c.state}, ${c.chunks} chunks, ${c.size} octets)`;
      }
      return `une capture existait (état ${c.state}, ${c.size} octets) mais n'a pas `
        + `été appariée — probable divergence d'URL entre webRequest et le DownloadItem`;
    }

    if (vivantes.length) {
      const c = vivantes[0];
      return `capture encore en cours au moment de la demande (état ${c.state}, `
        + `${c.size} octets)`;
    }

    if (!vues.length) {
      // Y a-t-il une capture dont l'URL RESSEMBLE à celle du téléchargement ?
      // C'est la signature d'un problème d'appariement, pas d'interception.
      const proches = [...this._finished, ...this._byRequestId.values()]
        .filter((c) => c.url && wanted.some((w) => this._sameResource(w, c.url)));
      if (proches.length) {
        return `aucune correspondance exacte d'URL, mais ${proches.length} capture(s) `
          + `pointent vers la même ressource — DIVERGENCE D'URL. `
          + `téléchargement=${vtShortUrl(wanted[0])} capture=${vtShortUrl(proches[0].url)}`;
      }
      return 'aucune requête réseau observée pour cette URL — servie depuis le '
        + 'cache, ou téléchargement hors webRequest (blob:, data:, reprise)';
    }

    const types = [...new Set(vues.map((h) => h.type))].join(', ');
    const intercepte = vues.some((h) => ['main_frame', 'other'].includes(h.type));
    return `requête(s) vue(s), type(s) : ${types} — `
      + (intercepte
        ? 'dans le périmètre, mais aucune capture ne lui correspond'
        : 'hors du périmètre intercepté (main_frame, other)');
  },

  // Deux URL désignent-elles la même ressource ? Les URL signées (GitHub, S3)
  // portent des jetons et des paramètres qui peuvent différer d'un observateur
  // à l'autre alors que le fichier visé est le même.
  _sameResource(a, b) {
    if (a === b) return true;
    try {
      const ua = new URL(a);
      const ub = new URL(b);
      return ua.origin === ub.origin && ua.pathname === ub.pathname;
    } catch {
      return false;
    }
  },

  // Vidange complète des traces pour un téléchargement donné : c'est ce que
  // background.js affiche quand une capture manque à l'appel.
  report(item) {
    if (!VT_CAPTURE_DEBUG) return;
    const wanted = [item.finalUrl, item.url].filter(Boolean);
    console.group('[Capture] Rapport de diagnostic');
    console.log('Conclusion :', this.diagnose(item));
    console.log('URL du DownloadItem :', wanted);
    console.log('Captures vivantes :', [...this._byRequestId.values()].map((c) => ({
      requestId: c.requestId, etat: c.state, done: c.done, failed: c.failed,
      erreur: c.error, octets: c.size, url: vtShortUrl(c.url)
    })));
    console.log('Captures terminées :', this._finished.map((c) => ({
      requestId: c.requestId, etat: c.state, done: c.done, failed: c.failed,
      erreur: c.error, octets: c.size, chunks: c.chunks, url: vtShortUrl(c.url)
    })));
    console.log('Requêtes récentes vers la même ressource :',
      this._recent
        .filter((r) => wanted.some((w) => this._sameResource(w, r.url)))
        .map((r) => ({ requestId: r.requestId, type: r.type, url: vtShortUrl(r.url) })));
    console.log('Traces (30 dernières) :', this._trace.slice(-30));
    console.groupEnd();
  },

  _header(details, name) {
    const h = (details.responseHeaders || []).find(
      (x) => x.name && x.name.toLowerCase() === name
    );
    return h ? (h.value || '') : '';
  },

  // Un téléchargement se reconnaît à ses en-têtes de réponse.
  _looksLikeDownload(details) {
    if (details.statusCode < 200 || details.statusCode >= 300) return false;

    const disposition = this._header(details, 'content-disposition');
    if (/^\s*attachment/i.test(disposition)) return true;

    // Requête émise par le gestionnaire de téléchargements lui-même
    // (« Enregistrer la cible du lien sous… »).
    if (details.type === 'other') return true;

    // Navigation vers un type que Firefox n'affiche pas → téléchargement.
    // (application/octet-stream, application/zip, application/x-msdownload…)
    if (details.type === 'main_frame') {
      const mime = this._header(details, 'content-type').split(';')[0].trim();
      if (mime && !VT_INLINE_MIME.test(mime)) return true;
    }

    return false;
  },

  // TEMPS 1 — accrocher le filtre au plus tôt, avant que Firefox ne décide de
  // dérouter la réponse ou de la servir depuis le cache. On ne sait pas encore
  // s'il s'agit d'un téléchargement : le filtre reste en attente et ne hache
  // rien tant que les en-têtes n'ont pas tranché.
  _onBeforeRequest(details) {
    try {
      if (this._byRequestId.has(details.requestId)) return {};

      this._evictStale();

      const capture = {
        requestId: details.requestId,
        url: details.url,
        startedAt: Date.now(),
        hash: new VTSha256(),
        chunks: [],
        buffered: 0,
        size: 0,
        // false dès que le fichier dépasse la limite d'upload ou le budget
        // mémoire global : on garde alors le hash seul (lookup possible,
        // upload impossible — ce que VirusTotal refuserait de toute façon).
        hasBytes: true,
        // 'pending' → en attente des en-têtes
        // 'capturing' → c'est un téléchargement, on hache
        // 'bypass' → ce n'en est pas un, on s'est retiré du flux
        state: 'pending',
        done: false,
        failed: false,
        error: null,
        detached: false
      };

      // downloads.onChanged(state=complete) et filter.onstop sont deux flux
      // asynchrones indépendants : leur ordre n'est pas garanti. takeFor()
      // attend cette promesse plutôt que de conclure trop tôt « non vérifié ».
      capture.settled = new Promise((resolve) => { capture._settle = resolve; });

      this._t(details.requestId, 'onBeforeRequest', {
        type: details.type, url: vtShortUrl(details.url), methode: details.method
      });

      let filter;
      try {
        filter = this._api.filterResponseData(details.requestId);
      } catch (e) {
        this._t(details.requestId, 'filterResponseData A LEVE', { erreur: String(e && e.message || e) });
        throw e;
      }
      capture.filter = filter;
      this._t(details.requestId, 'filtre cree', { status: filter.status });

      filter.onstart = () => {
        this._t(capture.requestId, 'filtre demarre', {
          status: filter.status, etat: capture.state
        });
      };

      filter.ondata = (event) => {
        capture.chunkCount = (capture.chunkCount || 0) + 1;
        // Les premiers chunks et un sur cent ensuite : assez pour voir démarrer
        // le flux sans noyer la console sur un fichier de 700 Mo.
        if (capture.chunkCount <= 3 || capture.chunkCount % 100 === 0) {
          this._t(capture.requestId, 'chunk', {
            n: capture.chunkCount,
            octets: event.data && event.data.byteLength,
            cumul: capture.size,
            etat: capture.state
          });
        }
        // ORDRE IMPÉRATIF — ne pas réorganiser.
        // 1) nos lectures, 2) la réécriture du chunk, 3) seulement ensuite un
        // éventuel abandon. _fail() appelle disconnect(), et tout chunk déjà
        // reçu mais non réécrit au moment du disconnect est perdu : le fichier
        // de l'utilisateur arriverait tronqué sur le disque.
        let readError = null;
        try {
          if (capture.state === 'capturing' && !capture.failed) {
            const view = new Uint8Array(event.data);
            capture.hash.update(view);
            capture.size += view.length;
            if (capture.hasBytes) this._buffer(capture, view);
          } else if (capture.state === 'pending') {
            // Des octets avant les en-têtes : le hash serait amputé du début.
            readError = new Error('données reçues avant les en-têtes');
          }
          // state === 'bypass' : on laisse simplement passer.
        } catch (e) {
          readError = e;
        }

        let writeError = null;
        try {
          filter.write(event.data);
        } catch (e) {
          writeError = e;
        }

        if (readError || writeError) this._fail(capture, readError || writeError);
      };

      filter.onstop = () => {
        try {
          if (capture.state === 'capturing' && !capture.failed) {
            capture.sha256 = capture.hash.digest();
            capture.done = true;
          }
        } catch (e) {
          this._fail(capture, e);
        } finally {
          try { filter.close(); } catch (e) { /* déjà fermé */ }
          this._t(capture.requestId, 'filtre arrete', {
            etat: capture.state, octets: capture.size,
            chunks: capture.chunkCount || 0, sha256: capture.sha256 || null
          });
          this._archive(capture);
          capture._settle();
        }
      };

      filter.onerror = () => {
        // filter.error est parfois vide : conserver aussi filter.status, qui
        // dit à quel stade le filtre s'est arrêté.
        this._t(capture.requestId, 'filtre EN ERREUR', {
          erreur: filter.error || '(vide)', status: filter.status,
          etat: capture.state, octets: capture.size
        });
        this._fail(capture, new Error(filter.error || `erreur du filtre (status=${filter.status})`));
      };

      this._byRequestId.set(details.requestId, capture);
      return {};
    } catch (e) {
      // Ne jamais laisser une exception remonter dans un listener bloquant :
      // cela ferait échouer la requête pour l'utilisateur.
      console.error('[Capture] Erreur onBeforeRequest:', e);
      return {};
    }
  },

  // TEMPS 2 — les en-têtes sont là : soit c'est un téléchargement et on hache,
  // soit on se retire immédiatement, avant le moindre octet de corps.
  _onHeadersReceived(details) {
    try {
      const capture = this._byRequestId.get(details.requestId);
      if (!capture || capture.state !== 'pending') {
        this._t(details.requestId, 'onHeadersReceived SANS CAPTURE', {
          code: details.statusCode, type: details.type,
          etat: capture ? capture.state : 'aucune capture'
        });
        return {};
      }

      const estTelechargement = this._looksLikeDownload(details);
      this._t(details.requestId, 'onHeadersReceived', {
        code: details.statusCode,
        type: details.type,
        contentType: this._header(details, 'content-type') || '(absent)',
        disposition: this._header(details, 'content-disposition') || '(absent)',
        encoding: this._header(details, 'content-encoding') || '(aucun)',
        longueur: this._header(details, 'content-length') || '(inconnue)',
        decision: estTelechargement ? 'CAPTURER' : 'se retirer',
        url: vtShortUrl(details.url)
      });

      if (!estTelechargement) {
        capture.state = 'bypass';
        this._byRequestId.delete(details.requestId);
        this._dropBuffer(capture);
        if (!capture.detached) {
          capture.detached = true;
          // Retrait propre : le reste de la réponse file sans nous. Ce n'est
          // pas un échec, juste une page ordinaire qui ne nous concerne pas.
          try { capture.filter.disconnect(); } catch (e) { /* déjà terminé */ }
        }
        if (capture._settle) capture._settle();
        return {};
      }

      // URL finale après d'éventuelles redirections : c'est elle qui servira à
      // la corrélation avec le DownloadItem.
      capture.url = details.url;
      capture.state = 'capturing';

      // Si le serveur annonce une taille au-delà de la limite, inutile de
      // bufferiser quoi que ce soit : on ne gardera que le hash.
      const declared = parseInt(this._header(details, 'content-length'), 10);
      if (Number.isFinite(declared) && declared > VT_CAPTURE_MAX_BUFFER) {
        capture.hasBytes = false;
      }

      return {};
    } catch (e) {
      console.error('[Capture] Erreur onHeadersReceived:', e);
      return {};
    }
  },

  _buffer(capture, view) {
    const next = capture.buffered + view.length;
    if (next > VT_CAPTURE_MAX_BUFFER ||
        this._totalBuffered + view.length > VT_CAPTURE_TOTAL_BUDGET) {
      this._dropBuffer(capture);
      return;
    }
    // Copie nécessaire : l'ArrayBuffer sous-jacent appartient au filtre.
    capture.chunks.push(view.slice());
    capture.buffered = next;
    this._totalBuffered += view.length;
  },

  _dropBuffer(capture) {
    this._totalBuffered -= capture.buffered;
    capture.chunks = [];
    capture.buffered = 0;
    capture.hasBytes = false;
  },

  // Conserve une trace des captures terminées : sans cela, une capture qui a
  // échoué disparaît et le diagnostic ne peut plus dire ce qui s'est passé.
  _archive(capture) {
    if (!VT_CAPTURE_DEBUG || capture._archived) return;
    capture._archived = true;
    this._finished.push({
      requestId: capture.requestId,
      url: capture.url,
      state: capture.state,
      done: capture.done,
      failed: capture.failed,
      error: capture.error,
      size: capture.size,
      chunks: capture.chunkCount || 0,
      sha256: capture.sha256 || null,
      at: Date.now()
    });
    if (this._finished.length > VT_CAPTURE_FINISHED_MAX) this._finished.shift();
  },

  _fail(capture, err) {
    if (capture.failed) return;
    capture.failed = true;
    capture.error = err && err.message ? err.message : String(err);
    this._dropBuffer(capture);
    this._archive(capture);
    console.warn(`[Capture] Capture abandonnée (${vtShortUrl(capture.url)}):`, capture.error);
    if (capture.filter && !capture.detached) {
      capture.detached = true;
      // disconnect() laisse le reste du flux filer vers le disque intact.
      try { capture.filter.disconnect(); } catch (e) { /* déjà terminé */ }
    }
    if (capture._settle) capture._settle();
  },

  _evictStale() {
    const now = Date.now();
    for (const [id, c] of this._byRequestId) {
      if (now - c.startedAt > VT_CAPTURE_TTL_MS) {
        this._dropBuffer(c);
        this._byRequestId.delete(id);
      }
    }
    while (this._byRequestId.size >= VT_CAPTURE_MAX_ENTRIES) {
      const oldest = this._byRequestId.keys().next().value;
      const c = this._byRequestId.get(oldest);
      if (c) this._dropBuffer(c);
      this._byRequestId.delete(oldest);
    }
  },

  // Réclame la capture correspondant à un DownloadItem terminé.
  // Renvoie null si aucun flux n'a été observé — l'appelant DOIT alors
  // signaler le fichier comme non vérifié, jamais le re-télécharger.
  async takeFor(item, timeoutMs = 15000) {
    this._evictStale();

    const wanted = [item.finalUrl, item.url].filter(Boolean);
    let found = null;

    // Deux passes. L'égalité stricte d'abord ; à défaut, même origine et même
    // chemin. Les URL signées (GitHub, S3) portent des jetons et des paramètres
    // d'échappement qui diffèrent entre ce que voit webRequest et ce que
    // rapporte le DownloadItem, alors qu'il s'agit du même fichier.
    for (const match of [
      (c) => wanted.includes(c.url),
      (c) => wanted.some((w) => this._sameResource(w, c.url))
    ]) {
      for (const [id, c] of this._byRequestId) {
        if (c.failed || c.state === 'bypass') continue;
        if (!match(c)) continue;
        // La plus récente gagne (téléchargements répétés de la même URL).
        if (!found || c.startedAt > found.capture.startedAt) found = { id, capture: c };
      }
      if (found) break;
    }

    if (!found) return null;

    // Le flux n'est pas encore terminé : laisser filter.onstop conclure.
    if (!found.capture.done) {
      let timer;
      await Promise.race([
        found.capture.settled,
        new Promise((r) => { timer = setTimeout(r, timeoutMs); })
      ]);
      clearTimeout(timer);
    }

    const c = found.capture;
    this._byRequestId.delete(found.id);

    if (!c.done || c.failed) {
      // Délai dépassé ou flux en échec. La capture quitte la table mais son
      // filtre peut encore vivre : _dropBuffer met hasBytes à false, ce qui
      // arrête tout empilement ultérieur d'octets devenus orphelins.
      this._dropBuffer(c);
      return null;
    }

    this._totalBuffered -= c.buffered;
    const blob = c.hasBytes && c.chunks.length
      ? new Blob(c.chunks)
      : null;
    c.chunks = [];

    return {
      sha256: c.sha256,
      size: c.size,
      blob,
      // true quand on n'a que l'empreinte (fichier > 32 Mo ou budget mémoire
      // dépassé) : lookup possible, upload impossible.
      hashOnly: !blob
    };
  },

  // Abandonne sans les lire les octets capturés pour ce téléchargement
  // (fichier sensible : rien ne doit être haché ni conservé).
  discardFor(item) {
    const wanted = [item.finalUrl, item.url].filter(Boolean);
    for (const [id, c] of this._byRequestId) {
      if (wanted.includes(c.url)) {
        this._dropBuffer(c);
        this._byRequestId.delete(id);
      }
    }
  },

  stats() {
    return {
      captures: this._byRequestId.size,
      buffered: this._totalBuffered
    };
  }
};

// Export pour les tests Node.js
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { downloadCapture, VT_CAPTURE_MAX_BUFFER, VT_CAPTURE_TOTAL_BUDGET };
}
