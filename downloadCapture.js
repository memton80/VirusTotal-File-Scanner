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

const downloadCapture = {
  _byRequestId: new Map(),
  _totalBuffered: 0,
  _api: null,
  _recent: [],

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
    if (VT_CAPTURE_DEBUG && this._api.onBeforeRequest) {
      this._api.onBeforeRequest.addListener(
        (details) => {
          this._recent.push({ url: details.url, type: details.type });
          if (this._recent.length > VT_CAPTURE_RECENT_MAX) this._recent.shift();
        },
        { urls: ['http://*/*', 'https://*/*'] }
      );
    }

    console.log('[Capture] Interception des téléchargements active');
    return true;
  },

  // Pourquoi ce téléchargement n'a-t-il pas été capturé ?
  diagnose(item) {
    if (!VT_CAPTURE_DEBUG) return 'diagnostic désactivé';
    const wanted = [item.finalUrl, item.url].filter(Boolean);
    const hits = this._recent.filter((r) => wanted.includes(r.url));
    if (!hits.length) {
      return 'aucune requête réseau observée pour cette URL — servie depuis le '
        + 'cache, ou téléchargement hors webRequest (blob:, data:, reprise)';
    }
    const types = [...new Set(hits.map((h) => h.type))].join(', ');
    return `requête(s) vue(s), type(s) : ${types} — hors du périmètre intercepté `
      + `(main_frame, other)`;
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

      const filter = this._api.filterResponseData(details.requestId);
      capture.filter = filter;

      filter.ondata = (event) => {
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
          capture._settle();
        }
      };

      filter.onerror = () => {
        this._fail(capture, new Error(filter.error || 'erreur du filtre'));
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
      if (!capture || capture.state !== 'pending') return {};

      if (!this._looksLikeDownload(details)) {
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

  _fail(capture, err) {
    if (capture.failed) return;
    capture.failed = true;
    capture.error = err && err.message ? err.message : String(err);
    this._dropBuffer(capture);
    console.warn(`[Capture] Capture abandonnée (${capture.url}):`, capture.error);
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

    for (const [id, c] of this._byRequestId) {
      if (c.failed) continue;
      if (wanted.includes(c.url)) {
        // La plus récente gagne (téléchargements répétés de la même URL).
        if (!found || c.startedAt > found.capture.startedAt) found = { id, capture: c };
      }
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
