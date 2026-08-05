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

const downloadCapture = {
  _byRequestId: new Map(),
  _totalBuffered: 0,
  _api: null,

  // `api` injectable pour les tests hors navigateur.
  start(api) {
    this._api = api || (typeof browser !== 'undefined' ? browser.webRequest : null);
    if (!this._api || typeof this._api.filterResponseData !== 'function') {
      console.warn('[Capture] webRequest.filterResponseData indisponible — les téléchargements seront signalés non vérifiés');
      return false;
    }

    this._api.onHeadersReceived.addListener(
      (details) => this._onHeadersReceived(details),
      { urls: ['http://*/*', 'https://*/*'], types: ['main_frame', 'sub_frame', 'other'] },
      ['blocking', 'responseHeaders']
    );

    console.log('[Capture] Interception des téléchargements active');
    return true;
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

  _onHeadersReceived(details) {
    try {
      if (!this._looksLikeDownload(details)) return {};
      if (this._byRequestId.has(details.requestId)) return {};

      this._evictStale();

      const declared = parseInt(this._header(details, 'content-length'), 10);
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
        done: false,
        failed: false,
        error: null,
        detached: false
      };

      // downloads.onChanged(state=complete) et filter.onstop sont deux flux
      // asynchrones indépendants : leur ordre n'est pas garanti. takeFor()
      // attend cette promesse plutôt que de conclure trop tôt « non vérifié ».
      capture.settled = new Promise((resolve) => { capture._settle = resolve; });

      // Si le serveur annonce une taille au-delà de la limite, inutile de
      // bufferiser quoi que ce soit : on ne gardera que le hash.
      if (Number.isFinite(declared) && declared > VT_CAPTURE_MAX_BUFFER) {
        capture.hasBytes = false;
      }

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
          if (!capture.failed) {
            const view = new Uint8Array(event.data);
            capture.hash.update(view);
            capture.size += view.length;
            if (capture.hasBytes) this._buffer(capture, view);
          }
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
          if (!capture.failed) {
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
