// === VirusTotal Auto Scanner - Optimisé ===

const VT_UPLOAD_ENDPOINT = "https://www.virustotal.com/api/v3/files";
const VT_ANALYSIS_ENDPOINT = "https://www.virustotal.com/api/v3/analyses";
const VT_FILE_ENDPOINT = "https://www.virustotal.com/api/v3/files";

// Limite d'upload de l'API publique VirusTotal.
// Il n'existe plus de limite pour le hachage : depuis que l'empreinte est
// calculée en flux pendant le téléchargement (downloadCapture + VTSha256),
// elle coûte 64 octets de mémoire quelle que soit la taille du fichier.
const VT_MAX_UPLOAD_SIZE = 32 * 1024 * 1024;

console.log(`VirusTotal Scanner loaded (v${browser.runtime.getManifest().version})`);

// === FICHERS SENSIBLES - MOTS-CLÉS À FILTRER ===
const SENSITIVE_KEYWORDS = [
  'id', 'identity', 'identifiant', 'passport', 'passeport', 'ssn', 'social security',
  'carte identite', 'cni', 'permis', 'license', 'insurance', 'assurance', 'rib', 'iban',
  'bank', 'bancaire', 'compte', 'account', 'credit', 'card', 'cb', 'credit card',
  'health', 'sante', 'medical', 'medical', 'ordonnance', 'prescription',
  'facture', 'invoice', 'tax', 'impot', 'declar', 'dgi', 'fiscal',
  'private', 'prive', 'confidential', 'confidentiel', 'secret', 'personal', 'personnel'
];

// === VÉRIFICATION FICHIER SENSIBLE ===
function containsSensitiveKeywords(filename) {
  const lowerName = filename.toLowerCase();
  return SENSITIVE_KEYWORDS.some(keyword => lowerName.includes(keyword.toLowerCase()));
}

// === LOOKUP SHA-256 sur VirusTotal ===
async function lookupFileBySHA256(sha256, apiKey) {
  console.log(`Lookup du fichier par SHA-256: ${sha256}`);
  
  try {
    await rateLimiter.checkAndWait();
    
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 15000);
    
    const response = await fetch(`${VT_FILE_ENDPOINT}/${encodeURIComponent(sha256)}`, {
      headers: { "x-apikey": apiKey },
      signal: controller.signal
    });
    
    clearTimeout(timeoutId);
    
    if (response.status === 404) {
      console.log("Fichier non trouvé sur VirusTotal (nouveau fichier)");
      return null;
    }
    
    if (response.status === 401) {
      console.error("Clé API invalide");
      return null;
    }
    
    if (response.status === 429) {
      console.warn("Rate limit atteint lors du lookup");
      return null;
    }
    
    if (!response.ok) {
      console.warn(`Lookup failed: ${response.status}`);
      return null;
    }
    
    const data = await response.json();
    console.log("Fichier déjà connu sur VirusTotal!");
    
    return { exists: true, data };
    
  } catch (e) {
    if (e.name === 'AbortError') {
      console.warn("Timeout du lookup");
    } else {
      console.error("Erreur lookup:", e);
    }
    return null;
  }
}

// === Mise à jour de l'icône ===
async function updateIcon() {
  try {
    const enabled = await VTUtils.isScanningEnabled();
    
    if (enabled) {
      await browser.action.setIcon({
        path: { 48: "icons/icon-48.png", 128: "icons/icon-128.png" }
      });
      await browser.action.setTitle({ title: VTUtils.t('popupTitle') });
      console.log("Icône mise à jour: ACTIVE");
    } else {
      await browser.action.setIcon({
        path: { 48: "icons/icon-48-paused.png", 128: "icons/icon-128-paused.png" }
      });
      await browser.action.setTitle({ title: `${VTUtils.t('popupTitle')} [PAUSE]` });
      console.log("Icône mise à jour: EN PAUSE");
    }
  } catch (err) {
    console.error("Erreur mise à jour icône:", err);
  }
}

// === Écoute les changements d'état ===
browser.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && changes.scanning_enabled) {
    console.log("État de surveillance changé:", changes.scanning_enabled.newValue);
    updateIcon();
  }
});

// === Détecte les téléchargements terminés ===
browser.downloads.onChanged.addListener(async (delta) => {
  try {
    console.log("Download event:", delta);
    
    const enabled = await VTUtils.isScanningEnabled();
    if (!enabled) {
      console.log("Surveillance en pause, scan ignoré");
      return;
    }

    if (!delta.state || delta.state.current !== "complete") {
      console.log("État non-complete, ignoré:", delta.state);
      return;
    }

    console.log("Téléchargement terminé, ID:", delta.id);

    const dl = await browser.downloads.search({ id: delta.id });
    if (!dl || dl.length === 0) {
      console.log("Téléchargement introuvable");
      return;
    }
    
    const item = dl[0];
    const cleanFilename = VTUtils.extractFilename(item.filename);
    
    console.log("Fichier téléchargé:", item.filename);
    console.log("Nom nettoyé:", cleanFilename);
    console.log("URL:", item.url);

    const apiKey = await VTUtils.getApiKey();
    if (!apiKey) {
      console.log("Pas de clé API, arrêt du scan");
      VTUtils.notify(
        `vt-no-api-${item.id}`, 
        VTUtils.t('notifNoApiKey'), 
        VTUtils.t('notifNoApiKeyMsg')
      );
      return;
    }

    const safeFilename = VTUtils.sanitizeFilename(cleanFilename);
    const url = VTUtils.sanitizeUrl(item.url);
    
    if (!url) {
      console.log("URL invalide ou non sanitizable");
      return;
    }

    // === VÉRIFICATION FICHIER SENSIBLE ===
    if (containsSensitiveKeywords(cleanFilename)) {
      console.log("[FILTRE] Fichier sensible détecté, scan annulé:", cleanFilename);
      // Libère immédiatement les octets capturés en mémoire : ce fichier ne
      // sera ni haché, ni interrogé, ni envoyé.
      downloadCapture.discardFor(item);
      VTUtils.notify(
        `vt-sensitive-${item.id}`,
        VTUtils.t('notifSensitiveFile'),
        `${VTUtils.t('notifSensitiveFileMsg')}: "${safeFilename}"`
      );
      
      // Sauvegarder dans l'historique comme ignoré
      await scanHistory.save({
        filename: cleanFilename,
        detections: -1,
        totalEngines: 0,
        timestamp: Date.now(),
        skipped: true,
        reason: 'sensitive'
      });
      return;
    }

    try {
      // Les octets ont été hachés à la volée pendant le téléchargement, par
      // downloadCapture. AUCUNE seconde requête réseau n'est émise ici : c'est
      // précisément ce qui garantit que l'empreinte analysée correspond au
      // fichier réellement écrit sur le disque, et non à ce qu'un serveur
      // voudrait bien resservir à l'extension.
      const captured = await downloadCapture.takeFor(item);

      if (!captured) {
        // Aucun flux observé : fichier servi depuis le cache HTTP, reprise de
        // téléchargement, source non-HTTP, ou interception indisponible.
        // On NE re-télécharge PAS — la réponse pourrait différer du fichier sur
        // le disque, et un verdict « sain » sur d'autres octets serait un
        // mensonge. On le signale honnêtement.
        console.warn("Aucun flux capturé pour ce téléchargement — non vérifiable");
        console.warn("[Diagnostic]", downloadCapture.diagnose(item));
        downloadCapture.report(item);
        VTUtils.notify(
          `vt-unverified-${item.id}`,
          VTUtils.t('notifUnverified'),
          `${safeFilename}\n${VTUtils.t('notifUnverifiedMsg')}`
        );
        await scanHistory.save({
          filename: cleanFilename,
          detections: -1,
          totalEngines: 0,
          skipped: true,
          reason: 'unverified'
        });
        return;
      }

      console.log(`Capture: ${captured.size} octets (${(captured.size/1024/1024).toFixed(2)} MB)`);

      if (captured.size === 0) {
        console.log("Fichier vide");
        VTUtils.notify(
          `vt-empty-${item.id}`,
          VTUtils.t('notifFileEmpty'),
          VTUtils.t('notifFileEmptyMsg')
        );
        return;
      }

      // Plus de limite de taille pour le hachage : il est calculé en flux, à
      // mémoire constante. Seul l'upload reste borné par l'API VirusTotal.
      // hashOnly = les octets n'ont pas été conservés (fichier > 32 Mo ou
      // budget mémoire global atteint) ; l'empreinte, elle, est complète.
      const tooLargeForUpload = captured.hashOnly;

      // Mode vérification seule : le fichier ne sera jamais envoyé
      const lookupOnly = await VTUtils.isLookupOnlyEnabled();

      const sha256 = captured.sha256;

      if (sha256) {
        // Vérifier le cache local d'abord
        const cached = await scanCache.get(sha256);
        if (cached) {
          console.log("Utilisation du résultat en cache");
          
          await scanHistory.save({
            filename: cleanFilename,
            detections: cached.detections,
            totalEngines: cached.totalEngines,
            sha256: sha256,
            perEngine: cached.perEngine
          });
          
          const detectionRate = cached.totalEngines > 0 ? 
            (cached.detections / cached.totalEngines) * 100 : 0;
          
          let title = VTUtils.t('notifFileSafe');
          if (cached.detections > 0 && detectionRate < 10) {
            title = VTUtils.t('notifFileSuspicious');
          } else if (detectionRate >= 10) {
            title = VTUtils.t('notifFileDangerous');
          }
          
          VTUtils.notify(
            `vt-cached-${sha256}`,
            `${title} [Cache]`,
            `${safeFilename}\n${cached.detections}/${cached.totalEngines} ${VTUtils.t('detections')} (${detectionRate.toFixed(1)}%)`
          );
          
          return;
        }
        
        // Vérifier si le fichier existe déjà sur VirusTotal
        console.log("Vérification si le fichier existe sur VirusTotal...");
        const lookup = await lookupFileBySHA256(sha256, apiKey);
        
        if (lookup && lookup.exists) {
          console.log("Fichier trouvé sur VirusTotal, pas besoin d'upload!");
          
          const stats = lookup.data?.data?.attributes?.last_analysis_stats || {};
          const results = lookup.data?.data?.attributes?.last_analysis_results || {};
          const detections = parseInt(stats.malicious) || 0;
          const totalEngines = Object.keys(results).length;
          
          const resultData = {
            filename: cleanFilename,
            detections: detections,
            totalEngines: totalEngines,
            sha256: sha256,
            perEngine: results
          };
          
          await scanHistory.save(resultData);
          await scanCache.set(sha256, resultData);
          
          const detectionRate = totalEngines > 0 ? (detections / totalEngines) * 100 : 0;
          
          let title = VTUtils.t('notifFileSafe');
          if (detections > 0 && detectionRate < 10) {
            title = VTUtils.t('notifFileSuspicious');
          } else if (detectionRate >= 10) {
            title = VTUtils.t('notifFileDangerous');
          }
          
          VTUtils.notify(
            `vt-existing-${sha256}`,
            `${title} [Existant]`,
            `${safeFilename}\n${detections}/${totalEngines} ${VTUtils.t('detections')} (${detectionRate.toFixed(1)}%)`
          );
          
          return;
        }
      }
      
      // Pas en cache et inconnu de VirusTotal — l'upload serait la seule option
      if (tooLargeForUpload) {
        console.log("Inconnu de VirusTotal et au-dessus de la limite d'upload (32 MB)");
        VTUtils.notify(
          `vt-size-${item.id}`,
          VTUtils.t('notifTooLargeUnknown'),
          `${safeFilename}\n${VTUtils.t('notifTooLargeUnknownMsg')}`
        );
        await scanHistory.save({
          filename: cleanFilename,
          detections: -1,
          totalEngines: 0,
          sha256: sha256,
          skipped: true,
          reason: 'too_large'
        });
        return;
      }

      if (lookupOnly) {
        console.log("[Vérification seule] Fichier inconnu, envoi refusé");
        VTUtils.notify(
          `vt-lookuponly-${item.id}`,
          VTUtils.t('notifLookupOnlySkip'),
          `${safeFilename}\n${VTUtils.t('notifLookupOnlySkipMsg')}`
        );
        await scanHistory.save({
          filename: cleanFilename,
          detections: -1,
          totalEngines: 0,
          sha256: sha256,
          skipped: true,
          reason: 'lookup_only'
        });
        return;
      }

      console.log("Fichier non trouvé, upload nécessaire...");
      VTUtils.notify(
        `vt-start-${item.id}`, 
        VTUtils.t('notifScanStartTitle'),
        `${VTUtils.t('notifScanStartMsg')}\n"${safeFilename}"`
      );
      
      await uploadBlobToVT(captured.blob, apiKey, {
        ...item,
        filename: cleanFilename,
        sha256: sha256
      });

    } catch (e) {
      console.error("Échec du traitement du téléchargement:", e);
      VTUtils.notify(
        `vt-fetch-error-${item.id}`,
        VTUtils.t('notifFetchError'),
        e.message.substring(0, 100)
      );
    }

  } catch (err) {
    console.error("Erreur background onChanged:", err);
  }
});

// === Upload vers VirusTotal ===
async function uploadBlobToVT(blob, apiKey, itemMeta = {}) {
  if (!blob || typeof blob.size !== 'number') {
    console.error("Upload demandé sans octets — abandon");
    return;
  }
  console.log(`Upload vers VT: ${blob.size} bytes`);

  try {
    await rateLimiter.checkAndWait();
  } catch (e) {
    console.error("Erreur rate limiter:", e);
    VTUtils.notify(
      `vt-rate-error-${Date.now()}`,
      VTUtils.t('notifRateLimiterError'),
      VTUtils.t('notifRateLimiterError')
    );
    return;
  }
  
  const cleanFilename = VTUtils.extractFilename(itemMeta.filename || 'upload.bin');
  const safeFilename = VTUtils.sanitizeFilename(cleanFilename);
  
  const fd = new FormData();
  fd.append("file", blob, safeFilename);
  
  console.log("FormData créé avec le fichier:", safeFilename);

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 120000);
  
  const uploadStartTime = Date.now();

  try {
    console.log("Envoi de la requête vers VirusTotal...");
    const resp = await fetch(VT_UPLOAD_ENDPOINT, {
      method: "POST",
      headers: { "x-apikey": apiKey },
      body: fd,
      signal: controller.signal
    });

    clearTimeout(timeoutId);
    const uploadDuration = ((Date.now() - uploadStartTime) / 1000).toFixed(1);
    console.log(`Response status: ${resp.status} ${resp.statusText} (${uploadDuration}s)`);

    if (resp.status === 401) {
      console.error("Clé API invalide lors de l'upload");
      VTUtils.notify(
        `vt-auth-error-${itemMeta.id || Date.now()}`,
        VTUtils.t('notifUploadError'),
        VTUtils.t('errorApiKeyUnauthorized')
      );
      return;
    }
    
    if (resp.status === 403) {
      console.error("Accès interdit (403)");
      VTUtils.notify(
        `vt-forbidden-${itemMeta.id || Date.now()}`,
        VTUtils.t('notifUploadError'),
        VTUtils.t('errorApiKeyForbidden')
      );
      return;
    }
    
    if (resp.status === 429) {
      console.error("Rate limit dépassé");
      VTUtils.notify(
        `vt-ratelimit-${itemMeta.id || Date.now()}`,
        VTUtils.t('notifRateLimitError'),
        VTUtils.t('notifRateLimitMsg')
      );
      return;
    }
    
    if (resp.status === 413) {
      console.error("Fichier trop volumineux pour l'API");
      VTUtils.notify(
        `vt-toolarge-${itemMeta.id || Date.now()}`,
        VTUtils.t('notifFileTooLargeApi'),
        `${safeFilename}\n${VTUtils.t('notifFileTooLargeApiMsg')}`
      );
      return;
    }

    if (!resp.ok) {
      const errorData = await resp.json().catch(() => ({}));
      const errorMsg = errorData?.error?.message || `HTTP ${resp.status}`;
      
      console.error("Upload failed:", { status: resp.status, error: errorData });
      
      VTUtils.notify(
        `vt-error-${itemMeta.id || Date.now()}`, 
        VTUtils.t('notifUploadError'),
        `${safeFilename}\n${errorMsg.substring(0, 80)}`
      );
      
      return;
    }

    let data;
    try {
      data = await resp.json();
    } catch (parseError) {
      console.error("Erreur parsing JSON:", parseError);
      VTUtils.notify(
        `vt-parse-error-${itemMeta.id || Date.now()}`,
        VTUtils.t('notifParseError'),
        VTUtils.t('notifParseErrorMsg')
      );
      return;
    }
    
    console.log("Response data:", data);
    
    const analysisId = data?.data?.id;
    
    if (!analysisId || typeof analysisId !== 'string') {
      console.error("Analysis ID manquant ou invalide:", data);
      VTUtils.notify(
        `vt-error2-${itemMeta.id || Date.now()}`, 
        VTUtils.t('notifVTError'),
        `${safeFilename}\n${VTUtils.t('notifVTErrorMsg')}`
      );
      return;
    }

    console.log("Analysis ID reçu:", analysisId);
    console.log(`Upload réussi en ${uploadDuration}s`);
    
    await startPolling(analysisId, apiKey, itemMeta);
    
  } catch(e) {
    clearTimeout(timeoutId);
    console.error("Erreur uploadBlobToVT:", e);
    
    let errorTitle = VTUtils.t('notifUploadError');
    let errorMsg = e.message.substring(0, 80);
    
    if (e.name === 'AbortError') {
      errorTitle = VTUtils.t('notifUploadTimeout');
      errorMsg = `${safeFilename}\n${VTUtils.t('notifUploadTimeoutMsg')}`;
    } else if (e.message.includes('NetworkError') || e.message.includes('Failed to fetch')) {
      errorTitle = VTUtils.t('notifNetworkError');
      errorMsg = `${safeFilename}\n${VTUtils.t('notifNetworkErrorMsg')}`;
    }
    
    VTUtils.notify(
      `vt-error-${itemMeta.id || Date.now()}`, 
      errorTitle, 
      errorMsg
    );
  }
}

// === POLLING BASÉ SUR LES ALARMES (MV3 compatible) ===
// Remplace le polling setTimeout qui était tué par Firefox entre les sleeps.
// L'état est persisté dans storage → survit au redémarrage du background script.

const POLL_KEY_PREFIX = 'vt_poll_';
const POLL_MAX_ATTEMPTS = 30;
const POLL_MAX_DELAY_SECONDS = 60;
const POLL_INITIAL_DELAY_SECONDS = 5;

// Regex permissive pour les IDs d'analyse VirusTotal.
// Deux formats existent : u-<sha256>-<ts> (lookup) et base64 standard avec
// padding pour les uploads (ex: "ZDA3...zNzM4NA==") — il faut donc accepter
// aussi + / = en plus de l'alphabet base64url.
const ANALYSIS_ID_REGEX = /^[A-Za-z0-9+/=_-]{8,300}$/;

async function startPolling(analysisId, apiKey, itemMeta) {
  if (!analysisId || typeof analysisId !== 'string' || !ANALYSIS_ID_REGEX.test(analysisId)) {
    console.error("ID d'analyse invalide ou format inattendu:", typeof analysisId);
    VTUtils.notify(
      `vt-error-invalid-id-${Date.now()}`,
      VTUtils.t('notifError'),
      VTUtils.t('notifInvalidId')
    );
    return;
  }

  const key = `${POLL_KEY_PREFIX}${analysisId}`;
  // La clé API N'est PAS stockée ici — elle est relue (et déchiffrée) via VTUtils.getApiKey() à chaque poll.
  await browser.storage.local.set({
    [key]: {
      analysisId,
      itemMeta: {
        filename: itemMeta.filename || 'unknown',
        id: itemMeta.id || null,
        sha256: itemMeta.sha256 || null
      },
      attempts: 0,
      consecutiveErrors: 0,
      delaySeconds: POLL_INITIAL_DELAY_SECONDS
    }
  });

  browser.alarms.create(key, { delayInMinutes: POLL_INITIAL_DELAY_SECONDS / 60 });
  console.log(`[Polling] Alarme créée pour: ${analysisId}`);
}

browser.alarms.onAlarm.addListener(async (alarm) => {
  if (!alarm.name.startsWith(POLL_KEY_PREFIX)) return;

  const key = alarm.name;
  const data = await browser.storage.local.get(key);
  const state = data[key];
  if (!state) return;

  const { analysisId, itemMeta, attempts, consecutiveErrors, delaySeconds } = state;

  // Clé API lue fraîchement — jamais stockée dans le state de polling
  const apiKey = await VTUtils.getApiKey();
  if (!apiKey) {
    await browser.storage.local.remove(key);
    VTUtils.notify(
      `vt-no-api-poll-${analysisId}`,
      VTUtils.t('notifNoApiKey'),
      VTUtils.t('notifNoApiKeyMsg')
    );
    return;
  }

  const safeFilename = VTUtils.sanitizeFilename(VTUtils.extractFilename(itemMeta.filename));

  console.log(`[Polling] Tentative ${attempts + 1}/${POLL_MAX_ATTEMPTS} pour: ${analysisId}`);

  if (attempts >= POLL_MAX_ATTEMPTS) {
    await browser.storage.local.remove(key);
    VTUtils.notify(
      `vt-timeout-${analysisId}`,
      VTUtils.t('notifScanPending'),
      `${safeFilename}\n${VTUtils.t('notifScanPendingMsg')}`
    );
    return;
  }

  if (attempts === 5) {
    VTUtils.notify(
      `vt-slow-${analysisId}`,
      VTUtils.t('notifScanSlow'),
      `${safeFilename}\n${VTUtils.t('notifScanSlowMsg')}`
    );
  }

  try {
    await rateLimiter.checkAndWait();

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 15000);

    const r = await fetch(`${VT_ANALYSIS_ENDPOINT}/${encodeURIComponent(analysisId)}`, {
      headers: { 'x-apikey': apiKey },
      signal: controller.signal
    });
    clearTimeout(timeoutId);

    console.log(`[Polling] Response: ${r.status}`);

    if (r.status === 401) {
      await browser.storage.local.remove(key);
      VTUtils.notify(
        `vt-auth-error-${analysisId}`,
        VTUtils.t('notifError'),
        VTUtils.t('errorApiKeyUnauthorized')
      );
      return;
    }

    if (r.status === 429) {
      console.warn('[Polling] Rate limit, attente 2 min');
      await browser.storage.local.set({
        [key]: { ...state, attempts: attempts + 1, consecutiveErrors: 0, delaySeconds: 120 }
      });
      browser.alarms.create(key, { delayInMinutes: 2 });
      return;
    }

    if (r.ok) {
      const j = await r.json();
      const status = j?.data?.attributes?.status;
      console.log(`[Polling] Status: ${status}`);

      if (status === 'completed') {
        await browser.storage.local.remove(key);
        console.log('[Polling] Scan terminé!');

        const sha256FromId = j?.data?.id?.match(/u-([a-f0-9]{64})-/i)?.[1] || null;
        const sha256 = j?.meta?.file_info?.sha256 ||
          sha256FromId ||
          j?.data?.attributes?.sha256 ||
          itemMeta.sha256;

        if (sha256 && /^[a-f0-9]{64}$/i.test(sha256)) {
          await fetchFileReportBySha(sha256, apiKey, itemMeta);
        } else {
          await scanHistory.save({
            filename: itemMeta.filename,
            detections: 0,
            totalEngines: 0,
            timestamp: Date.now()
          });
          VTUtils.notify(
            `vt-done-${analysisId}`,
            VTUtils.t('notifScanComplete'),
            VTUtils.t('notifScanCompleteMsg')
          );
        }
        return;
      }

      // Scan encore en cours — replanifier
      const newDelay = Math.min(delaySeconds * 1.5, POLL_MAX_DELAY_SECONDS);
      await browser.storage.local.set({
        [key]: { ...state, attempts: attempts + 1, consecutiveErrors: 0, delaySeconds: newDelay }
      });
      browser.alarms.create(key, { delayInMinutes: newDelay / 60 });

    } else {
      // Erreur HTTP non fatale
      const newConsecutiveErrors = consecutiveErrors + 1;
      if (newConsecutiveErrors >= 3) {
        await browser.storage.local.remove(key);
        VTUtils.notify(
          `vt-polling-failed-${analysisId}`,
          VTUtils.t('notifPollingFailed'),
          `${VTUtils.t('notifPollingFailedMsg')} (HTTP ${r.status})`
        );
        return;
      }
      const newDelay = Math.min(delaySeconds * 1.5, POLL_MAX_DELAY_SECONDS);
      await browser.storage.local.set({
        [key]: { ...state, attempts: attempts + 1, consecutiveErrors: newConsecutiveErrors, delaySeconds: newDelay }
      });
      browser.alarms.create(key, { delayInMinutes: newDelay / 60 });
    }

  } catch (e) {
    console.error('[Polling] Erreur:', e);
    const newConsecutiveErrors = consecutiveErrors + 1;
    if (newConsecutiveErrors >= 3) {
      await browser.storage.local.remove(key);
      VTUtils.notify(
        `vt-polling-error-${analysisId}`,
        VTUtils.t('notifConsecutiveErrors'),
        `${safeFilename}\n${VTUtils.t('notifConsecutiveErrorsMsg')}`
      );
      return;
    }
    const newDelay = Math.min(delaySeconds * 1.5, POLL_MAX_DELAY_SECONDS);
    await browser.storage.local.set({
      [key]: { ...state, attempts: attempts + 1, consecutiveErrors: newConsecutiveErrors, delaySeconds: newDelay }
    });
    browser.alarms.create(key, { delayInMinutes: newDelay / 60 });
  }
});

// === Rapport final ===
async function fetchFileReportBySha(sha256, apiKey, itemMeta) {
  console.log("Fetch rapport pour SHA256:", sha256);
  
  if (!sha256 || !/^[a-f0-9]{64}$/i.test(sha256)) {
    console.error("SHA256 invalide");
    VTUtils.notify(
      `vt-error-invalid-sha-${Date.now()}`,
      VTUtils.t('notifError'),
      "SHA256 invalide reçu de VirusTotal"
    );
    return;
  }
  
  let retries = 0;
  const maxRetries = 3;
  
  while (retries < maxRetries) {
    try {
      await rateLimiter.checkAndWait();
      
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 20000);
      
      const r = await fetch(`${VT_FILE_ENDPOINT}/${encodeURIComponent(sha256)}`, { 
        headers: { "x-apikey": apiKey },
        signal: controller.signal
      });
      
      clearTimeout(timeoutId);
      console.log(`Report response: ${r.status}`);
      
      if (r.status === 401) {
        console.error("Clé API invalide");
        VTUtils.notify(
          `vt-auth-error-${sha256}`,
          VTUtils.t('notifError'),
          VTUtils.t('errorApiKeyUnauthorized')
        );
        return;
      }
      
      if (r.status === 429) {
        console.warn("Rate limit atteint, nouvelle tentative dans 30s");
        await new Promise(resolve => setTimeout(resolve, 30000));
        retries++;
        continue;
      }
      
      if (r.status === 404) {
        console.warn("Rapport non trouvé (404), nouvelle tentative");
        if (retries < maxRetries - 1) {
          await new Promise(resolve => setTimeout(resolve, 5000));
          retries++;
          continue;
        } else {
          VTUtils.notify(
            `vt-not-found-${sha256}`,
            VTUtils.t('notifReportError'),
            "Rapport non disponible sur VirusTotal"
          );
          return;
        }
      }
      
      if (!r.ok) {
        const errorData = await r.json().catch(() => ({}));
        const errorMsg = errorData?.error?.message || `Erreur HTTP ${r.status}`;
        console.error("fetchFileReportBySha failed:", errorData);
        
        if (retries < maxRetries - 1) {
          console.log(`Nouvelle tentative (${retries + 1}/${maxRetries})`);
          await new Promise(resolve => setTimeout(resolve, 3000));
          retries++;
          continue;
        }
        
        VTUtils.notify(
          `vt-err-report-${sha256}`, 
          VTUtils.t('notifReportError'), 
          errorMsg.substring(0, 100)
        );
        return;
      }

      const j = await r.json();
      
      if (!j?.data?.attributes) {
        console.error("Format de réponse invalide");
        VTUtils.notify(
          `vt-invalid-response-${sha256}`,
          VTUtils.t('notifVTError'),
          "Format de réponse VirusTotal invalide"
        );
        return;
      }
      
      const stats = j.data.attributes.last_analysis_stats || {};
      const results = j.data.attributes.last_analysis_results || {};
      
      const detections = parseInt(stats.malicious) || 0;
      const totalEngines = Object.keys(results).length;

      console.log(`Détections: ${detections}/${totalEngines}`);

      const lastResult = {
        sha256,
        detections,
        totalEngines,
        perEngine: results,
        timestamp: Date.now(),
        filename: itemMeta.filename
      };

      await scanHistory.save(lastResult);
      await scanCache.set(sha256, lastResult);

      const detectionRate = totalEngines > 0 ? (detections / totalEngines) * 100 : 0;
      
      let title = VTUtils.t('notifFileSafe');
      if (detections > 0 && detectionRate < 10) { 
        title = VTUtils.t('notifFileSuspicious');
      } else if (detectionRate >= 10) { 
        title = VTUtils.t('notifFileDangerous');
      }

      console.log(`Résultat final: ${title} (${detectionRate.toFixed(1)}%)`);

      const cleanFilename = VTUtils.extractFilename(itemMeta.filename);
      const safeFilename = VTUtils.sanitizeFilename(cleanFilename);
      
      VTUtils.notify(
        `vt-result-${sha256}`,
        title,
        `${safeFilename}\n${detections}/${totalEngines} ${VTUtils.t('detections')} (${detectionRate.toFixed(1)}%)`
      );
      
      return;

    } catch(e) {
      console.error("Erreur fetchFileReportBySha:", e);
      
      if (e.name === 'AbortError') {
        console.warn("Timeout de la requête");
      }
      
      if (retries < maxRetries - 1) {
        console.log(`Nouvelle tentative après erreur (${retries + 1}/${maxRetries})`);
        await new Promise(resolve => setTimeout(resolve, 3000));
        retries++;
        continue;
      }
      
      const errorMsg = e.name === 'AbortError' 
        ? "Timeout lors de la récupération du rapport"
        : e.message;
      
      VTUtils.notify(
        `vt-error-final-${sha256}`,
        VTUtils.t('notifError'),
        errorMsg.substring(0, 100)
      );
      return;
    }
  }
  
  console.error("Échec après toutes les tentatives");
  VTUtils.notify(
    `vt-all-retries-failed-${sha256}`,
    VTUtils.t('notifError'),
    "Impossible de récupérer le rapport après plusieurs tentatives"
  );
}

// === INITIALISATION ===
// L'interception doit être enregistrée au chargement du script, pas dans un
// bloc asynchrone : un listener webRequest posé trop tard raterait les
// téléchargements déclenchés juste après le réveil du background script.
const captureReady = downloadCapture.start();
if (!captureReady) {
  console.error("[Capture] Interception indisponible — aucun fichier ne pourra être vérifié");
}

(async () => {
  console.log("Initialisation de l'extension...");
  await updateIcon();

  // Migre la clé API en clair (versions <= 1.8.7) vers le stockage chiffré
  // dès le démarrage — getApiKey() s'en charge et renvoie null si absente
  await VTUtils.getApiKey();

  // Reprendre les polls en attente (cas où le background script a été tué)
  const all = await browser.storage.local.get();
  for (const [key, val] of Object.entries(all)) {
    if (key.startsWith(POLL_KEY_PREFIX) && val?.analysisId) {
      console.log(`[Init] Reprise du polling interrompu: ${val.analysisId}`);
      browser.alarms.create(key, { delayInMinutes: 0.1 });
    }
  }

  console.log("Extension initialisée, icône mise à jour");
})();

// === PREMIÈRE INSTALLATION - Ouvrir les options ===
browser.runtime.onInstalled.addListener(async (details) => {
  if (details.reason === 'install') {
    console.log('[onInstalled] Première installation détectée, ouverture du guide...');
    
    // Marquer que c'est la première installation pour afficher le guide
    await browser.storage.local.set({ 
      first_install: true,
      install_date: Date.now()
    });
    
    // Ouvrir la page d'options
    browser.runtime.openOptionsPage();
  }
});

// Export pour les tests Node.js
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { uploadBlobToVT, lookupFileBySHA256 };
}
