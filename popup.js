// === Popup - Interface utilisateur popup ===

// === Vérification des dépendances ===
if (typeof VTUtils === 'undefined') {
  console.error('VTUtils non chargé !');
}
if (typeof VTIcons === 'undefined') {
  console.error('VTIcons non chargé !');
}
if (typeof scanHistory === 'undefined') {
  console.error('scanHistory non chargé !');
}

// === DARK MODE ===
async function updateThemeUI() {
  try {
    const isDark = await VTUtils.loadTheme();
    const toggle = document.getElementById('dark-mode-toggle');
    if (toggle) toggle.checked = isDark;
  } catch (e) {
    console.error('Erreur updateThemeUI:', e);
  }
}

// === ÉTAT DE LA SURVEILLANCE ===
// Note: getScanningState et setScanningState sont définis dans utils.js
// On utilise les fonctions de VTUtils directement

async function handleToggleScanning() {
  try {
    const currentState = await VTUtils.isScanningEnabled();
    await VTUtils.setScanningState(!currentState);
    await updateUI();
  } catch (err) {
    console.error('Erreur toggle état:', err);
  }
}

async function updateUI() {
  const enabled = await VTUtils.isScanningEnabled();
  const toggleBtn = document.getElementById('toggle-scan');
  const header = document.getElementById('header');
  const headerText = document.getElementById('header-text');
  const statusBanner = document.getElementById('status-banner');

  headerText.textContent = VTUtils.t('popupTitle');

  if (enabled) {
    toggleBtn.textContent = '';
    toggleBtn.appendChild(VTIcons.pause(15));
    toggleBtn.className = 'btn btn-icon';
    toggleBtn.title = VTUtils.t('btnPause');
    header.classList.remove('paused');
    statusBanner.classList.remove('show');
  } else {
    toggleBtn.textContent = '';
    toggleBtn.appendChild(VTIcons.play(15));
    toggleBtn.className = 'btn btn-icon state-paused';
    toggleBtn.title = VTUtils.t('btnResume');
    header.classList.add('paused');
    statusBanner.classList.add('show');
  }
}

// === Event Listeners (attendre que le DOM soit prêt) ===
document.addEventListener('DOMContentLoaded', () => {
  console.log('Popup DOM chargé');
  
  // === NAVIGATION ===
  const optionsBtn = document.getElementById('options');
  if (optionsBtn) {
    optionsBtn.addEventListener('click', () => {
      console.log('Clic sur options');
      try { 
        browser.runtime.openOptionsPage(); 
      } catch (e) { 
        console.error('Erreur ouverture options:', e);
        window.open('options.html'); 
      }
    });
  } else {
    console.error('Bouton options non trouvé');
  }

  // === TOGGLE SURVEILLANCE ===
  const toggleBtn = document.getElementById('toggle-scan');
  if (toggleBtn) {
    toggleBtn.addEventListener('click', async () => {
      console.log('Toggle surveillance');
      await handleToggleScanning();
    });
  }

  // === CLEAR HISTORY ===
  const clearBtn = document.getElementById('clear-history');
  if (clearBtn) {
    clearBtn.addEventListener('click', async () => {
      console.log('Clear historique');
      if (!confirm(VTUtils.t('confirmClearHistory'))) return;
      
      try {
        if (typeof scanHistory !== 'undefined') {
          await scanHistory.clear();
          await renderLast();
        } else {
          console.error('scanHistory non disponible');
        }
      } catch (err) {
        console.error('Erreur suppression historique:', err);
        alert(VTUtils.t('errorClearHistory'));
      }
    });
  }
});

// === RENDER HISTORY ===
async function renderLast() {
  const out = document.getElementById('result');
  
  if (!out) {
    console.error('Element #result non trouvé');
    return;
  }
  
  if (typeof scanHistory === 'undefined') {
    console.error('scanHistory non disponible');
    out.textContent = 'Erreur: scanHistory non chargé';
    return;
  }
  
  try {
    const history = await scanHistory.getAll();

    if (history.length === 0) {
      out.textContent = '';
      
      const emptyState = document.createElement('div');
      emptyState.className = 'empty-state';
      
      const icon = document.createElement('div');
      icon.className = 'empty-state-icon';
      icon.appendChild(VTIcons.inbox(48));
      
      const title = document.createElement('div');
      title.className = 'empty-state-text';
      title.textContent = VTUtils.t('emptyStateTitle');
      
      const subtext = document.createElement('div');
      subtext.className = 'empty-state-subtext';
      subtext.textContent = VTUtils.t('emptyStateSubtext');
      
      emptyState.appendChild(icon);
      emptyState.appendChild(title);
      emptyState.appendChild(subtext);
      out.appendChild(emptyState);
      return;
    }

    out.textContent = '';
    const listContainer = document.createElement('div');
    listContainer.className = 'history-list';
    
    for (const r of history) {
      const safeFilename = VTUtils.escapeHtml(r.filename || "fichier_inconnu");
      const safeDate = VTUtils.escapeHtml(new Date(r.timestamp || Date.now()).toLocaleString());
      const detections = VTUtils.sanitizeNumber(r.detections, 0);
      const totalEngines = VTUtils.sanitizeNumber(r.totalEngines, 0);
      
      // === FICHIER IGNORÉ (sensible, inconnu non envoyé, trop gros) ===
      if (r.skipped) {
        const reason = r.reason || 'sensitive';
        const isSensitive = reason === 'sensitive';

        const itemDiv = document.createElement('div');
        itemDiv.className = 'history-item skipped';

        // Bandeau dans le coin : "Scan annulé" ou "Non envoyé"
        const cancelledBanner = document.createElement('div');
        cancelledBanner.className = 'cancelled-banner';
        cancelledBanner.textContent = isSensitive
          ? VTUtils.t('statusCancelled')
          : (reason === 'unverified'
              ? VTUtils.t('statusSkippedUnverified')
              : VTUtils.t('statusNotUploaded'));
        itemDiv.appendChild(cancelledBanner);

        const itemHeader = document.createElement('div');
        itemHeader.className = 'item-header';
        itemHeader.style.marginTop = '20px';

        const itemFilename = document.createElement('div');
        itemFilename.className = 'item-filename';
        const fileIcon = VTIcons.fileText(14);
        fileIcon.style.stroke = 'var(--br-warning)';
        fileIcon.style.opacity = '0.5';
        itemFilename.appendChild(fileIcon);

        const filenameSpan = document.createElement('span');
        filenameSpan.title = safeFilename;
        filenameSpan.textContent = ' ' + safeFilename;
        if (isSensitive) {
          // Barré uniquement pour les fichiers bloqués par le filtre sensible
          filenameSpan.style.textDecoration = 'line-through';
        }
        filenameSpan.style.color = 'var(--br-window-fg-dim)';
        itemFilename.appendChild(filenameSpan);

        const itemStatus = document.createElement('div');
        itemStatus.className = 'item-status';
        let statusIcon;
        if (isSensitive) {
          statusIcon = VTIcons.shieldAlert(18);
        } else if (reason === 'too_large' || reason === 'unverified') {
          statusIcon = VTIcons.alertTriangle(18);
        } else {
          statusIcon = VTIcons.helpCircle(18);
        }
        statusIcon.style.stroke = 'var(--br-warning)';
        itemStatus.appendChild(statusIcon);

        itemHeader.appendChild(itemFilename);
        itemHeader.appendChild(itemStatus);

        const itemMeta = document.createElement('div');
        itemMeta.className = 'item-meta';

        const itemDate = document.createElement('div');
        itemDate.className = 'item-date';
        const clockIcon = VTIcons.clock(12);
        clockIcon.style.stroke = 'var(--text-hint)';
        itemDate.appendChild(clockIcon);
        itemDate.appendChild(document.createTextNode(' ' + safeDate));

        const skipBadge = document.createElement('div');
        skipBadge.className = 'detection-badge skipped';
        let badgeIcon;
        if (isSensitive) badgeIcon = VTIcons.shieldCheck(12);
        else if (reason === 'too_large' || reason === 'unverified') badgeIcon = VTIcons.alertTriangle(12);
        else badgeIcon = VTIcons.helpCircle(12);
        badgeIcon.style.verticalAlign = 'middle';
        badgeIcon.style.marginRight = '4px';
        skipBadge.appendChild(badgeIcon);
        let badgeKey = 'statusSkippedSensitive';
        if (reason === 'lookup_only') badgeKey = 'statusSkippedLookupOnly';
        else if (reason === 'too_large') badgeKey = 'statusSkippedTooLarge';
        else if (reason === 'unverified') badgeKey = 'statusSkippedUnverified';
        skipBadge.appendChild(document.createTextNode(' ' + VTUtils.t(badgeKey)));

        itemMeta.appendChild(itemDate);
        itemMeta.appendChild(skipBadge);

        itemDiv.appendChild(itemHeader);
        itemDiv.appendChild(itemMeta);
        listContainer.appendChild(itemDiv);
        continue;
      }
      
      let statusClass = 'safe';
      let statusIcon = VTIcons.check(16);
      statusIcon.classList.add('status-icon-safe');
      let badgeClass = 'safe';
      
      if (totalEngines > 0) {
        const detectionRate = (detections / totalEngines) * 100;
        
        if (detectionRate >= 10) {
          statusClass = 'malicious';
          statusIcon = VTIcons.shieldAlert(16);
          statusIcon.classList.add('status-icon-malicious');
          badgeClass = 'malicious';
        } else if (detectionRate > 0) {
          statusClass = 'suspicious';
          statusIcon = VTIcons.alertTriangle(16);
          statusIcon.classList.add('status-icon-suspicious');
          badgeClass = 'suspicious';
        }
      }

      const itemDiv = document.createElement('div');
      itemDiv.className = `history-item ${statusClass}`;
      
      // Header
      const itemHeader = document.createElement('div');
      itemHeader.className = 'item-header';
      
      const itemFilename = document.createElement('div');
      itemFilename.className = 'item-filename';
      const fileIcon = VTIcons.fileText(14);
      itemFilename.appendChild(fileIcon);
      
      const filenameSpan = document.createElement('span');
      filenameSpan.title = safeFilename;
      filenameSpan.textContent = ' ' + safeFilename;
      itemFilename.appendChild(filenameSpan);
      
      const itemStatus = document.createElement('div');
      itemStatus.className = 'item-status';
      itemStatus.appendChild(statusIcon);
      
      itemHeader.appendChild(itemFilename);
      itemHeader.appendChild(itemStatus);
      
      // Meta
      const itemMeta = document.createElement('div');
      itemMeta.className = 'item-meta';
      
      const itemDate = document.createElement('div');
      itemDate.className = 'item-date';
      const clockIcon = VTIcons.clock(12);
      itemDate.appendChild(clockIcon);
      itemDate.appendChild(document.createTextNode(' ' + safeDate));
      
      const detectionBadge = document.createElement('div');
      detectionBadge.className = `detection-badge ${badgeClass}`;
      detectionBadge.textContent = `${detections}/${totalEngines} ${VTUtils.t('detections')}`;

      itemMeta.appendChild(itemDate);

      // Lien vers le rapport complet sur virustotal.com
      if (r.sha256 && /^[a-f0-9]{64}$/i.test(r.sha256)) {
        const reportLink = document.createElement('a');
        reportLink.className = 'report-link';
        reportLink.href = `https://www.virustotal.com/gui/file/${r.sha256}`;
        reportLink.target = '_blank';
        reportLink.rel = 'noopener noreferrer';
        reportLink.title = VTUtils.t('linkReport');
        reportLink.appendChild(VTIcons.externalLink(10));
        reportLink.appendChild(document.createTextNode(' ' + VTUtils.t('linkReport')));
        itemMeta.appendChild(reportLink);
      }

      itemMeta.appendChild(detectionBadge);
      
      itemDiv.appendChild(itemHeader);
      itemDiv.appendChild(itemMeta);
      
      // Details par moteur
      if (r.perEngine && typeof r.perEngine === 'object') {
        const details = document.createElement('details');
        
        const summary = document.createElement('summary');
        const searchIcon = VTIcons.search(12);
        summary.appendChild(searchIcon);
        summary.appendChild(document.createTextNode(' ' + VTUtils.t('detailsEngines')));
        details.appendChild(summary);
        
        const engineTableDiv = document.createElement('div');
        engineTableDiv.className = 'engine-table';
        
        const table = document.createElement('table');
        
        // Thead
        const thead = document.createElement('thead');
        const headerRow = document.createElement('tr');
        
        const thEngine = document.createElement('th');
        thEngine.textContent = VTUtils.t('tableEngine');
        const thResult = document.createElement('th');
        thResult.textContent = VTUtils.t('tableResult');
        const thStatus = document.createElement('th');
        thStatus.textContent = VTUtils.t('tableStatus');
        
        headerRow.appendChild(thEngine);
        headerRow.appendChild(thResult);
        headerRow.appendChild(thStatus);
        thead.appendChild(headerRow);
        table.appendChild(thead);
        
        // Tbody
        const tbody = document.createElement('tbody');
        
        for (const [engine, result] of Object.entries(r.perEngine)) {
          if (!result || typeof result !== 'object') continue;
          
          const safeEngine = VTUtils.escapeHtml(String(engine).substring(0, 50));
          const safeCategory = VTUtils.escapeHtml(String(result.category || 'unknown').substring(0, 30));
          const safeResult = VTUtils.escapeHtml(String(result.result || '-').substring(0, 100));
          
          let statusIcon;
          if (safeCategory === 'malicious') {
            statusIcon = VTIcons.shieldAlert(12);
            statusIcon.classList.add('status-icon-malicious');
          } else if (safeCategory === 'suspicious') {
            statusIcon = VTIcons.alertTriangle(12);
            statusIcon.classList.add('status-icon-suspicious');
          } else if (safeCategory === 'undetected') {
            statusIcon = VTIcons.check(12);
            statusIcon.classList.add('status-icon-safe');
          } else {
            statusIcon = VTIcons.helpCircle(12);
            statusIcon.classList.add('status-icon-unknown');
          }
          
          const row = document.createElement('tr');
          
          const tdEngine = document.createElement('td');
          const strongEngine = document.createElement('strong');
          strongEngine.textContent = safeEngine;
          tdEngine.appendChild(strongEngine);
          
          const tdResult = document.createElement('td');
          tdResult.textContent = safeResult;
          
          const tdStatus = document.createElement('td');
          tdStatus.appendChild(statusIcon);
          tdStatus.appendChild(document.createTextNode(' ' + safeCategory));
          
          row.appendChild(tdEngine);
          row.appendChild(tdResult);
          row.appendChild(tdStatus);
          tbody.appendChild(row);
        }
        
        table.appendChild(tbody);
        engineTableDiv.appendChild(table);
        details.appendChild(engineTableDiv);
        itemDiv.appendChild(details);
      }
      
      listContainer.appendChild(itemDiv);
    }
    
    out.appendChild(listContainer);
    
  } catch (err) {
    console.error('Erreur renderLast:', err);
    out.textContent = '';
    const errorDiv = document.createElement('div');
    errorDiv.className = 'error-state';
    errorDiv.textContent = VTUtils.t('errorLoadHistory');
    out.appendChild(errorDiv);
  }
}

// === INIT ===
document.addEventListener('DOMContentLoaded', async () => {
  console.log('Popup initialisation...');
  
  if (typeof VTUtils === 'undefined') {
    console.error('VTUtils non chargé - arrêt');
    document.getElementById('result').textContent = 'Erreur de chargement (VTUtils)';
    return;
  }
  
  if (typeof VTIcons === 'undefined') {
    console.error('VTIcons non chargé - arrêt');
    document.getElementById('result').textContent = 'Erreur de chargement (VTIcons)';
    return;
  }
  
  VTUtils.translatePage();
  await updateThemeUI();
  await updateUI();
  await renderLast();
  console.log('Popup initialisé');
});
