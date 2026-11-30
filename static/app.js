/**
 * Nutanteg SOC — Enterprise Dashboard Client
 * WebSocket streaming, Leaflet GeoIP Map, MITRE ATT&CK, JWT Auth, Whitelist, TTL Bans, Audit Log,
 * Discord SOAR, CSV/JSON Reports, Light/Dark theming, and EN/TR localization.
 */

(() => {
  'use strict';

  const TRANSLATIONS = {
    en: {
      brandSubtitle: 'Mini-SOAR & NIDS Command Center',
      autoBlock: 'Auto-Block',
      simulateAttack: 'Simulate Attack',
      signIn: 'Sign In',
      signOut: 'Sign Out',
      kpiAnalyzed: 'Packets & Logs Analyzed',
      kpiActiveThreats: 'Active Threats (Crit/High)',
      kpiActiveThreatsSub: 'Critical & High severity alerts',
      kpiBlockedIps: 'Blocked IPs',
      kpiBlockedIpsSub: 'Active firewall containment rules',
      kpiTopAttack: 'Top Attack Vector',
      kpiTopAttackSub: 'Most frequently detected threat',
      mapTitle: 'Global Threat Origins (GeoIP & Threat Intel)',
      mapSub: 'Live geolocation & IP reputation mapping of detected attackers',
      originsUnit: 'origins',
      chartTimelineTitle: 'Attack Intensity Over Time',
      chartTimelineSub: 'Real-time alerts per minute (UTC)',
      liveStream: 'LIVE STREAM',
      chartDistTitle: 'Attack Distribution',
      chartDistSub: 'Breakdown by threat classification',
      liveAlertFeed: 'Live Alert Feed',
      liveAlertFeedSub: 'Real-time IPS / SIEM, Web & NIDS events enriched with MITRE ATT&CK and Threat Intel',
      searchPlaceholder: 'Filter IP, MITRE, attack...',
      filterAll: 'All Severities',
      sevCritical: 'Critical',
      sevHigh: 'High',
      sevMedium: 'Medium',
      sevLow: 'Low',
      ttl1h: 'TTL: 1h',
      ttl15m: 'TTL: 15m',
      ttl24h: 'TTL: 24h',
      ttlPerm: 'Permanent',
      colTimestamp: 'Timestamp',
      colAttackType: 'Attack / MITRE',
      colSourceIp: 'Source IP & Origin',
      colTarget: 'Target / Service',
      colRisk: 'Risk',
      colAction: 'Action',
      colIpAddress: 'IP Address',
      colReasonMode: 'Reason / TTL',
      colNote: 'Note',
      colActor: 'Actor',
      colDetails: 'Details',
      tabBlocked: 'Blocked IPs',
      tabWhitelist: 'IP Whitelist',
      tabAudit: 'Audit Log',
      tabDiscord: 'Discord SOAR',
      whitelistNotePlaceholder: 'Description (e.g. Admin VPN)',
      addWhitelistBtn: 'Add Trusted IP',
      discordTitle: 'Discord Critical Alert Webhook',
      discordSub: 'Automatically posts rich embeds to Discord when CRITICAL alerts trigger.',
      saveWebhookBtn: 'Save Webhook',
      testWebhookBtn: 'Send Test Alert',
      discordConfigured: 'Connected',
      discordNotConfigured: 'Not Configured',
      uploadTitle: 'Offline PCAP & Log Analyzer',
      uploadSub: 'Upload .pcap, .pcapng, auth.log, or Nginx/Apache access.log files',
      dropZonePrompt: 'Drag & drop a file here, or click to browse',
      dropZoneHint: 'Supports auth logs, web logs & PCAP captures (max 25 MB)',
      loginTitle: 'SOC Analyst Sign In',
      loginSub: 'Authenticate to execute firewall & SOAR actions',
      usernameLabel: 'Username',
      passwordLabel: 'Password',
      modeActive: 'Active',
      modeSimulation: 'Simulation Mode',
      wsLive: 'WS Live',
      wsReconnecting: 'Reconnecting...',
      dryRunLabel: 'DRY-RUN',
      liveFwLabel: 'LIVE FW',
      logsUnit: 'logs',
      packetsUnit: 'packets',
      noneLabel: 'None',
      noThreatsChart: 'No Threats Yet',
      detectedAlertsLabel: 'Detected Alerts',
      emptyAlerts: 'No matching alerts. Click <strong>Simulate Attack</strong> or upload a log/PCAP file.',
      emptyBlocked: 'No IP addresses are currently blocked.',
      emptyWhitelist: 'No trusted IPs in whitelist.',
      emptyAudit: 'No audit events recorded yet.',
      blockIpBtn: 'Block IP',
      blockedTag: 'Blocked',
      trustedTag: 'Trusted',
      unblockBtn: 'Unblock',
      removeBtn: 'Remove',
      autoTag: 'AUTO',
      manualTag: 'MANUAL',
      permanentTag: 'Permanent',
      expiresPrefix: 'Expires',
      analyzingFile: 'Analyzing',
      completedFile: 'Completed',
      itemsUnit: 'items',
      threatsUnit: 'threats',
      toastAutoBlockOn: 'Auto-Block enabled.',
      toastAutoBlockOff: 'Auto-Block disabled.',
      toastSimStarted: 'Attack simulation triggered.',
      toastBlocked: 'Blocked IP',
      toastUnblocked: 'Unblocked IP',
      toastAnalyzed: 'File analysis completed',
      toastSignedIn: 'Signed in as',
      toastSignedOut: 'Signed out.',
      toastAuthRequired: 'Please sign in to perform this action.',
      toastWhitelistAdded: 'Added to IP Whitelist',
      toastWhitelistRemoved: 'Removed from IP Whitelist',
      toastDiscordSaved: 'Discord webhook settings updated.',
      toastDiscordTested: 'Test alert sent to Discord.',
    },
    tr: {
      brandSubtitle: 'Mini-SOAR & NIDS Operasyon Merkezi',
      autoBlock: 'Oto-Engelle',
      simulateAttack: 'Saldırı Simüle Et',
      signIn: 'Giriş Yap',
      signOut: 'Çıkış',
      kpiAnalyzed: 'Analiz Edilen Paket / Log',
      kpiActiveThreats: 'Aktif Tehditler (Kritik/Yüksek)',
      kpiActiveThreatsSub: 'Kritik ve Yüksek riskli alarmlar',
      kpiBlockedIps: 'Engellenen IP Sayısı',
      kpiBlockedIpsSub: 'Aktif güvenlik duvarı kuralları',
      kpiTopAttack: 'En Sık Saldırı Türü',
      kpiTopAttackSub: 'En çok tespit edilen tehdit vektörü',
      mapTitle: 'Küresel Tehdit Kaynakları (GeoIP & Threat Intel)',
      mapSub: 'Tespit edilen saldırganların canlı konum ve IP itibar haritası',
      originsUnit: 'kaynak',
      chartTimelineTitle: 'Zaman İçinde Saldırı Yoğunluğu',
      chartTimelineSub: 'Dakika başına canlı alarm akışı (UTC)',
      liveStream: 'CANLI AKIŞ',
      chartDistTitle: 'Saldırı Türü Dağılımı',
      chartDistSub: 'Tehdit sınıflandırmasına göre dağılım',
      liveAlertFeed: 'Canlı Alarm Akışı',
      liveAlertFeedSub: 'MITRE ATT&CK ve Threat Intel ile zenginleştirilmiş IPS / Web / NIDS olayları',
      searchPlaceholder: 'IP, MITRE, saldırı ara...',
      filterAll: 'Tüm Seviyeler',
      sevCritical: 'Kritik',
      sevHigh: 'Yüksek',
      sevMedium: 'Orta',
      sevLow: 'Düşük',
      ttl1h: 'Süre: 1sa',
      ttl15m: 'Süre: 15dk',
      ttl24h: 'Süre: 24sa',
      ttlPerm: 'Kalıcı',
      colTimestamp: 'Zaman',
      colAttackType: 'Saldırı / MITRE',
      colSourceIp: 'Kaynak IP & Konum',
      colTarget: 'Hedef / Servis',
      colRisk: 'Risk',
      colAction: 'Aksiyon',
      colIpAddress: 'IP Adresi',
      colReasonMode: 'Sebep / Süre',
      colNote: 'Açıklama',
      colActor: 'Aktör',
      colDetails: 'Detaylar',
      tabBlocked: 'Engellenen IP\'ler',
      tabWhitelist: 'Beyaz Liste',
      tabAudit: 'Denetim İzi',
      tabDiscord: 'Discord SOAR',
      whitelistNotePlaceholder: 'Açıklama (örn. Yönetim VPN)',
      addWhitelistBtn: 'Güvenli IP Ekle',
      discordTitle: 'Discord Kritik Alarm Webhook',
      discordSub: 'CRITICAL seviyesinde alarm oluştuğunda Discord kanalına otomatik bildirim gönderir.',
      saveWebhookBtn: 'Webhook Kaydet',
      testWebhookBtn: 'Test Bildirimi Gönder',
      discordConfigured: 'Bağlı',
      discordNotConfigured: 'Yapılandırılmadı',
      uploadTitle: 'Çevrimdışı PCAP & Log Analizörü',
      uploadSub: '.pcap, .pcapng, auth.log veya Nginx/Apache access.log dosyası yükleyin',
      dropZonePrompt: 'Dosyayı buraya sürükleyip bırakın veya seçmek için tıklayın',
      dropZoneHint: 'Auth log, web log ve PCAP dosyalarını destekler (maks. 25 MB)',
      loginTitle: 'SOC Analist Girişi',
      loginSub: 'Firewall ve SOAR aksiyonları için oturum açın',
      usernameLabel: 'Kullanıcı Adı',
      passwordLabel: 'Parola',
      modeActive: 'Aktif',
      modeSimulation: 'Simülasyon Modu',
      wsLive: 'WS Canlı',
      wsReconnecting: 'Bağlanıyor...',
      dryRunLabel: 'DRY-RUN',
      liveFwLabel: 'CANLI FW',
      logsUnit: 'log',
      packetsUnit: 'paket',
      noneLabel: 'Yok',
      noThreatsChart: 'Henüz Tehdit Yok',
      detectedAlertsLabel: 'Tespit Edilen Alarmlar',
      emptyAlerts: 'Eşleşen alarm bulunamadı. Test için <strong>Saldırı Simüle Et</strong> butonuna basın veya dosya yükleyin.',
      emptyBlocked: 'Şu anda engellenmiş IP adresi bulunmuyor.',
      emptyWhitelist: 'Beyaz listede kayıtlı IP bulunmuyor.',
      emptyAudit: 'Henüz denetim kaydı bulunmuyor.',
      blockIpBtn: 'IP Engelle',
      blockedTag: 'Engellendi',
      trustedTag: 'Güvenli',
      unblockBtn: 'Engeli Kaldır',
      removeBtn: 'Kaldır',
      autoTag: 'OTO',
      manualTag: 'MANUEL',
      permanentTag: 'Kalıcı',
      expiresPrefix: 'Bitiş',
      analyzingFile: 'Analiz ediliyor',
      completedFile: 'Tamamlandı',
      itemsUnit: 'kayıt',
      threatsUnit: 'tehdit',
      toastAutoBlockOn: 'Otomatik engelleme etkinleştirildi.',
      toastAutoBlockOff: 'Otomatik engelleme kapatıldı.',
      toastSimStarted: 'Saldırı simülasyonu başlatıldı.',
      toastBlocked: 'IP engellendi',
      toastUnblocked: 'IP engeli kaldırıldı',
      toastAnalyzed: 'Dosya analizi tamamlandı',
      toastSignedIn: 'Giriş yapıldı',
      toastSignedOut: 'Oturum kapatıldı.',
      toastAuthRequired: 'Bu işlem için lütfen giriş yapın.',
      toastWhitelistAdded: 'Beyaz listeye eklendi',
      toastWhitelistRemoved: 'Beyaz listeden çıkarıldı',
      toastDiscordSaved: 'Discord webhook ayarları kaydedildi.',
      toastDiscordTested: 'Test bildirimi Discord\'a gönderildi.',
    },
  };

  const state = {
    lang: localStorage.getItem('nutanteg_lang') || 'en',
    theme: localStorage.getItem('nutanteg_theme') || 'dark',
    token: localStorage.getItem('nutanteg_token') || '',
    username: localStorage.getItem('nutanteg_user') || '',
    activeTab: 'blocked',
    status: null,
    stats: null,
    alerts: [],
    blockedIps: new Map(),
    whitelist: new Map(),
    auditLogs: [],
    severityFilter: 'ALL',
    searchQuery: '',
    wsConnected: false,
    ws: null,
    reconnectTimer: null,
  };

  const el = {
    systemModeBadge: document.getElementById('systemModeBadge'),
    systemModeDot: document.getElementById('systemModeDot'),
    systemModeText: document.getElementById('systemModeText'),
    dryRunBadge: document.getElementById('dryRunBadge'),
    wsBadge: document.getElementById('wsBadge'),
    wsDot: document.getElementById('wsDot'),
    wsText: document.getElementById('wsText'),
    themeToggleBtn: document.getElementById('themeToggleBtn'),
    authBtn: document.getElementById('authBtn'),
    authBtnText: document.getElementById('authBtnText'),
    autoBlockToggle: document.getElementById('autoBlockToggle'),
    simulateBtn: document.getElementById('simulateBtn'),
    kpiTotalAnalyzed: document.getElementById('kpiTotalAnalyzed'),
    kpiBreakdown: document.getElementById('kpiBreakdown'),
    kpiActiveThreats: document.getElementById('kpiActiveThreats'),
    kpiBlockedIps: document.getElementById('kpiBlockedIps'),
    kpiTopAttack: document.getElementById('kpiTopAttack'),
    mapMarkerCount: document.getElementById('mapMarkerCount'),
    alertSearch: document.getElementById('alertSearch'),
    severityFilter: document.getElementById('severityFilter'),
    banTtlSelect: document.getElementById('banTtlSelect'),
    exportCsvBtn: document.getElementById('exportCsvBtn'),
    exportJsonBtn: document.getElementById('exportJsonBtn'),
    alertTableBody: document.getElementById('alertTableBody'),
    blockedTableBody: document.getElementById('blockedTableBody'),
    whitelistTableBody: document.getElementById('whitelistTableBody'),
    whitelistForm: document.getElementById('whitelistForm'),
    whitelistIpInput: document.getElementById('whitelistIpInput'),
    whitelistNoteInput: document.getElementById('whitelistNoteInput'),
    auditTableBody: document.getElementById('auditTableBody'),
    discordStatusPill: document.getElementById('discordStatusPill'),
    discordForm: document.getElementById('discordForm'),
    discordWebhookInput: document.getElementById('discordWebhookInput'),
    testDiscordBtn: document.getElementById('testDiscordBtn'),
    dropZone: document.getElementById('dropZone'),
    fileInput: document.getElementById('fileInput'),
    uploadResult: document.getElementById('uploadResult'),
    loginModal: document.getElementById('loginModal'),
    closeLoginModal: document.getElementById('closeLoginModal'),
    loginForm: document.getElementById('loginForm'),
    loginUsername: document.getElementById('loginUsername'),
    loginPassword: document.getElementById('loginPassword'),
    loginError: document.getElementById('loginError'),
    toastContainer: document.getElementById('toastContainer'),
  };

  let timelineChart = null;
  let distributionChart = null;
  let threatMap = null;
  let mapTileLayer = null;
  let mapMarkersLayer = null;

  function t(key) {
    return (TRANSLATIONS[state.lang] && TRANSLATIONS[state.lang][key]) || TRANSLATIONS.en[key] || key;
  }

  function escapeHtml(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function isDark() {
    return state.theme === 'dark';
  }

  // ---------- Leaflet Threat Map ----------
  function initMap() {
    if (typeof L === 'undefined') return;
    threatMap = L.map('threatMap', {
      center: [28, 12],
      zoom: 2,
      minZoom: 1,
      maxZoom: 10,
      worldCopyJump: true,
    });
    mapMarkersLayer = L.layerGroup().addTo(threatMap);
    applyMapTiles();
  }

  function applyMapTiles() {
    if (!threatMap || typeof L === 'undefined') return;
    if (mapTileLayer) return;
    mapTileLayer = L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
      attribution: '&copy; OpenStreetMap contributors',
      maxZoom: 18,
    }).addTo(threatMap);
  }

  function renderMapMarkers() {
    if (!mapMarkersLayer || typeof L === 'undefined') return;
    mapMarkersLayer.clearLayers();
    const seen = new Map();
    const sevColors = {
      CRITICAL: '#f43f5e',
      HIGH: '#f97316',
      MEDIUM: '#eab308',
      LOW: '#0ea5e9',
    };

    state.alerts.forEach((a) => {
      if (!a.latitude && !a.longitude) return;
      if (!seen.has(a.source_ip)) seen.set(a.source_ip, a);
    });

    el.mapMarkerCount.textContent = String(seen.size);
    seen.forEach((a) => {
      const color = sevColors[a.severity] || '#0ea5e9';
      const marker = L.circleMarker([a.latitude, a.longitude], {
        radius: a.severity === 'CRITICAL' ? 8 : 6,
        color: '#ffffff',
        weight: 1.5,
        fillColor: color,
        fillOpacity: 0.85,
      });
      marker.bindPopup(
        `<div style="font-size:12px;line-height:1.4">
          <strong>${escapeHtml(a.source_ip)}</strong> (${escapeHtml(a.country || 'Unknown')})<br/>
          <span>${escapeHtml(a.attack_type)}</span> &middot; <code>${escapeHtml(a.mitre_id || '')}</code><br/>
          <span>Score: <strong>${escapeHtml(a.reputation_score ?? 0)}/100</strong></span>
        </div>`
      );
      marker.addTo(mapMarkersLayer);
    });
  }

  // ---------- Theme & Language ----------
  function applyTheme(theme) {
    state.theme = theme === 'light' ? 'light' : 'dark';
    localStorage.setItem('nutanteg_theme', state.theme);
    document.documentElement.classList.toggle('dark', isDark());
    applyChartTheme();
    applyMapTiles();
  }

  function applyLanguage(lang) {
    state.lang = lang === 'tr' ? 'tr' : 'en';
    localStorage.setItem('nutanteg_lang', state.lang);
    document.documentElement.lang = state.lang;

    document.querySelectorAll('[data-i18n]').forEach((node) => {
      const key = node.getAttribute('data-i18n');
      if (key) node.textContent = t(key);
    });
    document.querySelectorAll('[data-i18n-placeholder]').forEach((node) => {
      const key = node.getAttribute('data-i18n-placeholder');
      if (key) node.setAttribute('placeholder', t(key));
    });
    document.querySelectorAll('.lang-btn').forEach((btn) => {
      const active = btn.dataset.lang === state.lang;
      btn.className = active
        ? 'lang-btn px-2 py-1 text-[11px] font-bold rounded-md transition bg-white dark:bg-sky-500 text-sky-700 dark:text-white shadow-sm'
        : 'lang-btn px-2 py-1 text-[11px] font-bold rounded-md transition text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white';
    });

    if (timelineChart) timelineChart.data.datasets[0].label = t('detectedAlertsLabel');
    renderAuthButton();
    renderStatus(state.status);
    renderWsState();
    renderStats(state.stats);
    renderAlerts();
    renderBlockedIps();
    renderWhitelist();
    renderAuditLogs();
  }

  function showToast(message, variant = 'info') {
    const styles = {
      info: 'border-sky-500/35 bg-white/95 dark:bg-slate-900/95 text-sky-800 dark:text-sky-200',
      success: 'border-emerald-500/35 bg-white/95 dark:bg-slate-900/95 text-emerald-800 dark:text-emerald-200',
      warning: 'border-amber-500/35 bg-white/95 dark:bg-slate-900/95 text-amber-800 dark:text-amber-200',
      error: 'border-rose-500/35 bg-white/95 dark:bg-slate-900/95 text-rose-800 dark:text-rose-200',
    };
    const toast = document.createElement('div');
    toast.className = `px-4 py-2.5 rounded-xl border shadow-lg text-xs font-semibold backdrop-blur-md transition-opacity duration-300 ${styles[variant] || styles.info}`;
    toast.textContent = message;
    el.toastContainer.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = '0';
      setTimeout(() => toast.remove(), 300);
    }, 3500);
  }

  function severityBadge(severity) {
    const sev = (severity || 'LOW').toUpperCase();
    const styles = {
      CRITICAL: 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/35',
      HIGH: 'bg-orange-500/15 text-orange-700 dark:text-orange-300 border-orange-500/35',
      MEDIUM: 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/35',
      LOW: 'bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/35',
    };
    const labelMap = { CRITICAL: t('sevCritical'), HIGH: t('sevHigh'), MEDIUM: t('sevMedium'), LOW: t('sevLow') };
    return `<span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wide border ${styles[sev] || styles.LOW}">${escapeHtml(labelMap[sev] || sev)}</span>`;
  }

  // ---------- Chart.js ----------
  function getChartColors() {
    return isDark()
      ? { tick: '#94a3b8', grid: 'rgba(30, 41, 59, 0.7)', legend: '#cbd5e1', cardBg: '#0d1526', emptySlice: '#1e293b' }
      : { tick: '#64748b', grid: 'rgba(226, 232, 240, 0.9)', legend: '#334155', cardBg: '#ffffff', emptySlice: '#e2e8f0' };
  }

  function initCharts() {
    const colors = getChartColors();
    const timelineCtx = document.getElementById('timelineChart').getContext('2d');
    const gradient = timelineCtx.createLinearGradient(0, 0, 0, 220);
    gradient.addColorStop(0, 'rgba(14, 165, 233, 0.30)');
    gradient.addColorStop(1, 'rgba(14, 165, 233, 0.0)');

    timelineChart = new Chart(timelineCtx, {
      type: 'line',
      data: {
        labels: [],
        datasets: [
          {
            label: t('detectedAlertsLabel'),
            data: [],
            borderColor: '#0ea5e9',
            backgroundColor: gradient,
            borderWidth: 2.2,
            fill: true,
            tension: 0.35,
            pointRadius: 3.5,
            pointBackgroundColor: '#0ea5e9',
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: colors.tick, font: { size: 11, family: 'JetBrains Mono' } }, grid: { color: colors.grid } },
          y: { beginAtZero: true, ticks: { color: colors.tick, precision: 0, font: { size: 11, family: 'JetBrains Mono' } }, grid: { color: colors.grid } },
        },
      },
    });

    const distCtx = document.getElementById('distributionChart').getContext('2d');
    distributionChart = new Chart(distCtx, {
      type: 'doughnut',
      data: {
        labels: [t('noThreatsChart')],
        datasets: [{ data: [1], backgroundColor: [colors.emptySlice], borderColor: colors.cardBg, borderWidth: 3 }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '66%',
        plugins: {
          legend: { position: 'bottom', labels: { color: colors.legend, boxWidth: 10, padding: 12, font: { size: 11, weight: '600' } } },
        },
      },
    });
  }

  function applyChartTheme() {
    if (!timelineChart || !distributionChart) return;
    const colors = getChartColors();
    timelineChart.options.scales.x.ticks.color = colors.tick;
    timelineChart.options.scales.x.grid.color = colors.grid;
    timelineChart.options.scales.y.ticks.color = colors.tick;
    timelineChart.options.scales.y.grid.color = colors.grid;
    timelineChart.update('none');

    distributionChart.options.plugins.legend.labels.color = colors.legend;
    distributionChart.data.datasets[0].borderColor = colors.cardBg;
    if (!state.stats || Object.keys(state.stats.attack_distribution || {}).length === 0) {
      distributionChart.data.datasets[0].backgroundColor = [colors.emptySlice];
    }
    distributionChart.update('none');
  }

  function updateCharts(stats) {
    if (!timelineChart || !distributionChart || !stats) return;
    const colors = getChartColors();
    const timeline = stats.timeline || [];
    timelineChart.data.labels = timeline.length ? timeline.map((i) => i.label) : ['00:00'];
    timelineChart.data.datasets[0].data = timeline.length ? timeline.map((i) => i.count) : [0];
    timelineChart.update('none');

    const dist = stats.attack_distribution || {};
    const labels = Object.keys(dist);
    const values = Object.values(dist);
    const palette = ['#f43f5e', '#f97316', '#eab308', '#0ea5e9', '#6366f1', '#10b981', '#ec4899'];
    if (labels.length > 0) {
      distributionChart.data.labels = labels;
      distributionChart.data.datasets[0].data = values;
      distributionChart.data.datasets[0].backgroundColor = labels.map((_, idx) => palette[idx % palette.length]);
    } else {
      distributionChart.data.labels = [t('noThreatsChart')];
      distributionChart.data.datasets[0].data = [1];
      distributionChart.data.datasets[0].backgroundColor = [colors.emptySlice];
    }
    distributionChart.data.datasets[0].borderColor = colors.cardBg;
    distributionChart.update('none');
  }

  // ---------- Tabs & Auth UI ----------
  function setActiveTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll('.soc-tab').forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.className = active
        ? 'soc-tab px-3.5 py-2 text-xs font-bold rounded-t-lg border-b-2 border-sky-500 text-sky-600 dark:text-sky-400 transition'
        : 'soc-tab px-3.5 py-2 text-xs font-semibold rounded-t-lg border-b-2 border-transparent text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200 transition';
    });
    document.querySelectorAll('.tab-panel').forEach((panel) => {
      panel.classList.toggle('hidden', panel.id !== `tabPanel-${tabName}`);
    });
  }

  function renderAuthButton() {
    if (state.token && state.username) {
      el.authBtnText.textContent = `${state.username} (${t('signOut')})`;
      el.authBtn.className =
        'inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-semibold bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-700 dark:text-emerald-300 border border-emerald-500/25 transition';
    } else {
      el.authBtnText.textContent = t('signIn');
      el.authBtn.className =
        'inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-semibold bg-slate-100 hover:bg-slate-200/80 dark:bg-slate-800/90 dark:hover:bg-slate-700/80 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700/80 transition';
    }
  }

  // ---------- Rendering ----------
  function renderWsState() {
    if (state.wsConnected) {
      el.wsText.textContent = t('wsLive');
      el.wsDot.className = 'w-1.5 h-1.5 rounded-full bg-emerald-500';
      el.wsBadge.className =
        'hidden lg:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-mono font-medium bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-500/25';
    } else {
      el.wsText.textContent = t('wsReconnecting');
      el.wsDot.className = 'w-1.5 h-1.5 rounded-full bg-rose-500 animate-pulse';
      el.wsBadge.className =
        'hidden lg:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-mono font-medium bg-rose-500/10 text-rose-700 dark:text-rose-300 border border-rose-500/25';
    }
  }

  function renderStatus(status) {
    if (!status) return;
    state.status = status;
    const isActive = status.mode === 'Active';
    el.systemModeText.textContent = isActive ? t('modeActive') : t('modeSimulation');
    el.systemModeBadge.title = status.status_reason || '';
    el.systemModeBadge.className = isActive
      ? 'inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30'
      : 'inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-amber-500/10 text-amber-700 dark:text-amber-300 border border-amber-500/30';
    el.systemModeDot.className = isActive
      ? 'w-2 h-2 rounded-full bg-emerald-500 animate-pulse'
      : 'w-2 h-2 rounded-full bg-amber-500 animate-pulse';

    el.autoBlockToggle.checked = Boolean(status.auto_block);
    el.dryRunBadge.textContent = status.dry_run ? t('dryRunLabel') : t('liveFwLabel');

    if (status.discord_configured) {
      el.discordStatusPill.textContent = t('discordConfigured');
      el.discordStatusPill.className =
        'px-2.5 py-1 rounded-full text-[11px] font-semibold bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30';
    } else {
      el.discordStatusPill.textContent = t('discordNotConfigured');
      el.discordStatusPill.className =
        'px-2.5 py-1 rounded-full text-[11px] font-semibold bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700';
    }
  }

  function renderStats(stats) {
    if (!stats) return;
    state.stats = stats;
    el.kpiTotalAnalyzed.textContent = (stats.total_analyzed ?? 0).toLocaleString();
    el.kpiBreakdown.textContent = `${(stats.total_logs_analyzed ?? 0).toLocaleString()} ${t('logsUnit')} · ${(stats.total_packets_analyzed ?? 0).toLocaleString()} ${t('packetsUnit')}`;
    el.kpiActiveThreats.textContent = (stats.active_threats ?? 0).toLocaleString();
    el.kpiBlockedIps.textContent = (stats.blocked_ips_count ?? 0).toLocaleString();
    el.kpiTopAttack.textContent =
      stats.top_attack_type && stats.top_attack_type !== 'None' ? stats.top_attack_type : t('noneLabel');
    updateCharts(stats);
  }

  function renderAlerts(flashId = null) {
    const query = state.searchQuery.trim().toLowerCase();
    const filtered = state.alerts.filter((a) => {
      if (state.severityFilter !== 'ALL' && a.severity !== state.severityFilter) return false;
      if (!query) return true;
      return (
        String(a.source_ip || '').toLowerCase().includes(query) ||
        String(a.attack_type || '').toLowerCase().includes(query) ||
        String(a.mitre_id || '').toLowerCase().includes(query) ||
        String(a.country || '').toLowerCase().includes(query) ||
        String(a.target || '').toLowerCase().includes(query)
      );
    });

    if (filtered.length === 0) {
      el.alertTableBody.innerHTML = `<tr><td colspan="6" class="py-12 text-center text-slate-500 dark:text-slate-400">${t('emptyAlerts')}</td></tr>`;
      return;
    }

    el.alertTableBody.innerHTML = filtered
      .map((a) => {
        const isBlocked = state.blockedIps.has(a.source_ip);
        const isTrusted = state.whitelist.has(a.source_ip);
        const flashClass = flashId && a.id === flashId ? 'row-flash' : '';
        const mitrePill = a.mitre_id
          ? `<span class="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold bg-indigo-500/15 text-indigo-700 dark:text-indigo-300 border border-indigo-500/25" title="${escapeHtml(a.mitre_tactic || '')}">${escapeHtml(a.mitre_id)}</span>`
          : '';
        const score = Number(a.reputation_score || 0);
        const scoreColor = score >= 75 ? 'text-rose-600 dark:text-rose-400' : score >= 45 ? 'text-amber-600 dark:text-amber-400' : 'text-slate-500';

        let actionHtml = '';
        if (isTrusted) {
          actionHtml = `<span class="inline-flex items-center px-2.5 py-1 rounded-lg text-[11px] font-semibold bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-500/25">${escapeHtml(t('trustedTag'))}</span>`;
        } else if (isBlocked) {
          actionHtml = `<span class="inline-flex items-center px-2.5 py-1 rounded-lg text-[11px] font-semibold bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-400 border border-slate-200 dark:border-slate-700">${escapeHtml(t('blockedTag'))}</span>`;
        } else {
          actionHtml = `<button type="button" data-block-ip="${escapeHtml(a.source_ip)}" data-reason="${escapeHtml(a.attack_type)}"
            class="block-ip-btn px-2.5 py-1 rounded-lg text-[11px] font-semibold bg-rose-500/10 hover:bg-rose-600 text-rose-700 dark:text-rose-300 hover:text-white border border-rose-500/30 transition">
            ${escapeHtml(t('blockIpBtn'))}
          </button>`;
        }

        return `
          <tr class="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition ${flashClass}" title="${escapeHtml(a.details || '')}">
            <td class="py-3 px-4 font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">${escapeHtml(a.timestamp)}</td>
            <td class="py-3 px-4">
              <div class="font-semibold text-slate-800 dark:text-slate-100">${escapeHtml(a.attack_type)}</div>
              <div class="mt-0.5 flex items-center gap-1.5">${mitrePill} <span class="text-[10px] text-slate-500 dark:text-slate-400">${escapeHtml(a.mitre_tactic || '')}</span></div>
            </td>
            <td class="py-3 px-4 whitespace-nowrap">
              <div class="font-mono font-semibold text-sky-700 dark:text-sky-300">${escapeHtml(a.source_ip)}</div>
              <div class="text-[10px] text-slate-500 dark:text-slate-400">${escapeHtml(a.country || 'Unknown')} &middot; <span class="font-mono font-bold ${scoreColor}">${score}/100</span></div>
            </td>
            <td class="py-3 px-4 font-mono text-slate-600 dark:text-slate-300 max-w-[200px] truncate">${escapeHtml(a.target)}</td>
            <td class="py-3 px-4">${severityBadge(a.severity)}</td>
            <td class="py-3 px-4 text-right">${actionHtml}</td>
          </tr>`;
      })
      .join('');
  }

  function renderBlockedIps() {
    const items = Array.from(state.blockedIps.values());
    if (items.length === 0) {
      el.blockedTableBody.innerHTML = `<tr><td colspan="3" class="py-10 text-center text-slate-500 dark:text-slate-400">${escapeHtml(t('emptyBlocked'))}</td></tr>`;
      return;
    }

    el.blockedTableBody.innerHTML = items
      .map((item) => {
        const modeTag = item.auto_blocked
          ? `<span class="ml-1.5 px-1.5 py-0.5 text-[10px] font-bold rounded bg-rose-500/15 text-rose-700 dark:text-rose-300">${escapeHtml(t('autoTag'))}</span>`
          : `<span class="ml-1.5 px-1.5 py-0.5 text-[10px] font-bold rounded bg-slate-200 dark:bg-slate-700 text-slate-700 dark:text-slate-300">${escapeHtml(t('manualTag'))}</span>`;
        const ttlBadge = item.expires_at
          ? `<span class="ml-1.5 px-1.5 py-0.5 text-[10px] font-mono rounded bg-amber-500/15 text-amber-700 dark:text-amber-300">${escapeHtml(t('expiresPrefix'))}: ${escapeHtml(item.expires_at)}</span>`
          : `<span class="ml-1.5 px-1.5 py-0.5 text-[10px] font-mono rounded bg-slate-100 dark:bg-slate-800 text-slate-500">${escapeHtml(t('permanentTag'))}</span>`;

        return `
          <tr class="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition">
            <td class="py-3 px-5 font-mono font-semibold text-amber-700 dark:text-amber-300 whitespace-nowrap">${escapeHtml(item.ip)}</td>
            <td class="py-3 px-4">
              <div class="font-medium text-slate-800 dark:text-slate-200">${escapeHtml(item.reason)}${modeTag}${ttlBadge}</div>
              <div class="text-[10px] font-mono text-slate-500 dark:text-slate-400 truncate max-w-[300px] mt-0.5" title="${escapeHtml(item.command_executed || '')}">
                ${escapeHtml(item.command_executed || '')}
              </div>
            </td>
            <td class="py-3 px-5 text-right">
              <button type="button" data-unblock-ip="${escapeHtml(item.ip)}"
                class="unblock-ip-btn px-2.5 py-1 rounded-lg text-[11px] font-semibold bg-emerald-500/10 hover:bg-emerald-600 text-emerald-700 dark:text-emerald-300 hover:text-white border border-emerald-500/30 transition">
                ${escapeHtml(t('unblockBtn'))}
              </button>
            </td>
          </tr>`;
      })
      .join('');
  }

  function renderWhitelist() {
    const items = Array.from(state.whitelist.values());
    if (items.length === 0) {
      el.whitelistTableBody.innerHTML = `<tr><td colspan="3" class="py-8 text-center text-slate-500 dark:text-slate-400">${escapeHtml(t('emptyWhitelist'))}</td></tr>`;
      return;
    }
    el.whitelistTableBody.innerHTML = items
      .map(
        (item) => `
        <tr class="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition">
          <td class="py-2.5 px-4 font-mono font-semibold text-emerald-700 dark:text-emerald-300">${escapeHtml(item.ip)}</td>
          <td class="py-2.5 px-4 text-slate-700 dark:text-slate-300">${escapeHtml(item.note || '')}</td>
          <td class="py-2.5 px-4 text-right">
            <button type="button" data-remove-wl="${escapeHtml(item.ip)}"
              class="remove-wl-btn px-2.5 py-1 rounded-lg text-[11px] font-semibold bg-rose-500/10 hover:bg-rose-600 text-rose-700 dark:text-rose-300 hover:text-white border border-rose-500/30 transition">
              ${escapeHtml(t('removeBtn'))}
            </button>
          </td>
        </tr>`
      )
      .join('');
  }

  function renderAuditLogs() {
    if (!state.auditLogs.length) {
      el.auditTableBody.innerHTML = `<tr><td colspan="4" class="py-10 text-center text-slate-500 dark:text-slate-400">${escapeHtml(t('emptyAudit'))}</td></tr>`;
      return;
    }
    el.auditTableBody.innerHTML = state.auditLogs
      .map(
        (log) => `
        <tr class="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition">
          <td class="py-2.5 px-4 font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">${escapeHtml(log.timestamp)}</td>
          <td class="py-2.5 px-4 font-semibold text-slate-700 dark:text-slate-200">${escapeHtml(log.actor)}</td>
          <td class="py-2.5 px-4"><span class="px-2 py-0.5 rounded font-mono text-[10px] font-bold bg-sky-500/10 text-sky-700 dark:text-sky-300 border border-sky-500/20">${escapeHtml(log.action)}</span></td>
          <td class="py-2.5 px-4 text-slate-600 dark:text-slate-300"><span class="font-mono text-slate-800 dark:text-slate-100">${escapeHtml(log.target)}</span> ${log.details ? '— ' + escapeHtml(log.details) : ''}</td>
        </tr>`
      )
      .join('');
  }

  // ---------- API Helper with JWT ----------
  async function apiRequest(url, options = {}) {
    const headers = new Headers(options.headers || {});
    if (state.token) headers.set('Authorization', `Bearer ${state.token}`);
    const response = await fetch(url, { ...options, headers });
    if (response.status === 401) {
      el.loginModal.classList.remove('hidden');
      throw new Error(t('toastAuthRequired'));
    }
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.detail || data.message || `Request failed (${response.status})`);
    return data;
  }

  async function downloadReport(format) {
    try {
      const headers = {};
      if (state.token) headers['Authorization'] = `Bearer ${state.token}`;
      const resp = await fetch(`/api/reports/export?format=${format}`, { headers });
      if (resp.status === 401) {
        el.loginModal.classList.remove('hidden');
        showToast(t('toastAuthRequired'), 'warning');
        return;
      }
      if (!resp.ok) throw new Error(`Export failed (${resp.status})`);
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `nutanteg_soc_report.${format}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  async function blockIp(ip, reason) {
    try {
      const ttl = parseInt(el.banTtlSelect.value, 10) || 0;
      const res = await apiRequest('/api/firewall/block', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip, reason, ttl_minutes: ttl }),
      });
      if (res.record) {
        state.blockedIps.set(res.record.ip, res.record);
        renderBlockedIps();
        renderAlerts();
      }
      showToast(`${t('toastBlocked')}: ${ip}`, 'warning');
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  async function unblockIp(ip) {
    try {
      await apiRequest('/api/firewall/unblock', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip }),
      });
      state.blockedIps.delete(ip);
      renderBlockedIps();
      renderAlerts();
      showToast(`${t('toastUnblocked')}: ${ip}`, 'success');
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  async function handleFileUpload(file) {
    if (!file) return;
    el.uploadResult.classList.remove('hidden');
    el.uploadResult.innerHTML = `<span class="text-sky-600 dark:text-sky-400 font-medium">${escapeHtml(t('analyzingFile'))} <strong>${escapeHtml(file.name)}</strong>...</span>`;
    const formData = new FormData();
    formData.append('file', file);
    try {
      const res = await apiRequest('/api/analyze/upload', { method: 'POST', body: formData });
      el.uploadResult.innerHTML = `
        <div class="flex flex-wrap items-center justify-between gap-2 text-emerald-700 dark:text-emerald-300 font-semibold">
          <span>${escapeHtml(t('completedFile'))}: ${escapeHtml(res.filename)}</span>
          <span class="font-mono">${res.items_analyzed} ${escapeHtml(t('itemsUnit'))} &middot; ${res.threats_found} ${escapeHtml(t('threatsUnit'))}</span>
        </div>`;
      showToast(`${t('toastAnalyzed')}: ${res.filename} (${res.threats_found})`, 'success');
    } catch (err) {
      el.uploadResult.innerHTML = `<span class="text-rose-600 dark:text-rose-400 font-medium">${escapeHtml(err.message)}</span>`;
      showToast(err.message, 'error');
    } finally {
      el.fileInput.value = '';
    }
  }

  // ---------- WebSocket ----------
  function connectWebSocket() {
    const protocol = window.location.protocol === 'https:' ? 'wss' : 'ws';
    const ws = new WebSocket(`${protocol}://${window.location.host}/ws`);
    state.ws = ws;

    ws.onopen = () => {
      state.wsConnected = true;
      renderWsState();
    };

    ws.onmessage = (event) => {
      try {
        const { type, data } = JSON.parse(event.data);
        if (type === 'initial_state') {
          renderStatus(data.status);
          state.alerts = data.alerts || [];
          state.blockedIps.clear();
          (data.blocked_ips || []).forEach((item) => state.blockedIps.set(item.ip, item));
          state.whitelist.clear();
          (data.whitelist || []).forEach((item) => state.whitelist.set(item.ip, item));
          state.auditLogs = data.audit_logs || [];
          renderStats(data.stats);
          renderBlockedIps();
          renderWhitelist();
          renderAuditLogs();
          renderAlerts();
          renderMapMarkers();
        } else if (type === 'new_alert') {
          state.alerts.unshift(data);
          if (state.alerts.length > 150) state.alerts.pop();
          renderAlerts(data.id);
          renderMapMarkers();
        } else if (type === 'stats_update') {
          renderStats(data);
        } else if (type === 'system_status') {
          renderStatus(data);
        } else if (type === 'ip_blocked') {
          state.blockedIps.set(data.ip, data);
          renderBlockedIps();
          renderAlerts();
        } else if (type === 'ip_unblocked') {
          state.blockedIps.delete(data.ip);
          renderBlockedIps();
          renderAlerts();
        } else if (type === 'whitelist_updated') {
          state.whitelist.clear();
          (data || []).forEach((item) => state.whitelist.set(item.ip, item));
          renderWhitelist();
          renderAlerts();
        } else if (type === 'audit_log') {
          state.auditLogs.unshift(data);
          if (state.auditLogs.length > 100) state.auditLogs.pop();
          renderAuditLogs();
        }
      } catch (err) {
        console.error('WebSocket message error:', err);
      }
    };

    ws.onclose = () => {
      state.wsConnected = false;
      renderWsState();
      clearTimeout(state.reconnectTimer);
      state.reconnectTimer = setTimeout(connectWebSocket, 2500);
    };
    ws.onerror = () => ws.close();
  }

  // ---------- Event Listeners ----------
  function bindEvents() {
    document.querySelectorAll('.lang-btn').forEach((btn) =>
      btn.addEventListener('click', () => applyLanguage(btn.dataset.lang))
    );
    document.querySelectorAll('.soc-tab').forEach((btn) =>
      btn.addEventListener('click', () => setActiveTab(btn.dataset.tab))
    );
    el.themeToggleBtn.addEventListener('click', () => applyTheme(isDark() ? 'light' : 'dark'));

    el.authBtn.addEventListener('click', () => {
      if (state.token) {
        state.token = '';
        state.username = '';
        localStorage.removeItem('nutanteg_token');
        localStorage.removeItem('nutanteg_user');
        renderAuthButton();
        showToast(t('toastSignedOut'), 'info');
      } else {
        el.loginModal.classList.remove('hidden');
      }
    });

    el.closeLoginModal.addEventListener('click', () => {
      el.loginModal.classList.add('hidden');
      if (el.loginError) el.loginError.classList.add('hidden');
    });
    el.loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (el.loginError) el.loginError.classList.add('hidden');
      try {
        const res = await fetch('/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            username: el.loginUsername.value.trim(),
            password: el.loginPassword.value,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (res.status === 404) {
          throw new Error(
            state.lang === 'tr'
              ? 'Sunucu eski sürümde çalışıyor (404). Lütfen terminalde uvicorn sunucusunu yeniden başlatın.'
              : 'Backend is running an older version (404). Please restart uvicorn in your terminal.'
          );
        }
        if (!res.ok) throw new Error(data.detail || `Login failed (${res.status})`);
        state.token = data.token;
        state.username = data.username;
        localStorage.setItem('nutanteg_token', state.token);
        localStorage.setItem('nutanteg_user', state.username);
        renderAuthButton();
        el.loginModal.classList.add('hidden');
        showToast(`${t('toastSignedIn')}: ${state.username}`, 'success');
      } catch (err) {
        if (el.loginError) {
          el.loginError.textContent = err.message;
          el.loginError.classList.remove('hidden');
        }
        showToast(err.message, 'error');
      }
    });

    el.autoBlockToggle.addEventListener('change', async (e) => {
      const enabled = e.target.checked;
      try {
        const ttl = parseInt(el.banTtlSelect.value, 10) || 0;
        await apiRequest('/api/settings/auto-block', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ enabled, ttl_minutes: ttl }),
        });
        showToast(enabled ? t('toastAutoBlockOn') : t('toastAutoBlockOff'), enabled ? 'warning' : 'info');
      } catch (err) {
        e.target.checked = !enabled;
        showToast(err.message, 'error');
      }
    });

    el.simulateBtn.addEventListener('click', async () => {
      el.simulateBtn.disabled = true;
      try {
        await apiRequest('/api/simulate', { method: 'POST' });
        showToast(t('toastSimStarted'), 'info');
      } catch (err) {
        showToast(err.message, 'error');
      } finally {
        setTimeout(() => (el.simulateBtn.disabled = false), 2500);
      }
    });

    el.exportCsvBtn.addEventListener('click', () => downloadReport('csv'));
    el.exportJsonBtn.addEventListener('click', () => downloadReport('json'));
    el.severityFilter.addEventListener('change', (e) => {
      state.severityFilter = e.target.value;
      renderAlerts();
    });
    el.alertSearch.addEventListener('input', (e) => {
      state.searchQuery = e.target.value;
      renderAlerts();
    });

    el.alertTableBody.addEventListener('click', (e) => {
      const btn = e.target.closest('.block-ip-btn');
      if (btn) blockIp(btn.dataset.blockIp, `Blocked: ${btn.dataset.reason}`);
    });
    el.blockedTableBody.addEventListener('click', (e) => {
      const btn = e.target.closest('.unblock-ip-btn');
      if (btn) unblockIp(btn.dataset.unblockIp);
    });

    el.whitelistForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const ip = el.whitelistIpInput.value.trim();
        const note = el.whitelistNoteInput.value.trim() || 'Trusted host';
        await apiRequest('/api/whitelist', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ip, note }),
        });
        el.whitelistIpInput.value = '';
        el.whitelistNoteInput.value = '';
        showToast(`${t('toastWhitelistAdded')}: ${ip}`, 'success');
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    el.whitelistTableBody.addEventListener('click', async (e) => {
      const btn = e.target.closest('.remove-wl-btn');
      if (!btn) return;
      try {
        const ip = btn.dataset.removeWl;
        await apiRequest(`/api/whitelist/${encodeURIComponent(ip)}`, { method: 'DELETE' });
        showToast(`${t('toastWhitelistRemoved')}: ${ip}`, 'info');
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    el.discordForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await apiRequest('/api/settings/discord', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ webhook_url: el.discordWebhookInput.value.trim() }),
        });
        showToast(t('toastDiscordSaved'), 'success');
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    el.testDiscordBtn.addEventListener('click', async () => {
      try {
        await apiRequest('/api/settings/discord/test', { method: 'POST' });
        showToast(t('toastDiscordTested'), 'success');
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    el.dropZone.addEventListener('click', () => el.fileInput.click());
    el.fileInput.addEventListener('change', (e) => handleFileUpload(e.target.files[0]));
    el.dropZone.addEventListener('dragover', (e) => {
      e.preventDefault();
      el.dropZone.classList.add('border-sky-500', 'bg-sky-500/5');
    });
    el.dropZone.addEventListener('dragleave', () => {
      el.dropZone.classList.remove('border-sky-500', 'bg-sky-500/5');
    });
    el.dropZone.addEventListener('drop', (e) => {
      e.preventDefault();
      el.dropZone.classList.remove('border-sky-500', 'bg-sky-500/5');
      if (e.dataTransfer.files && e.dataTransfer.files[0]) handleFileUpload(e.dataTransfer.files[0]);
    });
  }

  // Bootstrap
  initCharts();
  initMap();
  setActiveTab('blocked');
  applyTheme(state.theme);
  applyLanguage(state.lang);
  bindEvents();
  connectWebSocket();
})();
