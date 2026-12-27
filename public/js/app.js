/**
 * AI Security Auditor — Frontend Application
 * Handles scan launching, results display, report viewing, and settings.
 */

// ==========================================
// STATE
// ==========================================
const state = {
  currentTab: 'scan',
  scanType: 'url',
  scanning: false,
  currentScanId: null,
  results: null,
  history: JSON.parse(localStorage.getItem('scan_history') || '[]'),
  settings: {
    nvidiaApiKey: localStorage.getItem('nvidia_api_key') || '',
    geminiApiKey: localStorage.getItem('gemini_api_key') || '',
    nvidiaModel: localStorage.getItem('nvidia_model') || 'deepseek-ai/deepseek-r1',
    geminiModel: localStorage.getItem('gemini_model') || 'gemini-2.0-flash'
  }
};

const API_BASE = window.location.origin;

// ==========================================
// INITIALIZATION
// ==========================================
document.addEventListener('DOMContentLoaded', () => {
  initTabs();
  initScanTypes();
  initSettings();
  renderHistory();
  checkApiStatus();
});

// ==========================================
// TAB NAVIGATION
// ==========================================
function initTabs() {
  document.querySelectorAll('.nav-tab').forEach(tab => {
    tab.addEventListener('click', () => switchTab(tab.dataset.tab));
  });
}

function switchTab(tabId) {
  state.currentTab = tabId;
  document.querySelectorAll('.nav-tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.querySelector(`[data-tab="${tabId}"]`).classList.add('active');
  document.getElementById(`panel-${tabId}`).classList.add('active');
}

// ==========================================
// SCAN TYPE SELECTOR
// ==========================================
function initScanTypes() {
  document.querySelectorAll('.scan-type-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      state.scanType = btn.dataset.type;
      document.querySelectorAll('.scan-type-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById('url-input-group').style.display = state.scanType === 'url' ? 'block' : 'none';
      document.getElementById('code-input-group').style.display = state.scanType === 'code' ? 'block' : 'none';
    });
  });
}

// ==========================================
// SCANNING
// ==========================================
async function startScan() {
  if (state.scanning) return;

  const scanData = {};

  if (state.scanType === 'url') {
    const url = document.getElementById('target-url').value.trim();
    if (!url) { showToast('Please enter a target URL', 'warning'); return; }
    scanData.url = url;
  } else {
    const code = document.getElementById('target-code').value.trim();
    if (!code) { showToast('Please paste code to analyze', 'warning'); return; }
    scanData.code = code;
    scanData.language = document.getElementById('code-language').value;
  }

  // Include API keys
  scanData.nvidia_api_key = state.settings.nvidiaApiKey;
  scanData.gemini_api_key = state.settings.geminiApiKey;
  scanData.nvidia_model = state.settings.nvidiaModel;
  scanData.gemini_model = state.settings.geminiModel;

  state.scanning = true;
  const btn = document.getElementById('scan-btn');
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> Scanning...';

  showProgress();
  addLog('Starting security scan...');

  try {
    const endpoint = state.scanType === 'url' ? '/api/scan/url' : '/api/scan/code';
    addLog(`Scan type: ${state.scanType === 'url' ? 'Website' : 'Code'} Analysis`);

    const response = await fetch(`${API_BASE}${endpoint}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(scanData)
    });

    if (!response.ok) {
      const errData = await response.json().catch(() => ({}));
      throw new Error(errData.error || `Server error: ${response.status}`);
    }

    const result = await response.json();
    state.results = result;
    state.currentScanId = result.report?.id || `SCAN-${Date.now()}`;

    addLog(`Scan complete! Found ${result.report?.vulnerabilities?.length || 0} findings.`, 'success');

    // Save to history
    saveToHistory(result);

    // Show results
    renderResults(result);
    switchTab('results');

    showToast(`Scan complete — ${result.report?.vulnerabilities?.length || 0} findings`, 'success');

  } catch (error) {
    addLog(`Error: ${error.message}`, 'error');
    showToast(`Scan failed: ${error.message}`, 'error');
  } finally {
    state.scanning = false;
    btn.disabled = false;
    btn.innerHTML = '🚀 Launch Scan';
  }
}

// ==========================================
// PROGRESS LOG
// ==========================================
function showProgress() {
  const el = document.getElementById('scan-progress');
  el.classList.add('active');
  document.getElementById('progress-bar').classList.add('indeterminate');
  document.getElementById('progress-log').innerHTML = '';
}

function addLog(message, type = '') {
  const log = document.getElementById('progress-log');
  const time = new Date().toLocaleTimeString();
  const entry = document.createElement('div');
  entry.className = `log-entry ${type}`;
  entry.innerHTML = `<span class="log-time">${time}</span><span>${message}</span>`;
  log.appendChild(entry);
  log.scrollTop = log.scrollHeight;
}

// ==========================================
// RESULTS RENDERING
// ==========================================
function renderResults(data) {
  const report = data.report;
  if (!report) return;

  // Update summary cards
  const stats = report.statistics || {};
  document.getElementById('total-findings').textContent = stats.total || 0;
  document.getElementById('critical-count').textContent = stats.critical || 0;
  document.getElementById('high-count').textContent = stats.high || 0;
  document.getElementById('medium-count').textContent = stats.medium || 0;
  document.getElementById('low-count').textContent = stats.low || 0;
  document.getElementById('consensus-count').textContent = stats.consensus || 0;

  // Risk score
  const riskEl = document.getElementById('risk-score-display');
  if (report.risk_rating) {
    riskEl.innerHTML = `
      <div class="card-value" style="color: ${report.risk_rating.color}">${report.risk_rating.score}</div>
      <div class="card-label">${report.risk_rating.level} RISK</div>`;
  }

  // Render vulnerability cards
  const vulnContainer = document.getElementById('vuln-list');
  vulnContainer.innerHTML = '';

  if (!report.vulnerabilities || report.vulnerabilities.length === 0) {
    vulnContainer.innerHTML = `
      <div class="empty-state">
        <div class="empty-icon">✅</div>
        <h3>No Vulnerabilities Detected</h3>
        <p>The automated scan didn't find any issues. Manual review is still recommended.</p>
      </div>`;
    return;
  }

  for (const vuln of report.vulnerabilities) {
    vulnContainer.appendChild(createVulnCard(vuln));
  }

  // Deep findings
  const deepContainer = document.getElementById('deep-findings-list');
  if (deepContainer) {
    deepContainer.innerHTML = '';
    if (report.deep_findings && report.deep_findings.length > 0) {
      for (const finding of report.deep_findings) {
        deepContainer.appendChild(createDeepFindingCard(finding));
      }
    }
  }

  // Store report HTML for preview
  if (data.reportHtml) {
    state.reportHtml = data.reportHtml;
  }
}

function createVulnCard(vuln) {
  const card = document.createElement('div');
  card.className = `vuln-card severity-${vuln.severity || 'info'}`;

  const consensusBadge = vuln.consensus
    ? '<span class="consensus-badge">✓ Consensus</span>' : '';
  const typeBadge = (vuln.type === 'unknown' || vuln.type === 'logic_flaw')
    ? '<span class="type-badge">🔍 Novel/Logic</span>' : '';
  const detectedBy = (vuln.detected_by || []).join(' + ') || 'Pattern Match';

  card.innerHTML = `
    <div class="vuln-card-header">
      <span class="vuln-id">${vuln.id || ''}</span>
      <span class="severity-badge ${vuln.severity}">${(vuln.severity || 'info').toUpperCase()}</span>
      ${consensusBadge}
      ${typeBadge}
    </div>
    <div class="vuln-title">${escapeHtml(vuln.title || 'Unnamed Finding')}</div>
    <div class="vuln-meta">
      <span>📂 ${escapeHtml(vuln.category || 'N/A')}</span>
      <span>📍 ${escapeHtml(vuln.location || 'N/A')}</span>
      ${vuln.cwe && vuln.cwe !== 'N/A' ? `<span>🔗 ${vuln.cwe}</span>` : ''}
      <span>🤖 ${escapeHtml(detectedBy)}</span>
    </div>
    <div class="vuln-details">
      <div class="detail-section">
        <h4>Description</h4>
        <p>${escapeHtml(vuln.description || '')}</p>
      </div>
      ${vuln.impact ? `<div class="detail-section"><h4>Impact</h4><p>${escapeHtml(vuln.impact)}</p></div>` : ''}
      ${vuln.proof_of_concept ? `<div class="detail-section"><h4>Proof of Concept</h4><pre>${escapeHtml(vuln.proof_of_concept)}</pre></div>` : ''}
      ${vuln.remediation ? `<div class="detail-section remediation-box"><h4>✅ Remediation</h4><p>${escapeHtml(vuln.remediation)}</p></div>` : ''}
      ${vuln.alternate_analysis ? `<div class="detail-section"><h4>🧠 Alternate AI Analysis</h4><p>${escapeHtml(vuln.alternate_analysis)}</p></div>` : ''}
    </div>`;

  card.addEventListener('click', () => card.classList.toggle('expanded'));
  return card;
}

function createDeepFindingCard(finding) {
  const card = document.createElement('div');
  card.className = `vuln-card severity-${finding.severity || 'info'}`;
  card.style.borderLeftColor = '#b388ff';

  card.innerHTML = `
    <div class="vuln-card-header">
      <span class="vuln-id">${finding.id || 'DEEP'}</span>
      <span class="severity-badge ${finding.severity || 'info'}">${(finding.severity || 'info').toUpperCase()}</span>
      <span class="type-badge" style="background: rgba(179,136,255,0.12); color: #b388ff; border-color: rgba(179,136,255,0.3)">🧠 AI Deep Analysis</span>
    </div>
    <div class="vuln-title">${escapeHtml(finding.title || 'Deep Finding')}</div>
    <div class="vuln-details" style="display:block">
      <div class="detail-section">
        <h4>Description</h4>
        <p>${escapeHtml(finding.description || '')}</p>
      </div>
      ${finding.attack_scenario ? `<div class="detail-section"><h4>Attack Scenario</h4><p>${escapeHtml(finding.attack_scenario)}</p></div>` : ''}
      ${finding.remediation ? `<div class="detail-section remediation-box"><h4>✅ Remediation</h4><p>${escapeHtml(finding.remediation)}</p></div>` : ''}
    </div>`;

  return card;
}

// ==========================================
// REPORTS
// ==========================================
function viewReport() {
  if (!state.results) {
    showToast('No scan results available. Run a scan first.', 'warning');
    return;
  }
  switchTab('report');
  renderReportPreview();
}

function renderReportPreview() {
  const container = document.getElementById('report-preview-container');
  if (state.reportHtml) {
    container.innerHTML = `<iframe id="report-iframe" srcdoc="${escapeAttr(state.reportHtml)}"></iframe>`;
  } else {
    container.innerHTML = '<div class="empty-state"><div class="empty-icon">📋</div><h3>No Report Available</h3><p>Run a scan to generate a report.</p></div>';
  }
}

async function exportReport(format) {
  if (!state.results) {
    showToast('No results to export', 'warning');
    return;
  }

  try {
    const response = await fetch(`${API_BASE}/api/reports/export`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ report: state.results.report, format })
    });

    if (!response.ok) throw new Error('Export failed');

    const data = await response.json();
    showToast(`Report exported: ${Object.values(data.paths).join(', ')}`, 'success');
  } catch (error) {
    showToast(`Export failed: ${error.message}`, 'error');
  }
}

function downloadReportHtml() {
  if (!state.reportHtml) {
    showToast('No report to download', 'warning');
    return;
  }

  const blob = new Blob([state.reportHtml], { type: 'text/html' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `security-report-${Date.now()}.html`;
  a.click();
  URL.revokeObjectURL(url);
  showToast('Report downloaded', 'success');
}

function downloadReportJson() {
  if (!state.results?.report) {
    showToast('No report to download', 'warning');
    return;
  }

  const blob = new Blob([JSON.stringify(state.results.report, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `security-report-${Date.now()}.json`;
  a.click();
  URL.revokeObjectURL(url);
  showToast('JSON report downloaded', 'success');
}

// ==========================================
// SETTINGS
// ==========================================
function initSettings() {
  const nvidiaInput = document.getElementById('nvidia-api-key');
  const geminiInput = document.getElementById('gemini-api-key');
  const nvidiaModelInput = document.getElementById('nvidia-model-select');
  const geminiModelInput = document.getElementById('gemini-model-select');

  if (nvidiaInput) nvidiaInput.value = state.settings.nvidiaApiKey;
  if (geminiInput) geminiInput.value = state.settings.geminiApiKey;
  if (nvidiaModelInput) nvidiaModelInput.value = state.settings.nvidiaModel;
  if (geminiModelInput) geminiModelInput.value = state.settings.geminiModel;
}

function saveNvidiaKey() {
  const key = document.getElementById('nvidia-api-key').value.trim();
  state.settings.nvidiaApiKey = key;
  localStorage.setItem('nvidia_api_key', key);
  showSaveIndicator('nvidia-save-indicator');
  checkApiStatus();
}

function saveGeminiKey() {
  const key = document.getElementById('gemini-api-key').value.trim();
  state.settings.geminiApiKey = key;
  localStorage.setItem('gemini_api_key', key);
  showSaveIndicator('gemini-save-indicator');
  checkApiStatus();
}

function saveNvidiaModel() {
  const model = document.getElementById('nvidia-model-select').value;
  state.settings.nvidiaModel = model;
  localStorage.setItem('nvidia_model', model);
  showSaveIndicator('nvidia-save-indicator');
}

function saveGeminiModel() {
  const model = document.getElementById('gemini-model-select').value;
  state.settings.geminiModel = model;
  localStorage.setItem('gemini_model', model);
  showSaveIndicator('gemini-save-indicator');
}

function showSaveIndicator(id) {
  const el = document.getElementById(id);
  el.classList.add('show');
  setTimeout(() => el.classList.remove('show'), 2000);
}

async function checkApiStatus() {
  const nvidiaStatus = document.getElementById('nvidia-status');
  const geminiStatus = document.getElementById('gemini-status');
  const headerStatus = document.getElementById('header-status-text');
  const headerDot = document.getElementById('header-status-dot');

  const nvidiaOk = state.settings.nvidiaApiKey && state.settings.nvidiaApiKey.length > 5;
  const geminiOk = state.settings.geminiApiKey && state.settings.geminiApiKey.length > 5;

  if (nvidiaStatus) {
    nvidiaStatus.innerHTML = nvidiaOk
      ? '<span class="status-dot active"></span> Connected'
      : '<span class="status-dot error"></span> Not configured';
  }

  if (geminiStatus) {
    geminiStatus.innerHTML = geminiOk
      ? '<span class="status-dot active"></span> Connected'
      : '<span class="status-dot error"></span> Not configured';
  }

  const count = (nvidiaOk ? 1 : 0) + (geminiOk ? 1 : 0);
  if (headerStatus) headerStatus.textContent = `${count}/2 Models`;
  if (headerDot) {
    headerDot.className = `status-dot ${count === 2 ? 'active' : count === 1 ? '' : 'error'}`;
  }
}

// ==========================================
// HISTORY
// ==========================================
function saveToHistory(result) {
  const entry = {
    id: result.report?.id || `SCAN-${Date.now()}`,
    target: result.report?.target || 'Code Analysis',
    type: result.report?.scan_type || 'unknown',
    timestamp: new Date().toISOString(),
    findings: result.report?.vulnerabilities?.length || 0,
    risk: result.report?.risk_rating?.level || 'N/A'
  };

  state.history.unshift(entry);
  if (state.history.length > 50) state.history = state.history.slice(0, 50);
  localStorage.setItem('scan_history', JSON.stringify(state.history));
  renderHistory();
}

function renderHistory() {
  const container = document.getElementById('history-list');
  if (!container) return;

  if (state.history.length === 0) {
    container.innerHTML = `
      <div class="empty-state">
        <div class="empty-icon">📜</div>
        <h3>No Scan History</h3>
        <p>Your scan history will appear here.</p>
      </div>`;
    return;
  }

  container.innerHTML = state.history.map(entry => `
    <div class="history-item">
      <div class="history-info">
        <div class="history-target">${escapeHtml(entry.target)}</div>
        <div class="history-meta">
          ${entry.type === 'url' ? '🌐' : '💻'} ${entry.type} scan
          · ${entry.findings} finding(s)
          · Risk: ${entry.risk}
          · ${new Date(entry.timestamp).toLocaleString()}
        </div>
      </div>
      <div class="history-actions">
        <span class="severity-badge ${entry.risk?.toLowerCase() || 'info'}">${entry.risk}</span>
      </div>
    </div>
  `).join('');
}

function clearHistory() {
  if (confirm('Clear all scan history?')) {
    state.history = [];
    localStorage.setItem('scan_history', '[]');
    renderHistory();
    showToast('History cleared', 'info');
  }
}

// ==========================================
// TOAST NOTIFICATIONS
// ==========================================
function showToast(message, type = 'info') {
  const container = document.getElementById('toast-container') || createToastContainer();

  const icons = { success: '✅', error: '❌', warning: '⚠️', info: 'ℹ️' };
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.innerHTML = `<span>${icons[type] || 'ℹ️'}</span><span>${escapeHtml(message)}</span>`;

  container.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateX(100px)';
    toast.style.transition = 'all 0.3s ease';
    setTimeout(() => toast.remove(), 300);
  }, 4000);
}

function createToastContainer() {
  const container = document.createElement('div');
  container.id = 'toast-container';
  container.className = 'toast-container';
  document.body.appendChild(container);
  return container;
}

// ==========================================
// UTILITY FUNCTIONS
// ==========================================
function escapeHtml(str) {
  if (!str) return '';
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

function escapeAttr(str) {
  return str.replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
