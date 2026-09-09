// ═══════════════════════════════════════════════════════════════════════════
// setting.js — Settings form logic for NAS Monitor
// ═══════════════════════════════════════════════════════════════════════════

let _settingsConfigFolders = [];
let _settingsDataFolders = [];

function getElement(id) {
  return document.getElementById(id);
}

function showSettingsMessage(message, isError = false) {
  const el = getElement('settings-message');
  if (!el) return;
  el.textContent = message;
  el.style.display = 'block';
  el.style.background = isError ? 'rgba(239,68,68,.12)' : 'rgba(34,197,94,.12)';
  el.style.border = isError ? '1px solid rgba(239,68,68,.3)' : '1px solid rgba(34,197,94,.3)';
  el.style.color = isError ? 'var(--red)' : 'var(--green)';
}

function hideSettingsMessage() {
  const el = getElement('settings-message');
  if (!el) return;
  el.style.display = 'none';
}

function setSettingsInputValue(id, value) {
  const input = getElement(id);
  if (!input) return;
  if (input.type === 'checkbox') {
    input.checked = Boolean(value);
    return;
  }
  input.value = value == null ? '' : String(value);
}

function populateImageUpdateAtHourOptions() {
  const select = getElement('settings-imageUpdateAtHour');
  if (!select || select.options.length) return;
  const off = document.createElement('option');
  off.value = '';
  off.textContent = 'Off (Use Interval)';
  select.appendChild(off);
  for (let h = 0; h < 24; h++) {
    const opt = document.createElement('option');
    opt.value = String(h);
    opt.textContent = String(h).padStart(2, '0') + ':00';
    select.appendChild(opt);
  }
}

// ─── Folder List Rendering ────────────────────────────────────────────────────
function renderSettingsFolderList(listId, folders, updateCallback) {
  const container = getElement(listId);
  if (!container) return;
  if (!folders.length) {
    container.innerHTML = `<div style="color:var(--muted);font-size:12px;font-family:var(--mono);font-style:italic;">No folders configured.</div>`;
    return;
  }
  container.innerHTML = folders.map((folder, i) => `
    <div style="display:flex;align-items:center;gap:8px;padding:8px 12px;background:var(--card-bg);border:1px solid var(--border);border-radius:6px;">
      <i data-lucide="folder" style="width:14px;height:14px;color:var(--accent);flex-shrink:0;"></i>
      <input class="filter-input" type="text" value="${esc(folder)}" style="flex:1;font-size:12px;" onchange="${updateCallback}(${i}, this.value)"/>
    </div>
  `).join('');
  if (typeof lucide !== 'undefined') {
    lucide.createIcons({ nodes: [container] });
  }
}

function updateSettingsConfigFolder(idx, value) {
  _settingsConfigFolders[idx] = value;
}
window.updateSettingsConfigFolder = updateSettingsConfigFolder;

function updateSettingsDataFolder(idx, value) {
  _settingsDataFolders[idx] = value;
}
window.updateSettingsDataFolder = updateSettingsDataFolder;

async function loadSettingsForm() {
  hideSettingsMessage();
  try {
    const res = await fetch('/api/settings', { cache: 'no-cache' });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      throw new Error(data.error || 'Unable to load settings.');
    }

    const settings = data.settings || {};
    setSettingsInputValue('settings-logLevel', settings.logLevel || 'INFO');
    setSettingsInputValue('settings-authenticationType', String(Boolean(settings.authenticationType)));
    setSettingsInputValue('settings-sessionTimeoutHours', settings.sessionTimeoutHours ?? 4);
    setSettingsInputValue('settings-warnThresholdSeconds', settings.warnThresholdSeconds ?? 3);
    setSettingsInputValue('settings-pruneIntervalHours', settings.pruneIntervalHours ?? 24);
    setSettingsInputValue('settings-imageUpdateIntervalHours', settings.imageUpdateIntervalHours ?? 24);
    populateImageUpdateAtHourOptions();
    setSettingsInputValue('settings-imageUpdateAtHour', settings.imageUpdateAtHour ?? '');
    setSettingsInputValue('settings-imageUpdateAutoApply', String(Boolean(settings.imageUpdateAutoApply)));
    setSettingsInputValue('settings-imageUpdateAutoRestart', String(Boolean(settings.imageUpdateAutoRestart)));
    setSettingsInputValue('settings-composeInactivityTimeoutSeconds', settings.composeInactivityTimeoutSeconds ?? 120);
    setSettingsInputValue('settings-refreshIntervalSeconds', settings.refreshIntervalSeconds ?? 3);

    // Load folder arrays (with backward compatibility for old single-folder settings)
    _settingsConfigFolders = Array.isArray(settings.configFolders) ? [...settings.configFolders] :
      (settings.dockerConfigFolder ? [settings.dockerConfigFolder] : []);
    _settingsDataFolders = Array.isArray(settings.dataFolders) ? [...settings.dataFolders] :
      (settings.dockerDataFolder ? [settings.dockerDataFolder] : []);

    renderSettingsFolderList('settings-configFolders-list', _settingsConfigFolders, 'updateSettingsConfigFolder');
    renderSettingsFolderList('settings-dataFolders-list', _settingsDataFolders, 'updateSettingsDataFolder');
  } catch (error) {
    showSettingsMessage(error.message || 'Failed to load settings.', true);
  }
}

function parseNumberField(id, defaultValue) {
  const input = getElement(id);
  if (!input) return defaultValue;
  const value = Number(input.value);
  return Number.isFinite(value) ? value : defaultValue;
}

async function submitSettingsForm() {
  hideSettingsMessage();

  // Filter out empty folders
  const configFolders = _settingsConfigFolders.filter(f => f.trim());
  const dataFolders = _settingsDataFolders.filter(f => f.trim());

  const payload = {
    logLevel: getElement('settings-logLevel')?.value || 'INFO',
    authenticationType: getElement('settings-authenticationType')?.value === 'true',
    sessionTimeoutHours: parseNumberField('settings-sessionTimeoutHours', 4),
    warnThresholdSeconds: parseNumberField('settings-warnThresholdSeconds', 3),
    pruneIntervalHours: parseNumberField('settings-pruneIntervalHours', 24),
    imageUpdateIntervalHours: parseNumberField('settings-imageUpdateIntervalHours', 24),
    imageUpdateAtHour: (() => {
      const raw = getElement('settings-imageUpdateAtHour')?.value ?? '';
      return raw === '' ? null : Number(raw);
    })(),
    imageUpdateAutoApply:   getElement('settings-imageUpdateAutoApply')?.value   === 'true',
    imageUpdateAutoRestart: getElement('settings-imageUpdateAutoRestart')?.value === 'true',
    composeInactivityTimeoutSeconds: parseNumberField('settings-composeInactivityTimeoutSeconds', 120),
    configFolders: configFolders,
    dataFolders: dataFolders,
    refreshIntervalSeconds: parseNumberField('settings-refreshIntervalSeconds', 3),
  };

  try {
    const res = await fetch('/api/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      throw new Error(data.error || 'Unable to save settings.');
    }
    showSettingsMessage('Settings saved successfully.');
    if (typeof startStream === 'function') startStream();
    if (data.settings) {
      setSettingsInputValue('settings-logLevel', data.settings.logLevel || 'INFO');
      setSettingsInputValue('settings-authenticationType', String(Boolean(data.settings.authenticationType)));
      setSettingsInputValue('settings-sessionTimeoutHours', data.settings.sessionTimeoutHours ?? 4);
      setSettingsInputValue('settings-warnThresholdSeconds', data.settings.warnThresholdSeconds ?? 3);
      setSettingsInputValue('settings-pruneIntervalHours', data.settings.pruneIntervalHours ?? 24);
      setSettingsInputValue('settings-imageUpdateIntervalHours', data.settings.imageUpdateIntervalHours ?? 24);
      setSettingsInputValue('settings-imageUpdateAtHour', data.settings.imageUpdateAtHour ?? '');
      setSettingsInputValue('settings-imageUpdateAutoApply', String(Boolean(data.settings.imageUpdateAutoApply)));
      setSettingsInputValue('settings-imageUpdateAutoRestart', String(Boolean(data.settings.imageUpdateAutoRestart)));
      setSettingsInputValue('settings-composeInactivityTimeoutSeconds', data.settings.composeInactivityTimeoutSeconds ?? 120);
      setSettingsInputValue('settings-refreshIntervalSeconds', data.settings.refreshIntervalSeconds ?? 3);

      // Update folder lists
      _settingsConfigFolders = Array.isArray(data.settings.configFolders) ? [...data.settings.configFolders] : [];
      _settingsDataFolders = Array.isArray(data.settings.dataFolders) ? [...data.settings.dataFolders] : [];
      renderSettingsFolderList('settings-configFolders-list', _settingsConfigFolders, 'updateSettingsConfigFolder');
      renderSettingsFolderList('settings-dataFolders-list', _settingsDataFolders, 'updateSettingsDataFolder');
    }
  } catch (error) {
    showSettingsMessage(error.message || 'Failed to save settings.', true);
  }
}

window.loadSettingsForm = loadSettingsForm;
window.submitSettingsForm = submitSettingsForm;

window.addEventListener('DOMContentLoaded', () => {
  if (window.currentTab === 'settings') {
    loadSettingsForm();
  }
});
