'use strict';

const fs   = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3232;

const SETTINGS_FILE        = path.join(__dirname, '..', 'data', 'settings.json');
const LEGACY_SETTINGS_FILE = path.join(__dirname, '..', 'setting.json');

const LOG_LEVELS = { DEBUG: 10, INFO: 20, WARN: 30, ERROR: 40 };

/**
 * @typedef {Object} AppSettings
 * @property {'DEBUG'|'INFO'|'WARN'|'ERROR'} logLevel
 * @property {boolean} authenticationType
 * @property {number} sessionTimeoutHours
 * @property {number} warnThresholdSeconds
 * @property {number} pruneIntervalHours
 * @property {number} composeInactivityTimeoutSeconds
 * @property {string[]} configFolders
 * @property {string[]} dataFolders
 * @property {number} refreshIntervalSeconds
 * @property {number} imageUpdateIntervalHours
 * @property {number|null} imageUpdateAtHour
 * @property {boolean} imageUpdateAutoApply
 * @property {boolean} imageUpdateAutoRestart
 */

/** @type {AppSettings} */
const DEFAULT_SETTINGS = {
  logLevel: 'INFO',
  authenticationType: true,
  sessionTimeoutHours: 4,
  warnThresholdSeconds: 3,
  pruneIntervalHours: 24,
  composeInactivityTimeoutSeconds: 120,
  configFolders: [],
  dataFolders: [],
  refreshIntervalSeconds: 3,
  imageUpdateIntervalHours: 24,
  imageUpdateAtHour: null,
  imageUpdateAutoApply: false,
  imageUpdateAutoRestart: false,
};

/** @param {object} raw @returns {AppSettings} */
function normalizeSettings(raw = {}) {
  const level = String(raw.logLevel || DEFAULT_SETTINGS.logLevel).toUpperCase();
  const safeLevel = Object.prototype.hasOwnProperty.call(LOG_LEVELS, level) ? level : DEFAULT_SETTINGS.logLevel;
  const auth = raw.authenticationType;
  const timeoutRaw = raw.sessionTimeoutHours ?? DEFAULT_SETTINGS.sessionTimeoutHours;
  const timeoutNum = Number(timeoutRaw);
  const thresholdRaw = raw.warnThresholdSeconds ?? raw.thresholdSeconds ?? DEFAULT_SETTINGS.warnThresholdSeconds;
  const thresholdNum = Number(thresholdRaw);
  const pruneHoursRaw = raw.pruneIntervalHours ?? DEFAULT_SETTINGS.pruneIntervalHours;
  const pruneHoursNum = Number(pruneHoursRaw);
  const composeInactivityRaw = raw.composeInactivityTimeoutSeconds ?? DEFAULT_SETTINGS.composeInactivityTimeoutSeconds;
  const composeInactivityNum = Number(composeInactivityRaw);
  // Handle folder arrays with backward compatibility for old single-folder settings
  let configFolders = Array.isArray(raw.configFolders) ? raw.configFolders.filter(f => typeof f === 'string' && f.trim()) : [];
  let dataFolders = Array.isArray(raw.dataFolders) ? raw.dataFolders.filter(f => typeof f === 'string' && f.trim()) : [];
  // Migrate old single-folder settings
  if (!configFolders.length && raw.dockerConfigFolder) {
    const folder = String(raw.dockerConfigFolder).trim();
    if (folder) configFolders = [folder];
  }
  if (!dataFolders.length && raw.dockerDataFolder) {
    const folder = String(raw.dockerDataFolder).trim();
    if (folder) dataFolders = [folder];
  }
  const refreshIntervalRaw = raw.refreshIntervalSeconds ?? DEFAULT_SETTINGS.refreshIntervalSeconds;
  const refreshIntervalNum = Number(refreshIntervalRaw);
  const imgUpdateHoursRaw = raw.imageUpdateIntervalHours ?? DEFAULT_SETTINGS.imageUpdateIntervalHours;
  const imgUpdateHoursNum = Number(imgUpdateHoursRaw);
  const imgUpdateAtHourRaw = raw.imageUpdateAtHour;
  const imgUpdateAtHourNum = Number(imgUpdateAtHourRaw);
  const imgUpdateAtHour = imgUpdateAtHourRaw === null || imgUpdateAtHourRaw === undefined || imgUpdateAtHourRaw === ''
    ? null
    : (Number.isInteger(imgUpdateAtHourNum) && imgUpdateAtHourNum >= 0 && imgUpdateAtHourNum <= 23 ? imgUpdateAtHourNum : DEFAULT_SETTINGS.imageUpdateAtHour);
  /** @type {AppSettings} */
  const normalized = {
    logLevel: safeLevel,
    authenticationType: typeof auth === 'boolean' ? auth : DEFAULT_SETTINGS.authenticationType,
    sessionTimeoutHours: Number.isFinite(timeoutNum) && timeoutNum > 0 ? timeoutNum : DEFAULT_SETTINGS.sessionTimeoutHours,
    warnThresholdSeconds: Number.isFinite(thresholdNum) && thresholdNum >= 0 ? thresholdNum : DEFAULT_SETTINGS.warnThresholdSeconds,
    pruneIntervalHours: Number.isFinite(pruneHoursNum) && pruneHoursNum > 0 ? pruneHoursNum : DEFAULT_SETTINGS.pruneIntervalHours,
    composeInactivityTimeoutSeconds: Number.isFinite(composeInactivityNum) && composeInactivityNum > 0
      ? composeInactivityNum
      : DEFAULT_SETTINGS.composeInactivityTimeoutSeconds,
    configFolders,
    dataFolders,
    refreshIntervalSeconds: Number.isFinite(refreshIntervalNum) && refreshIntervalNum >= 1 && refreshIntervalNum <= 60
      ? refreshIntervalNum
      : DEFAULT_SETTINGS.refreshIntervalSeconds,
    imageUpdateIntervalHours: Number.isFinite(imgUpdateHoursNum) && imgUpdateHoursNum >= 0 ? imgUpdateHoursNum : DEFAULT_SETTINGS.imageUpdateIntervalHours,
    imageUpdateAtHour: imgUpdateAtHour,
    imageUpdateAutoApply:   typeof raw.imageUpdateAutoApply   === 'boolean' ? raw.imageUpdateAutoApply   : DEFAULT_SETTINGS.imageUpdateAutoApply,
    imageUpdateAutoRestart: typeof raw.imageUpdateAutoRestart === 'boolean' ? raw.imageUpdateAutoRestart : DEFAULT_SETTINGS.imageUpdateAutoRestart,
  };
  return normalized;
}

/** @returns {AppSettings} */
function loadSettings() {
  try {
    const data = JSON.parse(fs.readFileSync(SETTINGS_FILE, 'utf8'));
    return normalizeSettings(data);
  } catch (e) {
    try {
      const legacyData = JSON.parse(fs.readFileSync(LEGACY_SETTINGS_FILE, 'utf8'));
      const normalized = normalizeSettings(legacyData);
      try { fs.writeFileSync(SETTINGS_FILE, JSON.stringify(normalized, null, 2), 'utf8'); } catch {}
      return normalized;
    } catch {
      return { ...DEFAULT_SETTINGS };
    }
  }
}

/** @param {AppSettings} nextSettings @returns {AppSettings} */
function saveSettingsFile(nextSettings) {
  const normalized = normalizeSettings(nextSettings);
  fs.writeFileSync(SETTINGS_FILE, JSON.stringify(normalized, null, 2), 'utf8');
  return normalized;
}

module.exports = {
  PORT,
  SETTINGS_FILE,
  LEGACY_SETTINGS_FILE,
  LOG_LEVELS,
  DEFAULT_SETTINGS,
  normalizeSettings,
  loadSettings,
  saveSettingsFile,
};
