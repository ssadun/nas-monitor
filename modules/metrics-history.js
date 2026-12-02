// Hourly samples (kept 30 days): disk usage plus hour-averaged CPU and memory %, for the Dashboard trends
// and the "days until full" estimate.
const fs = require('fs');
const path = require('path');

const FILE = path.join(__dirname, '..', 'data', 'metrics-history.json');
const SAMPLE_MS = 60 * 60 * 1000;
const KEEP_MS = 30 * 24 * 60 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;

let samples = [];
try {
  const raw = JSON.parse(fs.readFileSync(FILE, 'utf8'));
  if (Array.isArray(raw)) samples = raw;
} catch { /* first run */ }

// Called on every cache refresh. cpu is the avg container CPU %; it and memory % are averaged over the
// hour and stored with the hourly disk sample.
let acc = { n: 0, cpu: 0, mem: 0 };
function record(summary, now = Date.now(), cpu = null) {
  if (!summary || !(summary.diskTotal > 0)) return false;
  if (summary.memTotal > 0) { acc.n++; acc.cpu += cpu || 0; acc.mem += summary.memUsed / summary.memTotal * 100; }
  const last = samples[samples.length - 1];
  if (last && now - last.t < SAMPLE_MS) return false;
  const sample = { t: now, used: summary.diskUsed, total: summary.diskTotal };
  if (acc.n) { sample.cpu = +(acc.cpu / acc.n).toFixed(1); sample.mem = +(acc.mem / acc.n).toFixed(1); }
  acc = { n: 0, cpu: 0, mem: 0 };
  samples.push(sample);
  samples = samples.filter((s) => now - s.t <= KEEP_MS);
  try { fs.writeFileSync(FILE, JSON.stringify(samples)); } catch { /* keep in memory */ }
  return true;
}

// Least-squares slope over the last 14 days. Returns days until the disk is full, or null when the
// history is too short (< 2 days / < 12 samples) or usage is flat/shrinking.
function daysUntilFull(list, now = Date.now()) {
  const recent = list.filter((s) => now - s.t <= 14 * DAY_MS);
  if (recent.length < 12) return null;
  const span = recent[recent.length - 1].t - recent[0].t;
  if (span < 2 * DAY_MS) return null;
  const n = recent.length;
  const mt = recent.reduce((a, s) => a + s.t, 0) / n;
  const mu = recent.reduce((a, s) => a + s.used, 0) / n;
  let num = 0, den = 0;
  for (const s of recent) { num += (s.t - mt) * (s.used - mu); den += (s.t - mt) ** 2; }
  if (den === 0 || num <= 0) return null;
  const slope = num / den; // bytes per ms
  const last = recent[recent.length - 1];
  return Math.max(0, Math.round((last.total - last.used) / slope / DAY_MS));
}

function diskTrend(now = Date.now()) {
  const recent = samples.filter((s) => now - s.t <= 14 * DAY_MS);
  const points = recent.map((s) => ({ t: s.t, pct: +(s.used / s.total * 100).toFixed(2) }));
  const last = points[points.length - 1];
  const weekAgo = points.find((p) => now - p.t <= 7 * DAY_MS);
  const changeWeekPt = last && weekAgo && last.t - weekAgo.t >= 3 * DAY_MS ? +(last.pct - weekAgo.pct).toFixed(1) : null;
  return { points, changeWeekPt, daysUntilFull: daysUntilFull(samples, now) };
}

// Last 14 days of an hour-averaged series ('cpu' | 'mem'); old samples without it are skipped.
function seriesTrend(key, now = Date.now()) {
  const points = samples.filter((s) => now - s.t <= 14 * DAY_MS && typeof s[key] === 'number').map((s) => ({ t: s.t, pct: s[key] }));
  const vals = points.map((p) => p.pct);
  return { points, avg: vals.length ? +(vals.reduce((a, b) => a + b, 0) / vals.length).toFixed(1) : null, peak: vals.length ? Math.max(...vals) : null };
}

module.exports = { record, diskTrend, seriesTrend, daysUntilFull };
