// ═══════════════════════════════════════════════════════════════════════════
// overview-ui.js — Overview tab: live metric cards, disk trend, recent activity
// and a "needs attention" list. Live numbers come from allData (SSE); history,
// pending image updates and activity come from /api/overview (polled every 60 s).
// ═══════════════════════════════════════════════════════════════════════════

// Containers that are stopped on purpose (they don't start at boot) never raise an alert.
const OVERVIEW_IGNORE_PREFIXES = ['konsalt-support-'];
const OVERVIEW_DISK_ATTENTION_PCT = 70;
const OVERVIEW_MEM_ATTENTION_PCT = 90;

let overviewData = null;
const _ovCache = {};

async function fetchOverview() {
  try {
    const res = await fetch('/api/overview', { credentials: 'same-origin' });
    if (!res.ok) return;
    overviewData = await res.json();
    if (typeof currentTab !== 'undefined' && currentTab === 'overview') renderOverview();
    updateOverviewBadge();
  } catch { /* keep the previous data */ }
}

function ovAgo(ts) {
  const d = new Date(ts), now = new Date();
  if (d.toDateString() === now.toDateString()) return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
  const days = Math.round((new Date(now.toDateString()) - new Date(d.toDateString())) / 86400000);
  return days === 1 ? 'yesterday' : `${days} days ago`;
}

function ovImageName(image) {
  const base = String(image || '').split('/').pop() || '';
  return base.split(':')[0];
}

// What needs attention right now. Order: disk, memory, unhealthy, image updates, stopped.
function computeAttention() {
  const list = [];
  if (!allData || !allData.summary) return list;
  const s = allData.summary;
  const containers = allData.containers || [];

  if (s.diskTotal > 0) {
    const pct = s.diskUsed / s.diskTotal * 100;
    if (pct >= OVERVIEW_DISK_ATTENTION_PCT) {
      const d = overviewData && overviewData.disk && overviewData.disk.daysUntilFull;
      list.push({
        icon: 'hard-drive', title: `Disk at ${Math.round(pct)}%`,
        sub: `${fmtBytesSp(s.diskTotal - s.diskUsed)} free` + (d != null ? ` · about ${d} days at the current pace` : ''),
        label: 'Open Disk', btnIcon: 'database', action: "switchTab('disk')",
      });
    }
  }
  if (s.memTotal > 0) {
    const pct = s.memUsed / s.memTotal * 100;
    if (pct >= OVERVIEW_MEM_ATTENTION_PCT) {
      list.push({ icon: 'memory-stick', title: `Memory at ${Math.round(pct)}%`, sub: `${((s.memTotal - s.memAvail) / 1024 ** 3).toFixed(1)} GB used of ${(s.memTotal / 1024 ** 3).toFixed(1)} GB`, label: 'Open Processes', action: "switchTab('processes')" });
    }
  }
  const sick = containers.filter((c) => /unhealthy/i.test(c.status || '') || String(c.state || '').toLowerCase() === 'restarting');
  if (sick.length) {
    list.push({ icon: 'heart-pulse', title: `${sick.length} container${sick.length > 1 ? 's' : ''} unhealthy`, sub: sick.slice(0, 4).map((c) => c.name).join(', '), label: 'View', action: "switchTab('containers')" });
  }
  const upd = overviewData && overviewData.imageUpdates;
  if (upd && upd.updates.length) {
    const names = upd.updates.map((u) => ovImageName(u.image));
    list.push({
      icon: 'arrow-up-circle', title: `${names.length} image update${names.length > 1 ? 's' : ''} available`,
      sub: names.slice(0, 4).join(', ') + (names.length > 4 ? ` +${names.length - 4}` : '') + ` · checked ${ovAgo(upd.at)}`,
      label: 'Review', btnIcon: 'arrow-up-circle', action: 'openImageUpdatesModal()',
    });
  }
  const stopped = containers.filter((c) => ['exited', 'dead', 'created'].includes(String(c.state || '').toLowerCase())
    && !c.composeOnly && !OVERVIEW_IGNORE_PREFIXES.some((p) => String(c.name || '').startsWith(p)));
  if (stopped.length) {
    list.push({ icon: 'circle-pause', title: `${stopped.length} container${stopped.length > 1 ? 's' : ''} stopped`, sub: stopped.slice(0, 4).map((c) => c.name).join(', ') + (stopped.length > 4 ? ` +${stopped.length - 4}` : ''), label: 'View', action: "switchTab('containers')" });
  }
  return list;
}

function updateOverviewBadge() {
  const v = el('snav-overview');
  if (!v) return;
  const n = computeAttention().length;
  v.textContent = n ? String(n) : 'OK';
  v.className = 'snav-val' + (n ? ' ov-alert' : '');
}

function ovRing(pct, state) {
  const C = 2 * Math.PI * 17;
  const p = Math.min(Math.max(pct, 0), 100);
  return `<div class="usage-ring ${state}"><svg viewBox="0 0 44 44"><circle class="ring-track" cx="22" cy="22" r="17"/><circle class="ring-fill" cx="22" cy="22" r="17" style="stroke-dasharray:${(C * p / 100).toFixed(1)} ${C.toFixed(1)}"/></svg><span class="ring-pct">${Math.round(pct)}%</span></div>`;
}

function ovSpark(rx, tx) {
  const W = 120, H = 34, max = Math.max(1, ...rx, ...tx);
  const line = (d, cls) => d.length < 2 ? '' : `<polyline class="${cls}" points="${d.map((v, i) => `${(i / (d.length - 1) * W).toFixed(1)},${(H - 2 - v / max * (H - 4)).toFixed(1)}`).join(' ')}"/>`;
  return `<svg class="ov-spark" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">${line(rx, 'rx')}${line(tx, 'tx')}</svg>`;
}

function ovStripHtml() {
  const s = allData.summary || {}, containers = allData.containers || [], procs = allData.processes || [];
  const running = containers.filter((c) => String(c.state || '').toLowerCase() === 'running').length;
  const cpus = containers.map((c) => parseFloat(c.cpu) || 0);
  const avgCpu = cpus.length ? cpus.reduce((a, b) => a + b, 0) / cpus.length : 0;
  const memPct = s.memTotal ? s.memUsed / s.memTotal * 100 : 0;
  const diskPct = s.diskTotal ? s.diskUsed / s.diskTotal * 100 : 0;
  const rx = s.netInKBs || 0, tx = s.netOutKBs || 0;
  const rate = (v) => v >= 1024 ? `${(v / 1024).toFixed(1)} MB/s` : `${v.toFixed(0)} KB/s`;
  const card = (cls, icon, label, body, click) => `<div class="ov-card ov-m ${cls}" ${click ? `onclick="${click}"` : ''}><div class="ov-lbl"><i data-lucide="${icon}"></i>${label}</div>${body}</div>`;
  const row = (ring, value, sub) => `<div class="ov-row">${ring}<div><div class="ov-v">${value}</div><div class="ov-s">${sub}</div></div></div>`;
  const st = (pct) => usageState(pct);

  return [
    card('', 'activity', 'Containers', row(ovRing(containers.length ? running / containers.length * 100 : 0, 'blue'),
      `<span class="blue">${running}</span><span class="ov-of"> / ${containers.length}</span>`, running === containers.length ? 'all running' : `${containers.length - running} not running`), "switchTab('containers')"),
    card('', 'cpu', 'Processes', `<div class="ov-v ok">${procs.length}</div><div class="ov-s">${procs.filter((p) => p.status === 'R').length} active</div>`, "switchTab('processes')"),
    card('', 'gauge', 'Avg CPU', row(ovRing(avgCpu, st(avgCpu)), `<span class="${st(avgCpu)}">${avgCpu.toFixed(1)} %</span>`, `load ${(s.load1 || 0).toFixed(2)} ${(s.load5 || 0).toFixed(2)} ${(s.load15 || 0).toFixed(2)}`), "switchTab('processes')"),
    card('', 'memory-stick', 'System Mem', row(ovRing(memPct, st(memPct)), `<span class="${st(memPct)}">${(s.memUsed / 1024 ** 3 || 0).toFixed(1)} GB</span>`, `of ${(s.memTotal / 1024 ** 3 || 0).toFixed(1)} GB`), "switchTab('processes')"),
    card('', 'hard-drive', 'Disk Usage', s.diskTotal > 0
      ? row(ovRing(diskPct, st(diskPct)), `<span class="${st(diskPct)}">${esc(fmtBytesSp(s.diskUsed))}</span>`, `of ${esc(fmtBytesSp(s.diskTotal))}`)
      : '<div class="ov-v">–</div><div class="ov-s">no volumes</div>', "switchTab('disk')"),
    card('', 'clock', 'Uptime', `<div class="ov-v ok">${s.uptimeSeconds ? esc(fmtUptime(s.uptimeSeconds)) : '–'}</div><div class="ov-s">load ${(s.load1 || 0).toFixed(2)}</div>`),
    card('wide', 'network', 'Network', `<div class="ov-net"><div><div class="ov-v"><span class="rx">↓ ${rate(rx)}</span><span class="ov-of"> · </span><span class="tx">↑ ${rate(tx)}</span></div><div class="ov-s">last ${Math.round((summaryNwRx.length || 0) * (allData.refreshIntervalSeconds || 3))} s</div></div>${ovSpark(summaryNwRx, summaryNwTx)}</div>`, "switchTab('network')"),
  ].join('');
}

// 14-day line for a series of {t, pct}; state colors the line (ok / warn / crit) from the current value.
function ovTrendSvg(pts, nowPct) {
  if (!pts || pts.length < 2) return '<div class="ov-empty">Collecting data · one sample per hour</div>';
  const lo = Math.min(...pts.map((p) => p.pct)) - 1, hi = Math.max(...pts.map((p) => p.pct)) + 1;
  const t0 = pts[0].t, span = pts[pts.length - 1].t - t0 || 1;
  const xy = pts.map((p) => `${((p.t - t0) / span * 300).toFixed(1)},${(60 - (p.pct - lo) / (hi - lo) * 56).toFixed(1)}`);
  return `<svg class="ov-trend ${usageState(nowPct)}" viewBox="0 0 300 64" preserveAspectRatio="none"><polygon class="area" points="0,64 ${xy.join(' ')} 300,64"/><polyline class="line" points="${xy.join(' ')}"/></svg>`;
}

function ovTilesHtml() {
  const s = allData.summary || {};
  const diskPct = s.diskTotal ? s.diskUsed / s.diskTotal * 100 : 0;
  const disk = overviewData && overviewData.disk;
  const trend = ovTrendSvg(disk && disk.points, diskPct);
  const cpuNow = (allData.containers || []).map((c) => parseFloat(c.cpu) || 0);
  const cpuPct = cpuNow.length ? cpuNow.reduce((a, b) => a + b, 0) / cpuNow.length : 0;
  const memPct = s.memTotal ? s.memUsed / s.memTotal * 100 : 0;
  const cpuH = overviewData && overviewData.cpu, memH = overviewData && overviewData.mem;
  const avgPeak = (h) => (h && h.avg != null ? `avg ${h.avg}% · peak ${Math.round(h.peak)}%` : '');
  const change = disk && disk.changeWeekPt != null ? `${disk.changeWeekPt > 0 ? '+' : ''}${disk.changeWeekPt} pt this week` : '';
  const acts = (overviewData && overviewData.activity) || [];
  const list = acts.length
    ? acts.map((a) => `<div class="ov-it"><i data-lucide="${esc(a.icon || 'circle')}"></i>${esc(a.text)}<span>${ovAgo(a.at)}</span></div>`).join('')
    : '<div class="ov-empty">No recent activity</div>';
  const tile = (icon, title, big, small, svg) => `<div class="ov-card ov-tile"><div class="ov-lbl"><i data-lucide="${icon}"></i>${title}</div>
      <div class="ov-big"><span>${big}</span><small>${small}</small></div>${svg}</div>`;
  return tile('hard-drive', 'Disk · <span class="ov-long">Last </span>14 Days', s.diskTotal ? Math.round(diskPct) + '%' : '–', change, trend)
    + tile('cpu', 'CPU · <span class="ov-long">Last </span>14 Days', cpuNow.length ? cpuPct.toFixed(1) + '%' : '–', avgPeak(cpuH), ovTrendSvg(cpuH && cpuH.points, cpuPct))
    + tile('memory-stick', 'Memory · <span class="ov-long">Last </span>14 Days', s.memTotal ? Math.round(memPct) + '%' : '–', avgPeak(memH), ovTrendSvg(memH && memH.points, memPct))
    + `<div class="ov-card ov-tile"><div class="ov-lbl">Recent Activity</div><div class="ov-list">${list}</div></div>`;
}

function ovAttentionHtml() {
  const items = computeAttention();
  if (!items.length) {
    return '<div class="ov-card"><div class="ov-lbl"><span class="ov-badge ok"><i data-lucide="check"></i>All clear</span></div><div class="ov-clear">Everything is running.</div></div>';
  }
  return `<div class="ov-card"><div class="ov-lbl"><span class="ov-badge"><i data-lucide="bell"></i>Needs attention · ${items.length}</span></div>
    <div class="ov-att">${items.map((a) => `<div class="ov-att-row"><div class="ov-ic"><i data-lucide="${a.icon}"></i></div>
      <div class="ov-tx">${esc(a.title)}<small>${esc(a.sub)}</small></div><button class="action-modal-btn ok" style="padding:5px 12px;font-size:12px;" onclick="${a.action}">${a.btnIcon ? `<i data-lucide="${a.btnIcon}" style="width:12px;height:12px;vertical-align:-2px;margin-right:4px;"></i>` : ''}${esc(a.label)}</button></div>`).join('')}</div></div>`;
}

// Re-render a zone only when its markup changed, so hover states and scroll survive the 3 s refresh.
function ovSet(id, html) {
  if (_ovCache[id] === html) return;
  _ovCache[id] = html;
  const node = el(id);
  if (!node) return;
  node.innerHTML = html;
  lucide.createIcons({ nodes: [node] });
}

function renderOverview() {
  if (!allData || !allData.summary) return;
  ovSet('ov-strip', ovStripHtml());
  ovSet('ov-tiles', ovTilesHtml());
  ovSet('ov-attention', ovAttentionHtml());
  const u = el('ov-updated');
  if (u) u.textContent = `Updated ${new Date(allData.lastUpdate || Date.now()).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false })} · ${allData.refreshIntervalSeconds || 3}s`;
}

fetchOverview();
setInterval(fetchOverview, 60000);
