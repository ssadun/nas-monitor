'use strict';

const fs = require('fs');
const fsp = require('fs').promises;
const path = require('path');

const DISK_HISTORY_FILE = path.join(__dirname, '..', 'data', 'disk-history.json');
const DISK_HISTORY_MAX = 20;

function loadHistory() {
  try {
    const raw = fs.readFileSync(DISK_HISTORY_FILE, 'utf8');
    return JSON.parse(raw);
  } catch {
    return [];
  }
}

function saveHistory(history) {
  fs.writeFileSync(DISK_HISTORY_FILE, JSON.stringify(history), 'utf8');
}

// A stale/unresponsive mount (e.g. a bind-mounted share behind ContainerManager's
// all_shares aggregation, or a dead NFS/USB mount) can make a single readdir/stat
// call hang forever with no error — freezing the whole scan with no feedback.
// Bound every filesystem call so a bad entry gets skipped instead of hanging.
const FS_CALL_TIMEOUT_MS = 8000;

function withTimeout(promise, ms) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('timeout')), ms);
    promise.then(
      v => { clearTimeout(timer); resolve(v); },
      e => { clearTimeout(timer); reject(e); }
    );
  });
}

async function safeReaddir(dirPath, ctx) {
  try {
    return await withTimeout(fsp.readdir(dirPath, { withFileTypes: true }), FS_CALL_TIMEOUT_MS);
  } catch (e) {
    if (ctx && e.message === 'timeout') {
      ctx.timeouts++;
      if (ctx.timeoutPaths.length < 20) ctx.timeoutPaths.push(dirPath);
      if (ctx.onProgress) ctx.onProgress({ phase: 'timeout', path: dirPath, dirs: ctx.dirs, files: ctx.files, bytes: ctx.bytes });
    }
    return null;
  }
}

async function safeStat(fullPath, ctx) {
  try {
    return await withTimeout(fsp.stat(fullPath), FS_CALL_TIMEOUT_MS);
  } catch (e) {
    if (ctx && e.message === 'timeout') {
      ctx.timeouts++;
      if (ctx.timeoutPaths.length < 20) ctx.timeoutPaths.push(fullPath);
    }
    return null;
  }
}

async function walkTree(dirPath, depth, maxDepth, ctx) {
  const node = { path: dirPath, name: dirPath.split('/').pop() || dirPath, sizeBytes: 0, children: [] };
  const entries = await safeReaddir(dirPath, ctx);
  if (!entries) return node;

  if (ctx) {
    ctx.dirs++;
    if (ctx.onProgress) ctx.onProgress({ phase: 'scan', path: dirPath, dirs: ctx.dirs, files: ctx.files, bytes: ctx.bytes });
  }

  for (const e of entries) {
    const full = dirPath.replace(/\/$/, '') + '/' + e.name;
    try {
      if (e.isSymbolicLink()) continue;
      if (e.isFile()) {
        const st = await safeStat(full, ctx);
        if (!st) continue;
        node.sizeBytes += st.size;
        if (ctx) { ctx.files++; ctx.bytes += st.size; }
      } else if (e.isDirectory()) {
        if (depth < maxDepth) {
          const child = await walkTree(full, depth + 1, maxDepth, ctx);
          node.sizeBytes += child.sizeBytes;
          node.children.push(child);
        } else {
          const sz = await countSize(full, ctx);
          node.sizeBytes += sz;
          node.children.push({ path: full, name: e.name, sizeBytes: sz, children: [] });
        }
      }
    } catch {}
  }
  node.children.sort((a, b) => b.sizeBytes - a.sizeBytes);
  return node;
}

async function countSize(dirPath, ctx) {
  let total = 0;
  const entries = await safeReaddir(dirPath, ctx);
  if (!entries) return 0;
  for (const e of entries) {
    const full = dirPath.replace(/\/$/, '') + '/' + e.name;
    try {
      if (e.isSymbolicLink()) continue;
      if (e.isFile()) {
        const st = await safeStat(full, ctx);
        if (!st) continue;
        total += st.size;
        if (ctx) { ctx.files++; ctx.bytes += st.size; }
      } else if (e.isDirectory()) {
        total += await countSize(full, ctx);
      }
    } catch {}
  }
  return total;
}

async function collectFiles(dirPath, fileList, depth, maxDepth) {
  if (depth > maxDepth) return;
  const entries = await safeReaddir(dirPath);
  if (!entries) return;
  for (const e of entries) {
    const full = dirPath.replace(/\/$/, '') + '/' + e.name;
    try {
      if (e.isSymbolicLink()) continue;
      if (e.isFile()) {
        const st = await safeStat(full);
        if (!st) continue;
        fileList.push({ path: full, name: e.name, sizeBytes: st.size, mtime: st.mtimeMs });
      } else if (e.isDirectory()) {
        await collectFiles(full, fileList, depth + 1, maxDepth);
      }
    } catch {}
  }
}

async function collectUsage(scanPath, maxDepth = 4, onProgress) {
  const results = { path: scanPath, scannedAt: Date.now(), tree: null, topFiles: [], error: null, timedOutPaths: [] };
  const ctx = { dirs: 0, files: 0, bytes: 0, timeouts: 0, timeoutPaths: [], onProgress };
  try {
    results.tree = await walkTree(scanPath, 0, maxDepth, ctx);
    if (onProgress) onProgress({ phase: 'index', path: scanPath, dirs: ctx.dirs, files: ctx.files, bytes: ctx.bytes });
    const allFiles = [];
    await collectFiles(scanPath, allFiles, 0, maxDepth + 2);
    results.topFiles = allFiles.sort((a, b) => b.sizeBytes - a.sizeBytes).slice(0, 50);
    results.timedOutPaths = ctx.timeoutPaths;
  } catch (e) {
    results.error = e.message;
  }
  return results;
}

module.exports = {
  DISK_HISTORY_MAX,
  loadHistory,
  saveHistory,
  walkTree,
  countSize,
  collectFiles,
  collectUsage,
};
