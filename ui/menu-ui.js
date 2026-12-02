// ═══════════════════════════════════════════════════════════════════════════
// menu.js — Sidebar and tab navigation logic for NAS Monitor
// ═══════════════════════════════════════════════════════════════════════════

const SIDEBAR_TAB_NAMES = ['overview', 'containers', 'processes', 'disk', 'network', 'categories', 'settings'];

(function initSidebar() {
  document.querySelectorAll('.sidebar-item').forEach(b => {
    if (b.dataset.icon) {
      const span = document.createElement('span');
      span.className = 'sidebar-item-icon';
      const i = document.createElement('i');
      i.setAttribute('data-lucide', b.dataset.icon);
      span.appendChild(i);
      b.prepend(span);
      b.style.setProperty('--sidebar-active-color', b.dataset.activeColor);
      b.style.setProperty('--sidebar-idle-color', b.dataset.idleColor);
      b.style.setProperty('--sidebar-active-bg', hexToRgba(b.dataset.activeColor, 0.12));
      const label = b.querySelector('.sidebar-item-text')?.textContent;
      if (label) b.setAttribute('title', label);
    }
    if (b.dataset.tab) b.classList.toggle('active', b.dataset.tab === currentTab);
  });
  document.body.dataset.tab = currentTab;
  document.querySelectorAll('.tab-panel').forEach(panel => {
    panel.classList.toggle('active', panel.id === 'tab-' + currentTab);
  });
  // Sync mobile bottom-nav active state on load
  document.querySelectorAll('.mobile-bottom-nav-btn[data-tab]').forEach((button) => {
    button.classList.toggle('active', button.dataset.tab === currentTab);
  });

  // Docker tools group: open by default, remembered for the session
  if (sessionStorage.getItem('snav-docker-open') === 'false') {
    document.getElementById('snav-docker-toggle')?.classList.add('closed');
  }
  document.querySelectorAll('.snav-tool[data-tab]').forEach((b) => b.classList.toggle('active', b.dataset.tab === currentTab));
  // Categories lives under Containers, so keep Containers highlighted there
  if (currentTab === 'categories') document.querySelector('.sidebar-item[data-tab="containers"]')?.classList.add('active');

  // The sidebar (desktop overlay and mobile drawer) always starts collapsed; a reload closes it.

  const savedWidth = parseInt(localStorage.getItem('sidebar-width'), 10);
  if (savedWidth) {
    document.documentElement.style.setProperty('--sidebar-width', savedWidth + 'px');
  }

  updateSidebarToggleLabel();
  if (window.lucide) {
    lucide.createIcons({ nodes: [document.getElementById('sidebar')] });
    const bottomNav = document.getElementById('mobile-bottom-nav');
    if (bottomNav) lucide.createIcons({ nodes: [bottomNav] });
  }
})();

function toggleDockerTools() {
  const t = document.getElementById('snav-docker-toggle');
  if (!t) return;
  t.classList.toggle('closed');
  sessionStorage.setItem('snav-docker-open', String(!t.classList.contains('closed')));
}

function logout() {
  fetch('/logout', { method: 'GET', credentials: 'same-origin' })
    .finally(() => { window.location.href = '/login'; });
}

function switchTab(name) {
  currentTab = name;
  document.body.dataset.tab = name;
  sessionStorage.setItem('nas-monitor-tab', name);
  document.querySelectorAll('.sidebar-item[data-tab]').forEach((button) => {
    button.classList.toggle('active', button.dataset.tab === name);
  });
  document.querySelectorAll('.tab-panel').forEach(panel => {
    panel.classList.toggle('active', panel.id === 'tab-' + name);
  });
  // Sync the mobile bottom nav: highlight the matching parent/tab
  document.querySelectorAll('.mobile-bottom-nav-btn[data-tab]').forEach((button) => {
    button.classList.toggle('active', button.dataset.tab === name);
  });
  document.querySelectorAll('.snav-tool[data-tab]').forEach((b) => b.classList.toggle('active', b.dataset.tab === name));
  // Categories lives under Containers, so keep Containers highlighted there
  if (name === 'categories') document.querySelector('.sidebar-item[data-tab="containers"]')?.classList.add('active');
  const filterInput = document.getElementById('filter-input');
  if (filterInput) filterInput.value = '';
  filterText = '';
  // On mobile, the sidebar is an off-canvas drawer — auto-close after navigating
  if (window.matchMedia('(max-width: 660px)').matches) closeSidebar();
  render();
}

function updateSidebarToggleLabel() {
  const label = document.getElementById('sidebar-toggle-label');
  if (!label) return;
  label.textContent = document.body.classList.contains('sidebar-expanded') ? '‹' : '›';
}

function toggleSidebar() {
  const sidebar = document.getElementById('sidebar');
  document.body.classList.toggle('sidebar-expanded');
  if (sidebar) sidebar.classList.toggle('expanded');
  sessionStorage.setItem('sidebar-expanded', document.body.classList.contains('sidebar-expanded'));
  updateSidebarToggleLabel();
}

function closeSidebar() {
  const sidebar = document.getElementById('sidebar');
  document.body.classList.remove('sidebar-expanded');
  if (sidebar) sidebar.classList.remove('expanded');
  sessionStorage.setItem('sidebar-expanded', false);
  updateSidebarToggleLabel();
}

function switchTabFromSidebar(name) {
  switchTab(name);
}

// ── Mobile bottom-nav popup submenus ─────────────────────────────────────────
// A parent tab (Docker / Network / More) reveals its sub-items as a floating
// popup above the bar; an invisible backdrop dismisses it. Only one open at a time.
function closeMobileNavPopups() {
  document.querySelectorAll('.mobile-nav-parent.open').forEach(p => p.classList.remove('open'));
  const backdrop = document.getElementById('mobile-sub-backdrop');
  if (backdrop) backdrop.classList.remove('show');
}

// Center a bottom-nav popup on its tab, clamped so it never leaves the screen.
function centerMobileNavPopup(parent) {
  const popup = parent.querySelector('.mobile-nav-popup');
  if (!popup) return;
  const pr = parent.getBoundingClientRect();
  const w = popup.offsetWidth;
  const left = Math.max(8, Math.min(pr.left + pr.width / 2 - w / 2, window.innerWidth - 8 - w));
  popup.style.left = (left - pr.left) + 'px';
  popup.style.right = 'auto';
}

function openMobileNavPopup(which, evt, navTab) {
  if (evt) evt.stopPropagation();
  const parent = document.getElementById('mobnav-' + which + '-parent');
  if (!parent) return;
  const wasOpen = parent.classList.contains('open');
  closeMobileNavPopups();
  if (!wasOpen) {
    parent.classList.add('open');
    centerMobileNavPopup(parent);
    const backdrop = document.getElementById('mobile-sub-backdrop');
    if (backdrop) backdrop.classList.add('show');
    if (navTab) switchTab(navTab);
  }
}

// ── Sidebar drag-to-resize ───────────────────────────────────────────────────
// Desktop-only (hidden on mobile via CSS): drag the handle on the sidebar's
// right edge to set --sidebar-width directly, 1:1 with the pointer. Width is
// remembered across sessions in localStorage, separately from the collapsed/
// expanded rail state (sessionStorage).
const SIDEBAR_MIN_WIDTH = 180;
const SIDEBAR_MAX_WIDTH = 360;

function initSidebarResize() {
  const handle = document.getElementById('sidebar-resize-handle');
  const sidebar = document.getElementById('sidebar');
  if (!handle || !sidebar) return;

  let drag = null;

  handle.addEventListener('pointerdown', (e) => {
    if (e.pointerType === 'mouse' && e.button !== 0) return;
    if (!sidebar.classList.contains('expanded')) return;
    handle.setPointerCapture(e.pointerId);
    const startWidth = parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--sidebar-width')) || sidebar.getBoundingClientRect().width;
    drag = { pointerId: e.pointerId, startX: e.clientX, startWidth };
    handle.classList.add('resizing');
    sidebar.classList.add('resizing');
    document.body.classList.add('sidebar-resizing');
  });

  handle.addEventListener('pointermove', (e) => {
    if (!drag || e.pointerId !== drag.pointerId) return;
    const width = Math.min(SIDEBAR_MAX_WIDTH, Math.max(SIDEBAR_MIN_WIDTH, drag.startWidth + (e.clientX - drag.startX)));
    document.documentElement.style.setProperty('--sidebar-width', width + 'px');
  });

  const endDrag = (e) => {
    if (!drag || e.pointerId !== drag.pointerId) return;
    drag = null;
    handle.classList.remove('resizing');
    sidebar.classList.remove('resizing');
    document.body.classList.remove('sidebar-resizing');
    const width = getComputedStyle(document.documentElement).getPropertyValue('--sidebar-width').trim();
    if (width) localStorage.setItem('sidebar-width', parseInt(width, 10));
  };

  handle.addEventListener('pointerup', endDrag);
  handle.addEventListener('pointercancel', endDrag);
}

window.addEventListener('DOMContentLoaded', initSidebarResize);

// Docker tools stay highlighted (colored) while their dialog is open
(function watchToolDialogs() {
  document.querySelectorAll('.snav-tool[data-modal]').forEach((btn) => {
    const target = document.getElementById(btn.dataset.modal);
    if (!target) return;
    const sync = () => btn.classList.toggle('active', target.classList.contains('open'));
    new MutationObserver(sync).observe(target, { attributes: true, attributeFilter: ['class'] });
    sync();
  });
})();

// Double-click on the sidebar's empty space expands / collapses it (buttons keep their own click).
(function sidebarDoubleClick() {
  const sidebar = document.getElementById('sidebar');
  if (!sidebar) return;
  sidebar.addEventListener('dblclick', (e) => {
    if (window.matchMedia('(max-width: 660px)').matches) return;
    if (e.target.closest('button, a, input, .sidebar-resize-handle')) return;
    toggleSidebar();
  });
})();

// Clicking the menu item of the tab you are already on expands / collapses the sidebar
// (desktop only; on a phone it just closes the drawer like any other tab click).
function sidebarItemClick(name) {
  if (name === currentTab && !window.matchMedia('(max-width: 660px)').matches) { toggleSidebar(); return; }
  switchTabFromSidebar(name);
}

// A click outside the expanded sidebar collapses it (desktop; on a phone the drawer has its own backdrop).
// Clicks inside dialogs don't count, so working in a dialog opened from the menu leaves it alone.
document.addEventListener('click', (e) => {
  if (!document.body.classList.contains('sidebar-expanded')) return;
  if (window.matchMedia('(max-width: 660px)').matches) return;
  if (e.target.closest('#sidebar, [class*="modal"], [class*="backdrop"]')) return;
  closeSidebar();
});

// ── Phone side panel: drag right from anywhere on the screen; letting go past 50 % of the panel opens it ──
function openEdgePanel() { document.body.classList.add('edge-open'); }
function closeEdgePanel() { document.body.classList.remove('edge-open'); }
(function edgePanel() {
  const phone = () => window.matchMedia('(max-width: 660px)').matches;
  const handle = document.getElementById('edge-handle'), panel = document.getElementById('edge-panel'), backdrop = document.getElementById('edge-backdrop');
  if (!handle || !panel) return;
  handle.addEventListener('click', () => { if (phone()) openEdgePanel(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeEdgePanel(); });

  // Swipes that belong to something else are left alone: inputs, the terminal, and a table that is scrolled
  // sideways (a right swipe there scrolls it back). A table resting at its left edge can't scroll right, so it
  // hands the swipe to the panel.
  const ownsSwipe = (t) => {
    if (t.closest('input, textarea, select, .xterm, #console-modal')) return true;
    for (let n = t; n && n !== document.body; n = n.parentElement) {
      const ox = getComputedStyle(n).overflowX;
      if ((ox === 'auto' || ox === 'scroll') && n.scrollLeft > 0) return true;
    }
    return false;
  };

  let st = null; // { x, y, mode: 'open'|'close', drag: bool, w }
  document.addEventListener('touchstart', (e) => {
    st = null;
    if (!phone() || e.touches.length !== 1) return;
    const open = document.body.classList.contains('edge-open');
    if (!open && ownsSwipe(e.target)) return;
    st = { x: e.touches[0].clientX, y: e.touches[0].clientY, mode: open ? 'close' : 'open', drag: false, w: panel.offsetWidth };
  }, { passive: true });

  document.addEventListener('touchmove', (e) => {
    if (!st) return;
    const dx = e.touches[0].clientX - st.x, dy = e.touches[0].clientY - st.y;
    if (!st.drag) {
      if (Math.abs(dx) < 10 && Math.abs(dy) < 10) return;
      const right = st.mode === 'open' ? dx > 0 : dx < 0;
      if (!right || Math.abs(dx) < 1.5 * Math.abs(dy)) { st = null; return; } // vertical scroll or wrong direction
      st.drag = true;
      panel.style.transition = 'none'; if (backdrop) backdrop.style.transition = 'none';
    }
    const p = Math.min(1, Math.abs(dx) / st.w);                 // 0..1 of the panel width
    const shown = st.mode === 'open' ? p : 1 - p;
    panel.style.transform = `translateX(${(shown - 1) * 105}%)`;
    if (backdrop) backdrop.style.opacity = shown;
  }, { passive: true });

  const finish = (e) => {
    if (!st) return;
    const s = st; st = null;
    if (!s.drag) return;
    const dx = (e.changedTouches[0] || {}).clientX - s.x;
    const past = Math.abs(dx) >= s.w * 0.5;
    panel.style.transition = ''; panel.style.transform = '';
    if (backdrop) { backdrop.style.transition = ''; backdrop.style.opacity = ''; }
    if (s.mode === 'open' && past) openEdgePanel();
    if (s.mode === 'close' && past) closeEdgePanel();
  };
  document.addEventListener('touchend', finish, { passive: true });
  document.addEventListener('touchcancel', finish, { passive: true });
})();
