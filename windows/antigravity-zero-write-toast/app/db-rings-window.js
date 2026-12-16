'use strict';

const fs = require('fs');
const path = require('path');

const ORB_SIZE = 60;
const PANEL_WIDTH = 408;
const PANEL_MIN_H = 220;
const PANEL_MAX_H = 560;
const SNAP_THRESHOLD = 28;
const SNAP_MARGIN = 14;

function clampInt(val, min, max) {
  const n = Math.round(Number(val));
  if (!Number.isFinite(n)) return min;
  return Math.max(min, Math.min(max, n));
}

function createDbRingsWindow(electron, config, options = {}) {
  const { app, BrowserWindow, BaseWindow, screen, nativeTheme } = electron;
  const registerAuxWindow = typeof options.registerAuxWindow === 'function'
    ? options.registerAuxWindow
    : null;
  const isOwnAux = typeof options.isOwnAux === 'function' ? options.isOwnAux : null;
  const onExpandChange = typeof options.onExpandChange === 'function' ? options.onExpandChange : () => {};
  const posFile = options.posFile || path.join(app.getPath('userData'), 'db-rings-pos.json');

  let ringsWin = null;
  let creatingRingsWin = false;
  let expanded = false;
  let viewMode = 'active';
  let panelHeight = 360;
  let orbPos = null;
  let lastSavedPos = null;
  let dragOrigin = null;
  let latestSnapshot = null;
  let destroyed = false;
  let themeListener = null;
  let displayListener = null;
  let crashRecoverTimer = null;
  let lastCrashRecoverAt = 0;
  let hideDebounceTimer = null;
  const trackedWindows = new Set();

  function getAllWindows() {
    if (BaseWindow && typeof BaseWindow.getAllWindows === 'function') {
      return BaseWindow.getAllWindows();
    }
    return BrowserWindow.getAllWindows();
  }

  function isHelperWindow(win) {
    if (creatingRingsWin) return true;
    if (!win) return false;
    if (win === ringsWin) return true;
    return Boolean(isOwnAux && isOwnAux(win));
  }

  function getWorkAreaForPoint(px, py) {
    try {
      if (Number.isFinite(px) && Number.isFinite(py)) {
        return screen.getDisplayNearestPoint({ x: Math.round(px), y: Math.round(py) }).workArea;
      }
      return screen.getPrimaryDisplay().workArea;
    } catch {
      return { x: 0, y: 0, width: 1280, height: 800 };
    }
  }

  function clampOrbPos(x, y) {
    const wa = getWorkAreaForPoint(x, y);
    return {
      x: clampInt(x, wa.x + 4, Math.max(wa.x + 4, wa.x + wa.width - ORB_SIZE - 4)),
      y: clampInt(y, wa.y + 4, Math.max(wa.y + 4, wa.y + wa.height - ORB_SIZE - 4)),
    };
  }

  function getVisibleOrbPos() {
    if (!orbPos) {
      orbPos = loadSavedOrbPos();
    }
    return clampOrbPos(orbPos.x, orbPos.y);
  }

  function loadSavedOrbPos() {
    let loaded = null;
    try {
      if (fs.existsSync(posFile)) {
        const parsed = JSON.parse(fs.readFileSync(posFile, 'utf8'));
        if (parsed && Number.isFinite(parsed.x) && Number.isFinite(parsed.y)) {
          loaded = clampOrbPos(parsed.x, parsed.y);
          lastSavedPos = { x: loaded.x, y: loaded.y };
        }
      }
    } catch {
    }
    if (loaded) {
      return loaded;
    }
    const wa = getWorkAreaForPoint();
    const defaultX = wa.x + wa.width - ORB_SIZE - SNAP_MARGIN;
    const defaultY = wa.y + Math.round((wa.height - ORB_SIZE) * 0.24);
    return clampOrbPos(defaultX, defaultY);
  }

  function saveOrbPosIfChanged(pos) {
    if (!pos) return false;
    if (lastSavedPos && lastSavedPos.x === pos.x && lastSavedPos.y === pos.y) {
      return false;
    }
    try {
      fs.mkdirSync(path.dirname(posFile), { recursive: true });
      fs.writeFileSync(posFile, JSON.stringify({ x: pos.x, y: pos.y }), 'utf8');
      lastSavedPos = { x: pos.x, y: pos.y };
      return true;
    } catch {
      return false;
    }
  }

  function snapOrbPos(x, y) {
    const wa = getWorkAreaForPoint(x, y);
    let nx = clampInt(x, wa.x + 4, Math.max(wa.x + 4, wa.x + wa.width - ORB_SIZE - 4));
    let ny = clampInt(y, wa.y + 4, Math.max(wa.y + 4, wa.y + wa.height - ORB_SIZE - 4));
    const leftDist = nx - wa.x;
    const rightDist = (wa.x + wa.width) - (nx + ORB_SIZE);
    if (leftDist <= SNAP_THRESHOLD) {
      nx = wa.x + SNAP_MARGIN;
    } else if (rightDist <= SNAP_THRESHOLD) {
      nx = wa.x + wa.width - ORB_SIZE - SNAP_MARGIN;
    }
    const topDist = ny - wa.y;
    const bottomDist = (wa.y + wa.height) - (ny + ORB_SIZE);
    if (topDist <= SNAP_THRESHOLD) {
      ny = wa.y + SNAP_MARGIN;
    } else if (bottomDist <= SNAP_THRESHOLD) {
      ny = wa.y + wa.height - ORB_SIZE - SNAP_MARGIN;
    }
    return clampOrbPos(nx, ny);
  }

  function computeTargetBounds() {
    const vis = getVisibleOrbPos();
    if (!expanded) {
      return {
        x: vis.x,
        y: vis.y,
        width: ORB_SIZE,
        height: ORB_SIZE,
      };
    }
    const wa = getWorkAreaForPoint(vis.x, vis.y);
    const width = Math.min(PANEL_WIDTH, Math.max(280, wa.width - 24));
    const maxAllowedH = Math.min(PANEL_MAX_H, Math.max(PANEL_MIN_H, wa.height - 28));
    const height = clampInt(panelHeight, PANEL_MIN_H, maxAllowedH);
    const orbCenterX = vis.x + ORB_SIZE / 2;
    const waCenterX = wa.x + wa.width / 2;
    let px = orbCenterX >= waCenterX
      ? (vis.x + ORB_SIZE - width)
      : vis.x;
    px = clampInt(px, wa.x + 12, Math.max(wa.x + 12, wa.x + wa.width - width - 12));
    let py = vis.y;
    if (py + height > wa.y + wa.height - 12) {
      py = wa.y + wa.height - height - 12;
    }
    py = Math.max(wa.y + 12, py);
    return { x: px, y: py, width, height };
  }

  function applyBounds() {
    if (!ringsWin || ringsWin.isDestroyed()) {
      return;
    }
    const b = computeTargetBounds();
    ringsWin.setBounds(b, false);
  }

  function reclampWindowBounds() {
    if (!ringsWin || ringsWin.isDestroyed()) {
      return;
    }
    const target = computeTargetBounds();
    let cur = null;
    try {
      cur = typeof ringsWin.getBounds === 'function' ? ringsWin.getBounds() : null;
    } catch {
      cur = null;
    }
    if (cur) {
      const samePos = cur.x === target.x && cur.y === target.y;
      const sameSize = expanded
        ? (cur.width === target.width && cur.height === target.height)
        : (Math.abs(cur.width - target.width) <= 4 && Math.abs(cur.height - target.height) <= 4);
      if (samePos && sameSize) {
        return;
      }
    }
    ringsWin.setBounds(target, false);
  }

  function attachDisplayListeners() {
    if (displayListener || !screen || typeof screen.on !== 'function') {
      return;
    }
    displayListener = () => {
      reclampWindowBounds();
    };
    screen.on('display-metrics-changed', displayListener);
    screen.on('display-added', displayListener);
    screen.on('display-removed', displayListener);
  }

  function detachDisplayListeners() {
    if (!displayListener || !screen || typeof screen.removeListener !== 'function') {
      displayListener = null;
      return;
    }
    screen.removeListener('display-metrics-changed', displayListener);
    screen.removeListener('display-added', displayListener);
    screen.removeListener('display-removed', displayListener);
    displayListener = null;
  }

  function emitState() {
    if (!ringsWin || ringsWin.isDestroyed() || ringsWin.webContents.isDestroyed()) {
      return;
    }
    const dark = Boolean(nativeTheme && nativeTheme.shouldUseDarkColors);
    ringsWin.webContents.send('db-rings:state', {
      expanded,
      viewMode,
      dark,
    });
  }

  function emitSnapshot() {
    if (!latestSnapshot || !ringsWin || ringsWin.isDestroyed() || ringsWin.webContents.isDestroyed()) {
      return;
    }
    ringsWin.webContents.send('db-rings:snapshot', latestSnapshot);
  }

  function maybeDestroyIfLastWindow() {
    if (!ringsWin || ringsWin.isDestroyed()) {
      return;
    }
    const others = getAllWindows().filter((w) => !isHelperWindow(w) && !w.isDestroyed());
    if (others.length === 0) {
      destroyWindowOnly();
    }
  }

  function clearHideDebounce() {
    if (hideDebounceTimer) {
      clearTimeout(hideDebounceTimer);
      hideDebounceTimer = null;
    }
  }

  function isAppFocused(hubWindows) {
    try {
      if (ringsWin && !ringsWin.isDestroyed() && typeof ringsWin.isFocused === 'function' && ringsWin.isFocused()) {
        return true;
      }
    } catch {
    }
    return hubWindows.some((w) => {
      try {
        return typeof w.isFocused === 'function' && w.isFocused();
      } catch {
        return false;
      }
    });
  }

  function focusLastHubWindow() {
    const others = getAllWindows().filter((w) => !isHelperWindow(w) && !w.isDestroyed());
    for (let i = 0; i < others.length; i++) {
      const w = others[i];
      try {
        if (!w.isMinimized() && w.isVisible() && typeof w.focus === 'function') {
          w.focus();
          return;
        }
      } catch {
      }
    }
  }

  function syncVisibilityWithHub(mode = 'visibility') {
    if (!ringsWin || ringsWin.isDestroyed()) {
      return;
    }
    const others = getAllWindows().filter((w) => !isHelperWindow(w) && !w.isDestroyed());
    if (others.length === 0) {
      return;
    }
    const anyVisibleNotMinimized = others.some((w) => {
      try {
        return !w.isMinimized() && w.isVisible();
      } catch {
        return true;
      }
    });
    if (!anyVisibleNotMinimized) {
      clearHideDebounce();
      if (expanded) {
        collapse();
      }
      if (ringsWin.isVisible()) {
        ringsWin.hide();
      }
      return;
    }
    const anyFocused = isAppFocused(others);
    if (mode === 'blur' || mode === 'rings-blur') {
      if (mode === 'rings-blur' || !anyFocused) {
        clearHideDebounce();
        hideDebounceTimer = setTimeout(() => {
          hideDebounceTimer = null;
          if (!ringsWin || ringsWin.isDestroyed()) {
            return;
          }
          const live = getAllWindows().filter((w) => !isHelperWindow(w) && !w.isDestroyed());
          const stillAppFocused = isAppFocused(live);
          if (!stillAppFocused) {
            if (expanded) {
              collapse();
            }
            if (ringsWin.isVisible()) {
              ringsWin.hide();
            }
          } else if (mode === 'rings-blur' && expanded) {
            let ringsStillFocused = false;
            try {
              ringsStillFocused = typeof ringsWin.isFocused === 'function' && ringsWin.isFocused();
            } catch {
            }
            if (!ringsStillFocused) {
              collapse();
            }
          }
        }, 150);
        if (typeof hideDebounceTimer.unref === 'function') {
          hideDebounceTimer.unref();
        }
      }
      return;
    }
    if (mode === 'focus' && !anyFocused) {
      return;
    }
    clearHideDebounce();
    try {
      ringsWin.setAlwaysOnTop(true, 'pop-up-menu');
    } catch {
    }
    reclampWindowBounds();
    if (!ringsWin.isVisible()) {
      ringsWin.showInactive();
    }
  }

  function trackWindow(win) {
    if (!win || isHelperWindow(win) || trackedWindows.has(win) || typeof win.isDestroyed !== 'function' || win.isDestroyed()) {
      return;
    }
    trackedWindows.add(win);
    win.once('closed', () => {
      setImmediate(maybeDestroyIfLastWindow);
    });
    win.on('minimize', () => {
      setImmediate(() => syncVisibilityWithHub('visibility'));
    });
    win.on('restore', () => {
      setImmediate(() => syncVisibilityWithHub('visibility'));
    });
    win.on('show', () => {
      setImmediate(() => syncVisibilityWithHub('visibility'));
    });
    win.on('hide', () => {
      setImmediate(() => syncVisibilityWithHub('visibility'));
    });
    win.on('focus', () => {
      setImmediate(() => syncVisibilityWithHub('focus'));
    });
    win.on('blur', () => {
      setImmediate(() => syncVisibilityWithHub('blur'));
    });
  }

  function ensureWindow() {
    if (destroyed) {
      return null;
    }
    if (ringsWin && !ringsWin.isDestroyed()) {
      return ringsWin;
    }
    if (!orbPos) {
      orbPos = loadSavedOrbPos();
    }
    const b = computeTargetBounds();
    creatingRingsWin = true;
    try {
      ringsWin = new BrowserWindow({
        x: b.x,
        y: b.y,
        width: b.width,
        height: b.height,
        frame: false,
        transparent: true,
        hasShadow: false,
        resizable: false,
        movable: true,
        minimizable: false,
        maximizable: false,
        fullscreenable: false,
        closable: true,
        skipTaskbar: true,
        focusable: true,
        alwaysOnTop: true,
        show: false,
        backgroundColor: '#00000000',
        webPreferences: {
          preload: path.join(__dirname, 'db-rings-preload.js'),
          contextIsolation: true,
          nodeIntegration: false,
          sandbox: true,
          partition: 'antigravity-toast-ram',
          backgroundThrottling: false,
        },
      });
    } finally {
      creatingRingsWin = false;
    }
    ringsWin.setAlwaysOnTop(true, 'pop-up-menu');
    if (typeof ringsWin.setIgnoreMouseEvents === 'function') {
      ringsWin.setIgnoreMouseEvents(false);
    }
    if (registerAuxWindow) {
      try {
        registerAuxWindow(ringsWin);
      } catch {
      }
    }
    const allWins = getAllWindows();
    for (let i = 0; i < allWins.length; i++) {
      trackWindow(allWins[i]);
    }
    ringsWin.webContents.on('did-finish-load', () => {
      if (!ringsWin || ringsWin.isDestroyed()) return;
      emitState();
      emitSnapshot();
      ringsWin.showInactive();
      syncVisibilityWithHub();
    });
    ringsWin.on('blur', () => {
      setImmediate(() => syncVisibilityWithHub('rings-blur'));
    });
    ringsWin.on('closed', () => {
      ringsWin = null;
    });
    ringsWin.webContents.on('render-process-gone', () => {
      if (destroyed) {
        return;
      }
      const now = Date.now();
      if (now - lastCrashRecoverAt < 3000) {
        return;
      }
      lastCrashRecoverAt = now;
      destroyWindowOnly();
      crashRecoverTimer = setTimeout(() => {
        crashRecoverTimer = null;
        if (!destroyed) {
          ensureWindow();
        }
      }, 200);
      if (typeof crashRecoverTimer.unref === 'function') {
        crashRecoverTimer.unref();
      }
    });
    attachDisplayListeners();
    if (nativeTheme && typeof nativeTheme.on === 'function' && !themeListener) {
      themeListener = () => {
        emitState();
      };
      nativeTheme.on('updated', themeListener);
    }
    ringsWin.loadFile(path.join(__dirname, 'db-rings.html'));
    return ringsWin;
  }

  function setExpanded(nextExpanded) {
    const next = Boolean(nextExpanded);
    if (expanded === next) {
      return;
    }
    expanded = next;
    applyBounds();
    emitState();
    onExpandChange(expanded);
  }

  function toggleExpand() {
    setExpanded(!expanded);
  }

  function collapse() {
    setExpanded(false);
    try {
      if (ringsWin && !ringsWin.isDestroyed() && ringsWin.isFocused()) {
        focusLastHubWindow();
      }
    } catch {
    }
  }

  function setViewMode(mode) {
    const next = mode === 'all' ? 'all' : 'active';
    if (viewMode === next) {
      return;
    }
    viewMode = next;
    emitState();
  }

  function setPanelHeight(height) {
    if (!expanded) return;
    const wa = orbPos ? getWorkAreaForPoint(orbPos.x, orbPos.y) : getWorkAreaForPoint();
    const maxAllowedH = Math.min(PANEL_MAX_H, Math.max(PANEL_MIN_H, wa.height - 28));
    const clamped = clampInt(height, PANEL_MIN_H, maxAllowedH);
    if (clamped === panelHeight) {
      return;
    }
    panelHeight = clamped;
    applyBounds();
  }

  function readCursorPoint() {
    try {
      const pt = screen.getCursorScreenPoint();
      if (pt && Number.isFinite(pt.x) && Number.isFinite(pt.y)) {
        return { x: pt.x, y: pt.y };
      }
    } catch {
    }
    return { x: 0, y: 0 };
  }

  function dragStart(screenX, screenY) {
    if (expanded) return;
    const vis = getVisibleOrbPos();
    const useArgs = Number.isFinite(screenX) && Number.isFinite(screenY);
    const pt = useArgs ? { x: screenX, y: screenY } : readCursorPoint();
    dragOrigin = {
      sx: pt.x,
      sy: pt.y,
      ox: vis.x,
      oy: vis.y,
    };
  }

  function dragMove(screenX, screenY) {
    if (expanded || !dragOrigin) return;
    const useArgs = Number.isFinite(screenX) && Number.isFinite(screenY);
    const pt = useArgs ? { x: screenX, y: screenY } : readCursorPoint();
    const dx = Math.round(pt.x - dragOrigin.sx);
    const dy = Math.round(pt.y - dragOrigin.sy);
    orbPos = clampOrbPos(dragOrigin.ox + dx, dragOrigin.oy + dy);
    applyBounds();
  }

  function dragEnd(screenX, screenY) {
    if (!dragOrigin) return;
    const useArgs = Number.isFinite(screenX) && Number.isFinite(screenY);
    const pt = useArgs ? { x: screenX, y: screenY } : readCursorPoint();
    const dx = Math.round(pt.x - dragOrigin.sx);
    const dy = Math.round(pt.y - dragOrigin.sy);
    const rawX = dragOrigin.ox + dx;
    const rawY = dragOrigin.oy + dy;
    dragOrigin = null;
    orbPos = snapOrbPos(rawX, rawY);
    applyBounds();
    saveOrbPosIfChanged(orbPos);
    try {
      if (ringsWin && !ringsWin.isDestroyed() && ringsWin.isFocused()) {
        focusLastHubWindow();
      }
    } catch {
    }
  }

  function dragStartAtCursor() {
    const pt = readCursorPoint();
    dragStart(pt.x, pt.y);
  }

  function dragMoveAtCursor() {
    const pt = readCursorPoint();
    dragMove(pt.x, pt.y);
  }

  function dragEndAtCursor() {
    const pt = readCursorPoint();
    dragEnd(pt.x, pt.y);
  }

  function setSnapshot(snapshot) {
    latestSnapshot = snapshot;
    ensureWindow();
    emitSnapshot();
  }

  function destroyWindowOnly() {
    clearHideDebounce();
    if (crashRecoverTimer) {
      clearTimeout(crashRecoverTimer);
      crashRecoverTimer = null;
    }
    detachDisplayListeners();
    if (themeListener && nativeTheme && typeof nativeTheme.removeListener === 'function') {
      nativeTheme.removeListener('updated', themeListener);
      themeListener = null;
    }
    if (ringsWin && !ringsWin.isDestroyed()) {
      try {
        ringsWin.destroy();
      } catch {
      }
    }
    ringsWin = null;
  }

  function destroy() {
    destroyed = true;
    destroyWindowOnly();
  }

  function getWindow() {
    return ringsWin;
  }

  function isExpanded() {
    return expanded;
  }

  function getOrbPos() {
    return orbPos ? { x: orbPos.x, y: orbPos.y } : null;
  }

  return {
    ensureWindow,
    trackWindow,
    setSnapshot,
    setExpanded,
    toggleExpand,
    collapse,
    setViewMode,
    setPanelHeight,
    dragStart,
    dragMove,
    dragEnd,
    dragStartAtCursor,
    dragMoveAtCursor,
    dragEndAtCursor,
    isExpanded,
    isCreating: () => creatingRingsWin,
    getOrbPos,
    getWindow,
    destroy,
  };
}

module.exports = {
  createDbRingsWindow,
  ORB_SIZE,
  PANEL_WIDTH,
  PANEL_MIN_H,
  PANEL_MAX_H,
  SNAP_THRESHOLD,
  SNAP_MARGIN,
};
