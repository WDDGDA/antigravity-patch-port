'use strict';

const path = require('path');

function createOverlayManager(electron, config, options) {
  const { app, BrowserWindow, BaseWindow, screen } = electron;
  const registerAuxWindow = options && typeof options.registerAuxWindow === 'function'
    ? options.registerAuxWindow
    : null;
  const isOwnAux = options && typeof options.isOwnAux === 'function'
    ? options.isOwnAux
    : null;

  let toastWin = null;
  let creatingToastWin = false;
  let ready = false;
  let pendingCards = [];
  let idleTimer = null;
  let lifecycleHooked = false;
  let isClosingApp = false;
  const trackedWindows = new WeakSet();

  function clearIdleTimer() {
    if (idleTimer !== null) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
  }

  function destroyWindow() {
    clearIdleTimer();
    ready = false;
    if (toastWin && !toastWin.isDestroyed()) {
      toastWin.destroy();
    }
    toastWin = null;
  }

  function getAllWindows() {
    const seen = new Set();
    const out = [];
    const lists = [
      BaseWindow && typeof BaseWindow.getAllWindows === 'function' ? BaseWindow.getAllWindows() : [],
      BrowserWindow && typeof BrowserWindow.getAllWindows === 'function' ? BrowserWindow.getAllWindows() : [],
    ];
    for (const list of lists) {
      for (const w of list) {
        if (w && !seen.has(w)) {
          seen.add(w);
          out.push(w);
        }
      }
    }
    return out;
  }

  function trackWindow(win) {
    if (creatingToastWin || !win || win === toastWin || (isOwnAux && isOwnAux(win)) || trackedWindows.has(win) || typeof win.isDestroyed !== 'function' || win.isDestroyed()) {
      return;
    }
    trackedWindows.add(win);
    win.once('closed', () => {
      setImmediate(maybeDestroyIfLastWindow);
    });
  }

  function maybeDestroyIfLastWindow() {
    if (!toastWin || toastWin.isDestroyed()) {
      return;
    }
    const others = getAllWindows().filter((w) => w !== toastWin && (!isOwnAux || !isOwnAux(w)) && !w.isDestroyed());
    for (const w of others) {
      trackWindow(w);
    }
    if (others.length === 0) {
      destroyWindow();
    }
  }

  function hookLifecycleOnce() {
    if (lifecycleHooked) {
      return;
    }
    lifecycleHooked = true;
    app.on('browser-window-created', (_event, win) => {
      trackWindow(win);
    });
    app.on('before-quit', () => {
      isClosingApp = true;
      destroyWindow();
    });
  }

  hookLifecycleOnce();

  function computeBounds(height) {
    const clampedHeight = Math.max(40, Math.min(680, Math.ceil(height)));
    const area = screen.getPrimaryDisplay().workArea;
    return {
      x: Math.round(area.x + area.width - config.width - config.marginRight),
      y: Math.round(area.y + area.height - clampedHeight - config.marginBottom),
      width: config.width,
      height: clampedHeight,
    };
  }

  function ensureWindow() {
    hookLifecycleOnce();
    for (const w of getAllWindows()) {
      trackWindow(w);
    }
    if (toastWin && !toastWin.isDestroyed()) {
      return toastWin;
    }
    ready = false;
    const initialBounds = computeBounds(120);
    creatingToastWin = true;
    try {
      toastWin = new BrowserWindow({
        x: initialBounds.x,
        y: initialBounds.y,
        width: initialBounds.width,
        height: initialBounds.height,
        show: false,
        frame: false,
        transparent: true,
        backgroundColor: '#00000000',
        resizable: false,
        movable: false,
        minimizable: false,
        maximizable: false,
        fullscreenable: false,
        skipTaskbar: true,
        focusable: false,
        hasShadow: false,
        alwaysOnTop: true,
        webPreferences: {
          partition: 'antigravity-toast-ram',
          preload: path.join(__dirname, 'toast-preload.js'),
          contextIsolation: true,
          nodeIntegration: false,
          sandbox: true,
          spellcheck: false,
          backgroundThrottling: true,
        },
      });
    } finally {
      creatingToastWin = false;
    }
    if (registerAuxWindow) {
      registerAuxWindow(toastWin);
    }
    toastWin.setAlwaysOnTop(true, 'screen-saver');
    toastWin.setMenuBarVisibility(false);
    toastWin.webContents.on('did-finish-load', () => {
      ready = true;
      if (toastWin && !toastWin.isDestroyed()) {
        toastWin.webContents.send('toast-overlay:update', pendingCards);
      }
    });
    toastWin.on('closed', () => {
      toastWin = null;
      ready = false;
      clearIdleTimer();
    });
    void toastWin.loadFile(path.join(__dirname, 'toast.html'));
    return toastWin;
  }

  function updateCards(cards) {
    pendingCards = Array.isArray(cards) ? cards : [];
    if (isClosingApp) {
      return;
    }
    if (pendingCards.length === 0) {
      if (toastWin && !toastWin.isDestroyed()) {
        if (ready) {
          toastWin.webContents.send('toast-overlay:update', []);
        }
        toastWin.hide();
        clearIdleTimer();
        idleTimer = setTimeout(() => {
          idleTimer = null;
          if (pendingCards.length === 0) {
            destroyWindow();
          }
        }, config.idleDestroyMs);
      }
      return;
    }
    clearIdleTimer();
    const win = ensureWindow();
    if (ready && !win.isDestroyed()) {
      win.webContents.send('toast-overlay:update', pendingCards);
    }
  }

  function handleResize(height) {
    if (!toastWin || toastWin.isDestroyed() || pendingCards.length === 0 || isClosingApp) {
      return;
    }
    const bounds = computeBounds(height);
    toastWin.setBounds(bounds);
    if (!toastWin.isVisible()) {
      toastWin.showInactive();
    }
  }

  function getWebContents() {
    if (!toastWin || toastWin.isDestroyed()) {
      return null;
    }
    return toastWin.webContents;
  }

  function getWindowForTest() {
    return toastWin;
  }

  return {
    updateCards,
    handleResize,
    getWebContents,
    getWindowForTest,
    isCreating: () => creatingToastWin,
    trackWindow,
    destroy: destroyWindow,
  };
}

module.exports = {
  createOverlayManager,
};
