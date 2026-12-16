'use strict';

const Module = require('module');
const path = require('path');
const { EventEmitter } = require('events');
const { loadConfig } = require('./config');
const { createNotificationStore } = require('./notification-store');
const { createOverlayManager } = require('./overlay-window');
const { createDbRingsWindow } = require('./db-rings-window');
const { createDbRingsMonitor } = require('./db-rings-monitor');
const { archiveConversationViaLs } = require('./db-rings-archive');
const { createLsGracefulShutdownHook } = require('./ls-graceful-shutdown');
const { createLsLogFilterHook } = require('./ls-log-filter');
const { createStorageDedupHook, isStorageModule } = require('./storage-dedup');

const HOOK_INSTALLED_SYMBOL = Symbol.for('antigravity.zeroWriteToast.hookInstalled');
const IPC_WRAPPED_SYMBOL = Symbol.for('antigravity.zeroWriteToast.ipcWrapped');

function installElectronHook(options) {
  if (global[HOOK_INSTALLED_SYMBOL]) {
    return global[HOOK_INSTALLED_SYMBOL];
  }
  const realElectron = require('electron');
  const config = loadConfig(options && options.configDir ? options.configDir : __dirname);
  const { ipcMain, app, clipboard, BrowserWindow, BaseWindow } = realElectron;
  let activeMeta = null;
  let isQuitting = false;
  let ringsWindow = null;
  let ringsMonitor = null;

  function isManagedAuxWindow(win) {
    if (overlay && typeof overlay.isCreating === 'function' && overlay.isCreating()) return true;
    if (ringsWindow && typeof ringsWindow.isCreating === 'function' && ringsWindow.isCreating()) return true;
    if (!win) return false;
    const toastWin = overlay && typeof overlay.getWindowForTest === 'function' ? overlay.getWindowForTest() : null;
    if (toastWin && win === toastWin) return true;
    const rw = ringsWindow && typeof ringsWindow.getWindow === 'function' ? ringsWindow.getWindow() : null;
    return Boolean(rw && win === rw);
  }

  const overlay = createOverlayManager(realElectron, config, {
    registerAuxWindow: options && options.registerAuxWindow ? options.registerAuxWindow : null,
    isOwnAux: isManagedAuxWindow,
  });

  function resolveHubTarget() {
    let hubWin = null;
    let hubWc = null;
    try {
      const utilsPath = path.join(process.resourcesPath || '', 'app.asar', 'dist', 'utils.js');
      const utils = require(utilsPath);
      if (utils && typeof utils.getLocalHubWindows === 'function') {
        const wins = utils.getLocalHubWindows();
        if (Array.isArray(wins) && wins.length > 0) {
          hubWin = wins.find((w) => w && !w.isDestroyed() && !isManagedAuxWindow(w)) || wins[0];
          if (hubWin && typeof utils.getHubWebContents === 'function') {
            hubWc = utils.getHubWebContents(hubWin);
          }
        }
      }
    } catch {
    }
    if (!hubWin || !hubWc) {
      const listFn = BaseWindow && typeof BaseWindow.getAllWindows === 'function'
        ? BaseWindow.getAllWindows
        : BrowserWindow.getAllWindows;
      const all = listFn();
      for (let i = 0; i < all.length; i++) {
        const w = all[i];
        if (!w || w.isDestroyed() || isManagedAuxWindow(w)) {
          continue;
        }
        if (w.webContents && !w.webContents.isDestroyed()) {
          hubWin = w;
          hubWc = w.webContents;
          break;
        }
      }
    }
    if (!hubWin || hubWin.isDestroyed() || !hubWc || hubWc.isDestroyed()) {
      return null;
    }
    return { win: hubWin, webContents: hubWc };
  }

  function jumpToConversation(cid) {
    const cleanCid = cid ? String(cid).trim() : '';
    if (!cleanCid) return false;
    const target = resolveHubTarget();
    if (!target) {
      return false;
    }
    try {
      if (typeof target.win.isMinimized === 'function' && target.win.isMinimized() && typeof target.win.restore === 'function') {
        target.win.restore();
      }
      if (typeof target.win.show === 'function') {
        target.win.show();
      }
      if (typeof target.win.focus === 'function') {
        target.win.focus();
      }
      target.webContents.send('notification:clicked', {
        cascadeId: cleanCid,
        type: 'request_action',
      });
    } catch {
      return false;
    }
    if (ringsWindow) {
      ringsWindow.collapse();
    }
    return true;
  }

  const store = createNotificationStore(config, {
    onChange: (cards) => {
      overlay.updateCards(cards);
    },
  });

  const ringsEnabled = config.dbRingsEnabled !== false && process.env.ANTIGRAVITY_DISABLE_DB_RINGS !== '1';
  if (ringsEnabled) {
    ringsWindow = createDbRingsWindow(realElectron, config, {
      registerAuxWindow: options && options.registerAuxWindow ? options.registerAuxWindow : null,
      isOwnAux: isManagedAuxWindow,
      posFile: options && options.posFile,
      onExpandChange: (expanded) => {
        if (ringsMonitor) {
          ringsMonitor.setExpanded(expanded);
        }
      },
    });
    ringsMonitor = createDbRingsMonitor({
      app,
      config,
      geminiDir: options && options.geminiDir,
      convDir: options && options.convDir,
      protoPath: options && options.protoPath,
      projectsDir: options && options.projectsDir,
      getLsAuth: options && options.getLsAuth,
      onSnapshot: (snapshot) => {
        if (!isQuitting && ringsWindow) {
          ringsWindow.setSnapshot(snapshot);
        }
      },
    });
    app.whenReady().then(() => {
      if (isQuitting) return;
      if (ringsWindow) {
        ringsWindow.ensureWindow();
      }
      if (ringsMonitor) {
        ringsMonitor.start();
      }
    });
  }

  class ZeroWriteNotification extends EventEmitter {
    constructor(opts) {
      super();
      this._opts = opts && typeof opts === 'object' ? { ...opts } : {};
      this._meta = activeMeta ? { ...activeMeta } : null;
      this._shown = false;
    }

    static isSupported() {
      return true;
    }

    show() {
      if (this._shown) {
        return;
      }
      this._shown = true;
      const key = this._meta && this._meta.cascadeId
        ? `cascade:${this._meta.cascadeId}`
        : (this._meta && this._meta.id ? `id:${this._meta.id}` : undefined);
      store.push({
        title: this._opts.title,
        body: this._opts.body,
        silent: this._opts.silent,
        key,
        instance: this,
      });
    }

    close() {
      store.dismissByInstance(this);
    }
  }

  if (!ipcMain[IPC_WRAPPED_SYMBOL]) {
    const originalHandle = ipcMain.handle.bind(ipcMain);
    ipcMain.handle = function wrappedHandle(channel, listener) {
      if (channel === 'notification:send' && typeof listener === 'function') {
        const wrappedListener = function wrappedNotificationSend(event, payload) {
          const prevMeta = activeMeta;
          const notifiedCid = payload && payload.payload && payload.payload.cascadeId
            ? String(payload.payload.cascadeId)
            : null;
          activeMeta = {
            cascadeId: notifiedCid,
            id: payload && payload.id ? String(payload.id) : null,
          };
          try {
            return listener.call(this, event, payload);
          } finally {
            activeMeta = prevMeta;
          }
        };
        return originalHandle(channel, wrappedListener);
      }
      return originalHandle(channel, listener);
    };
    ipcMain[IPC_WRAPPED_SYMBOL] = true;
  }

  function isOverlaySender(event) {
    const wc = overlay.getWebContents();
    return Boolean(wc && event && event.sender === wc);
  }

  function isRingsSender(event) {
    const rw = ringsWindow && ringsWindow.getWindow();
    return Boolean(rw && !rw.isDestroyed() && event && event.sender === rw.webContents);
  }

  ipcMain.on('toast-overlay:dismiss', (event, cardId) => {
    if (!isOverlaySender(event)) {
      return;
    }
    store.dismiss(String(cardId));
  });

  ipcMain.on('toast-overlay:hover', (event, hovered) => {
    if (!isOverlaySender(event)) {
      return;
    }
    store.setHovered(Boolean(hovered));
  });

  ipcMain.on('toast-overlay:resize', (event, height) => {
    if (!isOverlaySender(event)) {
      return;
    }
    overlay.handleResize(height);
  });

  ipcMain.on('db-rings:toggle-expand', (event) => {
    if (!isRingsSender(event) || !ringsWindow) return;
    ringsWindow.toggleExpand();
  });

  ipcMain.on('db-rings:collapse', (event) => {
    if (!isRingsSender(event) || !ringsWindow) return;
    ringsWindow.collapse();
  });

  ipcMain.on('db-rings:set-view', (event, mode) => {
    if (!isRingsSender(event) || !ringsWindow) return;
    ringsWindow.setViewMode(mode);
  });

  ipcMain.on('db-rings:jump', (event, cid) => {
    if (!isRingsSender(event)) return;
    jumpToConversation(cid);
  });

  ipcMain.on('db-rings:copy', (event, text) => {
    if (!isRingsSender(event)) return;
    const val = text ? String(text) : '/skill:handover';
    try {
      if (clipboard && typeof clipboard.writeText === 'function') {
        clipboard.writeText(val);
      }
    } catch {
    }
  });

  ipcMain.handle('db-rings:archive', async (event, cid) => {
    if (!isRingsSender(event)) {
      return { ok: false, error: '非法来源' };
    }
    const cleanCid = cid ? String(cid).trim() : '';
    if (!cleanCid) {
      return { ok: false, error: '缺少对话 ID' };
    }
    let res;
    if (options && typeof options.archiveConversation === 'function') {
      res = await options.archiveConversation(cleanCid);
    } else {
      res = await archiveConversationViaLs(cleanCid, {
        getLsAuth: options && options.getLsAuth,
      });
    }
    if (res && res.ok && ringsMonitor) {
      ringsMonitor.markArchived(cleanCid);
    }
    return res || { ok: false, cid: cleanCid, error: '归档无响应' };
  });

  ipcMain.on('db-rings:panel-height', (event, height) => {
    if (!isRingsSender(event) || !ringsWindow) return;
    ringsWindow.setPanelHeight(height);
  });

  ipcMain.on('db-rings:drag-start', (event) => {
    if (!isRingsSender(event) || !ringsWindow) return;
    ringsWindow.dragStartAtCursor();
  });

  ipcMain.on('db-rings:drag-move', (event) => {
    if (!isRingsSender(event) || !ringsWindow) return;
    ringsWindow.dragMoveAtCursor();
  });

  ipcMain.on('db-rings:drag-end', (event) => {
    if (!isRingsSender(event) || !ringsWindow) return;
    ringsWindow.dragEndAtCursor();
  });

  app.on('browser-window-created', (_event, win) => {
    if (isManagedAuxWindow(win)) {
      return;
    }
    overlay.trackWindow(win);
    if (ringsWindow) {
      ringsWindow.trackWindow(win);
    }
  });

  app.on('before-quit', () => {
    isQuitting = true;
    store.clearAll();
    if (ringsMonitor) {
      ringsMonitor.stop();
    }
    if (ringsWindow) {
      ringsWindow.destroy();
    }
  });

  const baseWindowProxy = typeof realElectron.BaseWindow === 'function'
    ? new Proxy(realElectron.BaseWindow, {
      construct(target, args, newTarget) {
        const win = Reflect.construct(target, args, newTarget === baseWindowProxy ? target : newTarget);
        overlay.trackWindow(win);
        if (ringsWindow) {
          ringsWindow.trackWindow(win);
        }
        return win;
      },
    })
    : realElectron.BaseWindow;

  const electronProxy = new Proxy(realElectron, {
    get(target, prop) {
      if (prop === 'Notification') {
        return ZeroWriteNotification;
      }
      if (prop === 'BaseWindow') {
        return baseWindowProxy;
      }
      return target[prop];
    },
  });

  const lsGracefulShutdown = process.platform === 'win32'
    ? createLsGracefulShutdownHook({
      getLsAuth: options && options.getLsAuth ? options.getLsAuth : null,
    })
    : null;
  const lsLogFilter = createLsLogFilterHook();
  const storageDedup = createStorageDedupHook();

  const originalLoad = Module._load;
  Module._load = function patchedLoad(request, parent, isMain) {
    if (request === 'electron' || request === 'electron/main') {
      return electronProxy;
    }
    if (request === 'fs' || request === 'node:fs') {
      return lsLogFilter.wrapFsModule(originalLoad.call(this, request, parent, isMain));
    }
    if (lsGracefulShutdown && (request === 'child_process' || request === 'node:child_process')) {
      return lsGracefulShutdown.wrapChildProcess(originalLoad.call(this, request, parent, isMain));
    }
    const loaded = originalLoad.call(this, request, parent, isMain);
    if (
      lsGracefulShutdown &&
      loaded &&
      typeof loaded === 'object' &&
      typeof loaded.killLanguageServer === 'function' &&
      typeof loaded.startLanguageServer === 'function' &&
      typeof loaded.setIntentionalTermination === 'function'
    ) {
      lsGracefulShutdown.wrapLanguageServerModule(loaded);
    }
    if (storageDedup && isStorageModule(loaded)) {
      storageDedup.wrapStorageModule(loaded);
    }
    return loaded;
  };

  const handle = {
    store,
    overlay,
    ZeroWriteNotification,
    jumpToConversation,
    storageDedup,
    lsLogFilter,
    getRingsWindow: () => ringsWindow,
    getRingsMonitor: () => ringsMonitor,
  };
  global[HOOK_INSTALLED_SYMBOL] = handle;
  return handle;
}

module.exports = {
  installElectronHook,
};
