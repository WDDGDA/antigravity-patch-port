'use strict';

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('toastOverlay', {
  onUpdate: (callback) => {
    const handler = (_event, cards) => {
      callback(Array.isArray(cards) ? cards : []);
    };
    ipcRenderer.on('toast-overlay:update', handler);
    return () => {
      ipcRenderer.removeListener('toast-overlay:update', handler);
    };
  },
  dismissCard: (id) => {
    ipcRenderer.send('toast-overlay:dismiss', String(id));
  },
  setHover: (hovered) => {
    ipcRenderer.send('toast-overlay:hover', Boolean(hovered));
  },
  reportHeight: (height) => {
    const h = Number(height);
    if (Number.isFinite(h) && h > 0) {
      ipcRenderer.send('toast-overlay:resize', Math.ceil(h));
    }
  },
});
