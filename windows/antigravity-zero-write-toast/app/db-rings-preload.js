'use strict';

const { contextBridge, ipcRenderer } = require('electron');

function subscribe(channel, cb) {
  if (typeof cb !== 'function') {
    return () => {};
  }
  const handler = (_event, payload) => {
    cb(payload);
  };
  ipcRenderer.on(channel, handler);
  return () => {
    ipcRenderer.removeListener(channel, handler);
  };
}

contextBridge.exposeInMainWorld('dbRings', {
  onSnapshot: (cb) => subscribe('db-rings:snapshot', cb),
  onState: (cb) => subscribe('db-rings:state', cb),
  toggleExpand: () => {
    ipcRenderer.send('db-rings:toggle-expand');
  },
  collapse: () => {
    ipcRenderer.send('db-rings:collapse');
  },
  setViewMode: (mode) => {
    ipcRenderer.send('db-rings:set-view', mode);
  },
  jumpConversation: (cid) => {
    ipcRenderer.send('db-rings:jump', cid);
  },
  copyCommand: (cmd) => {
    ipcRenderer.send('db-rings:copy', cmd);
  },
  archiveConversation: (cid) => ipcRenderer.invoke('db-rings:archive', cid),
  reportPanelHeight: (height) => {
    ipcRenderer.send('db-rings:panel-height', height);
  },
  dragStart: (screenX, screenY) => {
    ipcRenderer.send('db-rings:drag-start', screenX, screenY);
  },
  dragMove: (screenX, screenY) => {
    ipcRenderer.send('db-rings:drag-move', screenX, screenY);
  },
  dragEnd: (screenX, screenY) => {
    ipcRenderer.send('db-rings:drag-end', screenX, screenY);
  },
});
