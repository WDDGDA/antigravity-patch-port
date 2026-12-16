'use strict';

const fs = require('fs');
const path = require('path');
const { installElectronHook } = require('./electron-hook');

let registerAuxWindow = null;
const hubWindowsPath = path.join(process.resourcesPath, 'app.asar', 'dist', 'hubWindows.js');
if (fs.existsSync(hubWindowsPath)) {
  const hubWindows = require(hubWindowsPath);
  if (typeof hubWindows.registerAuxWindow === 'function') {
    registerAuxWindow = hubWindows.registerAuxWindow;
  }
}

installElectronHook({
  configDir: __dirname,
  registerAuxWindow,
});
