'use strict';

const fs = require('fs');
const path = require('path');

const DEFAULTS = Object.freeze({
  maxVisible: 3,
  autoDismissMs: 6500,
  duplicateCooldownMs: 3000,
  idleDestroyMs: 30000,
  width: 368,
  marginRight: 14,
  marginBottom: 14,
  maxTitleLen: 140,
  maxBodyLen: 260,
  dbRingsEnabled: true,
  dbWarnMiB: 70,
  dbDangerMiB: 100,
  recentWindowSec: 7200,
});

const BOUNDS = Object.freeze({
  maxVisible: [1, 10],
  autoDismissMs: [500, 120000],
  duplicateCooldownMs: [0, 60000],
  idleDestroyMs: [1000, 300000],
  width: [240, 640],
  marginRight: [0, 200],
  marginBottom: [0, 200],
  maxTitleLen: [20, 500],
  maxBodyLen: [20, 2000],
  dbWarnMiB: [20, 500],
  dbDangerMiB: [30, 1000],
  recentWindowSec: [60, 86400],
});

const BOOL_KEYS = Object.freeze(['dbRingsEnabled']);

function loadConfig(baseDir) {
  const cfg = { ...DEFAULTS };
  if (!baseDir) {
    return Object.freeze(cfg);
  }
  const filePath = path.join(baseDir, 'toast-config.json');
  if (!fs.existsSync(filePath)) {
    return Object.freeze(cfg);
  }
  let raw;
  try {
    raw = fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    throw new Error(`Failed to read toast-config.json at ${filePath}: ${err.message}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid JSON in toast-config.json at ${filePath}: ${err.message}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`toast-config.json at ${filePath} must be a JSON object`);
  }
  for (const bKey of BOOL_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(parsed, bKey)) {
      continue;
    }
    if (typeof parsed[bKey] !== 'boolean') {
      throw new Error(`toast-config.json key "${bKey}" must be a boolean, got ${String(parsed[bKey])}`);
    }
    cfg[bKey] = parsed[bKey];
  }
  for (const [key, range] of Object.entries(BOUNDS)) {
    if (!Object.prototype.hasOwnProperty.call(parsed, key)) {
      continue;
    }
    const val = parsed[key];
    if (typeof val !== 'number' || !Number.isFinite(val) || !Number.isInteger(val)) {
      throw new Error(`toast-config.json key "${key}" must be an integer, got ${String(val)}`);
    }
    if (val < range[0] || val > range[1]) {
      throw new Error(`toast-config.json key "${key}" out of range [${range[0]}, ${range[1]}]: ${val}`);
    }
    cfg[key] = val;
  }
  return Object.freeze(cfg);
}

module.exports = {
  DEFAULTS,
  loadConfig,
};
