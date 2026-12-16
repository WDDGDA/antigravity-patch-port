'use strict';

const fs = require('fs/promises');

const WRAPPED_PROTO_SYMBOL = Symbol.for('antigravity.storageDedup.protoWrapped');

function valuesEqual(a, b) {
  if (Object.is(a, b)) {
    return true;
  }
  if (a && b && typeof a === 'object' && typeof b === 'object') {
    try {
      return JSON.stringify(a) === JSON.stringify(b);
    } catch {
      return false;
    }
  }
  return false;
}

function isStorageModule(mod) {
  return Boolean(
    mod &&
    typeof mod === 'object' &&
    typeof mod.StorageManager === 'function' &&
    mod.StorageManager.prototype &&
    typeof mod.StorageManager.prototype.applyChanges === 'function' &&
    typeof mod.StorageManager.prototype.readRawItems === 'function'
  );
}

function createStorageDedupHook(options) {
  const fsPromises = (options && options.fsPromises) || fs;
  const cacheByInstance = new WeakMap();
  const stats = {
    wrappedModules: 0,
    totalCalls: 0,
    skippedWrites: 0,
    statCacheHits: 0,
    diskWrites: 0,
    corruptPassThrough: 0,
  };

  async function statSafe(filePath) {
    try {
      const st = await fsPromises.stat(filePath);
      return { exists: true, mtimeMs: st.mtimeMs, size: st.size };
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        return { exists: false, mtimeMs: 0, size: 0 };
      }
      throw err;
    }
  }

  function computeEffectiveChanges(currentItems, changes) {
    const effective = {};
    let changedCount = 0;
    for (const [key, value] of Object.entries(changes)) {
      const hasOwn = Object.prototype.hasOwnProperty.call(currentItems, key);
      if (value === null) {
        if (hasOwn) {
          effective[key] = null;
          changedCount++;
        }
      } else if (!hasOwn || !valuesEqual(currentItems[key], value)) {
        effective[key] = value;
        changedCount++;
      }
    }
    return { effective, changedCount };
  }

  function applyToSnapshot(items, effective) {
    const next = { ...items };
    for (const [key, value] of Object.entries(effective)) {
      if (value === null) {
        delete next[key];
      } else {
        next[key] = value;
      }
    }
    return next;
  }

  function wrapStorageModule(storageModule) {
    if (!isStorageModule(storageModule)) {
      return storageModule;
    }
    const proto = storageModule.StorageManager.prototype;
    if (proto[WRAPPED_PROTO_SYMBOL]) {
      return storageModule;
    }

    const origApplyChanges = proto.applyChanges;

    proto.applyChanges = async function dedupedApplyChanges(changes) {
      stats.totalCalls++;
      if (!changes || typeof changes !== 'object' || Array.isArray(changes)) {
        stats.diskWrites++;
        return origApplyChanges.call(this, changes);
      }

      const keys = Object.keys(changes);
      if (keys.length === 0) {
        stats.skippedWrites++;
        return;
      }

      const storagePath = this.storagePath;
      if (typeof storagePath !== 'string' || !storagePath) {
        stats.diskWrites++;
        return origApplyChanges.call(this, changes);
      }

      const st = await statSafe(storagePath);
      if (!st.exists) {
        cacheByInstance.delete(this);
        const hasNonNull = keys.some((k) => changes[k] !== null);
        if (!hasNonNull) {
          stats.skippedWrites++;
          return;
        }
        stats.diskWrites++;
        await origApplyChanges.call(this, changes);
        try {
          const post = await statSafe(storagePath);
          if (post.exists) {
            cacheByInstance.set(this, {
              mtimeMs: post.mtimeMs,
              size: post.size,
              items: applyToSnapshot({}, changes),
            });
          }
        } catch {
          cacheByInstance.delete(this);
        }
        return;
      }

      let cached = cacheByInstance.get(this);
      let currentItems;
      if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
        stats.statCacheHits++;
        currentItems = cached.items;
      } else {
        const raw = await this.readRawItems();
        if (!raw || raw.corrupt) {
          cacheByInstance.delete(this);
          stats.corruptPassThrough++;
          stats.diskWrites++;
          return origApplyChanges.call(this, changes);
        }
        currentItems = raw.items && typeof raw.items === 'object' ? raw.items : {};
        cached = { mtimeMs: st.mtimeMs, size: st.size, items: currentItems };
        cacheByInstance.set(this, cached);
      }

      const { effective, changedCount } = computeEffectiveChanges(currentItems, changes);
      if (changedCount === 0) {
        stats.skippedWrites++;
        return;
      }

      stats.diskWrites++;
      try {
        await origApplyChanges.call(this, effective);
      } catch (err) {
        cacheByInstance.delete(this);
        throw err;
      }

      try {
        const post = await statSafe(storagePath);
        if (post.exists) {
          cacheByInstance.set(this, {
            mtimeMs: post.mtimeMs,
            size: post.size,
            items: applyToSnapshot(currentItems, effective),
          });
        } else {
          cacheByInstance.delete(this);
        }
      } catch {
        cacheByInstance.delete(this);
      }
    };

    proto[WRAPPED_PROTO_SYMBOL] = true;
    stats.wrappedModules++;
    return storageModule;
  }

  return {
    wrapStorageModule,
    getStats: () => ({ ...stats }),
  };
}

module.exports = {
  createStorageDedupHook,
  isStorageModule,
  valuesEqual,
};
