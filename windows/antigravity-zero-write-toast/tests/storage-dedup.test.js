'use strict';

const assert = require('assert');
const fs = require('fs');
const fsp = require('fs/promises');
const os = require('os');
const path = require('path');
const { createStorageDedupHook, isStorageModule, valuesEqual } = require('../app/storage-dedup');

function makeFakeStorageModule(onBroadcast) {
  class StorageFullError extends Error {
    constructor() {
      super('Storage is full');
      this.name = 'StorageFullError';
    }
  }

  class StorageManager {
    constructor(storagePath, maxBytes = Infinity) {
      this.storagePath = storagePath;
      this.maxBytes = maxBytes;
      this.writeSeq = 0;
      this.readCalls = 0;
      this.rawWriteCalls = 0;
      this.writeChain = Promise.resolve();
    }

    async readRawItems() {
      this.readCalls++;
      if (!fs.existsSync(this.storagePath)) {
        return { items: {}, corrupt: false };
      }
      const content = await fsp.readFile(this.storagePath, 'utf-8');
      try {
        const parsed = JSON.parse(content);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          return { items: parsed, corrupt: false };
        }
      } catch {
      }
      return { items: {}, corrupt: true };
    }

    async updateItems(changes) {
      const prev = this.writeChain;
      let done;
      this.writeChain = new Promise((r) => { done = r; });
      await prev;
      try {
        await this.applyChanges(changes);
      } finally {
        done();
      }
    }

    async applyChanges(changes) {
      this.rawWriteCalls++;
      const { items: currentItems, corrupt } = await this.readRawItems();
      if (corrupt) {
        await fsp.copyFile(this.storagePath, `${this.storagePath}.corrupt.bak`);
      }
      for (const [k, v] of Object.entries(changes)) {
        if (v === null) {
          delete currentItems[k];
        } else {
          currentItems[k] = v;
        }
      }
      const data = JSON.stringify(currentItems, null, 2);
      if (Buffer.byteLength(data) > this.maxBytes && Object.values(changes).some((v) => v !== null)) {
        throw new StorageFullError();
      }
      const tmp = `${this.storagePath}.${process.pid}.${++this.writeSeq}.tmp`;
      await fsp.writeFile(tmp, data, 'utf-8');
      await fsp.rename(tmp, this.storagePath);
      if (onBroadcast) {
        onBroadcast(changes);
      }
    }
  }

  return { StorageManager, StorageFullError };
}

async function runTests() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-storage-dedup-'));
  try {
    // 1. Helpers
    assert.strictEqual(valuesEqual('abc', 'abc'), true);
    assert.strictEqual(valuesEqual('abc', 'def'), false);
    assert.strictEqual(valuesEqual({ a: 1 }, { a: 1 }), true);
    assert.strictEqual(valuesEqual({ a: 1 }, { a: 2 }), false);
    assert.strictEqual(isStorageModule({}), false);

    // 2. Identical no-op updates skip disk write, disk read (after warm), and broadcasts
    const broadcasts = [];
    const mod = makeFakeStorageModule((c) => broadcasts.push(c));
    assert.strictEqual(isStorageModule(mod), true);

    const hook = createStorageDedupHook();
    hook.wrapStorageModule(mod);
    hook.wrapStorageModule(mod); // idempotent
    assert.strictEqual(hook.getStats().wrappedModules, 1);

    const filePath = path.join(tmpDir, 'app_storage.json');
    const bigPayload = 'x'.repeat(200 * 1024);
    fs.writeFileSync(filePath, JSON.stringify({ comments: bigPayload, zoom: '0' }, null, 2), 'utf-8');
    const st0 = fs.statSync(filePath);

    const mgr = new mod.StorageManager(filePath);

    // 50 identical writes -> 0 disk writes, 1 initial read, 49 stat-cache hits, 0 broadcasts
    for (let i = 0; i < 50; i++) {
      await mgr.updateItems({ comments: bigPayload, zoom: '0' });
    }
    const st1 = fs.statSync(filePath);
    assert.strictEqual(mgr.rawWriteCalls, 0);
    assert.strictEqual(mgr.readCalls, 1);
    assert.strictEqual(broadcasts.length, 0);
    assert.strictEqual(st1.mtimeMs, st0.mtimeMs);
    assert.strictEqual(hook.getStats().skippedWrites, 50);
    assert.strictEqual(hook.getStats().statCacheHits, 49);

    // 3. Deleting a non-existent key is also a zero-write no-op
    await mgr.updateItems({ missingKey: null });
    assert.strictEqual(mgr.rawWriteCalls, 0);
    assert.strictEqual(broadcasts.length, 0);

    // 4. Mixed changes (1 unchanged 200KB key + 1 genuinely changed key) only writes & broadcasts changed key
    await mgr.updateItems({ comments: bigPayload, zoom: '1' });
    assert.strictEqual(mgr.rawWriteCalls, 1);
    assert.deepStrictEqual(broadcasts, [{ zoom: '1' }]);
    assert.strictEqual(JSON.parse(fs.readFileSync(filePath, 'utf-8')).zoom, '1');

    // Immediate repeat of new value hits cache and skips disk write & read
    const readsBefore = mgr.readCalls;
    await mgr.updateItems({ zoom: '1' });
    assert.strictEqual(mgr.rawWriteCalls, 1);
    assert.strictEqual(mgr.readCalls, readsBefore);

    // 5. External modification invalidates stat cache and allows write
    await new Promise((r) => setTimeout(r, 25));
    fs.writeFileSync(filePath, JSON.stringify({ comments: bigPayload, zoom: '9', ext: 'yes' }, null, 2), 'utf-8');
    await mgr.updateItems({ zoom: '1' });
    assert.strictEqual(mgr.rawWriteCalls, 2);
    const afterExt = JSON.parse(fs.readFileSync(filePath, 'utf-8'));
    assert.strictEqual(afterExt.zoom, '1');
    assert.strictEqual(afterExt.ext, 'yes');

    // 6. Real key deletion writes & updates cache; second deletion is no-op
    await mgr.updateItems({ ext: null });
    assert.strictEqual(mgr.rawWriteCalls, 3);
    assert.strictEqual('ext' in JSON.parse(fs.readFileSync(filePath, 'utf-8')), false);
    await mgr.updateItems({ ext: null });
    assert.strictEqual(mgr.rawWriteCalls, 3);

    // 7. Corrupt file passes through to original backup & recovery
    const corruptPath = path.join(tmpDir, 'corrupt.json');
    fs.writeFileSync(corruptPath, '{not-valid-json', 'utf-8');
    const cmgr = new mod.StorageManager(corruptPath);
    await cmgr.updateItems({ recovered: '1' });
    assert.strictEqual(cmgr.rawWriteCalls, 1);
    assert.strictEqual(fs.existsSync(`${corruptPath}.corrupt.bak`), true);
    assert.strictEqual(JSON.parse(fs.readFileSync(corruptPath, 'utf-8')).recovered, '1');

    // 8. Non-existent file: null-only is no-op, real key creates file
    const freshPath = path.join(tmpDir, 'fresh.json');
    const fmgr = new mod.StorageManager(freshPath);
    await fmgr.updateItems({ nope: null });
    assert.strictEqual(fs.existsSync(freshPath), false);
    await fmgr.updateItems({ created: 'true' });
    assert.strictEqual(fs.existsSync(freshPath), true);
    assert.strictEqual(JSON.parse(fs.readFileSync(freshPath, 'utf-8')).created, 'true');
    await fmgr.updateItems({ created: 'true' });
    assert.strictEqual(fmgr.rawWriteCalls, 1);

    // 9. StorageFullError propagates cleanly and invalidates cache
    const tinyPath = path.join(tmpDir, 'tiny.json');
    fs.writeFileSync(tinyPath, JSON.stringify({ a: '1' }, null, 2), 'utf-8');
    const tmgr = new mod.StorageManager(tinyPath, 32);
    await assert.rejects(() => tmgr.updateItems({ huge: 'z'.repeat(100) }), mod.StorageFullError);

    console.log('STORAGE_DEDUP_TESTS_PASSED', JSON.stringify(hook.getStats()));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
