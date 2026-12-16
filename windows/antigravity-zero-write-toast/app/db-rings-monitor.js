'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { parseSummariesProto, loadProjectCatalog } = require('./db-proto');
const { fetchCascadeTrajectoriesViaLs } = require('./db-rings-archive');

const MIB = 1024 * 1024;
const MEMORY_TICK_MS = 60000;
const EXPANDED_POLL_MS = 15000;
const WARMUP_MS = 1800;
const LS_RETRY_MS = 5000;
const WATCH_DEBOUNCE_MS = 1200;
const LS_THROTTLE_MS = 30000;
const STAT_BATCH_CONCURRENCY = 16;

function round1(val) {
  return Math.round(val * 10) / 10;
}

function createDbRingsMonitor(options = {}) {
  const geminiDir = options.geminiDir || path.join(os.homedir(), '.gemini', 'antigravity');
  const convDir = options.convDir || path.join(geminiDir, 'conversations');
  const protoPath = options.protoPath || path.join(geminiDir, 'agyhub_summaries_proto.pb');
  const projectsDir = options.projectsDir || path.join(os.homedir(), '.gemini', 'config', 'projects');
  const cfg = options.config || {};
  const warnMiB = Number.isFinite(cfg.dbWarnMiB) ? cfg.dbWarnMiB : 70;
  const dangerMiB = Number.isFinite(cfg.dbDangerMiB) ? cfg.dbDangerMiB : 100;
  const recentWindowSec = Number.isFinite(cfg.recentWindowSec) ? cfg.recentWindowSec : 7200;
  const nowFn = typeof options.nowFn === 'function' ? options.nowFn : Date.now;
  const onSnapshot = typeof options.onSnapshot === 'function' ? options.onSnapshot : () => {};
  const getLsAuth = typeof options.getLsAuth === 'function' ? options.getLsAuth : null;
  const disableWatch = Boolean(options.disableWatch);
  const getAppMetricsFn = typeof options.getAppMetrics === 'function'
    ? options.getAppMetrics
    : (options.app && typeof options.app.getAppMetrics === 'function'
      ? () => options.app.getAppMetrics()
      : () => []);

  let protoCache = { mtimeMs: -1, size: -1, map: new Map() };
  let protoCacheReady = false;
  const projectCache = { dirMtimeMs: -1, idToName: new Map(), pathToProject: new Map(), projects: [] };
  const sizeCache = new Map();
  let sizeCacheReady = false;
  let lsMetaMap = null;
  let lastLsFetchMs = 0;
  let expanded = false;
  let stopped = false;
  let memoryTickTimer = null;
  let warmupTimer = null;
  let lsRetryTimer = null;
  let watchDebounceTimer = null;
  let watcher = null;
  const dirtyCids = new Set();
  const sessionArchivedCids = new Set();
  let lastSignature = '';
  let latestSnapshot = null;
  const stats = {
    fullScanCount: 0,
    incrementalStatCount: 0,
    noopWatchSkipCount: 0,
    lsFetchCount: 0,
    protoReadCount: 0,
  };

  function loadProtoCached(allowRead = true) {
    if (!allowRead && protoCacheReady) {
      return protoCache.map;
    }
    protoCacheReady = true;
    let st;
    try {
      st = fs.statSync(protoPath);
    } catch {
      return protoCache.map;
    }
    if (st.mtimeMs === protoCache.mtimeMs && st.size === protoCache.size) {
      return protoCache.map;
    }
    try {
      protoCache = {
        mtimeMs: st.mtimeMs,
        size: st.size,
        map: parseSummariesProto(fs.readFileSync(protoPath)),
      };
      stats.protoReadCount += 1;
    } catch {
    }
    return protoCache.map;
  }

  function buildMergedMetaMap(allowProtoCheck) {
    const merged = new Map();
    const protoMap = loadProtoCached(allowProtoCheck);
    for (const [cid, m] of protoMap.entries()) {
      if (!m || m.archived || m.isSubagent) {
        continue;
      }
      merged.set(cid, m);
    }
    if (!lsMetaMap) {
      return merged;
    }
    for (const [cid, m] of lsMetaMap.entries()) {
      if (!m || m.archived || m.isSubagent || m.isSideQuestion) {
        merged.delete(cid);
        continue;
      }
      const prev = merged.get(cid);
      if (!prev && !m.hasRealTitle) {
        continue;
      }
      if (!prev) {
        merged.set(cid, m);
        continue;
      }
      const useLsTitle = Boolean(m.hasRealTitle && m.title);
      const workspaceUri = m.workspaceUri || prev.workspaceUri || '';
      const workspacePath = m.workspacePath || prev.workspacePath || '';
      const workspaceName = m.workspaceName || prev.workspaceName || '';
      merged.set(cid, {
        ...prev,
        ...m,
        title: useLsTitle ? m.title : (prev.title || m.title),
        projectId: m.projectId || prev.projectId || '',
        workspaceUri,
        workspacePath,
        workspaceName,
        lastModifiedSec: m.lastModifiedSec > 0 ? m.lastModifiedSec : (prev.lastModifiedSec || 0),
        stepCount: m.stepCount > 0 ? m.stepCount : (prev.stepCount || 0),
      });
    }
    return merged;
  }

  function resolveProject(meta, catalog) {
    if (meta && meta.projectId && catalog.idToName.has(meta.projectId)) {
      const id = meta.projectId;
      const name = catalog.idToName.get(id);
      return { id, name, isSupervisor: name === 'demo-alpha' };
    }
    if (meta && meta.workspacePath) {
      const norm = meta.workspacePath.replace(/\\/g, '/').toLowerCase();
      const hit = catalog.pathToProject.get(norm);
      if (hit) {
        return { id: hit.id, name: hit.name, isSupervisor: Boolean(hit.isSupervisor) };
      }
    }
    if (meta && meta.workspaceName) {
      return { id: `ws:${meta.workspaceName}`, name: meta.workspaceName, isSupervisor: false };
    }
    return { id: '__unassigned__', name: '未归类', isSupervisor: false };
  }

  function readRendererMiB() {
    let list;
    try {
      list = getAppMetricsFn();
    } catch {
      return 0;
    }
    if (!Array.isArray(list) || list.length === 0) {
      return 0;
    }
    let totalKb = 0;
    for (let i = 0; i < list.length; i++) {
      const proc = list[i];
      if (!proc || (proc.type !== 'Tab' && proc.type !== 'Renderer')) {
        continue;
      }
      const ws = proc.memory && Number(proc.memory.workingSetSize);
      if (Number.isFinite(ws) && ws > 0) {
        totalKb += ws;
      }
    }
    return Math.round(totalKb / 1024);
  }

  function applyStatToCache(nextMap, cid, isWal, st) {
    if (!st || !st.isFile()) {
      return;
    }
    let rec = nextMap.get(cid);
    if (!rec) {
      rec = { cid, dbBytes: 0, walBytes: 0, bytes: 0, mtimeMs: 0, hasDb: false };
      nextMap.set(cid, rec);
    }
    if (isWal) {
      rec.walBytes = st.size;
    } else {
      rec.dbBytes = st.size;
      rec.hasDb = true;
    }
    rec.bytes = rec.dbBytes + rec.walBytes;
    if (st.mtimeMs > rec.mtimeMs) {
      rec.mtimeMs = st.mtimeMs;
    }
  }

  function parseConvFilename(name) {
    if (!name || typeof name !== 'string') {
      return null;
    }
    if (name.endsWith('.db')) {
      const cid = name.slice(0, -3);
      return cid ? { cid, isWal: false, name } : null;
    }
    if (name.endsWith('.db-wal')) {
      const cid = name.slice(0, -7);
      return cid ? { cid, isWal: true, name } : null;
    }
    return null;
  }

  function scanConversationFilesSync() {
    stats.fullScanCount += 1;
    sizeCache.clear();
    let entries;
    try {
      entries = fs.readdirSync(convDir, { withFileTypes: true });
    } catch {
      sizeCacheReady = true;
      return sizeCache;
    }
    for (let i = 0; i < entries.length; i++) {
      const ent = entries[i];
      if (!ent.isFile()) {
        continue;
      }
      const parsed = parseConvFilename(ent.name);
      if (!parsed) {
        continue;
      }
      let st;
      try {
        st = fs.statSync(path.join(convDir, parsed.name));
      } catch {
        continue;
      }
      applyStatToCache(sizeCache, parsed.cid, parsed.isWal, st);
    }
    sizeCacheReady = true;
    return sizeCache;
  }

  async function scanConversationFilesAsync() {
    stats.fullScanCount += 1;
    let entries;
    try {
      entries = await fs.promises.readdir(convDir, { withFileTypes: true });
    } catch {
      sizeCache.clear();
      sizeCacheReady = true;
      return sizeCache;
    }
    const targets = [];
    for (let i = 0; i < entries.length; i++) {
      const ent = entries[i];
      if (!ent.isFile()) {
        continue;
      }
      const parsed = parseConvFilename(ent.name);
      if (parsed) {
        targets.push(parsed);
      }
    }
    const nextMap = new Map();
    for (let i = 0; i < targets.length; i += STAT_BATCH_CONCURRENCY) {
      if (stopped) {
        return sizeCache;
      }
      const chunk = targets.slice(i, i + STAT_BATCH_CONCURRENCY);
      await Promise.all(chunk.map(async (item) => {
        try {
          const st = await fs.promises.stat(path.join(convDir, item.name));
          applyStatToCache(nextMap, item.cid, item.isWal, st);
        } catch {
        }
      }));
    }
    sizeCache.clear();
    for (const [k, v] of nextMap.entries()) {
      sizeCache.set(k, v);
    }
    sizeCacheReady = true;
    return sizeCache;
  }

  async function statSingleCidAsync(cid) {
    if (!cid || stopped) {
      return false;
    }
    stats.incrementalStatCount += 1;
    let dbStat = null;
    let walStat = null;
    try {
      dbStat = await fs.promises.stat(path.join(convDir, `${cid}.db`));
    } catch {
    }
    try {
      walStat = await fs.promises.stat(path.join(convDir, `${cid}.db-wal`));
    } catch {
    }
    if (stopped) {
      return false;
    }
    const prev = sizeCache.get(cid);
    if (!dbStat || !dbStat.isFile()) {
      sizeCache.delete(cid);
      return Boolean(prev && prev.hasDb);
    }
    const dbBytes = dbStat.size;
    const walBytes = walStat && walStat.isFile() ? walStat.size : 0;
    const mtimeMs = Math.max(dbStat.mtimeMs || 0, walStat && walStat.isFile() ? walStat.mtimeMs || 0 : 0);
    const changed = !prev
      || prev.hasDb !== true
      || prev.dbBytes !== dbBytes
      || prev.walBytes !== walBytes;
    sizeCache.set(cid, {
      cid,
      dbBytes,
      walBytes,
      bytes: dbBytes + walBytes,
      mtimeMs,
      hasDb: true,
    });
    return changed;
  }

  async function refreshLsMetadata(force = false) {
    if (stopped) {
      return false;
    }
    const now = nowFn();
    if (!force && lsMetaMap !== null && (now - lastLsFetchMs) < LS_THROTTLE_MS) {
      return false;
    }
    lastLsFetchMs = now;
    const res = await fetchCascadeTrajectoriesViaLs({
      getLsAuth: getLsAuth || undefined,
    });
    if (stopped) {
      return false;
    }
    if (res && res.ok && res.map) {
      lsMetaMap = res.map;
      stats.lsFetchCount += 1;
      return true;
    }
    return false;
  }

  function buildSnapshot(forceFull = false) {
    if (!sizeCacheReady) {
      scanConversationFilesSync();
    }
    const nowMs = nowFn();
    const nowSec = Math.floor(nowMs / 1000);
    const metaMap = buildMergedMetaMap(!protoCacheReady || expanded || forceFull);
    const catalog = loadProjectCatalog(projectsDir, projectCache);
    const rendererMiB = readRendererMiB();

    const allItems = [];
    const activeItems = [];
    let overCount = 0;
    let overAllCount = 0;
    let runningCount = 0;
    let recentCount = 0;
    let peakDbMiB = 0;
    let approachingMiB = 0;
    let approachingTitle = '';

    for (const rec of sizeCache.values()) {
      if (!rec.hasDb || rec.bytes <= 0 || sessionArchivedCids.has(rec.cid)) {
        continue;
      }
      const meta = metaMap.get(rec.cid);
      if (!meta || meta.isSubagent || meta.archived || meta.isSideQuestion) {
        continue;
      }
      const sizeMiB = round1(rec.bytes / MIB);
      const isRunning = Boolean(meta.status === 2);
      const lastModifiedSec = meta.lastModifiedSec > 0 ? meta.lastModifiedSec : Math.floor(rec.mtimeMs / 1000);
      const isRecent = !isRunning && lastModifiedSec > 0 && (nowSec - lastModifiedSec) <= recentWindowSec;
      const isActive = isRunning || isRecent;
      const level = sizeMiB >= dangerMiB ? 'over' : (sizeMiB >= warnMiB ? 'filling' : 'calm');
      const pct = Math.min(100, Math.round((sizeMiB / dangerMiB) * 100));
      const proj = resolveProject(meta, catalog);
      const item = {
        cid: rec.cid,
        title: (meta && meta.title) ? meta.title : rec.cid.slice(0, 8),
        projectId: proj.id,
        projectName: proj.name,
        isSupervisor: proj.isSupervisor,
        workspacePath: meta ? meta.workspacePath : '',
        sizeMiB,
        stepCount: meta ? meta.stepCount : 0,
        lastModifiedSec,
        isRunning,
        isRecent,
        isActive,
        level,
        pct,
      };
      allItems.push(item);
      if (sizeMiB >= dangerMiB) {
        overAllCount += 1;
      }
      if (isActive) {
        activeItems.push(item);
        if (isRunning) {
          runningCount += 1;
        } else {
          recentCount += 1;
        }
        if (sizeMiB > peakDbMiB) {
          peakDbMiB = sizeMiB;
        }
        if (sizeMiB >= dangerMiB) {
          overCount += 1;
        } else if (sizeMiB > approachingMiB) {
          approachingMiB = sizeMiB;
          approachingTitle = item.title;
        }
      }
    }

    const approachingRatio = approachingMiB > 0
      ? Math.min(0.99, Math.max(0, approachingMiB / dangerMiB))
      : 0;
    const approachingPct = approachingMiB > 0
      ? Math.min(99, Math.round((approachingMiB / dangerMiB) * 100))
      : 0;
    const overRatio = overCount === 0 ? 0 : Math.min(1, overCount / 4);
    const signature = `${overCount}|${approachingPct}|${peakDbMiB}|${rendererMiB}|${runningCount}|${recentCount}`;
    const changed = signature !== lastSignature;

    if (!expanded && !forceFull && !changed && latestSnapshot) {
      return { emitted: false, signature, snapshot: latestSnapshot };
    }

    activeItems.sort((a, b) => {
      if (a.level === 'over' && b.level !== 'over') return -1;
      if (b.level === 'over' && a.level !== 'over') return 1;
      if (a.isRunning !== b.isRunning) return a.isRunning ? -1 : 1;
      if (b.sizeMiB !== a.sizeMiB) return b.sizeMiB - a.sizeMiB;
      return b.lastModifiedSec - a.lastModifiedSec;
    });

    allItems.sort((a, b) => {
      if (b.sizeMiB !== a.sizeMiB) return b.sizeMiB - a.sizeMiB;
      return b.lastModifiedSec - a.lastModifiedSec;
    });

    const projectMap = new Map();
    for (let i = 0; i < catalog.projects.length; i++) {
      const p = catalog.projects[i];
      projectMap.set(p.id, {
        id: p.id,
        name: p.name,
        isSupervisor: Boolean(p.isSupervisor),
        totalMiB: 0,
        maxMiB: 0,
        overCount: 0,
        fillingCount: 0,
        items: [],
      });
    }
    for (let i = 0; i < allItems.length; i++) {
      const item = allItems[i];
      let grp = projectMap.get(item.projectId);
      if (!grp) {
        grp = {
          id: item.projectId,
          name: item.projectName,
          isSupervisor: Boolean(item.isSupervisor),
          totalMiB: 0,
          maxMiB: 0,
          overCount: 0,
          fillingCount: 0,
          items: [],
        };
        projectMap.set(item.projectId, grp);
      }
      grp.items.push(item);
      grp.totalMiB = round1(grp.totalMiB + item.sizeMiB);
      if (item.sizeMiB > grp.maxMiB) {
        grp.maxMiB = item.sizeMiB;
      }
      if (item.level === 'over') {
        grp.overCount += 1;
      } else if (item.level === 'filling') {
        grp.fillingCount += 1;
      }
    }

    const projects = Array.from(projectMap.values())
      .filter((p) => p.items.length > 0)
      .sort((a, b) => {
        if (a.isSupervisor !== b.isSupervisor) return a.isSupervisor ? -1 : 1;
        if (a.id === '__unassigned__' && b.id !== '__unassigned__') return 1;
        if (b.id === '__unassigned__' && a.id !== '__unassigned__') return -1;
        if (b.overCount !== a.overCount) return b.overCount - a.overCount;
        if (b.maxMiB !== a.maxMiB) return b.maxMiB - a.maxMiB;
        return a.name.toLowerCase().localeCompare(b.name.toLowerCase());
      });

    const includeLists = expanded || forceFull;
    const snapshot = {
      timestampMs: nowMs,
      signature,
      warnMiB,
      dangerMiB,
      recentWindowSec,
      overCount,
      overAllCount,
      overRatio,
      peakDbMiB,
      approachingMiB,
      approachingRatio,
      approachingPct,
      approachingTitle,
      rendererMiB,
      runningCount,
      recentCount,
      activeCount: activeItems.length,
      totalCount: allItems.length,
      projectCount: projects.length,
      activeItems: includeLists ? activeItems : [],
      projects: includeLists ? projects : [],
    };

    lastSignature = signature;
    latestSnapshot = snapshot;
    onSnapshot(snapshot);
    return { emitted: true, signature, snapshot };
  }

  async function flushDirtyCids() {
    watchDebounceTimer = null;
    if (stopped || dirtyCids.size === 0) {
      return;
    }
    const cids = Array.from(dirtyCids);
    dirtyCids.clear();
    const changedFlags = await Promise.all(cids.map((cid) => statSingleCidAsync(cid)));
    if (stopped) {
      return;
    }
    if (!expanded && !changedFlags.some(Boolean)) {
      stats.noopWatchSkipCount += 1;
      return;
    }
    await refreshLsMetadata(false);
    if (!stopped) {
      buildSnapshot(expanded);
    }
  }

  function startWatcher() {
    if (stopped || disableWatch || watcher) {
      return;
    }
    try {
      watcher = fs.watch(convDir, { persistent: false }, (_eventType, filename) => {
        if (stopped || !filename) {
          return;
        }
        const parsed = parseConvFilename(String(filename));
        if (!parsed) {
          return;
        }
        dirtyCids.add(parsed.cid);
        if (watchDebounceTimer) {
          clearTimeout(watchDebounceTimer);
        }
        watchDebounceTimer = setTimeout(() => {
          void flushDirtyCids();
        }, WATCH_DEBOUNCE_MS);
        if (typeof watchDebounceTimer.unref === 'function') {
          watchDebounceTimer.unref();
        }
      });
      if (typeof watcher.on === 'function') {
        watcher.on('error', () => {
        });
      }
    } catch {
      watcher = null;
    }
  }

  function scheduleNextTick() {
    if (memoryTickTimer) {
      clearInterval(memoryTickTimer);
      memoryTickTimer = null;
    }
    if (stopped) {
      return;
    }
    const ms = expanded ? EXPANDED_POLL_MS : MEMORY_TICK_MS;
    memoryTickTimer = setInterval(() => {
      if (stopped) {
        return;
      }
      if (expanded) {
        void refreshLsMetadata(false).then(() => {
          if (!stopped) {
            buildSnapshot(true);
          }
        });
      } else {
        buildSnapshot(false);
      }
    }, ms);
    if (typeof memoryTickTimer.unref === 'function') {
      memoryTickTimer.unref();
    }
  }

  function start() {
    if (stopped) {
      return;
    }
    startWatcher();
    scheduleNextTick();
    void Promise.all([scanConversationFilesAsync(), refreshLsMetadata(true)]).then(() => {
      if (!stopped) {
        buildSnapshot(true);
      }
    });
    if (!warmupTimer) {
      warmupTimer = setTimeout(() => {
        warmupTimer = null;
        if (stopped) {
          return;
        }
        void refreshLsMetadata(true).then((ok) => {
          if (stopped) {
            return;
          }
          buildSnapshot(expanded);
          if (!ok && lsMetaMap === null && !lsRetryTimer) {
            lsRetryTimer = setTimeout(() => {
              lsRetryTimer = null;
              if (stopped) {
                return;
              }
              void refreshLsMetadata(true).then((retryOk) => {
                if (!stopped && retryOk) {
                  buildSnapshot(expanded);
                }
              });
            }, LS_RETRY_MS);
            if (typeof lsRetryTimer.unref === 'function') {
              lsRetryTimer.unref();
            }
          }
        });
      }, WARMUP_MS);
      if (typeof warmupTimer.unref === 'function') {
        warmupTimer.unref();
      }
    }
  }

  function setExpanded(nextExpanded) {
    const next = Boolean(nextExpanded);
    if (expanded === next) {
      if (next) {
        buildSnapshot(true);
        void refreshLsMetadata(false).then((ok) => {
          if (ok && expanded && !stopped) {
            buildSnapshot(true);
          }
        });
      }
      return;
    }
    expanded = next;
    scheduleNextTick();
    if (expanded) {
      buildSnapshot(true);
      void refreshLsMetadata(false).then((ok) => {
        if (ok && expanded && !stopped) {
          buildSnapshot(true);
        }
      });
    }
  }

  function markArchived(cid) {
    const cleanCid = cid ? String(cid).trim() : '';
    if (!cleanCid) {
      return null;
    }
    sessionArchivedCids.add(cleanCid);
    return buildSnapshot(true);
  }

  function refresh(forceFull = true) {
    return buildSnapshot(forceFull);
  }

  async function refreshFromLs(forceFull = true) {
    await refreshLsMetadata(true);
    return buildSnapshot(forceFull);
  }

  function getLatestSnapshot() {
    return latestSnapshot;
  }

  function getStats() {
    return {
      fullScanCount: stats.fullScanCount,
      incrementalStatCount: stats.incrementalStatCount,
      noopWatchSkipCount: stats.noopWatchSkipCount,
      lsFetchCount: stats.lsFetchCount,
      protoReadCount: stats.protoReadCount,
      watching: Boolean(watcher),
      hasLsMeta: lsMetaMap !== null,
      cachedCids: sizeCache.size,
    };
  }

  function stop() {
    stopped = true;
    if (memoryTickTimer) {
      clearInterval(memoryTickTimer);
      memoryTickTimer = null;
    }
    if (warmupTimer) {
      clearTimeout(warmupTimer);
      warmupTimer = null;
    }
    if (lsRetryTimer) {
      clearTimeout(lsRetryTimer);
      lsRetryTimer = null;
    }
    if (watchDebounceTimer) {
      clearTimeout(watchDebounceTimer);
      watchDebounceTimer = null;
    }
    if (watcher) {
      try {
        watcher.close();
      } catch {
      }
      watcher = null;
    }
    dirtyCids.clear();
  }

  return {
    start,
    stop,
    refresh,
    refreshFromLs,
    markArchived,
    setExpanded,
    buildSnapshot,
    getLatestSnapshot,
    getStats,
  };
}

module.exports = {
  createDbRingsMonitor,
  MEMORY_TICK_MS,
  EXPANDED_POLL_MS,
  WARMUP_MS,
  WATCH_DEBOUNCE_MS,
  LS_THROTTLE_MS,
};
