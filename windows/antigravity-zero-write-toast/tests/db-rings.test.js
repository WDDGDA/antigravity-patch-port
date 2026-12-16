'use strict';

const assert = require('assert');
const { EventEmitter } = require('events');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const { loadConfig } = require('../app/config');
const { createDbRingsMonitor, WATCH_DEBOUNCE_MS, LS_THROTTLE_MS } = require('../app/db-rings-monitor');
const { parseSummariesProto, loadProjectCatalog } = require('../app/db-proto');
const { archiveConversationViaLs, fetchCascadeTrajectoriesViaLs } = require('../app/db-rings-archive');
const { createDbRingsWindow } = require('../app/db-rings-window');

function encodeVarint(num) {
  let n = BigInt(num);
  const bytes = [];
  while (n >= 0x80n) {
    bytes.push(Number((n & 0x7fn) | 0x80n));
    n >>= 7n;
  }
  bytes.push(Number(n));
  return Buffer.from(bytes);
}

function encodeFieldBytes(fn, buf) {
  const tag = encodeVarint((fn << 3) | 2);
  const len = encodeVarint(buf.length);
  return Buffer.concat([tag, len, buf]);
}

function encodeFieldVarint(fn, val) {
  return Buffer.concat([encodeVarint((fn << 3) | 0), encodeVarint(val)]);
}

function buildSummaryEntry({ cid, title, stepCount, lastModifiedSec, status, archived, pinned, parentCid, projectId, workspaceUri }) {
  const tsBuf = encodeFieldVarint(1, lastModifiedSec);
  const wsBuf = workspaceUri ? encodeFieldBytes(1, Buffer.from(workspaceUri, 'utf8')) : null;
  const annParts = [];
  if (archived) {
    annParts.push(encodeFieldVarint(4, 1));
  }
  if (pinned) {
    annParts.push(encodeFieldVarint(12, 1));
  }
  const metaParts = [];
  if (parentCid) {
    metaParts.push(encodeFieldBytes(5, Buffer.from(parentCid, 'utf8')));
  }
  if (projectId) {
    metaParts.push(encodeFieldBytes(18, Buffer.from(projectId, 'utf8')));
  }
  const bodyParts = [
    encodeFieldBytes(1, Buffer.from(title, 'utf8')),
    encodeFieldVarint(2, stepCount),
    encodeFieldBytes(3, tsBuf),
    encodeFieldVarint(5, status),
  ];
  if (wsBuf) bodyParts.push(encodeFieldBytes(9, wsBuf));
  if (annParts.length > 0) bodyParts.push(encodeFieldBytes(15, Buffer.concat(annParts)));
  if (metaParts.length > 0) bodyParts.push(encodeFieldBytes(17, Buffer.concat(metaParts)));
  const body = Buffer.concat(bodyParts);

  const entry = Buffer.concat([
    encodeFieldBytes(1, Buffer.from(cid, 'utf8')),
    encodeFieldBytes(2, body),
  ]);
  return encodeFieldBytes(1, entry);
}

function writeSizedFile(filePath, byteLen, mtimeMs) {
  const fd = fs.openSync(filePath, 'w');
  try {
    if (byteLen > 0) {
      fs.writeSync(fd, Buffer.alloc(1), 0, 1, byteLen - 1);
    }
  } finally {
    fs.closeSync(fd);
  }
  const t = new Date(mtimeMs);
  fs.utimesSync(filePath, t, t);
}

async function testArchiveHttpClient() {
  const captured = [];
  let responseStatus = 200;
  const server = http.createServer((req, res) => {
    let body = '';
    req.setEncoding('utf8');
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      captured.push({
        method: req.method,
        url: req.url,
        headers: req.headers,
        body: JSON.parse(body),
      });
      res.writeHead(responseStatus, { 'Content-Type': 'application/json' });
      res.end(responseStatus === 200 ? '{}' : '{"error":"fail"}');
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const port = server.address().port;
    const okRes = await archiveConversationViaLs('cid-test-1', {
      getLsAuth: () => ({ baseUrl: `http://127.0.0.1:${port}`, csrfToken: 'tok-123' }),
    });
    assert.strictEqual(okRes.ok, true);
    assert.strictEqual(okRes.cid, 'cid-test-1');
    assert.strictEqual(captured.length, 1);
    assert.strictEqual(captured[0].url, '/product.v1.ConversationService/UpdateConversation');
    assert.strictEqual(captured[0].headers['connect-protocol-version'], '1');
    assert.strictEqual(captured[0].headers['x-codeium-csrf-token'], 'tok-123');
    assert.strictEqual(captured[0].headers['x-antigravity-csrf-token'], 'tok-123');
    assert.deepStrictEqual(captured[0].body, {
      conversationId: 'cid-test-1',
      annotations: { archived: true },
    });

    responseStatus = 500;
    const errRes = await archiveConversationViaLs('cid-test-2', {
      getLsAuth: () => ({ baseUrl: `http://127.0.0.1:${port}`, csrfToken: 'tok-123' }),
    });
    assert.strictEqual(errRes.ok, false);
    assert.strictEqual(errRes.error, 'HTTP 500');

    const badHost = await archiveConversationViaLs('cid-test-3', {
      getLsAuth: () => ({ baseUrl: 'https://example.com:443', csrfToken: 'tok-123' }),
    });
    assert.strictEqual(badHost.ok, false);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function run() {
  const cfg = loadConfig(path.join(__dirname, '..', 'app'));
  assert.strictEqual(cfg.dbRingsEnabled, true);
  assert.strictEqual(cfg.dbWarnMiB, 70);
  assert.strictEqual(cfg.dbDangerMiB, 100);
  assert.strictEqual(cfg.recentWindowSec, 7200);

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'db-rings-unit-'));
  try {
    const convDir = path.join(tmpRoot, 'conversations');
    const projectsDir = path.join(tmpRoot, 'projects');
    const protoPath = path.join(tmpRoot, 'agyhub_summaries_proto.pb');
    fs.mkdirSync(convDir, { recursive: true });
    fs.mkdirSync(projectsDir, { recursive: true });

    fs.writeFileSync(path.join(projectsDir, 'proj-mgmt.json'), JSON.stringify({
      id: 'proj-mgmt',
      name: 'demo-alpha',
      workspacePath: 'C:\\workspace\\demo-alpha',
    }));
    fs.writeFileSync(path.join(projectsDir, 'proj-perf.json'), JSON.stringify({
      id: 'proj-perf',
      name: 'demo-beta',
      workspacePath: 'C:\\workspace\\demo-beta',
    }));
    fs.writeFileSync(path.join(projectsDir, 'proj-sidecar.json'), JSON.stringify({
      id: 'proj-sidecar',
      name: 'SidecarNoise',
      sidecar: { active: true },
    }));

    const catalog = loadProjectCatalog(projectsDir);
    assert.strictEqual(catalog.projects.length, 2);
    assert.strictEqual(catalog.projects[0].name, 'demo-alpha');
    assert.strictEqual(catalog.projects[1].name, 'demo-beta');

    const nowMs = 1765000000 * 1000;
    const nowSec = Math.floor(nowMs / 1000);
    const entries = [
      buildSummaryEntry({
        cid: 'cid-over-1',
        title: '热任务超标 1',
        stepCount: 420,
        lastModifiedSec: nowSec - 30,
        status: 2,
        projectId: 'proj-perf',
      }),
      buildSummaryEntry({
        cid: 'cid-over-2',
        title: '刚完超标 2',
        stepCount: 180,
        lastModifiedSec: nowSec - 600,
        status: 1,
        workspaceUri: 'file:///C:/workspace/demo-alpha',
      }),
      buildSummaryEntry({
        cid: 'cid-fill-blue',
        title: '将满蓝环任务',
        stepCount: 95,
        lastModifiedSec: nowSec - 120,
        status: 2,
        projectId: 'proj-perf',
      }),
      buildSummaryEntry({
        cid: 'cid-old-big',
        title: '三天前历史大库',
        stepCount: 600,
        lastModifiedSec: nowSec - 300000,
        status: 1,
        projectId: 'proj-perf',
      }),
      buildSummaryEntry({
        cid: 'cid-subagent',
        title: '子代理忽略',
        stepCount: 50,
        lastModifiedSec: nowSec - 10,
        status: 2,
        parentCid: 'cid-over-1',
        projectId: 'proj-perf',
      }),
      buildSummaryEntry({
        cid: 'cid-archived',
        title: '归档忽略',
        stepCount: 50,
        lastModifiedSec: nowSec - 10,
        status: 1,
        archived: true,
        projectId: 'proj-perf',
      }),
    ];
    fs.writeFileSync(protoPath, Buffer.concat(entries));

    const parsed = parseSummariesProto(fs.readFileSync(protoPath));
    assert.strictEqual(parsed.size, 6);
    assert.strictEqual(parsed.get('cid-subagent').isSubagent, true);
    assert.strictEqual(parsed.get('cid-archived').archived, true);

    const pinnedOnly = parseSummariesProto(buildSummaryEntry({
      cid: 'cid-pinned-only',
      title: '置顶非归档',
      stepCount: 20,
      lastModifiedSec: nowSec - 15,
      status: 1,
      archived: false,
      pinned: true,
      projectId: 'proj-perf',
    }));
    assert.strictEqual(pinnedOnly.get('cid-pinned-only').archived, false);

    const MIB = 1024 * 1024;
    writeSizedFile(path.join(convDir, 'cid-over-1.db'), 100 * MIB, nowMs - 30000);
    writeSizedFile(path.join(convDir, 'cid-over-1.db-wal'), 20 * MIB, nowMs - 5000);
    writeSizedFile(path.join(convDir, 'cid-over-2.db'), 105 * MIB, nowMs - 600000);
    writeSizedFile(path.join(convDir, 'cid-fill-blue.db'), Math.round(78.5 * MIB), nowMs - 120000);
    writeSizedFile(path.join(convDir, 'cid-old-big.db'), 150 * MIB, nowMs - 300000000);
    writeSizedFile(path.join(convDir, 'cid-old-big.db-wal'), 1 * MIB, nowMs - 10000);
    writeSizedFile(path.join(convDir, 'cid-subagent.db'), 140 * MIB, nowMs - 10000);
    writeSizedFile(path.join(convDir, 'cid-archived.db'), 130 * MIB, nowMs - 10000);
    writeSizedFile(path.join(convDir, 'cid-orphan.db'), 168 * MIB, nowMs - 10000);

    const emitted = [];
    const monitor = createDbRingsMonitor({
      config: cfg,
      convDir,
      protoPath,
      projectsDir,
      nowFn: () => nowMs,
      getAppMetrics: () => [
        { type: 'Browser', memory: { workingSetSize: 200 * 1024 } },
        { type: 'Tab', memory: { workingSetSize: 310 * 1024 } },
        { type: 'Renderer', memory: { workingSetSize: 90 * 1024 } },
      ],
      onSnapshot: (snap) => emitted.push(snap),
    });

    const r1 = monitor.buildSnapshot(false);
    assert.strictEqual(r1.emitted, true);
    assert.strictEqual(emitted.length, 1);
    const s1 = r1.snapshot;
    assert.strictEqual(s1.overCount, 2);
    assert.strictEqual(s1.overAllCount, 3);
    assert.strictEqual(s1.overRatio, 0.5);
    assert.strictEqual(s1.peakDbMiB, 120);
    assert.strictEqual(s1.approachingMiB, 78.5);
    assert.strictEqual(s1.approachingPct, 79);
    assert.strictEqual(Math.round(s1.approachingRatio * 1000), 785);
    assert.strictEqual(s1.approachingTitle, '将满蓝环任务');
    assert.strictEqual(s1.rendererMiB, 400);
    assert.strictEqual(s1.runningCount, 2);
    assert.strictEqual(s1.recentCount, 1);
    assert.strictEqual(s1.activeCount, 3);
    assert.strictEqual(s1.totalCount, 4);
    assert.strictEqual(s1.activeItems.length, 0);

    const r2 = monitor.buildSnapshot(false);
    assert.strictEqual(r2.emitted, false);
    assert.strictEqual(emitted.length, 1);

    monitor.setExpanded(true);
    assert.strictEqual(emitted.length, 2);
    const s2 = emitted[1];
    assert.strictEqual(s2.activeItems.length, 3);
    assert.strictEqual(s2.activeItems[0].cid, 'cid-over-1');
    assert.strictEqual(s2.activeItems[0].level, 'over');
    assert.strictEqual(s2.activeItems[2].cid, 'cid-fill-blue');
    assert.strictEqual(s2.activeItems[2].level, 'filling');
    assert.strictEqual(s2.projects.length, 2);
    assert.strictEqual(s2.projects[0].name, 'demo-alpha');
    assert.strictEqual(s2.projects[1].name, 'demo-beta');
    assert.strictEqual(s2.projects[1].items.some((x) => x.cid === 'cid-old-big'), true);
    assert.strictEqual(s2.projects.some((p) => p.items.some((x) => x.cid === 'cid-orphan')), false);

    monitor.setExpanded(false);
    const r3 = monitor.buildSnapshot(false);
    assert.strictEqual(r3.emitted, false);
    assert.strictEqual(monitor.getStats().fullScanCount, 1);

    const r4 = monitor.markArchived('cid-over-1');
    assert.strictEqual(r4.emitted, true);
    assert.strictEqual(r4.snapshot.overCount, 1);
    assert.strictEqual(r4.snapshot.overRatio, 0.25);
    assert.strictEqual(r4.snapshot.activeItems.some((x) => x.cid === 'cid-over-1'), false);
    assert.strictEqual(r4.snapshot.projects.some((p) => p.items.some((x) => x.cid === 'cid-over-1')), false);

    monitor.stop();
    await testArchiveHttpClient();
    await testLsApiAndFsWatch(cfg);
    await testWatchNoopSkipAndLsThrottle(cfg);
    await testProtoPlusLsMerge(cfg);
    await testDisplayShrinkReclamp(cfg);
    console.log('ALL DB-RINGS UNIT TESTS PASSED');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

async function testLsApiAndFsWatch(cfg) {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'db-rings-watch-'));
  const convDir = path.join(tmpRoot, 'conversations');
  const projectsDir = path.join(tmpRoot, 'projects');
  const protoPath = path.join(tmpRoot, 'agyhub_summaries_proto.pb');
  fs.mkdirSync(convDir, { recursive: true });
  fs.mkdirSync(projectsDir, { recursive: true });

  fs.writeFileSync(path.join(projectsDir, 'proj-perf.json'), JSON.stringify({
    id: 'proj-perf',
    name: 'demo-beta',
    workspacePath: 'C:\\workspace\\demo-beta',
  }));

  const nowMs = Date.now();
  const isoAgo = (sec) => new Date(nowMs - sec * 1000).toISOString();
  const MIB = 1024 * 1024;
  writeSizedFile(path.join(convDir, 'cid-over-1.db'), 100 * MIB, nowMs - 30000);
  writeSizedFile(path.join(convDir, 'cid-over-1.db-wal'), 20 * MIB, nowMs - 5000);
  writeSizedFile(path.join(convDir, 'cid-over-2.db'), 105 * MIB, nowMs - 600000);
  writeSizedFile(path.join(convDir, 'cid-fill-blue.db'), Math.round(78.5 * MIB), nowMs - 120000);
  writeSizedFile(path.join(convDir, 'cid-old-big.db'), 150 * MIB, nowMs - 300000000);
  writeSizedFile(path.join(convDir, 'cid-old-big.db-wal'), 1 * MIB, nowMs - 15000);
  writeSizedFile(path.join(convDir, 'cid-subagent.db'), 140 * MIB, nowMs - 10000);
  writeSizedFile(path.join(convDir, 'cid-archived.db'), 130 * MIB, nowMs - 10000);
  writeSizedFile(path.join(convDir, 'cid-orphan.db'), 168 * MIB, nowMs - 10000);
  writeSizedFile(path.join(convDir, 'cid-side-q.db'), 177 * MIB, nowMs - 5000);
  writeSizedFile(path.join(convDir, 'cid-untitled-tmp.db'), 112 * MIB, nowMs - 5000);

  const payload = JSON.stringify({
    trajectorySummaries: {
      'cid-over-1': {
        summary: '热任务超标 1',
        stepCount: 420,
        lastModifiedTime: isoAgo(30),
        status: 'CASCADE_RUN_STATUS_RUNNING',
        trajectoryType: 'CORTEX_TRAJECTORY_TYPE_CASCADE',
        trajectoryMetadata: { projectId: 'proj-perf' },
      },
      'cid-over-2': {
        summary: '刚完超标 2',
        stepCount: 180,
        lastModifiedTime: isoAgo(600),
        status: 'CASCADE_RUN_STATUS_IDLE',
        trajectoryType: 'CORTEX_TRAJECTORY_TYPE_CASCADE',
        workspaces: [{ workspaceFolderAbsoluteUri: 'file:///C:/workspace/demo-beta' }],
      },
      'cid-fill-blue': {
        summary: '将满蓝环任务',
        stepCount: 95,
        lastModifiedTime: isoAgo(120),
        status: 'CASCADE_RUN_STATUS_RUNNING',
        trajectoryType: 'CORTEX_TRAJECTORY_TYPE_CASCADE',
        trajectoryMetadata: { projectId: 'proj-perf' },
      },
      'cid-old-big': {
        summary: '三天前历史大库',
        stepCount: 600,
        lastModifiedTime: isoAgo(300000),
        status: 'CASCADE_RUN_STATUS_IDLE',
        trajectoryType: 'CORTEX_TRAJECTORY_TYPE_CASCADE',
        trajectoryMetadata: { projectId: 'proj-perf' },
      },
      'cid-subagent': {
        summary: '子代理忽略',
        stepCount: 50,
        lastModifiedTime: isoAgo(10),
        status: 'CASCADE_RUN_STATUS_RUNNING',
        trajectoryType: 'CORTEX_TRAJECTORY_TYPE_CASCADE',
        trajectoryMetadata: { parentConversationId: 'cid-over-1', projectId: 'proj-perf' },
      },
      'cid-archived': {
        summary: '归档忽略',
        stepCount: 50,
        lastModifiedTime: isoAgo(10),
        status: 'CASCADE_RUN_STATUS_IDLE',
        trajectoryType: 'CORTEX_TRAJECTORY_TYPE_CASCADE',
        annotations: { archived: true },
        trajectoryMetadata: { projectId: 'proj-perf' },
      },
      'cid-side-q': {
        summary: '',
        stepCount: 19168,
        lastModifiedTime: isoAgo(5),
        status: 'CASCADE_RUN_STATUS_IDLE',
        trajectoryType: 'CORTEX_TRAJECTORY_TYPE_SIDE_QUESTION',
        trajectoryMetadata: { projectId: 'proj-perf' },
      },
      'cid-untitled-tmp': {
        summary: '',
        stepCount: 2,
        lastModifiedTime: isoAgo(5),
        status: 'CASCADE_RUN_STATUS_IDLE',
        trajectoryType: 'CORTEX_TRAJECTORY_TYPE_CASCADE',
        trajectoryMetadata: { projectId: 'proj-perf' },
      },
    },
  });

  const server = http.createServer((req, res) => {
    req.resume();
    req.on('end', () => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(req.url === '/exa.language_server_pb.LanguageServerService/GetAllCascadeTrajectories' ? payload : '{}');
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const getLsAuth = () => ({ baseUrl: `http://127.0.0.1:${port}`, csrfToken: 'tok-watch' });

  let monitor = null;
  try {
    const lsRes = await fetchCascadeTrajectoriesViaLs({ getLsAuth });
    assert.strictEqual(lsRes.ok, true);
    assert.strictEqual(lsRes.map.get('cid-over-1').status, 2);
    assert.strictEqual(lsRes.map.get('cid-over-2').status, 1);
    assert.strictEqual(lsRes.map.get('cid-subagent').isSubagent, true);
    assert.strictEqual(lsRes.map.get('cid-archived').archived, true);
    assert.strictEqual(lsRes.map.get('cid-over-1').projectId, 'proj-perf');
    assert.strictEqual(lsRes.map.get('cid-side-q').isSideQuestion, true);
    assert.strictEqual(lsRes.map.get('cid-untitled-tmp').hasRealTitle, false);

    monitor = createDbRingsMonitor({
      config: cfg,
      convDir,
      protoPath,
      projectsDir,
      getLsAuth,
    });
    monitor.start();

    for (let i = 0; i < 30; i++) {
      await new Promise((r) => setTimeout(r, 50));
      const st = monitor.getStats();
      if (st.hasLsMeta && st.fullScanCount === 1 && monitor.getLatestSnapshot()) {
        break;
      }
    }

    const st0 = monitor.getStats();
    assert.strictEqual(st0.fullScanCount, 1);
    assert.strictEqual(st0.hasLsMeta, true);
    assert.strictEqual(st0.protoReadCount, 0);
    assert.strictEqual(st0.watching, true);
    assert.strictEqual(monitor.getLatestSnapshot().overCount, 2);
    assert.strictEqual(monitor.getLatestSnapshot().activeCount, 3);
    assert.strictEqual(monitor.getLatestSnapshot().totalCount, 4);
    assert.strictEqual(monitor.getLatestSnapshot().approachingPct, 79);

    writeSizedFile(path.join(convDir, 'cid-fill-blue.db'), Math.round(99.6 * MIB), Date.now());
    for (let i = 0; i < 40; i++) {
      await new Promise((r) => setTimeout(r, 80));
      const snap = monitor.getLatestSnapshot();
      if (snap && snap.approachingPct === 99) {
        break;
      }
    }

    const st1 = monitor.getStats();
    assert.strictEqual(st1.fullScanCount, 1);
    assert.ok(st1.incrementalStatCount >= 1, 'Expected >=1 incremental stat from fs.watch');
    assert.strictEqual(st1.protoReadCount, 0);
    assert.strictEqual(monitor.getLatestSnapshot().approachingPct, 99);
    assert.strictEqual(monitor.getLatestSnapshot().approachingRatio, 0.99);
  } finally {
    if (monitor) {
      monitor.stop();
    }
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

async function testWatchNoopSkipAndLsThrottle(baseCfg) {
  assert.strictEqual(WATCH_DEBOUNCE_MS, 1200);
  assert.strictEqual(LS_THROTTLE_MS, 30000);

  const cfg = { ...baseCfg, dbWarnMiB: 1, dbDangerMiB: 2 };
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'db-rings-throttle-'));
  const convDir = path.join(tmpRoot, 'conversations');
  const projectsDir = path.join(tmpRoot, 'projects');
  const protoPath = path.join(tmpRoot, 'agyhub_summaries_proto.pb');
  fs.mkdirSync(convDir, { recursive: true });
  fs.mkdirSync(projectsDir, { recursive: true });

  fs.writeFileSync(path.join(projectsDir, 'proj-perf.json'), JSON.stringify({
    id: 'proj-perf',
    name: 'demo-beta',
    workspacePath: 'C:\\workspace\\demo-beta',
  }));

  let fakeNowMs = Date.now();
  const isoAgo = (sec) => new Date(fakeNowMs - sec * 1000).toISOString();
  const dbPath = path.join(convDir, 'cid-live.db');
  const walPath = path.join(convDir, 'cid-live.db-wal');
  const ghostWalPath = path.join(convDir, 'cid-ghost.db-wal');
  const orphanWalPath = path.join(convDir, 'cid-orphan-wal.db-wal');
  fs.writeFileSync(dbPath, Buffer.alloc(120 * 1024));
  fs.writeFileSync(orphanWalPath, Buffer.alloc(4096));

  const payload = JSON.stringify({
    trajectorySummaries: {
      'cid-live': {
        summary: '节流验证对话',
        stepCount: 42,
        lastModifiedTime: isoAgo(10),
        status: 'CASCADE_RUN_STATUS_RUNNING',
        trajectoryType: 'CORTEX_TRAJECTORY_TYPE_CASCADE',
        trajectoryMetadata: { projectId: 'proj-perf' },
      },
    },
  });

  let lsReqCount = 0;
  let appMetricsCalls = 0;
  let rendererKb = 100 * 1024;
  const server = http.createServer((req, res) => {
    req.resume();
    req.on('end', () => {
      if (req.url === '/exa.language_server_pb.LanguageServerService/GetAllCascadeTrajectories') {
        lsReqCount += 1;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(payload);
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const getLsAuth = () => ({ baseUrl: `http://127.0.0.1:${port}`, csrfToken: 'tok-throttle' });

  const emitted = [];
  let monitor = null;
  async function waitUntil(pred, timeoutMs = 4000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (pred()) {
        return true;
      }
      await new Promise((r) => setTimeout(r, 50));
    }
    return pred();
  }

  try {
    monitor = createDbRingsMonitor({
      config: cfg,
      convDir,
      protoPath,
      projectsDir,
      nowFn: () => fakeNowMs,
      getAppMetrics: () => {
        appMetricsCalls += 1;
        return [{ type: 'Renderer', memory: { workingSetSize: rendererKb } }];
      },
      getLsAuth,
      onSnapshot: (snap) => emitted.push(snap),
    });
    monitor.start();

    assert.strictEqual(
      await waitUntil(() => lsReqCount >= 2 && monitor.getStats().fullScanCount === 1 && monitor.getLatestSnapshot(), 4000),
      true,
      'Expected initial + warmup LS fetches to complete',
    );
    await new Promise((r) => setTimeout(r, 120));

    const baseReqs = lsReqCount;
    const baseFetches = monitor.getStats().lsFetchCount;
    const baseEmitted = emitted.length;
    const baseMetrics = appMetricsCalls;
    const baseInc = monitor.getStats().incrementalStatCount;
    assert.strictEqual(monitor.getLatestSnapshot().peakDbMiB, 0.1);

    fakeNowMs += 35000;
    rendererKb = 250 * 1024;
    fs.writeFileSync(walPath, Buffer.alloc(0));

    assert.strictEqual(
      await waitUntil(() => monitor.getStats().incrementalStatCount > baseInc, 4000),
      true,
      'Expected fs.watch incremental stat for on-disk 0-byte wal create',
    );
    await new Promise((r) => setTimeout(r, 120));

    const stAfterZeroCreate = monitor.getStats();
    assert.ok(stAfterZeroCreate.noopWatchSkipCount >= 1, 'Expected noopWatchSkipCount >= 1 for on-disk 0-byte wal');
    assert.strictEqual(lsReqCount, baseReqs, 'Expected 0-byte wal create to skip LS fetch even when throttle window open');
    assert.strictEqual(stAfterZeroCreate.lsFetchCount, baseFetches);
    assert.strictEqual(appMetricsCalls, baseMetrics, 'Expected 0-byte wal create to skip buildSnapshot completely');
    assert.strictEqual(emitted.length, baseEmitted);

    const skipBeforeUnlink = stAfterZeroCreate.noopWatchSkipCount;
    const incBeforeUnlink = stAfterZeroCreate.incrementalStatCount;
    fs.unlinkSync(walPath);

    assert.strictEqual(
      await waitUntil(() => monitor.getStats().incrementalStatCount > incBeforeUnlink, 4000),
      true,
      'Expected fs.watch incremental stat for 0-byte wal unlink',
    );
    await new Promise((r) => setTimeout(r, 120));

    assert.ok(monitor.getStats().noopWatchSkipCount > skipBeforeUnlink);
    assert.strictEqual(lsReqCount, baseReqs);
    assert.strictEqual(appMetricsCalls, baseMetrics, 'Expected 0-byte wal unlink to skip buildSnapshot completely');
    assert.strictEqual(emitted.length, baseEmitted);

    const skipBeforeGhost = monitor.getStats().noopWatchSkipCount;
    const incBeforeGhost = monitor.getStats().incrementalStatCount;
    fs.writeFileSync(ghostWalPath, Buffer.alloc(0));
    await new Promise((r) => setTimeout(r, 80));
    fs.unlinkSync(ghostWalPath);

    assert.strictEqual(
      await waitUntil(() => monitor.getStats().incrementalStatCount > incBeforeGhost, 4000),
      true,
      'Expected fs.watch incremental stat for orphan 0-byte wal',
    );
    await new Promise((r) => setTimeout(r, 120));
    assert.ok(monitor.getStats().noopWatchSkipCount > skipBeforeGhost);
    assert.strictEqual(lsReqCount, baseReqs);
    assert.strictEqual(appMetricsCalls, baseMetrics);
    assert.strictEqual(emitted.length, baseEmitted);

    const skipBeforeOrphan = monitor.getStats().noopWatchSkipCount;
    const incBeforeOrphan = monitor.getStats().incrementalStatCount;
    fs.writeFileSync(orphanWalPath, Buffer.alloc(4096));
    assert.strictEqual(
      await waitUntil(() => monitor.getStats().incrementalStatCount > incBeforeOrphan, 4000),
      true,
      'Expected fs.watch incremental stat for orphan non-zero wal with no .db',
    );
    await new Promise((r) => setTimeout(r, 120));
    assert.ok(monitor.getStats().noopWatchSkipCount > skipBeforeOrphan, 'Expected orphan non-zero wal without .db to be skipped');
    assert.strictEqual(lsReqCount, baseReqs);
    assert.strictEqual(appMetricsCalls, baseMetrics);
    assert.strictEqual(emitted.length, baseEmitted);

    rendererKb = 100 * 1024;
    fs.writeFileSync(dbPath, Buffer.alloc(320 * 1024));
    assert.strictEqual(
      await waitUntil(() => monitor.getLatestSnapshot().peakDbMiB === 0.3, 4000),
      true,
      'Expected real size growth to emit updated snapshot',
    );
    assert.strictEqual(lsReqCount, baseReqs + 1, 'Expected LS fetch once throttle window elapsed');
    assert.strictEqual(monitor.getStats().lsFetchCount, baseFetches + 1);
    assert.strictEqual(emitted.length, baseEmitted + 1);
    assert.strictEqual(appMetricsCalls, baseMetrics + 1);

    fakeNowMs += 29999;
    fs.writeFileSync(dbPath, Buffer.alloc(520 * 1024));
    assert.strictEqual(
      await waitUntil(() => monitor.getLatestSnapshot().peakDbMiB === 0.5, 4000),
      true,
      'Expected second real size growth to update snapshot while LS is throttled at 29999ms',
    );
    assert.strictEqual(lsReqCount, baseReqs + 1, 'Expected LS fetch to stay throttled at 29999ms');
    assert.strictEqual(monitor.getStats().lsFetchCount, baseFetches + 1);
    assert.strictEqual(emitted.length, baseEmitted + 2);

    const emittedBeforeExpand = emitted.length;
    const metricsBeforeExpand = appMetricsCalls;
    monitor.setExpanded(true);
    await new Promise((r) => setTimeout(r, 80));
    assert.strictEqual(emitted.length, emittedBeforeExpand + 1, 'Expected throttled setExpanded(true) to emit exactly 1 snapshot');
    assert.strictEqual(appMetricsCalls, metricsBeforeExpand + 1);
    assert.strictEqual(lsReqCount, baseReqs + 1);

    fakeNowMs += 1;
    const emittedBeforeExp = emitted.length;
    const skipBeforeExp = monitor.getStats().noopWatchSkipCount;
    fs.writeFileSync(walPath, Buffer.alloc(0));
    await new Promise((r) => setTimeout(r, 80));
    fs.unlinkSync(walPath);
    assert.strictEqual(
      await waitUntil(() => emitted.length > emittedBeforeExp, 4000),
      true,
      'Expected expanded mode not to skip watch refresh on 0-byte wal event and to hit LS at 30000ms',
    );
    assert.strictEqual(lsReqCount, baseReqs + 2);
    assert.strictEqual(monitor.getStats().noopWatchSkipCount, skipBeforeExp);

    monitor.setExpanded(false);
    fakeNowMs += 30000;
    fs.unlinkSync(dbPath);
    assert.strictEqual(
      await waitUntil(() => monitor.getLatestSnapshot().activeCount === 0, 4000),
      true,
      'Expected db deletion (hasDb true -> false) not to be skipped',
    );
    assert.strictEqual(lsReqCount, baseReqs + 3);
    assert.strictEqual(monitor.getLatestSnapshot().peakDbMiB, 0);
  } finally {
    if (monitor) {
      monitor.stop();
    }
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});

async function testProtoPlusLsMerge(cfg) {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'db-rings-merge-'));
  const convDir = path.join(tmpRoot, 'conversations');
  const projectsDir = path.join(tmpRoot, 'projects');
  const protoPath = path.join(tmpRoot, 'agyhub_summaries_proto.pb');
  fs.mkdirSync(convDir, { recursive: true });
  fs.mkdirSync(projectsDir, { recursive: true });
  fs.writeFileSync(path.join(projectsDir, 'proj-perf.json'), JSON.stringify({
    id: 'proj-perf',
    name: 'demo-beta',
    workspacePath: 'C:\\workspace\\demo-beta',
  }));

  const nowMs = Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const isoAgo = (sec) => new Date(nowMs - sec * 1000).toISOString();
  const MIB = 1024 * 1024;
  fs.writeFileSync(protoPath, Buffer.concat([
    buildSummaryEntry({ cid: 'cid-recent', title: '近期对话', stepCount: 10, lastModifiedSec: nowSec - 60, status: 2, archived: false, projectId: 'proj-perf' }),
    buildSummaryEntry({ cid: 'cid-old-proto', title: '老对话仅在Proto', stepCount: 80, lastModifiedSec: nowSec - 400000, status: 1, archived: false, projectId: 'proj-perf' }),
  ]));
  writeSizedFile(path.join(convDir, 'cid-recent.db'), 80 * MIB, nowMs - 60000);
  writeSizedFile(path.join(convDir, 'cid-old-proto.db'), 140 * MIB, nowMs - 400000000);
  writeSizedFile(path.join(convDir, 'cid-old-proto.db-wal'), 1 * MIB, nowMs - 10000);
  writeSizedFile(path.join(convDir, 'cid-orphan.db'), 168 * MIB, nowMs - 10000);
  writeSizedFile(path.join(convDir, 'cid-side-q.db'), 177 * MIB, nowMs - 5000);

  const payload = JSON.stringify({
    trajectorySummaries: {
      'cid-recent': {
        summary: '近期对话',
        stepCount: 12,
        lastModifiedTime: isoAgo(15),
        status: 'CASCADE_RUN_STATUS_RUNNING',
        trajectoryType: 'CORTEX_TRAJECTORY_TYPE_CASCADE',
        trajectoryMetadata: { projectId: 'proj-perf' },
      },
      'cid-side-q': {
        summary: '',
        stepCount: 19168,
        lastModifiedTime: isoAgo(5),
        status: 'CASCADE_RUN_STATUS_IDLE',
        trajectoryType: 'CORTEX_TRAJECTORY_TYPE_SIDE_QUESTION',
        trajectoryMetadata: { projectId: 'proj-perf' },
      },
    },
  });
  const server = http.createServer((req, res) => {
    req.resume();
    req.on('end', () => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(payload);
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const monitor = createDbRingsMonitor({
    config: cfg,
    convDir,
    protoPath,
    projectsDir,
    getLsAuth: () => ({ baseUrl: `http://127.0.0.1:${port}`, csrfToken: 'tok-merge' }),
  });
  monitor.start();
  try {
    for (let i = 0; i < 30; i++) {
      await new Promise((r) => setTimeout(r, 50));
      const st = monitor.getStats();
      if (st.hasLsMeta && st.fullScanCount === 1 && monitor.getLatestSnapshot()) {
        break;
      }
    }
    const snap0 = monitor.getLatestSnapshot();
    assert.strictEqual(snap0.activeCount, 1);
    assert.strictEqual(snap0.overCount, 0);
    assert.strictEqual(snap0.totalCount, 2);
    assert.strictEqual(monitor.getStats().protoReadCount, 1);
    monitor.buildSnapshot(false);
    monitor.buildSnapshot(false);
    assert.strictEqual(monitor.getStats().protoReadCount, 1);
  } finally {
    monitor.stop();
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

async function testDisplayShrinkReclamp(cfg) {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'db-rings-win-'));
  const posFile = path.join(tmpRoot, 'db-rings-pos.json');
  fs.writeFileSync(posFile, JSON.stringify({ x: 2220, y: 238 }), 'utf8');
  const stBefore = fs.statSync(posFile);
  const rawBefore = fs.readFileSync(posFile, 'utf8');

  let workArea = { x: 0, y: 0, width: 2294, height: 1400 };
  const screen = new EventEmitter();
  screen.getDisplayNearestPoint = () => ({ workArea });
  screen.getPrimaryDisplay = () => ({ workArea });
  screen.getCursorScreenPoint = () => ({ x: 0, y: 0 });

  class MockWebContents extends EventEmitter {
    constructor(owner) {
      super();
      this._owner = owner;
    }
    isDestroyed() {
      return this._owner._destroyed;
    }
    send() {}
  }

  class MockBrowserWindow extends EventEmitter {
    constructor(opts) {
      super();
      this._bounds = { x: opts.x, y: opts.y, width: opts.width, height: opts.height };
      this._visible = Boolean(opts.show);
      this._destroyed = false;
      this.webContents = new MockWebContents(this);
    }
    isDestroyed() {
      return this._destroyed;
    }
    getBounds() {
      return { ...this._bounds };
    }
    setBounds(b) {
      this._bounds = { ...b };
    }
    setAlwaysOnTop() {}
    setIgnoreMouseEvents() {}
    isVisible() {
      return this._visible;
    }
    showInactive() {
      this._visible = true;
    }
    hide() {
      this._visible = false;
    }
    isFocused() {
      return false;
    }
    loadFile() {
      return Promise.resolve();
    }
    destroy() {
      if (this._destroyed) return;
      this._destroyed = true;
      this.emit('closed');
    }
  }
  MockBrowserWindow.getAllWindows = () => [];

  const mockElectron = {
    app: {},
    BrowserWindow: MockBrowserWindow,
    BaseWindow: { getAllWindows: () => [] },
    screen,
    nativeTheme: Object.assign(new EventEmitter(), { shouldUseDarkColors: false }),
  };

  const rw = createDbRingsWindow(mockElectron, cfg, { posFile });
  try {
    const win1 = rw.ensureWindow();
    assert.deepStrictEqual(win1.getBounds(), { x: 2220, y: 238, width: 60, height: 60 });

    workArea = { x: 0, y: 0, width: 1960, height: 1183 };
    screen.emit('display-metrics-changed');
    assert.deepStrictEqual(win1.getBounds(), { x: 1896, y: 238, width: 60, height: 60 });
    assert.strictEqual(fs.readFileSync(posFile, 'utf8'), rawBefore);
    assert.strictEqual(fs.statSync(posFile).mtimeMs, stBefore.mtimeMs);

    workArea = { x: 0, y: 0, width: 2294, height: 1400 };
    screen.emit('display-metrics-changed');
    assert.deepStrictEqual(win1.getBounds(), { x: 2220, y: 238, width: 60, height: 60 });

    workArea = { x: 0, y: 0, width: 1960, height: 1183 };
    screen.emit('display-metrics-changed');
    assert.strictEqual(win1.getBounds().x, 1896);

    rw.dragStart(1920, 260);
    rw.dragMove(1900, 280);
    assert.deepStrictEqual(win1.getBounds(), { x: 1876, y: 258, width: 60, height: 60 });
    rw.dragEnd(1900, 280);
    assert.deepStrictEqual(win1.getBounds(), { x: 1886, y: 258, width: 60, height: 60 });
    const saved = JSON.parse(fs.readFileSync(posFile, 'utf8'));
    assert.deepStrictEqual(saved, { x: 1886, y: 258 });

    win1.webContents.emit('render-process-gone', {}, { reason: 'crashed', exitCode: 1 });
    let win2 = null;
    for (let i = 0; i < 20; i++) {
      await new Promise((r) => setTimeout(r, 40));
      const cur = rw.getWindow();
      if (cur && cur !== win1 && !cur.isDestroyed()) {
        win2 = cur;
        break;
      }
    }
    assert.strictEqual(win1.isDestroyed(), true);
    assert.ok(win2 && !win2.isDestroyed(), 'Expected recreated window after render-process-gone');
    assert.deepStrictEqual(win2.getBounds(), { x: 1886, y: 258, width: 60, height: 60 });

    rw.destroy();
    assert.strictEqual(screen.listenerCount('display-metrics-changed'), 0);
    assert.strictEqual(screen.listenerCount('display-added'), 0);
    assert.strictEqual(screen.listenerCount('display-removed'), 0);
  } finally {
    rw.destroy();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}
