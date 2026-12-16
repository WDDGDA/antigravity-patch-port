'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { pathToFileURL } = require('url');
const {
  createLsLogFilterHook,
  createLineFilter,
  isLsLogTarget,
  normalizeMessageForDedup,
} = require('../app/ls-log-filter');

async function runTests() {
  assert.strictEqual(isLsLogTarget('C:\\AntigravityData\\Profile\\AppData\\Roaming\\Antigravity\\logs\\language_server.log'), true);
  assert.strictEqual(isLsLogTarget('/tmp/antigravity/logs/language_server.log'), true);
  assert.strictEqual(isLsLogTarget(Buffer.from('C:\\app\\LOGS\\Language_Server.LOG')), true);
  assert.strictEqual(isLsLogTarget(pathToFileURL(path.join(os.tmpdir(), 'logs', 'language_server.log'))), true);
  assert.strictEqual(isLsLogTarget('/tmp/other/language_server.log'), false);
  assert.strictEqual(isLsLogTarget('/tmp/logs/other.log'), false);
  assert.strictEqual(isLsLogTarget(''), false);
  assert.strictEqual(isLsLogTarget(null), false);

  assert.strictEqual(
    normalizeMessageForDedup('window "b759539a-445e-420a-b731-5dd6325df87c" took 123ms ptr 0xdeadbeef'),
    'window "<UUID>" took <N>ms ptr <HEX>'
  );

  const lf = createLineFilter();
  assert.strictEqual(
    lf.decide('ERROR: logging before google.Init: W1216 17:17:36.965590  107244 registry.go:34] Tool "find_by_name" is deprecated and has no effect'),
    'drop_noise'
  );
  assert.strictEqual(
    lf.decide('ERROR: logging before google.Init: I1216 17:18:26.736749  114599 latency_breakdown.go:168] SEND_USER_CASCADE_MESSAGE_LATENCY latency breakdown: map[x:1]'),
    'drop_noise'
  );
  assert.strictEqual(
    lf.decide('ERROR: logging before google.Init: I1216 17:18:26.713477  114599 agentbrowser.go:817] Recorded user message sender window "b759539a-445e-420a-b731-5dd6325df87c"'),
    'drop_noise'
  );

  assert.strictEqual(lf.decide('Listening on http://127.0.0.1:49152'), 'write');
  assert.strictEqual(lf.decide('Listening on http://127.0.0.1:49152'), 'write');
  assert.strictEqual(lf.decide('panic: runtime error: invalid memory address'), 'write');
  assert.strictEqual(
    lf.decide('ERROR: logging before google.Init: E1216 18:01:01.000000 1234 auth.go:99] token refresh failed'),
    'write'
  );
  assert.strictEqual(
    lf.decide('ERROR: logging before google.Init: E1216 18:01:02.000000 1235 auth.go:99] token refresh failed'),
    'write'
  );
  assert.strictEqual(
    lf.decide('ERROR: logging before google.Init: F1216 18:01:03.000000 1236 main.go:12] fatal boot error'),
    'write'
  );

  assert.strictEqual(
    lf.decide('ERROR: logging before google.Init: I1216 18:00:01.100000 100 repo.go:539] failed to create patch for untracked file foo.png (size 100)'),
    'write'
  );
  assert.strictEqual(
    lf.decide('ERROR: logging before google.Init: I1216 18:00:05.900000 200 repo.go:539] failed to create patch for untracked file foo.png (size 200)'),
    'drop_dedup'
  );
  assert.strictEqual(
    lf.decide('ERROR: logging before google.Init: I1216 18:00:06.000000 201 auth.go:42] Auth succeeded for session 11111111-2222-3333-4444-555555555555'),
    'write'
  );
  assert.strictEqual(
    lf.decide('ERROR: logging before google.Init: I1216 18:00:07.000000 202 auth.go:42] Auth succeeded for session aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'),
    'drop_dedup'
  );
  // Indented key:value continuation lines under a dropped I/W header are also dropped,
  // while non-indented panics reset continuation state and pass through.
  assert.strictEqual(lf.decide('  cost_summary_bytes: 0'), 'drop_dedup');
  assert.strictEqual(lf.decide('  steps_count: 50'), 'drop_dedup');
  assert.strictEqual(lf.decide('panic: runtime fault'), 'write');
  assert.strictEqual(lf.decide('  cost_summary_bytes: 99'), 'write');

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-lslog-'));
  const logsDir = path.join(tmpRoot, 'logs');
  fs.mkdirSync(logsDir, { recursive: true });
  const lsLogPath = path.join(logsDir, 'language_server.log');
  const otherLogPath = path.join(logsDir, 'other.log');

  try {
    const hook = createLsLogFilterHook();
    const wrappedFs = hook.wrapFsModule(fs);
    assert.strictEqual(hook.wrapFsModule(fs), wrappedFs);

    // Simulate TypeScript __importStar(require('fs'))
    const star = {};
    for (const k of Object.getOwnPropertyNames(wrappedFs)) {
      const desc = Object.getOwnPropertyDescriptor(wrappedFs, k);
      if (desc) {
        Object.defineProperty(star, k, { enumerable: true, get: () => wrappedFs[k] });
      }
    }

    const otherStream = star.createWriteStream(otherLogPath, { flags: 'w' });
    otherStream.write('ERROR: logging before google.Init: W1216 17:17:36.965590 1 registry.go:34] Tool "find_by_name" is deprecated and has no effect\n');
    await new Promise((r) => otherStream.end(r));
    assert.strictEqual(fs.readFileSync(otherLogPath, 'utf8').includes('find_by_name'), true);
    assert.strictEqual(hook.getStats().wrappedStreams, 0);

    const lsStream = star.createWriteStream(lsLogPath, { flags: 'w' });
    assert.strictEqual(hook.getStats().wrappedStreams, 1);

    lsStream.write('Listening on http://127.0.0.1:50000\n');
    lsStream.write('ERROR: logging before google.Init: I1216 18:00:01.000000 10 auth.go:10] Auth succeeded\n');

    let droppedCbCalled = false;
    for (let i = 0; i < 200; i++) {
      lsStream.write(
        `ERROR: logging before google.Init: W1216 18:00:02.${String(i).padStart(6, '0')} ${1000 + i} registry.go:34] Tool "find_by_name" is deprecated and has no effect\n`,
        i === 0 ? () => { droppedCbCalled = true; } : undefined
      );
    }
    for (let i = 0; i < 50; i++) {
      lsStream.write(
        `ERROR: logging before google.Init: I1216 18:00:03.${String(i).padStart(6, '0')} ${2000 + i} repo.go:539] failed to create patch for untracked file a.png (step ${i})\n`
      );
    }
    lsStream.write('ERROR: logging before google.Init: E1216 18:00:04.000000 3000 db.go:88] disk error 1\n');
    lsStream.write('ERROR: logging before google.Init: E1216 18:00:05.000000 3001 db.go:88] disk error 2\n');
    // Partial chunk split across writes + end tail flush
    lsStream.write('panic: split ');
    await new Promise((r) => lsStream.end('line tail', r));

    assert.strictEqual(droppedCbCalled, true);
    const written = fs.readFileSync(lsLogPath, 'utf8').trim().split('\n');
    assert.strictEqual(written.length, 6, `Expected 6 kept lines, got ${written.length}: ${JSON.stringify(written)}`);
    assert.strictEqual(written[0], 'Listening on http://127.0.0.1:50000');
    assert.strictEqual(written[1].includes('Auth succeeded'), true);
    assert.strictEqual(written[2].includes('repo.go:539]'), true);
    assert.strictEqual(written[3].includes('disk error 1'), true);
    assert.strictEqual(written[4].includes('disk error 2'), true);
    assert.strictEqual(written[5], 'panic: split line tail');

    const st = hook.getStats();
    assert.strictEqual(st.totalLines, 255);
    assert.strictEqual(st.writtenLines, 6);
    assert.strictEqual(st.droppedNoise, 200);
    assert.strictEqual(st.droppedDedup, 49);
    console.log('LS_LOG_FILTER_TESTS_PASSED', JSON.stringify(st));
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
