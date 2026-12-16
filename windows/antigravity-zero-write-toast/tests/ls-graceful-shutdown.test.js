'use strict';

const assert = require('assert');
const childProcess = require('child_process');
const { EventEmitter } = require('events');
const fs = require('fs');
const http = require('http');
const net = require('net');
const os = require('os');
const path = require('path');

const {
  createLsGracefulShutdownHook,
  isWindowsLocalLsSpawn,
  extractFirstLineToken,
  sendGracefulExitRpc,
} = require('../app/ls-graceful-shutdown');

function makeFakeChild() {
  const child = new EventEmitter();
  child.exitCode = null;
  child.signalCode = null;
  const written = [];
  let endCalls = 0;
  child.stdin = {
    destroyed: false,
    write(data) {
      written.push(String(data));
      return true;
    },
    end(data) {
      endCalls += 1;
      if (data !== undefined) {
        written.push(`END:${String(data)}`);
      }
      child.stdin.destroyed = true;
      return child.stdin;
    },
  };
  return { child, written, getEndCalls: () => endCalls };
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => resolve(addr.port));
    });
  });
}

function postRpc(port, csrf, method, body) {
  return new Promise((resolve, reject) => {
    const payload = Buffer.from(JSON.stringify(body), 'utf8');
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: `/exa.language_server_pb.LanguageServerService/${method}`,
        method: 'POST',
        timeout: 4000,
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': payload.length,
          'x-codeium-csrf-token': csrf,
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          if (res.statusCode >= 200 && res.statusCode < 300) {
            resolve(JSON.parse(text || '{}'));
          } else {
            reject(new Error(`HTTP ${res.statusCode}: ${text}`));
          }
        });
      }
    );
    req.on('error', reject);
    req.on('timeout', () => {
      req.destroy(new Error('timeout'));
    });
    req.end(payload);
  });
}

async function runUnitTests() {
  assert.strictEqual(
    isWindowsLocalLsSpawn(
      'C:\\Programs\\antigravity\\resources\\bin\\language_server.exe',
      ['--standalone', '--read_host_bridge_token_from_stdin'],
      'win32'
    ),
    true
  );
  assert.strictEqual(
    isWindowsLocalLsSpawn(
      'C:\\Programs\\antigravity\\resources\\bin\\language_server.exe',
      ['--standalone', '--read_host_bridge_token_from_stdin'],
      'darwin'
    ),
    false
  );
  assert.strictEqual(
    isWindowsLocalLsSpawn(
      'C:\\Windows\\System32\\wsl.exe',
      ['--standalone', '--read_host_bridge_token_from_stdin'],
      'win32'
    ),
    false
  );
  assert.strictEqual(
    isWindowsLocalLsSpawn(
      'C:\\Programs\\antigravity\\resources\\bin\\language_server.exe',
      ['--standalone', '--read_host_bridge_token_from_stdin', '--headless'],
      'win32'
    ),
    false
  );
  assert.strictEqual(
    isWindowsLocalLsSpawn(
      'C:\\Programs\\antigravity\\resources\\bin\\language_server.exe',
      ['--standalone', '--read_host_bridge_token_from_stdin', '--exit_on_stdin_close'],
      'win32'
    ),
    false
  );
  assert.strictEqual(extractFirstLineToken('abc-token\n\n', 'utf8'), 'abc-token\n');
  assert.strictEqual(extractFirstLineToken(Buffer.from('xyz\r\n\r\n'), 'utf8'), 'xyz\n');
  assert.strictEqual(extractFirstLineToken(undefined), null);
  assert.strictEqual(extractFirstLineToken(''), null);

  let rpcHit = false;
  let rpcCsrf = '';
  const mockServer = http.createServer((req, res) => {
    if (req.url === '/exa.language_server_pb.LanguageServerService/Exit' && req.method === 'POST') {
      rpcHit = true;
      rpcCsrf = req.headers['x-codeium-csrf-token'] || '';
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{}');
    } else {
      res.writeHead(404);
      res.end();
    }
  });
  await new Promise((r) => mockServer.listen(0, '127.0.0.1', r));
  const mockPort = mockServer.address().port;

  try {
    assert.strictEqual(await sendGracefulExitRpc('https://example.com', 'tok', 500), false);
    assert.strictEqual(await sendGracefulExitRpc(`http://127.0.0.1:${mockPort}`, 'tok-1', 1000), true);
    assert.strictEqual(rpcHit, true);
    assert.strictEqual(rpcCsrf, 'tok-1');

    rpcHit = false;
    const spawnedCalls = [];
    const fake = makeFakeChild();
    const hook = createLsGracefulShutdownHook({ platform: 'win32', gracefulTimeoutMs: 600 });
    const wrappedCp = hook.wrapChildProcess({
      spawn(cmd, args, opts) {
        spawnedCalls.push({ cmd, args: args.slice(), opts });
        return fake.child;
      },
    });
    assert.strictEqual(hook.wrapChildProcess(wrappedCp), hook.wrapChildProcess(wrappedCp));

    const origArgs = ['--standalone', '--read_host_bridge_token_from_stdin'];
    const proc = wrappedCp.spawn('C:\\ag\\resources\\bin\\language_server.exe', origArgs, { stdio: ['pipe', 'pipe', 'pipe'] });
    assert.strictEqual(origArgs.includes('--exit_on_stdin_close'), false);
    assert.strictEqual(spawnedCalls[0].args.includes('--exit_on_stdin_close'), true);

    proc.stdin.end('secret-host-token\n\n');
    assert.deepStrictEqual(fake.written, ['secret-host-token\n']);
    assert.strictEqual(fake.getEndCalls(), 0);
    assert.strictEqual(proc.stdin.destroyed, false);

    const events = [];
    const fakeLsMod = {
      getLsProcess: () => proc,
      getLsBaseUrl: () => `http://127.0.0.1:${mockPort}`,
      getLsCsrfToken: () => 'csrf-xyz',
      setIntentionalTermination(v) {
        events.push(`intentional:${v}`);
      },
      async killLanguageServer() {
        events.push(`origKill:exitCode=${proc.exitCode}`);
        return 'orig-done';
      },
    };
    hook.wrapLanguageServerModule(fakeLsMod);
    hook.wrapLanguageServerModule(fakeLsMod);

    const realEndRef = hook.getActiveLsForTest().realEnd;
    hook.getActiveLsForTest().realEnd = () => {
      events.push('stdin-end');
      realEndRef();
      setTimeout(() => {
        proc.exitCode = 0;
        proc.emit('exit', 0, null);
      }, 20);
    };

    const res = await fakeLsMod.killLanguageServer();
    assert.strictEqual(res, 'orig-done');
    assert.strictEqual(events[0], 'intentional:true');
    assert.strictEqual(events[1], 'stdin-end');
    assert.strictEqual(events[2], 'origKill:exitCode=0');
    assert.strictEqual(rpcHit, true);

    // Timeout fallback test when child ignores graceful exit
    const hung = makeFakeChild();
    const hook2 = createLsGracefulShutdownHook({ platform: 'win32', gracefulTimeoutMs: 120 });
    const wrappedCp2 = hook2.wrapChildProcess({ spawn: () => hung.child });
    const proc2 = wrappedCp2.spawn('C:\\ag\\language_server.exe', ['--standalone', '--read_host_bridge_token_from_stdin']);
    proc2.stdin.end('tok\n\n');
    let fallbackCalled = false;
    const hungMod = {
      getLsProcess: () => proc2,
      getLsBaseUrl: () => '',
      getLsCsrfToken: () => '',
      setIntentionalTermination() {},
      async killLanguageServer() {
        fallbackCalled = true;
      },
    };
    hook2.wrapLanguageServerModule(hungMod);
    const t0 = Date.now();
    await hungMod.killLanguageServer();
    assert.strictEqual(fallbackCalled, true);
    assert.ok(Date.now() - t0 >= 80 && Date.now() - t0 < 1000);
  } finally {
    await new Promise((r) => mockServer.close(r));
  }
}

async function runRealLsSandboxE2E() {
  if (process.platform !== 'win32') {
    return 'skipped (non-win32)';
  }
  const cand = path.resolve(__dirname, '..', '..', 'antigravity-log-append-patch', 'build-2.41.1', 'language_server.candidate-l15.exe');
  if (!fs.existsSync(cand)) {
    return 'skipped (2.41.1 candidate not present locally)';
  }
  const tmpBase = path.resolve(__dirname, '..', '..', '.tmp');
  fs.mkdirSync(tmpBase, { recursive: true });
  const caseDir = fs.mkdtempSync(path.join(tmpBase, 'ls-graceful-e2e-'));
  const homeDir = path.join(caseDir, 'home');
  fs.mkdirSync(path.join(homeDir, '.gemini', 'antigravity'), { recursive: true });

  const port = await getFreePort();
  const csrf = 'graceful-e2e-csrf-999';
  const hook = createLsGracefulShutdownHook({ platform: 'win32', gracefulTimeoutMs: 4000 });
  const wrappedCp = hook.wrapChildProcess(childProcess);

  const args = [
    '--standalone',
    '--override_ide_name', 'antigravity',
    '--subclient_type', 'hub',
    '--override_ide_version', '2.41.1',
    '--override_user_agent_name', 'antigravity',
    '--https_server_port', '0',
    '--http_server_port', String(port),
    '--app_data_dir', 'antigravity',
    '--api_server_url', 'http://127.0.0.1:1',
    '--cloud_code_endpoint', 'http://127.0.0.1:1',
    '--host_bridge_url=http://127.0.0.1:1',
    '--read_host_bridge_token_from_stdin',
  ];
  const env = {
    ...process.env,
    ANTIGRAVITY_SERVER_CSRF_TOKEN: csrf,
    USERPROFILE: homeDir,
    HOME: homeDir,
    APPDATA: path.join(homeDir, 'AppData', 'Roaming'),
    LOCALAPPDATA: path.join(homeDir, 'AppData', 'Local'),
  };

  let proc = null;
  let logs = '';
  try {
    proc = wrappedCp.spawn(cand, args, { stdio: ['pipe', 'pipe', 'pipe'], cwd: caseDir, env });
    proc.stdout.on('data', (d) => { logs += d.toString('utf8'); });
    proc.stderr.on('data', (d) => { logs += d.toString('utf8'); });
    // Mirror dist/languageServer.js line 345 exact call!
    proc.stdin.end('dummy-host-bridge-token\n\n');

    const deadline = Date.now() + 12000;
    let ready = false;
    while (Date.now() < deadline) {
      if (proc.exitCode !== null) {
        throw new Error(`LS exited prematurely with ${proc.exitCode}:\n${logs.slice(-1500)}`);
      }
      try {
        await postRpc(port, csrf, 'GetAllCascadeTrajectories', {});
        ready = true;
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 150));
      }
    }
    assert.strictEqual(ready, true, 'real 2.41.1 LS did not become ready');

    // Create a cascade and wait >2.2s so L14A 2s UI tick clears Store.dirty while holding .pb unflushed
    const started = await postRpc(port, csrf, 'StartCascade', { source: 'CORTEX_TRAJECTORY_SOURCE_CASCADE_CLIENT' });
    const cid = started.cascadeId;
    assert.ok(cid && cid.length > 10);
    await new Promise((r) => setTimeout(r, 2500));

    const pbPath = path.join(homeDir, '.gemini', 'antigravity', 'agyhub_summaries_proto.pb');
    const pbExistedBeforeExit = fs.existsSync(pbPath);

    let origSawExitCode = 'unset';
    let intentionalFlag = false;
    const lsMod = {
      getLsProcess: () => proc,
      getLsBaseUrl: () => `http://127.0.0.1:${port}`,
      getLsCsrfToken: () => csrf,
      setIntentionalTermination(v) { intentionalFlag = Boolean(v); },
      async killLanguageServer() {
        origSawExitCode = proc.exitCode;
      },
    };
    hook.wrapLanguageServerModule(lsMod);

    const tExit = Date.now();
    await lsMod.killLanguageServer();
    const exitElapsedMs = Date.now() - tExit;

    assert.strictEqual(intentionalFlag, true);
    assert.strictEqual(origSawExitCode, 0, `expected clean exitCode 0 before taskkill fallback, got ${origSawExitCode}`);
    assert.ok(exitElapsedMs < 3000, `graceful exit took too long: ${exitElapsedMs}ms`);
    assert.strictEqual(fs.existsSync(pbPath), true, 'agyhub_summaries_proto.pb was NOT flushed on graceful exit');
    const pbBytes = fs.readFileSync(pbPath);
    assert.ok(pbBytes.includes(Buffer.from(cid, 'utf8')), 'flushed .pb missing created cascadeId');
    assert.ok(logs.includes('Language server shutting down'), 'LS log missing graceful shutdown line');

    return `E2E_OK (pb_before=${pbExistedBeforeExit}, pb_after=${pbBytes.length}B, exit_ms=${exitElapsedMs}, rc=${origSawExitCode})`;
  } finally {
    if (proc && proc.exitCode === null) {
      try { proc.kill('SIGKILL'); } catch {}
    }
    try { fs.rmSync(caseDir, { recursive: true, force: true }); } catch {}
  }
}

(async () => {
  await runUnitTests();
  const e2e = await runRealLsSandboxE2E();
  console.log(`ALL_LS_GRACEFUL_SHUTDOWN_TESTS_PASSED | ${e2e}`);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
