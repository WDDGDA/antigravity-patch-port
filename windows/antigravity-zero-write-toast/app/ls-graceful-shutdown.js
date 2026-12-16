'use strict';

const http = require('http');
const path = require('path');

const LS_WRAPPED_SYMBOL = Symbol.for('antigravity.zeroWriteToast.lsGracefulWrapped');
const DEFAULT_GRACEFUL_TIMEOUT_MS = 3500;
const DEFAULT_RPC_TIMEOUT_MS = 2000;

function isWindowsLocalLsSpawn(command, args, platform) {
  if ((platform || process.platform) !== 'win32') {
    return false;
  }
  if (typeof command !== 'string' || !command) {
    return false;
  }
  if (path.win32.basename(command).toLowerCase() !== 'language_server.exe') {
    return false;
  }
  if (!Array.isArray(args)) {
    return false;
  }
  return (
    args.includes('--standalone') &&
    args.includes('--read_host_bridge_token_from_stdin') &&
    !args.includes('--exit_on_stdin_close') &&
    !args.includes('--headless')
  );
}

function extractFirstLineToken(chunk, encoding) {
  if (chunk === undefined || chunk === null || typeof chunk === 'function') {
    return null;
  }
  const text = Buffer.isBuffer(chunk) || chunk instanceof Uint8Array
    ? Buffer.from(chunk).toString(typeof encoding === 'string' ? encoding : 'utf8')
    : String(chunk);
  if (!text) {
    return null;
  }
  const nlIdx = text.indexOf('\n');
  const firstLine = (nlIdx >= 0 ? text.slice(0, nlIdx) : text).replace(/\r$/, '');
  if (!firstLine) {
    return null;
  }
  return `${firstLine}\n`;
}

function isLoopbackHttpUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl) {
    return null;
  }
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'http:') {
      return null;
    }
    const host = parsed.hostname.toLowerCase();
    if (host !== '127.0.0.1' && host !== 'localhost' && host !== '[::1]' && host !== '::1') {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function sendGracefulExitRpc(baseUrl, csrfToken, timeoutMs, httpImpl) {
  const parsed = isLoopbackHttpUrl(baseUrl);
  if (!parsed || typeof csrfToken !== 'string' || !csrfToken) {
    return Promise.resolve(false);
  }
  const client = httpImpl || http;
  const payload = Buffer.from('{}', 'utf8');
  return new Promise((resolve) => {
    let settled = false;
    const done = (ok) => {
      if (!settled) {
        settled = true;
        resolve(ok);
      }
    };
    try {
      const req = client.request(
        {
          protocol: parsed.protocol,
          hostname: parsed.hostname,
          port: parsed.port || 80,
          path: '/exa.language_server_pb.LanguageServerService/Exit',
          method: 'POST',
          timeout: timeoutMs || DEFAULT_RPC_TIMEOUT_MS,
          headers: {
            'Content-Type': 'application/json',
            'Content-Length': payload.length,
            'x-codeium-csrf-token': csrfToken,
          },
        },
        (res) => {
          res.resume();
          res.once('end', () => done(res.statusCode >= 200 && res.statusCode < 300));
        }
      );
      req.once('timeout', () => {
        try { req.destroy(); } catch {}
        done(false);
      });
      req.once('error', () => done(false));
      req.end(payload);
    } catch {
      done(false);
    }
  });
}

function createLsGracefulShutdownHook(options) {
  const opts = options || {};
  const platform = opts.platform || process.platform;
  const gracefulTimeoutMs = Number(opts.gracefulTimeoutMs) > 0
    ? Number(opts.gracefulTimeoutMs)
    : DEFAULT_GRACEFUL_TIMEOUT_MS;
  const rpcTimeoutMs = Number(opts.rpcTimeoutMs) > 0
    ? Number(opts.rpcTimeoutMs)
    : DEFAULT_RPC_TIMEOUT_MS;
  const httpImpl = opts.httpImpl || http;

  let activeLs = null;
  let gracefulInFlight = null;
  const cpProxyCache = new WeakMap();

  function trackSpawnedLs(child) {
    if (!child || !child.stdin || typeof child.stdin.end !== 'function' || typeof child.stdin.write !== 'function') {
      return child;
    }
    const realEnd = child.stdin.end.bind(child.stdin);
    const realWrite = child.stdin.write.bind(child.stdin);
    const entry = {
      child,
      realEnd,
      stdinClosed: false,
    };
    activeLs = entry;
    if (typeof child.once === 'function') {
      child.once('exit', () => {
        if (activeLs === entry) {
          activeLs = null;
        }
      });
    }
    child.stdin.end = function interceptInitialTokenEnd(chunk, encoding, cb) {
      child.stdin.end = realEnd;
      const firstLine = extractFirstLineToken(chunk, encoding);
      if (firstLine !== null) {
        const writeEnc = typeof encoding === 'string' ? encoding : 'utf8';
        const writeCb = typeof encoding === 'function' ? encoding : (typeof cb === 'function' ? cb : undefined);
        if (writeCb) {
          realWrite(firstLine, writeEnc, writeCb);
        } else {
          realWrite(firstLine, writeEnc);
        }
        return child.stdin;
      }
      entry.stdinClosed = true;
      return realEnd.apply(this, arguments);
    };
    return child;
  }

  function wrapChildProcess(realCp) {
    if (platform !== 'win32' || !realCp || typeof realCp !== 'object' || typeof realCp.spawn !== 'function') {
      return realCp;
    }
    if (cpProxyCache.has(realCp)) {
      return cpProxyCache.get(realCp);
    }
    const wrappedSpawn = function patchedSpawn(command, args, spawnOptions) {
      if (!isWindowsLocalLsSpawn(command, args, platform)) {
        return realCp.spawn.apply(realCp, arguments);
      }
      const nextArgs = args.concat('--exit_on_stdin_close');
      const child = arguments.length >= 3
        ? realCp.spawn.call(realCp, command, nextArgs, spawnOptions)
        : realCp.spawn.call(realCp, command, nextArgs);
      return trackSpawnedLs(child);
    };
    const proxy = new Proxy(realCp, {
      get(target, prop, receiver) {
        if (prop === 'spawn') {
          return wrappedSpawn;
        }
        return Reflect.get(target, prop, receiver);
      },
    });
    cpProxyCache.set(realCp, proxy);
    return proxy;
  }

  function resolveLsAuth(lsMod) {
    let baseUrl = '';
    let csrfToken = '';
    try {
      if (lsMod && typeof lsMod.getLsBaseUrl === 'function') {
        baseUrl = lsMod.getLsBaseUrl() || '';
      }
      if (lsMod && typeof lsMod.getLsCsrfToken === 'function') {
        csrfToken = lsMod.getLsCsrfToken() || '';
      }
    } catch {}
    if ((!baseUrl || !csrfToken) && typeof opts.getLsAuth === 'function') {
      try {
        const auth = opts.getLsAuth();
        if (auth) {
          if (!baseUrl && auth.baseUrl) baseUrl = auth.baseUrl;
          if (!csrfToken && auth.csrfToken) csrfToken = auth.csrfToken;
        }
      } catch {}
    }
    return { baseUrl, csrfToken };
  }

  function requestGracefulStop(lsMod) {
    if (gracefulInFlight) {
      return gracefulInFlight;
    }
    const proc = (lsMod && typeof lsMod.getLsProcess === 'function' ? lsMod.getLsProcess() : null)
      || (activeLs ? activeLs.child : null);
    if (!proc || (proc.exitCode ?? null) !== null || (proc.signalCode ?? null) !== null) {
      return Promise.resolve('already-exited');
    }
    if (lsMod && typeof lsMod.setIntentionalTermination === 'function') {
      try { lsMod.setIntentionalTermination(true); } catch {}
    }
    gracefulInFlight = new Promise((resolve) => {
      let finished = false;
      let timer = null;
      const done = (reason) => {
        if (finished) return;
        finished = true;
        if (timer) {
          clearTimeout(timer);
          timer = null;
        }
        if (typeof proc.removeListener === 'function') {
          proc.removeListener('exit', onExit);
        }
        resolve(reason);
      };
      const onExit = () => done('exited');
      if (typeof proc.once === 'function') {
        proc.once('exit', onExit);
      }
      if ((proc.exitCode ?? null) !== null || (proc.signalCode ?? null) !== null) {
        done('already-exited');
        return;
      }

      if (activeLs && activeLs.child === proc && !activeLs.stdinClosed && proc.stdin && !proc.stdin.destroyed) {
        activeLs.stdinClosed = true;
        try { activeLs.realEnd(); } catch {}
      }
      const { baseUrl, csrfToken } = resolveLsAuth(lsMod);
      if (baseUrl && csrfToken) {
        void sendGracefulExitRpc(baseUrl, csrfToken, rpcTimeoutMs, httpImpl);
      }

      timer = setTimeout(() => done('timeout'), gracefulTimeoutMs);
      if (timer && typeof timer.unref === 'function') {
        timer.unref();
      }
    }).finally(() => {
      gracefulInFlight = null;
    });
    return gracefulInFlight;
  }

  function wrapLanguageServerModule(lsMod) {
    if (platform !== 'win32' || !lsMod || typeof lsMod !== 'object') {
      return lsMod;
    }
    if (lsMod[LS_WRAPPED_SYMBOL] || typeof lsMod.killLanguageServer !== 'function') {
      return lsMod;
    }
    const origKillLanguageServer = lsMod.killLanguageServer;
    lsMod.killLanguageServer = async function gracefulKillLanguageServer() {
      await requestGracefulStop(lsMod);
      return origKillLanguageServer.apply(this, arguments);
    };
    lsMod[LS_WRAPPED_SYMBOL] = true;
    return lsMod;
  }

  return {
    wrapChildProcess,
    wrapLanguageServerModule,
    getActiveLsForTest: () => activeLs,
  };
}

module.exports = {
  createLsGracefulShutdownHook,
  isWindowsLocalLsSpawn,
  extractFirstLineToken,
  sendGracefulExitRpc,
};
