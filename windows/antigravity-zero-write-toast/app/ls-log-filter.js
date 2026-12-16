'use strict';

const path = require('path');

const STREAM_WRAPPED_SYMBOL = Symbol.for('antigravity.lsLogFilter.streamWrapped');
const MAX_SEEN_TEMPLATES = 2048;

const NOISE_LINE_PATTERNS = [
  /registry\.go:\d+\]\s+Tool\s+"[^"]+"\s+is deprecated and has no effect/,
  /latency_breakdown\.go:\d+\]\s+SEND_USER_CASCADE_MESSAGE_LATENCY\b/,
  /agentbrowser\.go:\d+\]\s+Recorded user message sender window\b/,
];

const GLOG_LINE_PATTERN = /^(?:ERROR:\s*logging before google\.Init:\s*)?([IWEF])\d{4}\s+\d\d:\d\d:\d\d\.\d+\s+\d+\s+(\S+:\d+\])\s*(.*)$/;
const INDENTED_KV_CONTINUATION = /^  [A-Za-z0-9_.-]+:/;
const UUID_PATTERN = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
const HEX_PATTERN = /\b0x[0-9a-f]+\b|\b[0-9a-f]{12,}\b/gi;
const NUMBER_PATTERN = /(?<![A-Za-z_])\d+(?:\.\d+)?/g;

function normalizeFilePath(filePath) {
  if (typeof filePath === 'string') {
    return filePath;
  }
  if (Buffer.isBuffer(filePath)) {
    return filePath.toString('utf8');
  }
  if (filePath && typeof filePath === 'object' && typeof filePath.href === 'string') {
    try {
      const { fileURLToPath } = require('url');
      return fileURLToPath(filePath);
    } catch {
      return '';
    }
  }
  return '';
}

function isLsLogTarget(filePath) {
  const normalized = normalizeFilePath(filePath);
  if (!normalized) {
    return false;
  }
  const base = path.basename(normalized).toLowerCase();
  if (base !== 'language_server.log') {
    return false;
  }
  const parent = path.basename(path.dirname(normalized)).toLowerCase();
  return parent === 'logs';
}

function normalizeMessageForDedup(msg) {
  return String(msg || '')
    .replace(UUID_PATTERN, '<UUID>')
    .replace(HEX_PATTERN, '<HEX>')
    .replace(NUMBER_PATTERN, '<N>')
    .slice(0, 160);
}

function createLineFilter(options) {
  const maxTemplates = (options && Number(options.maxTemplates) > 0)
    ? Number(options.maxTemplates)
    : MAX_SEEN_TEMPLATES;
  const seenTemplates = new Set();
  let droppingContinuation = false;

  function decide(line) {
    const clean = String(line).replace(/\r$/, '');
    if (!clean) {
      droppingContinuation = false;
      return 'write';
    }
    for (let i = 0; i < NOISE_LINE_PATTERNS.length; i++) {
      if (NOISE_LINE_PATTERNS[i].test(clean)) {
        droppingContinuation = true;
        return 'drop_noise';
      }
    }
    const match = GLOG_LINE_PATTERN.exec(clean);
    if (!match) {
      if (droppingContinuation && INDENTED_KV_CONTINUATION.test(clean)) {
        return 'drop_dedup';
      }
      droppingContinuation = false;
      return 'write';
    }
    const level = match[1];
    if (level === 'E' || level === 'F') {
      droppingContinuation = false;
      return 'write';
    }
    const key = `${level}|${match[2]}|${normalizeMessageForDedup(match[3])}`;
    if (seenTemplates.has(key)) {
      droppingContinuation = true;
      return 'drop_dedup';
    }
    if (seenTemplates.size >= maxTemplates) {
      seenTemplates.clear();
    }
    seenTemplates.add(key);
    droppingContinuation = false;
    return 'write';
  }

  return {
    decide,
    getSeenTemplateCount: () => seenTemplates.size,
  };
}

function createLsLogFilterHook(options) {
  const fsProxyCache = new WeakMap();
  const stats = {
    wrappedStreams: 0,
    totalLines: 0,
    writtenLines: 0,
    droppedNoise: 0,
    droppedDedup: 0,
  };

  function wrapWriteStream(stream) {
    if (!stream || typeof stream.write !== 'function' || stream[STREAM_WRAPPED_SYMBOL]) {
      return stream;
    }
    const origWrite = stream.write.bind(stream);
    const origEnd = typeof stream.end === 'function' ? stream.end.bind(stream) : null;
    const lineFilter = createLineFilter(options);
    let pending = '';

    function filterCompleteLines(text, flushTail) {
      const combined = pending + text;
      const parts = combined.split('\n');
      if (flushTail) {
        pending = '';
      } else {
        pending = parts.pop();
      }
      let out = '';
      for (let i = 0; i < parts.length; i++) {
        const rawLine = parts[i];
        if (flushTail && i === parts.length - 1 && rawLine === '') {
          continue;
        }
        stats.totalLines++;
        const verdict = lineFilter.decide(rawLine);
        if (verdict === 'write') {
          stats.writtenLines++;
          out += rawLine + '\n';
        } else if (verdict === 'drop_noise') {
          stats.droppedNoise++;
        } else {
          stats.droppedDedup++;
        }
      }
      return out;
    }

    function decodeChunk(chunk, encoding) {
      if (chunk === undefined || chunk === null) {
        return '';
      }
      if (Buffer.isBuffer(chunk) || chunk instanceof Uint8Array) {
        const enc = typeof encoding === 'string' ? encoding : 'utf8';
        return Buffer.from(chunk).toString(enc);
      }
      return String(chunk);
    }

    stream.write = function filteredWrite(chunk, encoding, cb) {
      const callback = typeof encoding === 'function' ? encoding : (typeof cb === 'function' ? cb : null);
      const text = decodeChunk(chunk, encoding);
      const out = filterCompleteLines(text, false);
      if (!out) {
        if (callback) {
          process.nextTick(callback);
        }
        return true;
      }
      return callback ? origWrite(out, 'utf8', callback) : origWrite(out, 'utf8');
    };

    if (origEnd) {
      stream.end = function filteredEnd(chunk, encoding, cb) {
        let actualChunk = chunk;
        let actualEnc = encoding;
        let actualCb = cb;
        if (typeof chunk === 'function') {
          actualCb = chunk;
          actualChunk = undefined;
          actualEnc = undefined;
        } else if (typeof encoding === 'function') {
          actualCb = encoding;
          actualEnc = undefined;
        }
        const text = actualChunk !== undefined && actualChunk !== null ? decodeChunk(actualChunk, actualEnc) : '';
        const out = filterCompleteLines(text, true);
        if (out) {
          return actualCb ? origEnd(out, 'utf8', actualCb) : origEnd(out, 'utf8');
        }
        return actualCb ? origEnd(actualCb) : origEnd();
      };
    }

    stream[STREAM_WRAPPED_SYMBOL] = true;
    stats.wrappedStreams++;
    return stream;
  }

  function wrapFsModule(realFs) {
    if (!realFs || typeof realFs !== 'object' || typeof realFs.createWriteStream !== 'function') {
      return realFs;
    }
    const cached = fsProxyCache.get(realFs);
    if (cached) {
      return cached;
    }
    const origCreateWriteStream = realFs.createWriteStream;
    const wrappedCreateWriteStream = function filteredCreateWriteStream(filePath, opts) {
      const stream = origCreateWriteStream.apply(realFs, arguments);
      if (isLsLogTarget(filePath)) {
        return wrapWriteStream(stream);
      }
      return stream;
    };
    const proxy = new Proxy(realFs, {
      get(target, prop, receiver) {
        if (prop === 'createWriteStream') {
          return wrappedCreateWriteStream;
        }
        return Reflect.get(target, prop, receiver);
      },
      getOwnPropertyDescriptor(target, prop) {
        const desc = Reflect.getOwnPropertyDescriptor(target, prop);
        if (prop === 'createWriteStream' && desc && desc.configurable) {
          return { ...desc, value: wrappedCreateWriteStream };
        }
        return desc;
      },
    });
    fsProxyCache.set(realFs, proxy);
    return proxy;
  }

  return {
    wrapFsModule,
    wrapWriteStream,
    getStats: () => ({ ...stats }),
  };
}

module.exports = {
  createLsLogFilterHook,
  createLineFilter,
  isLsLogTarget,
  normalizeMessageForDedup,
};
