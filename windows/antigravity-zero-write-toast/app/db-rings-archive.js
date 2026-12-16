'use strict';

const http = require('http');
const https = require('https');
const path = require('path');
const { decodeUriPath, basenameFromUri } = require('./db-proto');

function isLoopbackHost(hostname) {
  if (!hostname || typeof hostname !== 'string') {
    return false;
  }
  const norm = hostname.trim().toLowerCase();
  return norm === '127.0.0.1' || norm === 'localhost' || norm === '::1' || norm === '[::1]';
}

function readDefaultLsAuth() {
  try {
    const authPath = path.join(process.resourcesPath || '', 'app.asar', 'dist', 'authBootstrap.js');
    const mod = require(authPath);
    if (!mod || typeof mod.getActiveLsBaseUrl !== 'function' || typeof mod.getActiveLsCsrfToken !== 'function') {
      return null;
    }
    return {
      baseUrl: mod.getActiveLsBaseUrl(),
      csrfToken: mod.getActiveLsCsrfToken(),
    };
  } catch {
    return null;
  }
}

function postLsJson(rpcPath, payloadObj, options = {}) {
  let auth = null;
  try {
    auth = typeof options.getLsAuth === 'function' ? options.getLsAuth() : readDefaultLsAuth();
  } catch {
    auth = null;
  }
  const baseUrl = auth && auth.baseUrl ? String(auth.baseUrl).trim() : '';
  const csrfToken = auth && auth.csrfToken ? String(auth.csrfToken) : '';
  if (!baseUrl || !csrfToken) {
    return Promise.resolve({ ok: false, status: 0, error: '未获取到本地服务连接' });
  }

  let targetUrl;
  try {
    targetUrl = new URL(rpcPath, baseUrl);
  } catch {
    return Promise.resolve({ ok: false, status: 0, error: '非法服务地址' });
  }

  const isHttps = targetUrl.protocol === 'https:';
  const isHttp = targetUrl.protocol === 'http:';
  if ((!isHttps && !isHttp) || !isLoopbackHost(targetUrl.hostname)) {
    return Promise.resolve({ ok: false, status: 0, error: '非法服务地址' });
  }

  const payload = JSON.stringify(payloadObj || {});
  const timeoutMs = Number.isFinite(options.timeoutMs) && options.timeoutMs > 0 ? options.timeoutMs : 5000;
  const maxBytes = Number.isFinite(options.maxBytes) && options.maxBytes > 0 ? options.maxBytes : 8 * 1024 * 1024;
  const reqMod = isHttps ? https : http;

  return new Promise((resolve) => {
    let settled = false;
    let req = null;

    function finish(resObj) {
      if (settled) return;
      settled = true;
      if (req) {
        try {
          req.setTimeout(0);
        } catch {
        }
      }
      resolve(resObj);
    }

    const reqOpts = {
      method: 'POST',
      agent: false,
      headers: {
        'Content-Type': 'application/json',
        'Connect-Protocol-Version': '1',
        'x-codeium-csrf-token': csrfToken,
        'x-antigravity-csrf-token': csrfToken,
        'Content-Length': Buffer.byteLength(payload),
      },
    };
    if (isHttps) {
      reqOpts.rejectUnauthorized = false;
    }

    try {
      req = reqMod.request(targetUrl, reqOpts, (res) => {
        const status = res.statusCode || 0;
        const chunks = [];
        let totalLen = 0;
        let tooLarge = false;

        res.on('data', (chunk) => {
          if (tooLarge) return;
          totalLen += chunk.length;
          if (totalLen > maxBytes) {
            tooLarge = true;
            try {
              req.destroy();
            } catch {
            }
            finish({ ok: false, status, error: '响应体过大' });
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          if (tooLarge) return;
          if (status !== 200) {
            finish({ ok: false, status, error: `HTTP ${status}` });
            return;
          }
          const rawText = Buffer.concat(chunks).toString('utf8').trim();
          if (!rawText) {
            finish({ ok: true, status: 200, data: {} });
            return;
          }
          try {
            finish({ ok: true, status: 200, data: JSON.parse(rawText) });
          } catch {
            finish({ ok: false, status: 200, error: 'JSON 解析失败' });
          }
        });
        res.on('error', (err) => {
          finish({ ok: false, status, error: err && err.message ? err.message : '响应异常' });
        });
      });
      req.on('error', (err) => {
        finish({ ok: false, status: 0, error: err && err.message ? err.message : '请求失败' });
      });
      req.setTimeout(timeoutMs, () => {
        try {
          req.destroy();
        } catch {
        }
        finish({ ok: false, status: 0, error: '请求超时' });
      });
      req.write(payload);
      req.end();
    } catch (err) {
      finish({ ok: false, status: 0, error: err && err.message ? err.message : '发送失败' });
    }
  });
}

async function archiveConversationViaLs(cid, options = {}) {
  const cleanCid = cid ? String(cid).trim() : '';
  if (!cleanCid) {
    return { ok: false, cid: '', error: '缺少对话 ID' };
  }
  const res = await postLsJson(
    '/product.v1.ConversationService/UpdateConversation',
    {
      conversationId: cleanCid,
      annotations: { archived: true },
    },
    {
      getLsAuth: options.getLsAuth,
      timeoutMs: options.timeoutMs || 5000,
    },
  );
  if (res.ok) {
    return { ok: true, cid: cleanCid };
  }
  return { ok: false, cid: cleanCid, error: res.error || '归档失败' };
}

function parseTrajectoriesResponse(obj) {
  const map = new Map();
  const summaries = obj && obj.trajectorySummaries && typeof obj.trajectorySummaries === 'object'
    ? obj.trajectorySummaries
    : null;
  if (!summaries) {
    return map;
  }
  const entries = Object.entries(summaries);
  for (let i = 0; i < entries.length; i++) {
    const cid = String(entries[i][0] || '').trim();
    const entry = entries[i][1];
    if (!cid || !entry || typeof entry !== 'object') {
      continue;
    }
    const ann = entry.annotations && typeof entry.annotations === 'object' ? entry.annotations : {};
    const meta = entry.trajectoryMetadata && typeof entry.trajectoryMetadata === 'object' ? entry.trajectoryMetadata : {};
    const wsTop = Array.isArray(entry.workspaces) && entry.workspaces[0] ? entry.workspaces[0] : null;
    const wsMeta = Array.isArray(meta.workspaces) && meta.workspaces[0] ? meta.workspaces[0] : null;
    const metaUri0 = Array.isArray(meta.workspaceUris) && meta.workspaceUris[0] ? String(meta.workspaceUris[0]) : '';
    const workspaceUri = String(
      (wsTop && wsTop.workspaceFolderAbsoluteUri)
      || (wsMeta && wsMeta.workspaceFolderAbsoluteUri)
      || metaUri0
      || ''
    ).trim();

    const parentCid = String(meta.parentConversationId || '').trim();
    const rootCid = String(meta.rootConversationId || '').trim();
    const trajectoryType = String(entry.trajectoryType || '').trim();
    const rawTitle = String(ann.title || entry.summary || '').trim();
    const lastMs = entry.lastModifiedTime ? Date.parse(entry.lastModifiedTime) : 0;
    const title = rawTitle || cid.slice(0, 8);

    map.set(cid, {
      cid,
      title,
      hasRealTitle: Boolean(rawTitle),
      stepCount: Number(entry.stepCount) || 0,
      lastModifiedSec: Number.isFinite(lastMs) && lastMs > 0 ? Math.floor(lastMs / 1000) : 0,
      status: entry.status === 'CASCADE_RUN_STATUS_RUNNING' ? 2 : 1,
      archived: Boolean(ann.archived === true),
      isSubagent: Boolean((parentCid && parentCid !== cid) || (rootCid && rootCid !== cid)),
      isSideQuestion: Boolean(trajectoryType && trajectoryType !== 'CORTEX_TRAJECTORY_TYPE_CASCADE'),
      projectId: String(meta.projectId || '').trim(),
      workspaceUri,
      workspacePath: decodeUriPath(workspaceUri),
      workspaceName: basenameFromUri(workspaceUri),
    });
  }
  return map;
}

async function fetchCascadeTrajectoriesViaLs(options = {}) {
  const res = await postLsJson(
    '/exa.language_server_pb.LanguageServerService/GetAllCascadeTrajectories',
    {},
    {
      getLsAuth: options.getLsAuth,
      timeoutMs: options.timeoutMs || 2500,
    },
  );
  if (!res.ok) {
    return { ok: false, error: res.error || '读取对话失败' };
  }
  return {
    ok: true,
    map: parseTrajectoriesResponse(res.data),
  };
}

module.exports = {
  archiveConversationViaLs,
  fetchCascadeTrajectoriesViaLs,
  parseTrajectoriesResponse,
  isLoopbackHost,
};
