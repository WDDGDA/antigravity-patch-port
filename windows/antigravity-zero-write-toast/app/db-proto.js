'use strict';

const fs = require('fs');
const path = require('path');

function readVarint(buf, pos) {
  let res = 0n;
  let shift = 0n;
  while (pos < buf.length) {
    const b = buf[pos++];
    res |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) {
      return { value: res, pos };
    }
    shift += 7n;
    if (shift > 63n) {
      break;
    }
  }
  return { value: res, pos };
}

function parseWireFields(buf, start = 0, end = buf.length) {
  const fields = [];
  let pos = start;
  while (pos < end) {
    const tagRes = readVarint(buf, pos);
    pos = tagRes.pos;
    const tag = Number(tagRes.value);
    const fn = Math.floor(tag / 8);
    const wt = tag & 7;
    if (fn <= 0) {
      break;
    }
    if (wt === 0) {
      const valRes = readVarint(buf, pos);
      pos = valRes.pos;
      fields.push({ fn, wt, val: valRes.value });
    } else if (wt === 1) {
      if (pos + 8 > end) break;
      fields.push({ fn, wt, val: buf.subarray(pos, pos + 8) });
      pos += 8;
    } else if (wt === 2) {
      const lenRes = readVarint(buf, pos);
      pos = lenRes.pos;
      const len = Number(lenRes.value);
      if (len < 0 || pos + len > end) break;
      fields.push({ fn, wt, val: buf.subarray(pos, pos + len) });
      pos += len;
    } else if (wt === 5) {
      if (pos + 4 > end) break;
      fields.push({ fn, wt, val: buf.subarray(pos, pos + 4) });
      pos += 4;
    } else {
      break;
    }
  }
  return fields;
}

function readTimestampSec(buf) {
  if (!Buffer.isBuffer(buf) || buf.length === 0) {
    return 0;
  }
  const fields = parseWireFields(buf);
  for (let i = 0; i < fields.length; i++) {
    if (fields[i].fn === 1 && fields[i].wt === 0) {
      return Number(fields[i].val);
    }
  }
  return 0;
}

function decodeUriPath(uri) {
  if (!uri || typeof uri !== 'string') {
    return '';
  }
  let text = uri.trim();
  if (!text) {
    return '';
  }
  try {
    if (text.toLowerCase().startsWith('file://')) {
      const parsed = new URL(text);
      let decoded = decodeURIComponent(parsed.pathname || '');
      if (decoded.length >= 3 && decoded[0] === '/' && decoded[2] === ':') {
        decoded = decoded.slice(1);
      }
      return decoded;
    }
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

function basenameFromUri(uri) {
  const decoded = decodeUriPath(uri).replace(/\\/g, '/').replace(/\/+$/, '');
  if (!decoded) {
    return '';
  }
  const idx = decoded.lastIndexOf('/');
  return idx >= 0 ? decoded.slice(idx + 1) : decoded;
}

function parseSummaryBody(cid, bodyBuf) {
  const fields = parseWireFields(bodyBuf);
  let summaryTitle = '';
  let overrideTitle = '';
  let stepCount = 0;
  let lastModifiedSec = 0;
  let status = 1;
  let archived = false;
  let workspaceUri = '';
  let metaWorkspaceUri = '';
  let parentConversationId = '';
  let rootConversationId = '';
  let projectId = '';

  for (let i = 0; i < fields.length; i++) {
    const f = fields[i];
    if (f.fn === 1 && f.wt === 2) {
      summaryTitle = f.val.toString('utf8');
    } else if (f.fn === 2 && f.wt === 0) {
      stepCount = Number(f.val);
    } else if (f.fn === 3 && f.wt === 2) {
      lastModifiedSec = readTimestampSec(f.val);
    } else if (f.fn === 5 && f.wt === 0) {
      status = Number(f.val);
    } else if (f.fn === 9 && f.wt === 2 && !workspaceUri) {
      const wsFields = parseWireFields(f.val);
      for (let j = 0; j < wsFields.length; j++) {
        if (wsFields[j].fn === 1 && wsFields[j].wt === 2) {
          workspaceUri = wsFields[j].val.toString('utf8');
          break;
        }
      }
    } else if (f.fn === 15 && f.wt === 2) {
      const annFields = parseWireFields(f.val);
      for (let j = 0; j < annFields.length; j++) {
        const af = annFields[j];
        if (af.fn === 1 && af.wt === 2 && !overrideTitle) {
          overrideTitle = af.val.toString('utf8');
        } else if (af.fn === 4 && af.wt === 0) {
          archived = Number(af.val) === 1;
        }
      }
    } else if (f.fn === 17 && f.wt === 2) {
      const metaFields = parseWireFields(f.val);
      for (let j = 0; j < metaFields.length; j++) {
        const mf = metaFields[j];
        if (mf.fn === 5 && mf.wt === 2) {
          parentConversationId = mf.val.toString('utf8').trim();
        } else if (mf.fn === 6 && mf.wt === 2) {
          rootConversationId = mf.val.toString('utf8').trim();
        } else if (mf.fn === 7 && mf.wt === 2 && !metaWorkspaceUri) {
          metaWorkspaceUri = mf.val.toString('utf8');
        } else if (mf.fn === 18 && mf.wt === 2) {
          projectId = mf.val.toString('utf8').trim();
        }
      }
    }
  }

  const finalUri = workspaceUri || metaWorkspaceUri;
  const isSubagent = Boolean(
    (parentConversationId && parentConversationId !== cid) ||
    (rootConversationId && rootConversationId !== cid)
  );
  const title = (overrideTitle || summaryTitle || cid.slice(0, 8)).trim();

  return {
    cid,
    title,
    stepCount,
    lastModifiedSec,
    status,
    archived,
    isSubagent,
    projectId,
    workspaceUri: finalUri,
    workspacePath: decodeUriPath(finalUri),
    workspaceName: basenameFromUri(finalUri),
  };
}

function parseSummariesProto(buffer) {
  const byCid = new Map();
  if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
    return byCid;
  }
  const topFields = parseWireFields(buffer);
  for (let i = 0; i < topFields.length; i++) {
    const tf = topFields[i];
    if (tf.fn !== 1 || tf.wt !== 2) {
      continue;
    }
    const entryFields = parseWireFields(tf.val);
    let cid = '';
    let bodyBuf = null;
    for (let j = 0; j < entryFields.length; j++) {
      const ef = entryFields[j];
      if (ef.fn === 1 && ef.wt === 2) {
        cid = ef.val.toString('utf8').trim();
      } else if (ef.fn === 2 && ef.wt === 2) {
        bodyBuf = ef.val;
      }
    }
    if (cid && bodyBuf) {
      byCid.set(cid, parseSummaryBody(cid, bodyBuf));
    }
  }
  return byCid;
}

function loadProjectCatalog(projectsDir, cacheState) {
  const state = cacheState || { dirMtimeMs: -1, idToName: new Map(), pathToProject: new Map(), projects: [] };
  if (!projectsDir) {
    return state;
  }
  let dirStat;
  try {
    dirStat = fs.statSync(projectsDir);
  } catch {
    return state;
  }
  if (dirStat.mtimeMs === state.dirMtimeMs && state.projects.length > 0) {
    return state;
  }
  let entries;
  try {
    entries = fs.readdirSync(projectsDir, { withFileTypes: true });
  } catch {
    return state;
  }

  const idToName = new Map();
  const pathToProject = new Map();
  const projects = [];
  for (let i = 0; i < entries.length; i++) {
    const ent = entries[i];
    if (!ent.isFile() || !ent.name.endsWith('.json')) {
      continue;
    }
    try {
      const raw = fs.readFileSync(path.join(projectsDir, ent.name), 'utf8');
      const obj = JSON.parse(raw);
      if (!obj || typeof obj !== 'object') continue;
      const id = String(obj.id || ent.name.slice(0, -5)).trim();
      const name = String(obj.name || '').trim();
      if (!id || !name) continue;
      idToName.set(id, name);
      const isSidecar = Boolean(obj.sidecar && typeof obj.sidecar === 'object');
      const isInternal = id === 'default-cli-project' || id === 'outside-of-project';
      if (!isSidecar && !isInternal) {
        const ws = String(obj.workspace || obj.workspacePath || '').trim();
        const proj = {
          id,
          name,
          workspacePath: ws,
          isSupervisor: name === 'demo-alpha',
        };
        projects.push(proj);
        if (ws) {
          pathToProject.set(ws.replace(/\\/g, '/').toLowerCase(), proj);
        }
      }
    } catch {
    }
  }

  projects.sort((a, b) => {
    if (a.isSupervisor !== b.isSupervisor) {
      return a.isSupervisor ? -1 : 1;
    }
    return a.name.toLowerCase().localeCompare(b.name.toLowerCase());
  });

  state.dirMtimeMs = dirStat.mtimeMs;
  state.idToName = idToName;
  state.pathToProject = pathToProject;
  state.projects = projects;
  return state;
}

module.exports = {
  parseSummariesProto,
  loadProjectCatalog,
  basenameFromUri,
  decodeUriPath,
};
