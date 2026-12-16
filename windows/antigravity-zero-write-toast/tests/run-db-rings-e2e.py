import ctypes
import json
import os
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

from PIL import Image

from _electron_sandbox import (
    ELECTRON_LOW_WRITE_FLAGS,
    LIVE_AG as SRC_BIN_DIR,
    TMP_ROOT,
    assert_dir_allocated_budget,
    assert_low_write_budget,
    cleanup_sandbox_dirs,
    get_self_write_bytes,
    prepare_runtime_sandbox,
    write_sparse_file,
)

ROOT = Path(__file__).resolve().parent.parent
APP_SRC = ROOT / 'app'
SANDBOX = TMP_ROOT / 'rings-sandbox'
USERDATA = TMP_ROOT / 'rings-sandbox-userdata'
DATA_DIR = TMP_ROOT / 'rings-e2e-data'

ORB_RAW_PNG = TMP_ROOT / 'db-rings-e2e-orb-raw.png'
ORB_LIGHT_PNG = TMP_ROOT / 'db-rings-e2e-orb-light.png'
EXPANDED_ACTIVE_PNG = TMP_ROOT / 'db-rings-e2e-expanded-active.png'
EXPANDED_ACTIVE_LIGHT_PNG = TMP_ROOT / 'db-rings-e2e-expanded-active-light.png'
EXPANDED_ALL_PNG = TMP_ROOT / 'db-rings-e2e-expanded-all.png'
EXPANDED_ALL_LIGHT_PNG = TMP_ROOT / 'db-rings-e2e-expanded-all-light.png'

MIB = 1024 * 1024


def encode_varint(num: int) -> bytes:
    out = bytearray()
    n = int(num)
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def encode_field_bytes(fn: int, data: bytes) -> bytes:
    return encode_varint((fn << 3) | 2) + encode_varint(len(data)) + data


def encode_field_varint(fn: int, val: int) -> bytes:
    return encode_varint((fn << 3) | 0) + encode_varint(val)


def build_summary_entry(
    cid: str,
    title: str,
    step_count: int,
    last_modified_sec: int,
    status: int,
    project_id: str = '',
    workspace_uri: str = '',
) -> bytes:
    ts_buf = encode_field_varint(1, last_modified_sec)
    parts = [
        encode_field_bytes(1, title.encode('utf-8')),
        encode_field_varint(2, step_count),
        encode_field_bytes(3, ts_buf),
        encode_field_varint(5, status),
    ]
    if workspace_uri:
        parts.append(encode_field_bytes(9, encode_field_bytes(1, workspace_uri.encode('utf-8'))))
    if project_id:
        parts.append(encode_field_bytes(17, encode_field_bytes(18, project_id.encode('utf-8'))))
    body = b''.join(parts)
    entry = encode_field_bytes(1, cid.encode('utf-8')) + encode_field_bytes(2, body)
    return encode_field_bytes(1, entry)


def inspect_edge_alpha_and_composite(src_png: Path, dst_light_png: Path, bg_rgb=(245, 243, 236)) -> dict:
    with Image.open(src_png).convert('RGBA') as img:
        w, h = img.size
        px = img.load()
        top_max = max(px[x, 0][3] for x in range(w))
        bot_max = max(px[x, h - 1][3] for x in range(w))
        left_max = max(px[0, y][3] for y in range(h))
        right_max = max(px[w - 1, y][3] for y in range(h))
        max_edge_alpha = max(top_max, bot_max, left_max, right_max)
        bg = Image.new('RGBA', (w, h), bg_rgb + (255,))
        comp = Image.alpha_composite(bg, img).convert('RGB')
        comp.save(dst_light_png)
        return {
            'width': w,
            'height': h,
            'max_edge_alpha': max_edge_alpha,
        }


def prepare_sandbox() -> int:
    cleanup_sandbox_dirs(USERDATA, DATA_DIR)
    cold_cache_bytes = prepare_runtime_sandbox(SANDBOX, SRC_BIN_DIR)
    USERDATA.mkdir(parents=True, exist_ok=True)
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    res_dir = SANDBOX / 'resources'
    res_dir.mkdir(parents=True, exist_ok=True)
    shutil.copytree(APP_SRC, res_dir / 'toast-overlay')

    now_sec = int(time.time())
    conv_dir = DATA_DIR / 'conversations'
    proj_dir = DATA_DIR / 'projects'
    proto_path = DATA_DIR / 'agyhub_summaries_proto.pb'
    conv_dir.mkdir(parents=True, exist_ok=True)
    proj_dir.mkdir(parents=True, exist_ok=True)

    (proj_dir / 'proj-mgmt.json').write_text(
        json.dumps({'id': 'proj-mgmt', 'name': 'demo-alpha', 'workspacePath': r'C:\workspace\demo-alpha'}),
        encoding='utf-8',
    )
    (proj_dir / 'proj-perf.json').write_text(
        json.dumps({'id': 'proj-perf', 'name': 'demo-beta', 'workspacePath': r'C:\workspace\demo-beta'}),
        encoding='utf-8',
    )

    proto_bytes = b''.join([
        build_summary_entry('cid-over-1', '热对话超标调试', 420, now_sec - 25, 2, project_id='proj-perf'),
        build_summary_entry('cid-over-2', '管理总览交接', 210, now_sec - 500, 1, workspace_uri='file:///C:/workspace/demo-alpha'),
        build_summary_entry('cid-fill-blue', '将满蓝环预警对话', 110, now_sec - 90, 2, project_id='proj-perf'),
        build_summary_entry('cid-old-big', '三天前归档大库', 580, now_sec - 300000, 1, project_id='proj-perf'),
    ])
    proto_path.write_bytes(proto_bytes)

    write_sparse_file(conv_dir / 'cid-over-1.db', 100 * MIB, now_sec - 25)
    write_sparse_file(conv_dir / 'cid-over-1.db-wal', 20 * MIB, now_sec - 10)
    write_sparse_file(conv_dir / 'cid-over-2.db', 105 * MIB, now_sec - 500)
    write_sparse_file(conv_dir / 'cid-fill-blue.db', int(78.5 * MIB), now_sec - 90)
    write_sparse_file(conv_dir / 'cid-old-big.db', 150 * MIB, now_sec - 300000)
    write_sparse_file(conv_dir / 'cid-old-big.db-wal', 1 * MIB, now_sec - 30)
    write_sparse_file(conv_dir / 'cid-orphan.db', 168 * MIB, now_sec - 300)
    write_sparse_file(conv_dir / 'cid-side-q.db', 177 * MIB, now_sec - 20)

    app_dir = res_dir / 'app'
    app_dir.mkdir(parents=True, exist_ok=True)
    (app_dir / 'package.json').write_text(
        json.dumps({'name': 'antigravity-rings-e2e', 'version': '1.0.0', 'main': 'main.js'}),
        encoding='utf-8',
    )

    main_js = f"""'use strict';
const fs = require('fs');
const http = require('http');
const path = require('path');
const {{ app, BrowserWindow, ipcMain, screen }} = require('electron');

const posFile = {json.dumps(str(USERDATA / 'db-rings-pos.json'))};
const dataDir = {json.dumps(str(DATA_DIR))};
const hookMod = require(path.join(process.resourcesPath, 'toast-overlay', 'electron-hook.js'));

const archiveReqs = [];
let trajectoriesReqs = 0;
let mockLsPort = 0;
const mockNowMs = Date.now();
const isoAgo = (sec) => new Date(mockNowMs - sec * 1000).toISOString();
const mockTrajectoriesPayload = JSON.stringify({{
  trajectorySummaries: {{
    'cid-over-1': {{
      summary: '热对话超标调试',
      stepCount: 420,
      lastModifiedTime: isoAgo(25),
      status: 'CASCADE_RUN_STATUS_RUNNING',
      trajectoryMetadata: {{ projectId: 'proj-perf' }},
    }},
    'cid-over-2': {{
      summary: '管理总览交接',
      stepCount: 210,
      lastModifiedTime: isoAgo(500),
      status: 'CASCADE_RUN_STATUS_IDLE',
      workspaces: [{{ workspaceFolderAbsoluteUri: 'file:///C:/workspace/demo-alpha' }}],
    }},
    'cid-fill-blue': {{
      summary: '将满蓝环预警对话',
      stepCount: 110,
      lastModifiedTime: isoAgo(90),
      status: 'CASCADE_RUN_STATUS_RUNNING',
      trajectoryMetadata: {{ projectId: 'proj-perf' }},
    }},
    'cid-old-big': {{
      summary: '三天前归档大库',
      stepCount: 580,
      lastModifiedTime: isoAgo(300000),
      status: 'CASCADE_RUN_STATUS_IDLE',
      trajectoryType: 'CORTEX_TRAJECTORY_TYPE_CASCADE',
      trajectoryMetadata: {{ projectId: 'proj-perf' }},
    }},
    'cid-side-q': {{
      summary: '',
      stepCount: 19168,
      lastModifiedTime: isoAgo(20),
      status: 'CASCADE_RUN_STATUS_IDLE',
      trajectoryType: 'CORTEX_TRAJECTORY_TYPE_SIDE_QUESTION',
      trajectoryMetadata: {{ projectId: 'proj-perf' }},
    }},
  }},
}});

const mockLsServer = http.createServer((req, res) => {{
  let body = '';
  req.setEncoding('utf8');
  req.on('data', (c) => {{ body += c; }});
  req.on('end', () => {{
    if (req.url === '/exa.language_server_pb.LanguageServerService/GetAllCascadeTrajectories') {{
      trajectoriesReqs += 1;
      res.writeHead(200, {{ 'Content-Type': 'application/json' }});
      res.end(mockTrajectoriesPayload);
      return;
    }}
    let parsed = null;
    try {{ parsed = JSON.parse(body); }} catch {{}}
    archiveReqs.push({{
      url: req.url,
      csrf: req.headers['x-antigravity-csrf-token'] || '',
      proto: req.headers['connect-protocol-version'] || '',
      body: parsed,
    }});
    res.writeHead(200, {{ 'Content-Type': 'application/json' }});
    res.end('{{}}');
  }});
}});

mockLsServer.listen(0, '127.0.0.1', () => {{
  mockLsPort = mockLsServer.address().port;
}});

const handle = hookMod.installElectronHook({{
  geminiDir: dataDir,
  convDir: path.join(dataDir, 'conversations'),
  protoPath: path.join(dataDir, 'agyhub_summaries_proto.pb'),
  projectsDir: path.join(dataDir, 'projects'),
  posFile,
  getLsAuth: () => ({{ baseUrl: `http://127.0.0.1:${{mockLsPort}}`, csrfToken: 'e2e-csrf-tok' }}),
}});

app.on('before-quit', () => {{
  try {{ mockLsServer.close(); }} catch {{}}
}});

const copiedCmds = [];
ipcMain.on('db-rings:copy', (_e, cmd) => {{
  copiedCmds.push(String(cmd));
}});

let windowAllClosedFired = false;
app.on('window-all-closed', () => {{
  windowAllClosedFired = true;
  console.log('WINDOW_ALL_CLOSED:' + JSON.stringify({{ windowAllClosedFired }}));
  app.quit();
}});

function sleep(ms) {{
  return new Promise((r) => setTimeout(r, ms));
}}

app.whenReady().then(async () => {{
  if (!mockLsPort) {{
    await new Promise((resolve) => mockLsServer.once('listening', resolve));
    mockLsPort = mockLsServer.address().port;
  }}

  const hubWin = new BrowserWindow({{
    width: 900,
    height: 620,
    show: true,
    webPreferences: {{
      nodeIntegration: true,
      contextIsolation: false,
    }},
  }});

  await hubWin.loadURL('data:text/html,' + encodeURIComponent(`
    <html><body style="background:#F5F3EC;font-family:sans-serif;padding:24px;">
      <h3>Hub</h3>
      <script>
        const {{ ipcRenderer }} = require('electron');
        window.__clicked = [];
        ipcRenderer.on('notification:clicked', (_e, p) => window.__clicked.push(p));
      </script>
    </body></html>
  `));

  if (process.env.RINGS_E2E_IDLE === '1') {{
    return;
  }}

  const rwMgr = handle.getRingsWindow();
  const mon = handle.getRingsMonitor();
  await sleep(2200);
  mon.refresh(false);
  await sleep(350);

  const rw = rwMgr.getWindow();
  const initialBounds = rw.getBounds();
  const posExistsBeforeDrag = fs.existsSync(posFile);

  const orbImg = await rw.webContents.capturePage();
  fs.writeFileSync({json.dumps(str(ORB_RAW_PNG))}, orbImg.toPNG());

  const wa = screen.getPrimaryDisplay().workArea;
  const nearRightX = wa.x + wa.width - 60 - 20;
  rwMgr.dragStart(initialBounds.x, initialBounds.y);
  rwMgr.dragMove(nearRightX, initialBounds.y + 40);
  rwMgr.dragEnd(nearRightX, initialBounds.y + 40);
  const snappedBounds = rw.getBounds();
  const posAfterDrag = fs.existsSync(posFile) ? JSON.parse(fs.readFileSync(posFile, 'utf8')) : null;

  rw.webContents.sendInputEvent({{ type: 'mouseDown', x: 30, y: 31, button: 'left', clickCount: 1 }});
  await sleep(50);
  rw.webContents.sendInputEvent({{ type: 'mouseUp', x: 30, y: 31, button: 'left', clickCount: 1 }});
  await sleep(400);
  const expandedBounds = rw.getBounds();
  const expandedActiveState = await rw.webContents.executeJavaScript(`(() => ({{
    over: document.getElementById('statOver').textContent,
    approach: document.getElementById('statApproach').textContent,
    renderer: document.getElementById('statRenderer').textContent,
    rows: document.querySelectorAll('.conv-row').length,
    allTab: document.getElementById('tabAll').textContent
  }}))()`);
  const activeImg = await rw.webContents.capturePage();
  fs.writeFileSync({json.dumps(str(EXPANDED_ACTIVE_PNG))}, activeImg.toPNG());

  await rw.webContents.executeJavaScript("document.querySelector('.copy-tag').click()");
  await sleep(120);
  const afterCopyState = await rw.webContents.executeJavaScript(`(() => ({{
    hint: document.getElementById('footerHint').textContent,
    expanded: !document.getElementById('panel').classList.contains('hidden')
  }}))()`);
  const clickedBeforeRow = await hubWin.webContents.executeJavaScript('window.__clicked.slice()');

  await rw.webContents.executeJavaScript("document.getElementById('tabAll').click()");
  await sleep(250);
  const allViewState = await rw.webContents.executeJavaScript(`(() => ({{
    projects: Array.from(document.querySelectorAll('.project-name')).map((x) => x.textContent),
    rows: document.querySelectorAll('.conv-row').length
  }}))()`);
  const allImg = await rw.webContents.capturePage();
  fs.writeFileSync({json.dumps(str(EXPANDED_ALL_PNG))}, allImg.toPNG());

  await rw.webContents.executeJavaScript("document.getElementById('tabActive').click()");
  await sleep(150);
  await rw.webContents.executeJavaScript("document.querySelectorAll('.conv-row .archive-tag')[1].click()");
  await sleep(300);
  const afterArchiveState = await rw.webContents.executeJavaScript(`(() => ({{
    over: document.getElementById('statOver').textContent,
    rows: document.querySelectorAll('.conv-row').length,
    hint: document.getElementById('footerHint').textContent
  }}))()`);
  const clickedAfterArchive = await hubWin.webContents.executeJavaScript('window.__clicked.slice()');
  await rw.webContents.executeJavaScript("document.getElementById('tabAll').click()");
  await sleep(150);
  const allRowsAfterArchive = await rw.webContents.executeJavaScript("document.querySelectorAll('.conv-row').length");

  await rw.webContents.executeJavaScript("document.getElementById('tabActive').click()");
  await sleep(150);
  await rw.webContents.executeJavaScript("document.querySelector('.conv-row').click()");
  await sleep(250);
  const collapsedBounds = rw.getBounds();
  const clickedAfterRow = await hubWin.webContents.executeJavaScript('window.__clicked.slice()');

  const origHubFocused = hubWin.isFocused.bind(hubWin);
  const origRwFocused = rw.isFocused.bind(rw);
  hubWin.isFocused = () => false;
  rw.isFocused = () => true;
  hubWin.emit('blur');
  await sleep(220);
  const visibleWhileRingsFocused = rw.isVisible();

  rw.isFocused = () => false;
  hubWin.emit('blur');
  await sleep(220);
  const hiddenAfterBlur = !rw.isVisible();
  hubWin.isFocused = () => true;
  hubWin.emit('focus');
  await sleep(120);
  const shownAfterFocus = rw.isVisible();
  hubWin.isFocused = origHubFocused;
  rw.isFocused = origRwFocused;

  const summary = {{
    initialBounds,
    posExistsBeforeDrag,
    expectedSnapX: wa.x + wa.width - 60 - 14,
    snappedBounds,
    posAfterDrag,
    expandedBounds,
    expandedActiveState,
    copiedCmds,
    afterCopyState,
    clickedBeforeRow,
    allViewState,
    archiveReqs,
    afterArchiveState,
    clickedAfterArchive,
    allRowsAfterArchive,
    collapsedBounds,
    clickedAfterRow,
    visibleWhileRingsFocused,
    hiddenAfterBlur,
    shownAfterFocus,
    trajectoriesReqs,
    monitorStats: mon.getStats(),
    latestSnapshot: mon.getLatestSnapshot(),
  }};
  console.log('E2E_SUMMARY:' + JSON.stringify(summary));

  hubWin.close();
  await sleep(400);
  if (!windowAllClosedFired) {{
    console.log('WINDOW_ALL_CLOSED:' + JSON.stringify({{ windowAllClosedFired }}));
    app.quit();
  }}
}});
"""
    (app_dir / 'main.js').write_text(main_js, encoding='utf-8')
    return cold_cache_bytes


def get_process_cpu_seconds(pid: int) -> float:
    kernel32 = ctypes.windll.kernel32
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return 0.0
    try:
        c = ctypes.c_uint64()
        e = ctypes.c_uint64()
        k = ctypes.c_uint64()
        u = ctypes.c_uint64()
        if kernel32.GetProcessTimes(handle, ctypes.byref(c), ctypes.byref(e), ctypes.byref(k), ctypes.byref(u)):
            return (k.value + u.value) / 1e7
        return 0.0
    finally:
        kernel32.CloseHandle(handle)


def main() -> int:
    write_start = get_self_write_bytes()
    try:
        cold_cache_bytes = prepare_sandbox()
        exe_path = SANDBOX / 'Antigravity.exe'
        cmd = [
            str(exe_path),
            f'--user-data-dir={USERDATA}',
            '--no-sandbox',
            '--disable-gpu-sandbox',
            *ELECTRON_LOW_WRITE_FLAGS,
        ]
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding='utf-8',
            errors='replace',
        )

        cpu_t0 = get_process_cpu_seconds(proc.pid)
        wall_t0 = time.monotonic()
        stdout_text = ''
        try:
            stdout_text, _ = proc.communicate(timeout=25)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout_text, _ = proc.communicate()
            print('ERROR: Electron E2E timed out')
            print(stdout_text)
            return 1

        cpu_t1 = get_process_cpu_seconds(proc.pid)
        wall_dt = max(0.1, time.monotonic() - wall_t0)

        if proc.returncode != 0:
            print(f'ERROR: Electron exited with {proc.returncode}')
            print(stdout_text)
            return 1

        summary = None
        closed_info = None
        for line in stdout_text.splitlines():
            if line.startswith('E2E_SUMMARY:'):
                summary = json.loads(line[len('E2E_SUMMARY:'):])
            elif line.startswith('WINDOW_ALL_CLOSED:'):
                closed_info = json.loads(line[len('WINDOW_ALL_CLOSED:'):])

        if not summary:
            print('ERROR: missing E2E_SUMMARY')
            print(stdout_text)
            return 1

        assert 56 <= summary['initialBounds']['width'] <= 64 and 56 <= summary['initialBounds']['height'] <= 64, summary['initialBounds']
        assert summary['posExistsBeforeDrag'] is False, 'pos file should not exist before dragEnd'
        assert summary['snappedBounds']['x'] == summary['expectedSnapX'], summary
        assert summary['posAfterDrag']['x'] == summary['expectedSnapX'], summary
        assert summary['expandedBounds']['width'] == 408 and summary['expandedBounds']['height'] >= 220, summary['expandedBounds']
        assert summary['expandedActiveState']['over'] == '2', summary['expandedActiveState']
        assert '78.5 MiB' in summary['expandedActiveState']['approach'], summary['expandedActiveState']
        assert summary['expandedActiveState']['rows'] == 3, summary['expandedActiveState']
        assert summary['copiedCmds'] == ['/skill:handover'], summary['copiedCmds']
        assert '/skill:handover' in summary['afterCopyState']['hint'], summary['afterCopyState']
        assert summary['afterCopyState']['expanded'] is True
        assert summary['clickedBeforeRow'] == [], summary['clickedBeforeRow']
        assert summary['allViewState']['projects'][0] == 'demo-alpha', summary['allViewState']
        assert summary['allViewState']['rows'] == 4, summary['allViewState']
        assert len(summary['archiveReqs']) == 1, summary['archiveReqs']
        assert summary['archiveReqs'][0]['url'] == '/product.v1.ConversationService/UpdateConversation', summary['archiveReqs']
        assert summary['archiveReqs'][0]['csrf'] == 'e2e-csrf-tok', summary['archiveReqs']
        assert summary['archiveReqs'][0]['proto'] == '1', summary['archiveReqs']
        assert summary['archiveReqs'][0]['body'] == {'conversationId': 'cid-over-2', 'annotations': {'archived': True}}, summary['archiveReqs']
        assert summary['afterArchiveState']['over'] == '1', summary['afterArchiveState']
        assert summary['afterArchiveState']['rows'] == 2, summary['afterArchiveState']
        assert '已归档' in summary['afterArchiveState']['hint'], summary['afterArchiveState']
        assert summary['clickedAfterArchive'] == [], summary['clickedAfterArchive']
        assert summary['allRowsAfterArchive'] == 3, summary['allRowsAfterArchive']
        assert summary['collapsedBounds']['width'] == 60 and 56 <= summary['collapsedBounds']['height'] <= 64, summary['collapsedBounds']
        assert summary['clickedAfterRow'] == [{'cascadeId': 'cid-over-1', 'type': 'request_action'}], summary['clickedAfterRow']
        assert summary['visibleWhileRingsFocused'] is True, summary['visibleWhileRingsFocused']
        assert summary['hiddenAfterBlur'] is True, summary['hiddenAfterBlur']
        assert summary['shownAfterFocus'] is True, summary['shownAfterFocus']
        assert summary['trajectoriesReqs'] >= 1, summary['trajectoriesReqs']
        assert summary['monitorStats']['fullScanCount'] == 1, summary['monitorStats']
        assert summary['monitorStats']['hasLsMeta'] is True, summary['monitorStats']
        assert summary['monitorStats']['protoReadCount'] <= 1, summary['monitorStats']
        assert summary['monitorStats']['watching'] is True, summary['monitorStats']
        assert closed_info and closed_info['windowAllClosedFired'] is True, closed_info

        partitions_dir = USERDATA / 'Partitions'
        assert not partitions_dir.exists(), f'Partitions directory created: {partitions_dir}'

        orb_alpha = inspect_edge_alpha_and_composite(ORB_RAW_PNG, ORB_LIGHT_PNG)
        assert orb_alpha['max_edge_alpha'] == 0, f'Orb edge alpha non-zero: {orb_alpha}'
        active_alpha = inspect_edge_alpha_and_composite(EXPANDED_ACTIVE_PNG, EXPANDED_ACTIVE_LIGHT_PNG)
        assert active_alpha['max_edge_alpha'] == 0, f'Expanded active edge alpha non-zero: {active_alpha}'
        all_alpha = inspect_edge_alpha_and_composite(EXPANDED_ALL_PNG, EXPANDED_ALL_LIGHT_PNG)
        assert all_alpha['max_edge_alpha'] == 0, f'Expanded all edge alpha non-zero: {all_alpha}'

        idle_proc = subprocess.Popen(
            [
                str(exe_path),
                f'--user-data-dir={USERDATA}',
                '--no-sandbox',
                '--disable-gpu-sandbox',
                *ELECTRON_LOW_WRITE_FLAGS,
            ],
            env={{**os.environ, 'RINGS_E2E_IDLE': '1'}} if False else dict(os.environ, RINGS_E2E_IDLE='1'),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(2.5)
        t_a = time.monotonic()
        c_a = get_process_cpu_seconds(idle_proc.pid)
        time.sleep(3.0)
        c_b = get_process_cpu_seconds(idle_proc.pid)
        t_b = time.monotonic()
        idle_cpu_pct = ((c_b - c_a) / max(0.1, (t_b - t_a))) * 100.0
        idle_proc.terminate()
        try:
            idle_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            idle_proc.kill()
            idle_proc.wait()

        assert idle_cpu_pct < 2.0, f'Idle CPU too high: {idle_cpu_pct:.2f}%'

        data_alloc_bytes = assert_dir_allocated_budget(DATA_DIR, 1 * MIB, 'rings-e2e-data')
        self_write_delta = get_self_write_bytes() - write_start
        steady_write_bytes = assert_low_write_budget(
            self_write_delta,
            2 * MIB,
            cold_cache_bytes,
            'run-db-rings-e2e',
        )

        print(json.dumps({
            'orb_alpha': orb_alpha,
            'active_alpha': active_alpha,
            'all_alpha': all_alpha,
            'idle_cpu_pct': round(idle_cpu_pct, 2),
            'partitions_exists': partitions_dir.exists(),
            'snap_x': summary['snappedBounds']['x'],
            'expanded_bounds': summary['expandedBounds'],
            'clicked_after_row': summary['clickedAfterRow'],
            'copied_cmds': summary['copiedCmds'],
            'archived_reqs': len(summary['archiveReqs']),
            'monitor_stats': summary['monitorStats'],
            'after_archive_over': summary['afterArchiveState']['over'],
            'visible_while_rings_focused': summary['visibleWhileRingsFocused'],
            'hidden_after_blur': summary['hiddenAfterBlur'],
            'shown_after_focus': summary['shownAfterFocus'],
            'window_all_closed': closed_info['windowAllClosedFired'],
            'data_alloc_bytes': data_alloc_bytes,
            'self_steady_write_kib': round(steady_write_bytes / 1024, 1),
            'cold_cache_mib': round(cold_cache_bytes / MIB, 2),
        }, ensure_ascii=False))
        print('ALL_DB_RINGS_E2E_PASSED')
        return 0
    finally:
        cleanup_sandbox_dirs(SANDBOX, USERDATA, DATA_DIR)


if __name__ == '__main__':
    sys.exit(main())
