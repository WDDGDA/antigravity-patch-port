import json
import os
import shutil
import struct
import subprocess
import time
import zlib
from pathlib import Path

from _electron_sandbox import (
    ELECTRON_LOW_WRITE_FLAGS,
    LIVE_AG,
    RUNTIME_FILES,
    TMP_ROOT,
    assert_low_write_budget,
    cleanup_sandbox_dirs,
    get_self_write_bytes,
    prepare_runtime_sandbox,
)

ROOT = Path(__file__).resolve().parent.parent
APP_SRC = ROOT / 'app'
ASAR_PATCH = ROOT / 'asar_patch.py'
SANDBOX = TMP_ROOT / 'toast-sandbox'
USERDATA = TMP_ROOT / 'toast-sandbox-userdata'
RESULT_JSON = TMP_ROOT / 'toast-e2e-result.json'
SINGLE_PNG = TMP_ROOT / 'toast-e2e-single.png'
PREVIEW_PNG = TMP_ROOT / 'toast-e2e-preview.png'
SINGLE_LIGHT_PNG = TMP_ROOT / 'toast-e2e-single-on-light.png'
STACK_LIGHT_PNG = TMP_ROOT / 'toast-e2e-stack-on-light.png'


def build_asar(files: dict[str, bytes], out_path: Path) -> None:
    blobs = bytearray()
    header_files: dict = {}
    offset = 0
    for rel_path, content in files.items():
        parts = rel_path.split('/')
        node = header_files
        for d in parts[:-1]:
            node = node.setdefault(d, {}).setdefault('files', {})
        node[parts[-1]] = {'size': len(content), 'offset': str(offset)}
        blobs.extend(content)
        offset += len(content)

    header_obj = {'files': header_files}
    hdr_json = json.dumps(header_obj, separators=(',', ':')).encode('utf-8')
    pad_len = (4 - (len(hdr_json) % 4)) % 4
    padded_str = hdr_json + (b'\x00' * pad_len)
    str_len = len(hdr_json)
    hdr_pickle_size = 4 + len(padded_str)
    hdr_size = 4 + hdr_pickle_size

    prefix = struct.pack('<IIII', 4, hdr_size, hdr_pickle_size, str_len)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, 'wb') as f:
        f.write(prefix)
        f.write(padded_str)
        f.write(blobs)


def snapshot_wpn() -> dict:
    ps = r'''
$p = Get-CimInstance Win32_Process -Filter "Name='svchost.exe'" | Where-Object {
    $svc = Get-CimInstance Win32_Service -Filter "ProcessId=$($_.ProcessId)" -ErrorAction SilentlyContinue
    $svc -and ($svc.Name -like 'WpnUserService*')
} | Select-Object -First 1
$evts = @(Get-WinEvent -LogName "Microsoft-Windows-PushNotification-Platform/Operational" -MaxEvents 50 -ErrorAction SilentlyContinue | Where-Object { $_.Id -eq 2416 -and $_.Message -match 'electron\.app\.Antigravity' })
$latestTs = if ($evts.Count -gt 0) { $evts[0].TimeCreated.ToString('o') } else { $null }
@{
    wpn_pid = if ($p) { [int]$p.ProcessId } else { $null }
    write_ops = if ($p) { [int64]$p.WriteOperationCount } else { $null }
    write_bytes = if ($p) { [int64]$p.WriteTransferCount } else { $null }
    latest_ag_2416 = $latestTs
} | ConvertTo-Json -Compress
'''
    out = subprocess.check_output(['pwsh', '-NoProfile', '-Command', ps], text=True, timeout=15)
    return json.loads(out.strip())


def run_asar_cmd(cmd: str, p1: Path, p2: Path) -> dict:
    out = subprocess.check_output(
        ['py', '-3.11', '-B', str(ASAR_PATCH), cmd, str(p1), str(p2)],
        text=True,
        timeout=30,
    )
    return json.loads(out.strip())


def decode_png_rgba(png_path: Path) -> tuple[int, int, bytearray]:
    raw = png_path.read_bytes()
    if raw[:8] != b'\x89PNG\r\n\x1a\n':
        raise ValueError(f'Not a PNG: {png_path}')
    pos = 8
    width = height = bit_depth = color_type = 0
    idat = bytearray()
    while pos < len(raw):
        length, ctype = struct.unpack_from('>I4s', raw, pos)
        data = raw[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if ctype == b'IHDR':
            width, height, bit_depth, color_type, _, _, _ = struct.unpack('>IIBBBBB', data)
        elif ctype == b'IDAT':
            idat.extend(data)
        elif ctype == b'IEND':
            break
    if bit_depth != 8 or color_type != 6:
        raise ValueError(f'Expected 8-bit RGBA PNG, got bit_depth={bit_depth} color_type={color_type}')
    decompressed = zlib.decompress(bytes(idat))
    bpp = 4
    stride = width * bpp
    pixels = bytearray(height * stride)
    in_pos = 0
    for y in range(height):
        flt = decompressed[in_pos]
        in_pos += 1
        row_start = y * stride
        for x in range(stride):
            v = decompressed[in_pos]
            in_pos += 1
            a = pixels[row_start + x - bpp] if x >= bpp else 0
            b = pixels[row_start - stride + x] if y > 0 else 0
            c = pixels[row_start - stride + x - bpp] if (y > 0 and x >= bpp) else 0
            if flt == 0:
                val = v
            elif flt == 1:
                val = (v + a) & 0xFF
            elif flt == 2:
                val = (v + b) & 0xFF
            elif flt == 3:
                val = (v + ((a + b) >> 1)) & 0xFF
            elif flt == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                val = (v + pr) & 0xFF
            else:
                raise ValueError(f'Unsupported PNG filter {flt}')
            pixels[row_start + x] = val
    return width, height, pixels


def encode_png_rgba(width: int, height: int, pixels: bytearray) -> bytes:
    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack('>I', len(data)) + ctype + data + struct.pack('>I', crc)

    stride = width * 4
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)
        raw_rows.extend(pixels[y * stride : (y + 1) * stride])
    ihdr = struct.pack('>IIBBBBB', width, height, 8, 6, 0, 0, 0)
    return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', ihdr) + chunk(b'IDAT', zlib.compress(bytes(raw_rows))) + chunk(b'IEND', b'')


def inspect_edge_alpha_and_composite(src_png: Path, dst_light_png: Path, bg_rgb=(250, 244, 229)) -> dict:
    w, h, px = decode_png_rgba(src_png)
    stride = w * 4
    top_max = max(px[x * 4 + 3] for x in range(w))
    bot_max = max(px[(h - 1) * stride + x * 4 + 3] for x in range(w))
    left_max = max(px[y * stride + 3] for y in range(h))
    right_max = max(px[y * stride + (w - 1) * 4 + 3] for y in range(h))
    max_edge_alpha = max(top_max, bot_max, left_max, right_max)

    out_px = bytearray(len(px))
    br, bg, bb = bg_rgb
    for i in range(0, len(px), 4):
        sr, sg, sb, sa = px[i], px[i + 1], px[i + 2], px[i + 3]
        inv = 255 - sa
        out_px[i] = (sr * sa + br * inv + 127) // 255
        out_px[i + 1] = (sg * sa + bg * inv + 127) // 255
        out_px[i + 2] = (sb * sa + bb * inv + 127) // 255
        out_px[i + 3] = 255
    dst_light_png.write_bytes(encode_png_rgba(w, h, out_px))
    return {
        'width': w,
        'height': h,
        'top': top_max,
        'bottom': bot_max,
        'left': left_max,
        'right': right_max,
        'max_edge_alpha': max_edge_alpha,
    }


def main() -> None:
    write_start = get_self_write_bytes()
    cleanup_sandbox_dirs(SANDBOX, USERDATA)
    for fpath in (RESULT_JSON, SINGLE_PNG, PREVIEW_PNG, SINGLE_LIGHT_PNG, STACK_LIGHT_PNG):
        if fpath.exists():
            fpath.unlink()

    try:
        cold_cache_bytes = prepare_runtime_sandbox(SANDBOX, LIVE_AG)
        USERDATA.mkdir(parents=True, exist_ok=True)

        real_check = SANDBOX / 'real-asar-check'
        real_check.mkdir(parents=True, exist_ok=True)
        real_patched = real_check / 'app.asar.patched'
        live_bak = LIVE_AG / 'resources' / 'app.asar.original.bak'
        live_asar_src = live_bak if live_bak.exists() else (LIVE_AG / 'resources' / 'app.asar')
        patch_meta = run_asar_cmd('patch', live_asar_src, real_patched)
        verify_meta = run_asar_cmd('verify', live_asar_src, real_patched)
        print('REAL_ASAR_PATCH:', json.dumps(patch_meta))
        print('REAL_ASAR_VERIFY:', json.dumps(verify_meta))
        assert verify_meta['verified'] is True
        assert verify_meta['total_files'] >= 1100
        assert verify_meta['unpacked_count'] >= 370

        shutil.copytree(APP_SRC, SANDBOX / 'resources' / 'toast-overlay')

        pkg_bytes = json.dumps({
            'name': 'antigravity',
            'productName': 'Antigravity',
            'version': '2.36.0',
            'main': 'dist/main.js',
        }, indent=2).encode('utf-8')

        hub_windows_js = b'''"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.registerAuxWindow = registerAuxWindow;
exports.isAuxWindow = isAuxWindow;
const auxWindows = new WeakSet();
function registerAuxWindow(win) {
    auxWindows.add(win);
}
function isAuxWindow(win) {
    return !!win && auxWindows.has(win);
}
'''

        harness_main_js = f'''"use strict";
const fs = require('fs');
const path = require('path');
const {{ app, BaseWindow, BrowserWindow, ipcMain, Notification }} = require('electron');
const {{ isAuxWindow }} = require('./hubWindows');

const RESULT_PATH = {json.dumps(str(RESULT_JSON))};
const SINGLE_PATH = {json.dumps(str(SINGLE_PNG))};
const PREVIEW_PATH = {json.dumps(str(PREVIEW_PNG))};

const report = {{
  isPackaged: app.isPackaged,
  appPath: app.getAppPath(),
  version: app.getVersion(),
  name: app.getName(),
  notificationClassName: Notification.name,
  notificationSupported: Notification.isSupported(),
  clickedPayloads: [],
  cardsBeforeClick: null,
  cardsAfterClick: null,
  clickCardExposed: null,
  cardsAfterDismiss: null,
  xssInjected: null,
  xssBodyRendered: null,
  toastWinIsAux: null,
  toastWinVisible: null,
  baseWindowInstanceOf: null,
  stayedAliveWithBaseWin: null,
  windowAllClosedFired: false,
  error: null,
}};

let hubWin = null;

ipcMain.handle('notification:send', (_event, options) => {{
  const notification = new Notification({{
    title: options.title,
    body: options.body,
    silent: options.silent ?? false,
  }});
  notification.on('click', () => {{
    if (options && options.payload) {{
      report.clickedPayloads.push(options.payload);
    }}
  }});
  notification.show();
}});

app.on('window-all-closed', () => {{
  report.windowAllClosedFired = true;
  fs.writeFileSync(RESULT_PATH, JSON.stringify(report, null, 2), 'utf8');
  app.quit();
}});

async function runHarness() {{
  try {{
    hubWin = new BrowserWindow({{
      show: false,
      width: 400,
      height: 300,
      webPreferences: {{
        partition: 'hub-mem',
        nodeIntegration: true,
        contextIsolation: false,
      }},
    }});
    await hubWin.loadURL('data:text/html;charset=utf-8,<html><body>hub</body></html>');

    const hook = global[Symbol.for('antigravity.zeroWriteToast.hookInstalled')];
    let toastWin = null;

    await hubWin.webContents.executeJavaScript(
      `require('electron').ipcRenderer.invoke('notification:send', ${{JSON.stringify({{
        title: 'Antigravity',
        body: 'Agent finished: h3最新的',
        payload: {{ cascadeId: 'cid-h3-single', type: 'request_action' }},
      }})}})`,
      true
    );
    for (let i = 0; i < 40; i++) {{
      toastWin = hook && hook.overlay.getWindowForTest();
      if (toastWin && !toastWin.isDestroyed() && toastWin.isVisible()) {{
        const cnt = await toastWin.webContents.executeJavaScript(
          'document.querySelectorAll(".card").length',
          true
        );
        if (cnt === 1) break;
      }}
      await new Promise((r) => setTimeout(r, 100));
    }}
    if (!toastWin || toastWin.isDestroyed()) {{
      throw new Error('Toast overlay window was not created for single card');
    }}
    await new Promise((r) => setTimeout(r, 250));
    const singleImg = await toastWin.webContents.capturePage();
    fs.writeFileSync(SINGLE_PATH, singleImg.toPNG());
    await toastWin.webContents.executeJavaScript(
      `document.querySelector('.card .close-btn')?.click()`,
      true
    );
    await new Promise((r) => setTimeout(r, 120));

    const cases = [
      {{
        title: 'Antigravity',
        body: 'Agent finished: KV Cache Tech Evolution Analysis',
        payload: {{ cascadeId: 'cid-done-1', type: 'request_action' }},
      }},
      {{
        title: 'Requesting your permission in Terminal:',
        body: 'Command: git status --short',
        payload: {{ cascadeId: 'cid-action-2', type: 'request_action' }},
      }},
      {{
        title: 'Antigravity',
        body: 'Agent finished: Replaced Same Cascade Card',
        payload: {{ cascadeId: 'cid-done-1', type: 'request_action' }},
      }},
      {{
        title: 'The agent has a question for you:',
        body: '<img src=x onerror=alert(1)> <script>window.__xss=1</script> Should we proceed?',
        payload: {{ cascadeId: 'cid-xss-3', type: 'request_action' }},
      }},
      {{
        title: 'Antigravity',
        body: 'Agent finished: 4th Distinct Card Evicts Oldest',
        payload: {{ cascadeId: 'cid-four-4', type: 'request_action' }},
      }},
    ];

    for (const c of cases) {{
      await hubWin.webContents.executeJavaScript(
        `require('electron').ipcRenderer.invoke('notification:send', ${{JSON.stringify(c)}})`,
        true
      );
      await new Promise((r) => setTimeout(r, 80));
    }}

    for (let i = 0; i < 40; i++) {{
      toastWin = hook && hook.overlay.getWindowForTest();
      if (toastWin && !toastWin.isDestroyed() && toastWin.isVisible()) {{
        const cnt = await toastWin.webContents.executeJavaScript(
          'document.querySelectorAll(".card").length',
          true
        );
        if (cnt === 3) break;
      }}
      await new Promise((r) => setTimeout(r, 100));
    }}

    if (!toastWin || toastWin.isDestroyed()) {{
      throw new Error('Toast overlay window was not created');
    }}

    await new Promise((r) => setTimeout(r, 250));
    report.toastWinIsAux = isAuxWindow(toastWin);
    report.toastWinVisible = toastWin.isVisible();

    const state = await toastWin.webContents.executeJavaScript(`(() => {{
      const cards = [...document.querySelectorAll('.card')].map((el) => ({{
        id: el.getAttribute('data-id'),
        kind: el.getAttribute('data-kind'),
        eyebrow: el.querySelector('.eyebrow')?.textContent || '',
        title: el.querySelector('.title')?.textContent || '',
        body: el.querySelector('.body')?.textContent || '',
      }}));
      return {{ cards, xss: window.__xss ?? null }};
    }})()`, true);

    report.cardsBeforeClick = state.cards;
    report.xssInjected = state.xss;
    report.xssBodyRendered = state.cards.some((c) => (c.title + ' ' + c.body).includes('<img src=x onerror=alert(1)>'));
    report.clickCardExposed = await toastWin.webContents.executeJavaScript(
      'typeof window.toastOverlay.clickCard !== "undefined"',
      true
    );

    const image = await toastWin.webContents.capturePage();
    fs.writeFileSync(PREVIEW_PATH, image.toPNG());

    await toastWin.webContents.executeJavaScript(`(() => {{
      const cards = [...document.querySelectorAll('.card')];
      const target = cards.find((el) => (el.textContent || '').includes('<img src=x'));
      if (!target) throw new Error('XSS card not found in DOM');
      target.click();
    }})()`, true);
    await new Promise((r) => setTimeout(r, 150));

    report.cardsAfterClick = await toastWin.webContents.executeJavaScript(
      `[...document.querySelectorAll('.card')].map((el) => el.getAttribute('data-id'))`,
      true
    );

    await toastWin.webContents.executeJavaScript(`(() => {{
      const cards = [...document.querySelectorAll('.card')];
      const target = cards.find((el) => (el.textContent || '').includes('4th Distinct Card'));
      if (!target) throw new Error('4th card not found in DOM');
      target.querySelector('.close-btn').click();
    }})()`, true);
    await new Promise((r) => setTimeout(r, 150));

    report.cardsAfterDismiss = await toastWin.webContents.executeJavaScript(
      `[...document.querySelectorAll('.card')].map((el) => el.getAttribute('data-id'))`,
      true
    );

    const baseWin = new BaseWindow({{ show: false, width: 200, height: 200 }});
    report.baseWindowInstanceOf = baseWin instanceof BaseWindow;
    hubWin.close();
    await new Promise((r) => setTimeout(r, 150));
    report.stayedAliveWithBaseWin = !report.windowAllClosedFired;
    baseWin.close();
  }} catch (err) {{
    report.error = String(err && err.stack ? err.stack : err);
    fs.writeFileSync(RESULT_PATH, JSON.stringify(report, null, 2), 'utf8');
    app.exit(1);
  }}
}}

app.whenReady().then(runHarness);
'''.encode('utf-8')

        synth_orig = SANDBOX / 'resources' / 'app.asar.orig'
        synth_patched = SANDBOX / 'resources' / 'app.asar'
        build_asar(
            {
                'package.json': pkg_bytes,
                'dist/hubWindows.js': hub_windows_js,
                'dist/main.js': harness_main_js,
            },
            synth_orig,
        )
        run_asar_cmd('patch', synth_orig, synth_patched)
        synth_verify = run_asar_cmd('verify', synth_orig, synth_patched)
        assert synth_verify['verified'] is True

        before_wpn = snapshot_wpn()
        print('WPN_BEFORE:', json.dumps(before_wpn))

        proc = subprocess.run(
            [
                str(SANDBOX / 'Antigravity.exe'),
                f'--user-data-dir={USERDATA}',
                '--force-prefers-reduced-motion',
                *ELECTRON_LOW_WRITE_FLAGS,
            ],
            capture_output=True,
            text=True,
            timeout=25,
        )
        time.sleep(0.5)
        after_wpn = snapshot_wpn()
        print('WPN_AFTER:', json.dumps(after_wpn))
        print('E2E_EXIT_CODE:', proc.returncode)
        if proc.stderr:
            print('E2E_STDERR_HEAD:', proc.stderr[:400])

        partitions_dir = USERDATA / 'Partitions'
        partitions_exists = partitions_dir.exists()
        partitions_bytes = 0
        if partitions_exists:
            for root_d, _, fnames in os.walk(partitions_dir):
                for fn in fnames:
                    partitions_bytes += os.path.getsize(os.path.join(root_d, fn))
        print(f'PARTITIONS_DIR: exists={partitions_exists}, bytes={partitions_bytes}')

        if not RESULT_JSON.exists():
            raise RuntimeError(f'Missing result JSON {RESULT_JSON}; exit={proc.returncode}')
        res = json.loads(RESULT_JSON.read_text(encoding='utf-8'))
        print('E2E_RESULT:', json.dumps(res, ensure_ascii=False, indent=2))

        assert proc.returncode == 0, f'Non-zero exit code: {proc.returncode}'
        assert res['error'] is None, f"Harness error: {res['error']}"
        assert res['isPackaged'] is True, f"isPackaged was {res['isPackaged']}"
        assert res['appPath'].endswith(r'resources\app.asar'), f"appPath was {res['appPath']}"
        assert res['version'] == '2.36.0', f"version was {res['version']}"
        assert res['name'] == 'Antigravity', f"name was {res['name']}"
        assert res['notificationClassName'] == 'ZeroWriteNotification', f"class was {res['notificationClassName']}"
        assert res['notificationSupported'] is True
        assert res['toastWinIsAux'] is True
        assert res['toastWinVisible'] is True
        assert len(res['cardsBeforeClick']) == 3, f"Expected 3 cards, got {len(res['cardsBeforeClick'])}"
        assert res['xssInjected'] is None, 'XSS script executed!'
        assert res['xssBodyRendered'] is True, 'XSS body text was not preserved literally'
        assert res['clickCardExposed'] is False, 'clickCard API should not be exposed'
        assert len(res['clickedPayloads']) == 0, (
            f"Toast click unexpectedly emitted notification click: {res['clickedPayloads']}"
        )
        assert len(res['cardsAfterClick']) == 2
        assert len(res['cardsAfterDismiss']) == 1
        assert res['baseWindowInstanceOf'] is True
        assert res['stayedAliveWithBaseWin'] is True
        assert res['windowAllClosedFired'] is True
        assert not partitions_exists and partitions_bytes == 0, 'RAM partition unexpectedly wrote to Partitions/'
        assert SINGLE_PNG.exists() and SINGLE_PNG.stat().st_size > 1000, 'Missing single preview PNG'
        assert PREVIEW_PNG.exists() and PREVIEW_PNG.stat().st_size > 1000, 'Missing preview PNG'

        single_alpha = inspect_edge_alpha_and_composite(SINGLE_PNG, SINGLE_LIGHT_PNG)
        stack_alpha = inspect_edge_alpha_and_composite(PREVIEW_PNG, STACK_LIGHT_PNG)
        print('SINGLE_EDGE_ALPHA:', json.dumps(single_alpha))
        print('STACK_EDGE_ALPHA:', json.dumps(stack_alpha))
        assert single_alpha['max_edge_alpha'] == 0, f"Single card shadow clipped at edge: {single_alpha}"
        assert stack_alpha['max_edge_alpha'] == 0, f"Stack shadow clipped at edge: {stack_alpha}"

        wpn_bytes_delta = (after_wpn['write_bytes'] or 0) - (before_wpn['write_bytes'] or 0)
        wpn_ops_delta = (after_wpn['write_ops'] or 0) - (before_wpn['write_ops'] or 0)
        print(f'WPN_DELTA: ops={wpn_ops_delta}, bytes={wpn_bytes_delta}, same_last_ag_2416={before_wpn["latest_ag_2416"] == after_wpn["latest_ag_2416"]}')
        if before_wpn['latest_ag_2416'] == after_wpn['latest_ag_2416']:
            assert wpn_bytes_delta == 0 and wpn_ops_delta == 0, f'Unexpected WpnUserService write delta: ops={wpn_ops_delta}, bytes={wpn_bytes_delta}'

        self_write_delta = get_self_write_bytes() - write_start
        steady_write_bytes = assert_low_write_budget(
            self_write_delta,
            2 * 1024 * 1024,
            cold_cache_bytes,
            'run-electron-e2e',
        )
        print(
            f'E2E_WRITE_STATS: steady_kib={steady_write_bytes / 1024:.1f}, '
            f'cold_cache_mib={cold_cache_bytes / 1048576:.2f}'
        )
        print('E2E_ALL_ASSERTIONS_PASSED')
    finally:
        cleanup_sandbox_dirs(SANDBOX, USERDATA)


if __name__ == '__main__':
    main()
