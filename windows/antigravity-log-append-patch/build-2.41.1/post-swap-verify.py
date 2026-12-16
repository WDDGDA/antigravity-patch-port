import argparse
from contextlib import closing
import ctypes
from ctypes import wintypes
from datetime import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sqlite3
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
import winreg

import psutil
import win32api

ROOT = Path(__file__).resolve().parent.parent
BUILD = Path(__file__).resolve().parent
LS = Path(r'C:\AntigravityData\Programs\antigravity\resources\bin\language_server.exe')
CAND = BUILD / 'language_server.candidate-l15.exe'
ORIG = BUILD / 'language_server.original.exe'
AG_EXE = Path(r'C:\AntigravityData\Programs\antigravity\Antigravity.exe')
KEEPER = Path(r'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-patch-keeper.ps1')
KEEPER_BAK = KEEPER.with_name(KEEPER.name + '.bak-pre-2.41.1')
SENTINEL = KEEPER.with_name('antigravity-patch-sentinel.ps1')
SENTINEL_BAK = KEEPER.with_name(SENTINEL.name + '.bak-pre-2.41.1')
LAUNCHER = KEEPER.with_name('antigravity-env-launch.ps1')
LOCK_PS1 = Path(r'C:\antigravity-patch-port\antigravity-patch-lock\patch-lock.ps1')
ORIGINAL_SHA = '2785daf651946782e1831d1ca6e4ad27ade7ce709c6a31a6cdfd430d3259f9e8'
CANDIDATE_SHA = '8867ed9b422e971823c68266b33b11e2783d9f5cdb5ac6f20e2715c38ff48f12'
ORIGINAL_ASAR_SHA = 'e9b27e4583b0809d7a9b209b09553bb65b31beb0e8b9ebc1857ca0a85fe1f123'
PATCHED_ASAR_SHA = '789e2f81aa0a32a196ef5659aed081007bbaeb71ceab74dedf5487b11da269fc'
TOAST_DIR = Path(r'C:\antigravity-patch-port\antigravity-zero-write-toast')
RESOURCES_DIR = AG_EXE.with_name('resources')
IMAGE_BASE = 0x140000000
REDUCED_MOTION_FLAG = '--force-prefers-reduced-motion'
DISK_CACHE_FLAG = '--disk-cache-size=67108864'
EXPECTED_TEMP = r'd:\antigravitydata\temp\language-server'
EXPECTED_GOMEMLIMIT = '1536MiB'
FLAGS = ('generalError', 'headlessAuthRequired', 'ineligible', 'licenseRequired', 'projectRequired', 'tosViolation', 'verificationRequired')
LOG_ROOT = Path(r'C:\AntigravityData\Profile\AppData\Roaming\Antigravity\logs')
DATABASES = Path(r'C:\AntigravityData\Profile\.gemini\antigravity\conversations')


def decode_ps51(data):
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        return data.decode('gb18030')


def ps51_env():
    return {k: v for k, v in os.environ.items() if k.lower() != 'psmodulepath'}


def sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def file_product_version(path):
    info = win32api.GetFileVersionInfo(str(path), '\\')
    ms, ls = info['ProductVersionMS'], info['ProductVersionLS']
    return f'{win32api.HIWORD(ms)}.{win32api.LOWORD(ms)}.{win32api.HIWORD(ls)}.{win32api.LOWORD(ls)}'


def rpc(port, csrf, method):
    request = urllib.request.Request(
        f'http://127.0.0.1:{port}/exa.language_server_pb.LanguageServerService/{method}',
        b'{}',
        headers={'Content-Type': 'application/json', 'Connect-Protocol-Version': '1', 'x-codeium-csrf-token': csrf},
    )
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=5) as response:
            body = response.read(65537)
    except (urllib.error.URLError, OSError):
        return None
    if len(body) > 65536:
        raise ValueError('Local auth response exceeded the existing probe bound')
    return json.loads(body)


def verify_loaded_spans(pid, ledger):
    spec = importlib.util.spec_from_file_location('metadata_reader', ROOT / 'verify-2.15.0.py')
    v = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(v)
    orig_bytes = ORIG.read_bytes()
    base, to_offset, to_address = v.pe(orig_bytes)
    assert base == IMAGE_BASE
    pe_pos = struct.unpack_from('<I', orig_bytes, 60)[0]
    nsec = struct.unpack_from('<H', orig_bytes, pe_pos + 6)[0]
    opt_sz = struct.unpack_from('<H', orig_bytes, pe_pos + 20)[0]
    sec_off = pe_pos + 24 + opt_sz
    first_raw = min(struct.unpack_from('<I', orig_bytes, sec_off + 40 * i + 20)[0] for i in range(nsec))
    spans = []
    cand_expected = []
    cand_bytes = CAND.read_bytes()
    for row in ledger['before_after']:
        pos = int(row['offset'], 16)
        before = bytes.fromhex(row['before'])
        after = bytes.fromhex(row['after'])
        assert len(before) == len(after) > 0
        mem_va = IMAGE_BASE + pos if pos < first_raw else to_address(pos)
        spans.append((mem_va, len(after)))
        assert orig_bytes[pos:pos + len(before)] == before
        assert cand_bytes[pos:pos + len(after)] == after
        cand_expected.append(after)

    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    psapi = ctypes.WinDLL('psapi', use_last_error=True)
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, wintypes.LPCVOID, wintypes.LPVOID, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    k32.ReadProcessMemory.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    psapi.EnumProcessModulesEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.HMODULE), wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.DWORD]
    psapi.EnumProcessModulesEx.restype = wintypes.BOOL

    handle = k32.OpenProcess(0x0400 | 0x0010, False, pid)
    assert handle, f'OpenProcess failed: {ctypes.get_last_error()}'
    try:
        modules = (wintypes.HMODULE * 1024)()
        needed = wintypes.DWORD()
        assert psapi.EnumProcessModulesEx(handle, modules, ctypes.sizeof(modules), ctypes.byref(needed), 0x03)
        mod_base = ctypes.cast(modules[0], ctypes.c_void_p).value
        observed = []
        for va_addr, size in spans:
            buf = (ctypes.c_ubyte * size)()
            got = ctypes.c_size_t()
            ok = k32.ReadProcessMemory(handle, mod_base + va_addr - IMAGE_BASE, buf, size, ctypes.byref(got))
            assert ok and got.value == size, f'ReadProcessMemory failed @{va_addr:#x}'
            observed.append(bytes(buf))
    finally:
        k32.CloseHandle(handle)
    assert observed == cand_expected
    return {
        'disk_patch': {'state': 'candidate', 'sha256': sha256(LS)},
        'loaded_patch': [{'pid': pid, 'state': 'candidate', 'module_base': hex(mod_base), 'spans': len(spans)}],
    }


def check_reduced_motion_and_hub_env():
    total, flagged, roles, hub_gomemlimit, cache_flagged = 0, [], [], {}, []
    for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline']):
        try:
            if (proc.info.get('name') or '').lower() != 'antigravity.exe':
                continue
            exe = Path(proc.info['exe'] or '')
            if exe.parent.resolve() != LS.parent.parent.parent.resolve():
                continue
            total += 1
            cmd = proc.info.get('cmdline') or []
            role = next((arg for arg in cmd if arg.startswith('--type=')), 'browser')
            if REDUCED_MOTION_FLAG in cmd:
                flagged.append(proc.pid)
                roles.append(role)
            if DISK_CACHE_FLAG in cmd:
                cache_flagged.append(proc.pid)
            if role == 'browser':
                hub_gomemlimit[str(proc.pid)] = proc.environ().get('GOMEMLIMIT', '')
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            pass
    return {
        'antigravity_pids': total,
        'flagged_pids': flagged,
        'flagged_roles': roles,
        'disk_cache_flagged_pids': cache_flagged,
        'active': total > 0 and 'browser' in roles and len(cache_flagged) > 0,
        'browser_gomemlimit': hub_gomemlimit,
    }


def auth_status():
    deadline = time.monotonic() + 120
    last = 'No installed language server found'
    while time.monotonic() < deadline:
        for process in psutil.process_iter(['pid', 'name', 'exe', 'create_time']):
            if (process.info['name'] or '').lower() != 'language_server.exe':
                continue
            try:
                exe_path = Path(process.info['exe'] or '')
                if (not process.info['exe']) or (exe_path.resolve() != LS.resolve() and not exe_path.name.startswith('language_server.displaced-')):
                    continue
                args = process.cmdline()
                csrf = None
                if args.count('--csrf_token') == 1:
                    csrf = args[args.index('--csrf_token') + 1]
                else:
                    for hub in psutil.process_iter(['pid', 'name']):
                        if (hub.info['name'] or '').lower() != 'antigravity.exe':
                            continue
                        try:
                            value = hub.environ().get('ANTIGRAVITY_CSRF_TOKEN')
                        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                            continue
                        if value:
                            csrf = value
                            break
                if not csrf:
                    last = 'Local auth parameter not yet available'
                    continue
                ports = sorted({
                    c.laddr.port for c in process.net_connections(kind='tcp')
                    if c.status == psutil.CONN_LISTEN and c.laddr.ip in ('127.0.0.1', '::1')
                })
                for port in ports:
                    auth, token = rpc(port, csrf, 'GetAuthStatus'), rpc(port, csrf, 'HasAuthToken')
                    if auth is None or token is None:
                        continue
                    result = auth.get('authResult', auth)
                    flags = {key: bool(result.get(key)) for key in FLAGS}
                    valid = result.get('hasValidAuth') is True
                    has_token = token.get('hasToken') is True
                    last = f'hasValidAuth={valid} hasToken={has_token} failureFlags={flags}'
                    if valid and has_token and not any(flags.values()):
                        env = process.environ()
                        return process, {
                            'pid': process.pid,
                            'path': str(LS),
                            'creation_time': process.create_time(),
                            'local_endpoint_authenticated': True,
                            'has_valid_auth': True,
                            'has_token': True,
                            'failure_flags': flags,
                            'credentials_output': False,
                            'temp_env': env.get('TEMP', ''),
                            'tmp_env': env.get('TMP', ''),
                            'gomemlimit_env': env.get('GOMEMLIMIT', ''),
                            'priority_class': int(process.nice()),
                        }
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError) as error:
                last = type(error).__name__
        time.sleep(2)
    raise RuntimeError('Installed language server auth was not verified: ' + last)


def check_databases():
    total, sizes, non_4096, missing_indexes = 0, {}, [], []
    for path in sorted(DATABASES.glob('*.db')):
        total += 1
        with closing(sqlite3.connect(path.as_uri() + '?mode=ro&immutable=1', uri=True)) as connection:
            size = connection.execute('PRAGMA page_size').fetchone()[0]
            names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='index'")}
        sizes[size] = sizes.get(size, 0) + 1
        if size != 4096:
            non_4096.append({'path': str(path), 'page_size': size})
        if not {'idx_steps_status', 'idx_steps_step_type'} <= names:
            missing_indexes.append(str(path))
    record = {'total': total, 'page_size_histogram': sizes, 'non_4096': non_4096, 'missing_indexes': missing_indexes}
    (BUILD / 'full-databases.json').write_text(json.dumps(record, indent=2), encoding='utf-8')
    assert total > 0 and not non_4096 and not missing_indexes, record
    return record


def check_startup_logs():
    baseline = json.loads((BUILD / 'startup-baseline.json').read_text(encoding='utf-8'))
    patterns = {
        'panic': r'panic:',
        'fatal': r'fatal error:',
        'not_logged_in': r'You are not logged into',
        'file_token_storage': r'file.based token storage|FileTokenStorage',
        'auth_succeeded': r'Auth succeeded',
        'token_storage_error': r'(?:error|failed|failure).*token.storage|token.storage.*(?:error|failed|failure)',
        'task_fs_error': r'(?:error|failed|failure).*(?:LogProgress|AppendFile|WriteFile)',
    }
    records = []
    for name, state in baseline['logs'].items():
        path = LOG_ROOT / name
        if not path.exists():
            records.append({'path': str(path), 'missing': True, 'matches': {key: 0 for key in patterns}})
            continue
        stat = path.stat()
        start = state['size'] if stat.st_ino == state['inode'] and stat.st_size >= state['size'] else 0
        counts = {key: 0 for key in patterns}
        with path.open('rb') as stream:
            stream.seek(start)
            for line in stream:
                text = line.decode('utf-8', 'replace')
                info_line = re.search(r'\b[I]\d{4} \d\d:\d\d:\d\d\.\d+\s+\d+ \S+:\d+\]', text) is not None
                for key, pattern in patterns.items():
                    if info_line and key in ('token_storage_error', 'task_fs_error'):
                        continue
                    counts[key] += len(re.findall(pattern, text, re.I))
        records.append({'path': str(path), 'start_offset': start, 'end_size': stat.st_size, 'matches': counts})
    assert not any(row['matches'][key] for row in records for key in ('panic', 'fatal', 'not_logged_in', 'token_storage_error', 'task_fs_error')), records
    return records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--audit-waived', action='store_true')
    parser.add_argument('--require-locked', action='store_true')
    args = parser.parse_args()
    sys.stdout.reconfigure(encoding='utf-8')
    assert sha256(LS) == CANDIDATE_SHA
    assert sha256(LS.with_name('language_server.exe.original.bak')) == ORIGINAL_SHA
    assert sha256(ORIG) == ORIGINAL_SHA
    ag_ver = file_product_version(AG_EXE)
    assert ag_ver.startswith('2.41.1'), ag_ver
    drs_res = subprocess.run([sys.executable, '-B', str(ROOT / 'configure-nvidia-drs.py'), 'status'], capture_output=True, text=True, check=False)
    drs_status = json.loads(drs_res.stdout)
    drs_state = drs_status.get('state') or {}
    assert drs_state.get('app_bound') is False and drs_state.get('max_fps') is None and drs_state.get('idle_fps') is None, drs_status
    asar_orig_bak = RESOURCES_DIR / 'app.asar.original.bak'
    asar_target = RESOURCES_DIR / 'app.asar'
    overlay_dir = RESOURCES_DIR / 'toast-overlay'
    overlay_boot = overlay_dir / 'bootstrap.js'
    assert asar_orig_bak.is_file() and sha256(asar_orig_bak) == ORIGINAL_ASAR_SHA
    assert overlay_boot.is_file()
    src_overlay_files = {p.name: p for p in (TOAST_DIR / 'app').iterdir() if p.is_file() and '.bak-' not in p.name}
    dst_overlay_files = {p.name: p for p in overlay_dir.iterdir() if p.is_file() and '.bak-' not in p.name}
    assert len(src_overlay_files) == 16 and set(src_overlay_files) == set(dst_overlay_files), (sorted(src_overlay_files), sorted(dst_overlay_files))
    for name, src_p in sorted(src_overlay_files.items()):
        assert src_p.read_bytes() == dst_overlay_files[name].read_bytes(), f'toast-overlay byte mismatch: {name}'
    toast_overlay_files_verified = len(src_overlay_files)
    asar_res = subprocess.run([sys.executable, '-B', '-X', 'utf8', str(TOAST_DIR / 'asar_patch.py'), 'verify', str(asar_orig_bak), str(asar_target)], capture_output=True, text=True, check=False)
    assert asar_res.returncode == 0, asar_res.stdout + asar_res.stderr
    toast_asar_status = json.loads(asar_res.stdout)
    assert toast_asar_status.get('verified') is True and toast_asar_status.get('patched_sha256') == PATCHED_ASAR_SHA, toast_asar_status
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\electron.app.Antigravity') as nkey:
        notif_enabled, _ = winreg.QueryValueEx(nkey, 'Enabled')
    assert notif_enabled == 0, notif_enabled
    keeper_raw = KEEPER.read_bytes()
    assert keeper_raw.startswith(b'\xef\xbb\xbf') and not keeper_raw.startswith(b'\xef\xbb\xbf\xef\xbb\xbf')
    keeper_text = keeper_raw.decode('utf-8-sig')
    for needle in (
        ORIGINAL_SHA.upper(),
        CANDIDATE_SHA.upper(),
        PATCHED_ASAR_SHA.upper(),
        r'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.41.1\language_server.candidate-l15.exe',
        r'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.41.1\language_server.original.exe',
        r"Target='C:\AntigravityData\Profile\.gemini\antigravity'",
        r"Target='C:\AntigravityData\Profile\AppData\Roaming\Antigravity'",
    ):
        assert needle in keeper_text, f'missing keeper invariant: {needle}'
    assert KEEPER_BAK.is_file(), f'missing keeper rollback backup: {KEEPER_BAK}'
    sentinel_raw = SENTINEL.read_bytes()
    assert sentinel_raw.startswith(b'\xef\xbb\xbf') and not sentinel_raw.startswith(b'\xef\xbb\xbf\xef\xbb\xbf')
    sentinel_text = sentinel_raw.decode('utf-8-sig')
    for needle in (ORIGINAL_SHA.upper(), CANDIDATE_SHA.upper(), ORIGINAL_ASAR_SHA.upper(), PATCHED_ASAR_SHA.upper()):
        assert needle in sentinel_text, f'missing sentinel invariant: {needle}'
    assert SENTINEL_BAK.is_file(), f'missing sentinel rollback backup: {SENTINEL_BAK}'
    sent_res = subprocess.run(
        [r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', str(SENTINEL)],
        capture_output=True, check=False, env=ps51_env(),
    )
    sent_stdout = decode_ps51(sent_res.stdout)
    sent_stderr = decode_ps51(sent_res.stderr)
    assert sent_res.returncode == 0 and 'checked issues=0' in sent_stdout, (sent_res.returncode, sent_stdout, sent_stderr)
    assert not Path(r'D:\AntigravityData\Guard\patch-alert.json').exists()
    launcher_text = LAUNCHER.read_text(encoding='utf-8')
    assert "$startInfo.Environment['GOMEMLIMIT'] = '1536MiB'" in launcher_text
    assert "$startInfo.Environment['PYTHONDONTWRITEBYTECODE'] = '1'" in launcher_text
    assert REDUCED_MOTION_FLAG in launcher_text
    assert DISK_CACHE_FLAG in launcher_text
    assert '--disable-renderer-accessibility' in launcher_text
    assert '--disable-features=Btm,DIPS' in launcher_text
    lock_raw = LOCK_PS1.read_bytes()
    assert lock_raw.startswith(b'\xef\xbb\xbf') and not lock_raw.startswith(b'\xef\xbb\xbf\xef\xbb\xbf')
    lock_text = lock_raw.decode('utf-8-sig')
    for needle in (
        r'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.40.0\language_server.candidate-l15.exe',
        r'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.40.0\language_server.original.exe',
        r'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.40.0\app.asar.candidate',
        r'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.40.0\app.asar.official',
        r'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.41.1\language_server.candidate-l15.exe',
        r'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.41.1\language_server.original.exe',
        r'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.41.1\app.asar.candidate',
        r'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.41.1\app.asar.official',
    ):
        assert needle in lock_text, f'missing patch-lock invariant: {needle}'
    lock_res = subprocess.run(
        [r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', str(LOCK_PS1), '-Action', 'status'],
        capture_output=True, check=False, env=ps51_env(),
    )
    lock_stdout = decode_ps51(lock_res.stdout)
    lock_stderr = decode_ps51(lock_res.stderr)
    assert lock_res.returncode == 0, lock_stdout + lock_stderr
    lock_status_full = json.loads(lock_stdout)
    patch_lock_summary = {
        'total': lock_status_full['total'],
        'locked': lock_status_full['locked'],
        'missing': lock_status_full['missing'],
        'allLocked': lock_status_full['allLocked'],
    }
    assert patch_lock_summary['missing'] == 0 and patch_lock_summary['total'] >= 32, patch_lock_summary
    if args.require_locked:
        assert patch_lock_summary['allLocked'] is True, patch_lock_summary
    assert not Path(r'C:\antigravity-patch-port\.agents\hooks.json').exists()
    assert not Path(r'C:\antigravity-patch-port\.agents\hooks').exists()
    io_guard = KEEPER.with_name('antigravity-io-guard.ps1')
    assert CAND.is_file()
    assert io_guard.read_bytes().startswith(b'\xef\xbb\xbf')
    assert Path(r'C:\Users\<USER>\AppData\Local\Programs\antigravity').resolve() == Path(r'C:\AntigravityData\Programs\antigravity').resolve()
    assert Path(r'C:\Users\<USER>\.gemini\antigravity').resolve() == Path(r'C:\AntigravityData\Profile\.gemini\antigravity').resolve()
    assert Path(r'C:\Users\<USER>\AppData\Roaming\Antigravity').resolve() == Path(r'C:\AntigravityData\Profile\AppData\Roaming\Antigravity').resolve()

    process, auth = auth_status()
    assert auth['temp_env'].rstrip('\\').lower() == EXPECTED_TEMP, auth
    assert auth['tmp_env'].rstrip('\\').lower() == EXPECTED_TEMP, auth
    assert auth['gomemlimit_env'] == EXPECTED_GOMEMLIMIT, auth
    assert auth['priority_class'] == int(psutil.NORMAL_PRIORITY_CLASS), auth
    (BUILD / 'full-auth-status.json').write_text(json.dumps(auth, indent=2), encoding='utf-8')
    print('AUTH_AND_GOMEMLIMIT_OK pid=' + str(process.pid), flush=True)

    ledger = json.loads((BUILD / 'port-build.json').read_text(encoding='utf-8'))
    snapshot = verify_loaded_spans(process.pid, ledger)
    (BUILD / 'full-loaded-verification.json').write_text(json.dumps(snapshot, indent=2), encoding='utf-8')
    print('LOADED_SPANS_OK spans=' + str(snapshot['loaded_patch'][0]['spans']), flush=True)

    databases = check_databases()
    logs = check_startup_logs()
    rm_status = check_reduced_motion_and_hub_env()
    assert rm_status['active'], rm_status
    assert rm_status['browser_gomemlimit'] and all(val == EXPECTED_GOMEMLIMIT for val in rm_status['browser_gomemlimit'].values()), rm_status
    assert process.is_running() and process.create_time() == auth['creation_time']

    static_rep = json.loads((BUILD / 'port-static.json').read_text(encoding='utf-8'))
    assert (
        static_rep['candidate_sha256'] == CANDIDATE_SHA
        and static_rep['layer_count'] == 15
        and static_rep['generator_imported'] is False
        and static_rep['restore_matches_baseline'] is True
        and static_rep['reloc_collisions'] == 0
        and static_rep['pctab_aliasing_collisions'] == 0
        and all(static_rep['layers_verified'].values())
    ), static_rep

    compat_rep = json.loads((BUILD / 'data-compatibility.json').read_text(encoding='utf-8'))
    assert compat_rep['round_trip_passed'] is True and compat_rep['candidate_sha256'] == CANDIDATE_SHA, compat_rep

    sandbox_rep = json.loads((BUILD / 'opt2-sandbox-verify.json').read_text(encoding='utf-8'))
    assert sandbox_rep['test_a_opt2']['sha256'] == CANDIDATE_SHA and sandbox_rep['test_b_orig_check']['page_size'] == 32768

    regular = json.loads((BUILD / 'full-native-regular.json').read_text(encoding='utf-8'))
    gc = json.loads((BUILD / 'full-native-gc.json').read_text(encoding='utf-8'))
    assert regular['accepted'] and regular['candidate_sha256'] == CANDIDATE_SHA and regular['layer_count'] == 15
    assert gc['accepted'] and gc['candidate_sha256'] == CANDIDATE_SHA and gc['layer_count'] == 15
    assert regular['checks']['l15_loaded_ttl_bytes_and_gomemlimit_runtime']['status'] == 'producer-checked'
    assert gc['checks']['l15_loaded_ttl_bytes_and_gomemlimit_runtime']['status'] == 'producer-checked'
    for k in (
        'sqlite_writer_lock_recovery_without_resubmission',
        'locked_update_cannot_resurrect_after_delete',
        'http_accept_rst_burst_survival',
        'clearcut_no_upstream_attempts',
        'l10_wal_3800_and_fts5_zero_growth',
        'l12_archive_immediate_flush_and_hardkill_survival',
        'l12_pinned_starred_title_immediate_flush_and_hardkill_survival',
        'l12_delete_immediate_flush_and_hardkill_survival',
        'l13_pruned_gen_metadata_and_steps_rpc_compatible',
        'l14a_realtime_subscriber_push_zero_disk_io',
        'l14a_non_explicit_update_stays_unflushed_past_35s',
        'l14a_empty_dirty_graceful_shutdown_flushes_both',
        'l14a_graceful_shutdown_flushes_pending_summaries',
        'l14a_fresh_cold_start_empty_dirty_shutdown',
        'l14a_persist_ro_pb_error_recovery',
        'l14b_skip_transcript_chunks_verified',
        'l14c_agentapi_bat_create_hit_corrupt_heal',
        'l14d_sqlite_idle_1800s_and_clean_delete',
        'l14e_csrf_authorize_log_silenced',
    ):
        assert regular['checks'][k] == 'producer-checked', (k, regular['checks'].get(k))
        assert gc['checks'][k] == 'producer-checked', (k, gc['checks'].get(k))

    audit = None
    pre_swap_gate = 'producer-checked'
    if not args.audit_waived:
        audit = json.loads((BUILD / 'independent-audit.json').read_text(encoding='utf-8'))
        assert audit['verdict'] == 'GO' and audit['candidate_sha256'] == CANDIDATE_SHA
        pre_swap_gate = 'passed'

    span_count = len(ledger['before_after'])
    changed_bytes = sum(
        left != right
        for row in ledger['before_after']
        for left, right in zip(bytes.fromhex(row['before']), bytes.fromhex(row['after']))
    )
    record = {
        'Recipe': 'full-fifteen-layers-2.41.1-l15-ttl600s-1800s-gomemlimit1536m-l13a-scheme-a-l14a-streamlined-native-l2-l14c-l4b+native-vsync+reduced-motion+disk-cache-64m+toast-overlay+sentinel',
        'Version': '2.41.1',
        'LayerCount': 15,
        'AntigravityExeVersion': ag_ver,
        'CandidateSha': CANDIDATE_SHA,
        'OriginalSha': ORIGINAL_SHA,
        'OriginalBackup': str(LS.with_name('language_server.exe.original.bak')),
        'ProjectOriginalBackup': str(ORIG),
        'NvidiaDrsStatus': drs_status['state'],
        'ToastOverlayAsarStatus': toast_asar_status,
        'ToastOverlayFilesByteVerified': toast_overlay_files_verified,
        'PatchLockStatus': patch_lock_summary,
        'WindowsToastNotificationsEnabled': notif_enabled,
        'ReducedMotionAndHubEnvStatus': rm_status,
        'KeeperRollback': str(KEEPER_BAK),
        'SentinelRollback': str(SENTINEL_BAK),
        'LauncherSha256': sha256(LAUNCHER),
        'KeeperSha256': sha256(KEEPER),
        'SentinelSha256': sha256(SENTINEL),
        'ProjectHookPresent': False,
        'AppliedLocal': datetime.now().astimezone().isoformat(timespec='seconds'),
        'ApplyMethod': (
            f'Official 2.41.1.0 Hub install + 15-layer L15 candidate ({span_count} spans / {changed_bytes} B; '
            f'L2 task-log append retired natively alongside 2.40.0 native L14C & L4b/ScheduleSync; '
            f'L13A Scheme A current-turn disk prune + native prev-turn RAM prune/heal; '
            f'streamlined L14A+L12 on flushBatchWithFinal + in-place 2s ticker + L15 600s/1800s TTL + GOMEMLIMIT=1536MiB); '
            f'Keeper & Sentinel isolated/backed up (.bak-pre-2.41.1), toast overlay installed & verified before Keeper double-run, '
            f'Sentinel zero-issue verified, relaunched via antigravity-env-launch.vbs (Priority 4, Normal, --disk-cache-size=67108864), '
            f'verified {span_count}/{span_count} loaded spans + GOMEMLIMIT=1536MiB + GetAuthStatus/HasAuthToken + immutable=1 all-4096 DBs'
        ),
        'CandidateRanges': span_count,
        'ChangedBytes': changed_bytes,
        'StaticAcceptance': pre_swap_gate,
        'StaticGeneratorImported': False,
        'SandboxAcceptance': pre_swap_gate,
        'DataCompatibilityAcceptance': pre_swap_gate,
        'NativeAcceptance': pre_swap_gate,
        'GcStressAcceptance': pre_swap_gate,
        'GcRecords': gc['gc_events'],
        'KeeperAcceptance': 'producer-checked',
        'LoadedAcceptance': 'producer-checked',
        'LauncherGoMemLimitAcceptance': 'producer-checked',
        'LanguageServerPid': process.pid,
        'LoadedSpans': f'{span_count}/{span_count} candidate',
        'AuthStatus': auth,
        'ExistingConversationDatabases': databases['total'],
        'ExistingConversationDatabasesAt4096': databases['page_size_histogram'][4096],
        'Non4096Databases': databases['non_4096'],
        'StartupLogs': logs,
        'PreSwapIndependentAudit': audit if audit is not None else {'waived_by_user': True},
        'PostSwapLiveAudit': 'unverified',
        'L15LiveEvictionObservation': 'unverified',
        'PhysicalWriteReduction': 'unverified',
        'Acceptance': 'producer-checked',
    }
    (BUILD / 'full-apply.json').write_text(json.dumps(record, indent=2), encoding='utf-8')
    print(json.dumps({
        'status': 'ALL_PRODUCER_CHECKED',
        'pre_swap_gate': pre_swap_gate,
        'ag_ver': ag_ver,
        'pid': process.pid,
        'gomemlimit': auth['gomemlimit_env'],
        'spans': f'{span_count}/{span_count}',
        'temp': auth['temp_env'],
        'dbs_total': databases['total'],
        'dbs_4096': databases['page_size_histogram'][4096],
        'reduced_motion': rm_status['active'],
        'toast_overlay_files_verified': toast_overlay_files_verified,
        'patch_lock': patch_lock_summary,
    }), flush=True)


if __name__ == '__main__':
    main()
