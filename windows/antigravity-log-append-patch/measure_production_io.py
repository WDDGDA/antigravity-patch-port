"""Measure live language_server.exe I/O and exact patch state during real use.

Read-only: samples process I/O counters, task-log/WAL metadata, the installed
SHA, and the in-memory patch spans of the version the Keeper is locked to. Usage:
  python -B measure_production_io.py [seconds]
"""
import ctypes
import hashlib
import importlib.util
import json
import re
import struct
import sys
import time
from ctypes import wintypes
from pathlib import Path

import psutil

ROOT = Path(__file__).parent
INSTALL = Path.home() / 'AppData' / 'Local' / 'Programs' / 'antigravity' / 'resources' / 'bin' / 'language_server.exe'
KEEPER = Path.home() / 'AppData' / 'Local' / 'CodexGuard' / 'antigravity-patch-keeper.ps1'
IMAGE_BASE = 0x140000000


def load_patch(stem):
    spec = importlib.util.spec_from_file_location('patch_' + stem.replace('-', '_'), ROOT / (stem + '.py'))
    if spec is None:
        raise SystemExit('%s.py missing' % stem)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def keeper_lock(keeper=KEEPER):
    """Resolve the Keeper's locked candidate to its patch layers and spans.

    A candidate is produced by one generator, or by a layer stacked on an earlier
    candidate. Layers are followed by matching each generator's SOURCE against the
    previous OUTPUT, ending at the generator whose SOURCE is the Keeper original.
    """
    text = keeper.read_text(encoding='utf-8-sig')
    values = {}
    for key in ('OriginalSha', 'CandidateSha', 'CandidateExe'):
        m = re.search(r"^\$%s\s*=\s*'([^']+)'" % key, text, re.M)
        if not m:
            raise SystemExit('keeper lock missing $%s' % key)
        values[key] = m.group(1)
    candidate = Path(values['CandidateExe'])
    version = candidate.parent.name.removeprefix('build-')
    by_output = {}
    for path in sorted(ROOT.glob('patch-%s*.py' % version)):
        mod = load_patch(path.stem)
        if not hasattr(mod, 'OUTPUT'):
            continue
        by_output[mod.OUTPUT.resolve()] = mod
    layers = []
    want = candidate.resolve()
    while want in by_output:
        mod = by_output.pop(want)
        layers.append(mod)
        want = mod.SOURCE.resolve()
    if not layers:
        raise SystemExit('no patch generator produces %s' % candidate.name)
    root_mod = layers[-1]
    if root_mod.SOURCE_SHA.lower() != values['OriginalSha'].lower():
        raise SystemExit('patch chain for %s does not start at the keeper original' % candidate.name)
    if hasattr(root_mod, 'summary') or hasattr(root_mod, 'LEDGER'):
        ledger_path = getattr(layers[0], 'LEDGER', candidate.with_name('port-build.json'))
        size = ledger_path.stat().st_size
        with ledger_path.open('rb') as stream:
            raw = stream.read(size + 1)
        if len(raw) != size:
            raise ValueError('composite patch ledger changed during read')
        ledger = json.loads(raw)
        if (ledger['version'] != version or ledger['source_sha256'].lower() != values['OriginalSha'].lower()
                or ledger['candidate_sha256'].lower() != values['CandidateSha'].lower()):
            raise ValueError('composite patch ledger differs from the keeper lock')
        with root_mod.SOURCE.open('rb') as stream:
            dos = stream.read(64)
            pe_position = struct.unpack_from('<I', dos, 60)[0]
            if dos[:2] != b'MZ' or pe_position > ledger['size'] - 24:
                raise ValueError('composite source has an invalid PE header')
            stream.seek(pe_position)
            coff = stream.read(24)
            header_size = pe_position + 24 + struct.unpack_from('<H', coff, 20)[0] + 40 * struct.unpack_from('<H', coff, 6)[0]
            if coff[:4] != b'PE\0\0' or header_size > ledger['size']:
                raise ValueError('composite PE sections exceed the source')
            stream.seek(0)
            header = stream.read(header_size)
        if len(header) != header_size:
            raise ValueError('composite PE header read was incomplete')
        base, to_offset, to_address = root_mod.v.pe(header)
        if base != IMAGE_BASE:
            raise ValueError('composite image base differs from the runtime reader')
        section_count = struct.unpack_from('<H', coff, 6)[0]
        optional_size = struct.unpack_from('<H', coff, 20)[0]
        section_table = pe_position + 24 + optional_size
        first_raw = min(struct.unpack_from('<I', header, section_table + 40 * index + 20)[0]
                        for index in range(section_count))
        def to_memory(position):
            return IMAGE_BASE + position if position < first_raw else to_address(position)
        def from_memory(address):
            return address - IMAGE_BASE if IMAGE_BASE <= address < IMAGE_BASE + first_raw else to_offset(address)
        spans, end = [], 0
        for row in ledger['before_after']:
            position = int(row['offset'], 16)
            before, after = bytes.fromhex(row['before']), bytes.fromhex(row['after'])
            if not before or len(before) != len(after) or position < end or position + len(after) > ledger['size']:
                raise ValueError('composite patch ledger has invalid or overlapping spans')
            spans.append((to_memory(position), len(after)))
            end = position + len(after)
        if not spans:
            raise ValueError('composite patch ledger has no spans')
        return (version, candidate, root_mod.SOURCE, values['CandidateSha'].lower(),
                values['OriginalSha'].lower(), spans, from_memory)
    spans = []
    for mod in layers:
        if hasattr(mod, 'PATCH_LO'):
            spans.append((mod.PATCH_LO, mod.PATCH_HI - mod.PATCH_LO))
            spans.append((mod.LOGIN_VA, len(mod.LOGIN_NEW)))
        else:
            spans.append((mod.PRE_LO, mod.PRE_HI - mod.PRE_LO))
            spans.append((mod.POST_LO, mod.POST_HI - mod.POST_LO))
    return (version, candidate, root_mod.SOURCE, values['CandidateSha'].lower(),
            values['OriginalSha'].lower(), spans, root_mod.va2off)


VERSION, CANDIDATE, ORIGINAL, CANDIDATE_SHA, ORIGINAL_SHA, SPANS, VA2OFF = keeper_lock()
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
LIST_MODULES_ALL = 0x03


def hash_file(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def ls_process():
    for p in psutil.process_iter(['pid', 'name', 'exe', 'create_time']):
        try:
            if (p.info['name'] or '').lower() == 'language_server.exe':
                return p
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            pass
    return None


def task_logs():
    root = Path.home() / '.gemini' / 'antigravity' / 'brain'
    out = {}
    if not root.is_dir():
        return out
    for p in root.glob('*/.system_generated/tasks/task-*.log'):
        try:
            st = p.stat()
        except OSError:
            continue
        out[str(p)] = {'size': st.st_size, 'mtime': st.st_mtime_ns}
    return out


def wal_sizes():
    root = Path.home() / '.gemini' / 'antigravity' / 'conversations'
    out = {}
    if not root.is_dir():
        return out
    for p in root.glob('*.db-wal'):
        try:
            out[str(p)] = p.stat().st_size
        except OSError:
            continue
    return out


class PatchTracker:
    def __init__(self):
        self._disk_key = None
        self._disk_sha = None
        self._candidate_spans = self._read_spans(CANDIDATE)
        self._original_spans = self._read_spans(ORIGINAL)
        self._kernel32 = None
        self._psapi = None
        if sys.platform == 'win32':
            self._kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
            self._psapi = ctypes.WinDLL('psapi', use_last_error=True)
            self._kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            self._kernel32.OpenProcess.restype = wintypes.HANDLE
            self._kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, wintypes.LPCVOID, wintypes.LPVOID, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
            self._kernel32.ReadProcessMemory.restype = wintypes.BOOL
            self._kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            self._psapi.EnumProcessModulesEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.HMODULE), wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.DWORD]
            self._psapi.EnumProcessModulesEx.restype = wintypes.BOOL

    @staticmethod
    def _read_spans(path):
        out = []
        with path.open('rb') as f:
            for va, size in SPANS:
                f.seek(VA2OFF(va))
                data = f.read(size)
                if len(data) != size:
                    raise ValueError('patch span read was incomplete')
                out.append(data)
        return out

    def disk(self):
        try:
            st = INSTALL.stat()
        except OSError:
            return {'state': 'missing', 'sha256': None}
        key = (st.st_size, st.st_mtime_ns)
        if key != self._disk_key:
            try:
                self._disk_sha = hash_file(INSTALL)
            except OSError:
                self._disk_sha = None
            self._disk_key = key
        sha = self._disk_sha
        if sha == CANDIDATE_SHA:
            state = 'candidate'
        elif sha == ORIGINAL_SHA:
            state = 'original'
        else:
            state = 'unknown' if sha else 'unreadable'
        return {'state': state, 'sha256': sha, 'size': st.st_size, 'mtime_ns': st.st_mtime_ns}

    def loaded(self):
        rows = []
        if sys.platform != 'win32' or self._kernel32 is None:
            return [{'state': 'unsupported'}]
        for p in psutil.process_iter(['pid', 'name', 'exe', 'create_time']):
            try:
                info = p.info
                if (info.get('name') or '').lower() != 'language_server.exe':
                    continue
                exe = (info.get('exe') or '').lower()
                if 'antigravity' not in exe:
                    continue
                row = {'pid': p.pid, 'create_time': info.get('create_time'), 'exe': info.get('exe')}
                handle = self._kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, p.pid)
                if not handle:
                    row['state'] = 'unreadable'
                    row['error'] = f'OpenProcess:{ctypes.get_last_error()}'
                    rows.append(row)
                    continue
                try:
                    modules = (wintypes.HMODULE * 1024)()
                    needed = wintypes.DWORD()
                    if not self._psapi.EnumProcessModulesEx(handle, modules, ctypes.sizeof(modules), ctypes.byref(needed), LIST_MODULES_ALL):
                        row['state'] = 'unreadable'
                        row['error'] = f'EnumProcessModulesEx:{ctypes.get_last_error()}'
                        rows.append(row)
                        continue
                    base = ctypes.cast(modules[0], ctypes.c_void_p).value
                    image = []
                    for va, size in SPANS:
                        buf = (ctypes.c_ubyte * size)()
                        got = ctypes.c_size_t()
                        if not self._kernel32.ReadProcessMemory(handle, base + va - IMAGE_BASE, buf, size, ctypes.byref(got)) or got.value != size:
                            row['error'] = f'ReadProcessMemory:{ctypes.get_last_error()}@{va:#x}'
                            break
                        image.append(bytes(buf))
                    if 'error' in row:
                        row['state'] = 'unreadable'
                    else:
                        if image == self._candidate_spans:
                            row['state'] = 'candidate'
                        elif image == self._original_spans:
                            row['state'] = 'original'
                        else:
                            row['state'] = 'other'
                        row['version'] = VERSION
                        row['module_base'] = hex(base)
                    rows.append(row)
                finally:
                    self._kernel32.CloseHandle(handle)
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                pass
        return rows or [{'state': 'not-running'}]

    def snapshot(self):
        return {'disk_patch': self.disk(), 'loaded_patch': self.loaded()}


def snapshot(p, tracker):
    io = p.io_counters()
    return {'pid': p.pid, 'create_time': p.create_time(), 'write_bytes': io.write_bytes,
            'read_bytes': io.read_bytes, 'task_logs': task_logs(), 'wals': wal_sizes(),
            'patch': tracker.snapshot()}


def public_sample(sample):
    return {
        'pid': sample['pid'],
        'create_time': sample['create_time'],
        'write_bytes': sample['write_bytes'],
        'read_bytes': sample['read_bytes'],
        'task_log_count': len(sample['task_logs']),
        'task_log_total_bytes': sum(v['size'] for v in sample['task_logs'].values()),
        'wal_count': len(sample['wals']),
        'wal_total_bytes': sum(sample['wals'].values()),
        'patch': sample['patch'],
    }


def diff(a, b, seconds):
    dw = b['write_bytes'] - a['write_bytes']
    logs_a, logs_b = a['task_logs'], b['task_logs']
    grown = [{'path': Path(k).name, 'from': logs_a[k]['size'], 'to': logs_b[k]['size'],
              'delta': logs_b[k]['size'] - logs_a[k]['size']}
             for k in logs_b if k in logs_a and logs_b[k]['size'] > logs_a[k]['size']]
    new = [{'path': Path(k).name, 'size': logs_b[k]['size']} for k in logs_b if k not in logs_a]
    wal_delta = sum(v - a['wals'].get(k, 0) for k, v in b['wals'].items())
    final_content = sum(l['delta'] for l in grown) + sum(n['size'] for n in new)
    return {'window_seconds': seconds, 'ls_write_bytes': dw,
            'task_log_final_content_bytes': final_content, 'task_logs_grown': grown,
            'task_logs_new': new, 'wal_delta_bytes': wal_delta}


def main():
    seconds = int(sys.argv[1]) if sys.argv[1:] else 90
    tracker = PatchTracker()
    p = ls_process()
    if p is None:
        print(json.dumps({'error': 'language_server.exe not running', 'patch': tracker.snapshot()}))
        raise SystemExit(1)
    started = time.monotonic()
    a = snapshot(p, tracker)
    time.sleep(seconds)
    elapsed = time.monotonic() - started
    p2 = ls_process()
    if p2 is None or p2.pid != p.pid or p2.create_time() != a['create_time']:
        print(json.dumps({'error': 'language_server process changed during window', 'window_seconds': elapsed,
                          'samples': [public_sample(a), {'patch': tracker.snapshot()}]}, ensure_ascii=True, indent=1))
        raise SystemExit(2)
    b = snapshot(p2, tracker)
    result = diff(a, b, elapsed)
    result['samples'] = [public_sample(a), public_sample(b)]
    print(json.dumps(result, ensure_ascii=True, indent=1))


if __name__ == '__main__':
    main()
