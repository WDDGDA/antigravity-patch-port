import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

PAGE_OLD = b'PRAGMA page_size = 32768'
PAGE_NEW = b'PRAGMA page_size = 4096 '
JOURNAL_LIMIT_PRAGMA = b'PRAGMA journal_size_limit = 67108864'
WAL_AUTOCHECKPOINT_PRAGMA = b'PRAGMA wal_autocheckpoint = 3800'

TICKER_1S_NS = 1_000_000_000
TICKER_TARGETS_NS = {
    '4s': 4_000_000_000,
    '2s': 2_000_000_000,
}

X86_TICKER_OLD = b'\xb8' + struct.pack('<I', TICKER_1S_NS)

CLEARCUT_SUFFIXES = (
    'clearcut.(*Client).Log',
    'telemetryclient.(*AntigravityClient).logSanitized',
    'language_server.(*Server).handleUpstreamClearcutForwarding',
)

L14B_SUFFIXES = (
    'artifacts.WriteTranscriptChunks',
    'artifacts.(*TranscriptAppender).Append',
)

L14E_SUFFIXES = (
    'interceptor.(*CsrfInterceptor).authorize',
    'codeassistclient.printDebugInfoFields',
)

L15_SUFFIXES = (
    'trajectorystore.(*SqliteStore).StepCacheTTL-fm',
    'trajectorystore.(*SqliteStore).GenMetadataCacheTTL-fm',
)

TARGET_ALIASES = {
    'telemetryclient.(*AntigravityClient).logSanitized': (
        'telemetryclient.(*AntigravityClient).logSanitized',
        'telemetryclient.(*AntigravityClient).log',
    ),
    'backend/local/local.(*Backend).SearchConversations': (
        'backend/local/local.(*Backend).SearchConversations',
        'language_server.(*Server).SearchConversations',
    ),
    'jetbox_summaries_store.(*Store).flushBatchWithFinal': (
        'jetbox_summaries_store.(*Store).flushBatchWithFinal',
        'jetbox_summaries_store.(*Store).flushBatch',
    ),
    'language_server.(*Server).postAuthInit.func6.1': (
        'language_server.(*Server).postAuthInit.func6.1',
        'language_server.(*Server).postAuthInit.func5.1',
    ),
}

TARGET_SUFFIXES = (
    'authclient.NewAuthClient',
    'task.(*taskImpl).LogProgress',
    'fs.Path.ReadFile',
    'fs.Path.AppendFile',
    'fs.Path.WriteFile',
    'jetbox_summaries_store.(*Store).persist',
    'jetbox_summaries_store.(*Store).flushBatchWithFinal',
    'jetbox_summaries_store.(*Store).putSummary',
    'jetbox_summaries_store.(*Store).DeleteSummary',
    'jetbox_summaries_store.detectDroppedMetadataFields',
    'dbtrajectory.setPageSizeAndWAL',
    'jetbox_summaries_store.(*Store).Start.func1',
    'time.NewTicker',
    'clearcut.(*Client).Log',
    'telemetryclient.(*AntigravityClient).logSanitized',
    'language_server.(*Server).handleUpstreamClearcutForwarding',
    'backend/local/local.(*Backend).SearchConversations',
    'language_server.(*Server).maybeInitConversationSearch',
    'language_server.(*Server).postAuthInit.func6.1',
    'dbtrajectory.configureSQLiteConn',
    'dbtrajectory.(*dbTrajectory).SetStep',
    'dbtrajectory.(*stepCache).SetStep',
    'dbtrajectory.(*sqliteStore).saveStepToDB',
    'dbtrajectory.(*dbTrajectory).AppendGeneratorMetadata',
    'internal.PruneGeneratorMetadata',
    'dbtrajectory.(*sqliteStore).SetGenMetadata',
    'google3/third_party/golang/protobuf/v2/proto/proto.Clone',
    'artifacts.WriteTranscriptChunks',
    'artifacts.(*TranscriptAppender).Append',
    'dbtrajectory.openSQLiteStore',
    'interceptor.(*CsrfInterceptor).authorize',
    'codeassistclient.printDebugInfoFields',
    'trajectorystore.(*SqliteStore).StepCacheTTL-fm',
    'trajectorystore.(*SqliteStore).GenMetadataCacheTTL-fm',
)

NATIVE_RETIREMENT_PROBES = (
    'tools.(*taskLogWriter).flush',
    'fs.(*BattleModeFS).AppendFile',
    'utils.ensureAgentAPIShim',
    'utils.hasValidAgentAPIShim',
    'summarystore.(*StoreClient).ScheduleSync',
    'summarystore.(*StoreClient).UpsertBatch',
    'summarystore.(*StoreClient).Upsert',
    'trajectorystore.(*SqliteStore).creationOptions',
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_default_binary() -> Path:
    env_override = os.environ.get('AGY_LS_PATH', '').strip()
    if env_override:
        p = Path(env_override).expanduser()
        if not p.is_file():
            raise FileNotFoundError(f'AGY_LS_PATH points to non-existent file: {p}')
        return p

    candidates = [
        Path('/Applications/Antigravity.app/Contents/Resources/bin'),
        Path.home() / 'Applications/Antigravity.app/Contents/Resources/bin',
    ]
    for folder in candidates:
        if not folder.is_dir():
            continue
        for item in sorted(folder.iterdir()):
            if item.is_file() and item.name.startswith('language_server') and '.bak' not in item.name:
                return item
    raise FileNotFoundError(
        'Could not auto-detect language_server binary under /Applications/Antigravity.app; '
        'pass --binary explicitly or set AGY_LS_PATH.'
    )


def parse_macho_slices(data: bytes) -> list[dict]:
    magic = struct.unpack_from('>I', data, 0)[0]
    if magic in (0xCAFEBABE, 0xCAFEBABF):
        nfat = struct.unpack_from('>I', data, 4)[0]
        slices = []
        cursor = 8
        for _ in range(nfat):
            if magic == 0xCAFEBABE:
                cputype, _cpusubtype, offset, size, _align = struct.unpack_from('>IIIII', data, cursor)
                cursor += 20
            else:
                cputype, _cpusubtype, offset, size, _align, _reserved = struct.unpack_from('>IIQQII', data, cursor)
                cursor += 32
            arch = 'arm64' if cputype == 0x0100000C else ('x86_64' if cputype == 0x01000007 else hex(cputype))
            slices.append({'arch': arch, 'offset': offset, 'size': size})
        return slices
    le_magic = struct.unpack_from('<I', data, 0)[0]
    if le_magic == 0xFEEDFACF:
        cputype = struct.unpack_from('<I', data, 4)[0]
        arch = 'arm64' if cputype == 0x0100000C else ('x86_64' if cputype == 0x01000007 else hex(cputype))
        return [{'arch': arch, 'offset': 0, 'size': len(data)}]
    if data[:2] == b'MZ':
        return [{'arch': 'pe-x86_64', 'offset': 0, 'size': len(data)}]
    raise ValueError('Unsupported binary header magic.')


def parse_macho_sections(slice_bytes: bytes) -> list[dict]:
    if slice_bytes[:2] == b'MZ':
        peoff = struct.unpack_from('<I', slice_bytes, 0x3C)[0]
        opt = peoff + 24
        base = struct.unpack_from('<Q', slice_bytes, opt + 24)[0]
        secdir = opt + struct.unpack_from('<H', slice_bytes, peoff + 20)[0]
        nsec = struct.unpack_from('<H', slice_bytes, peoff + 6)[0]
        sections = []
        for i in range(nsec):
            o = secdir + 40 * i
            name = slice_bytes[o:o + 8].rstrip(b'\0').decode('ascii', 'replace')
            vsize, rva, rawsize, raw = struct.unpack_from('<IIII', slice_bytes, o + 8)
            sections.append({'seg': 'PE', 'sect': name, 'addr': base + rva, 'size': vsize, 'offset': raw, 'rawsize': rawsize})
        return sections
    ncmds = struct.unpack_from('<I', slice_bytes, 16)[0]
    cursor = 32
    sections = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', slice_bytes, cursor)
        if cmd == 0x19:
            segname = slice_bytes[cursor + 8:cursor + 24].rstrip(b'\0').decode('ascii', 'replace')
            nsects = struct.unpack_from('<I', slice_bytes, cursor + 64)[0]
            sec_cursor = cursor + 72
            for _ in range(nsects):
                sectname = slice_bytes[sec_cursor:sec_cursor + 16].rstrip(b'\0').decode('ascii', 'replace')
                addr, size, offset = struct.unpack_from('<QQI', slice_bytes, sec_cursor + 32)
                sections.append({'seg': segname, 'sect': sectname, 'addr': addr, 'size': size, 'offset': offset, 'rawsize': size})
                sec_cursor += 80
        cursor += cmdsize
    return sections


def va_to_offset(sections: list[dict], va: int):
    for s in sections:
        if s['addr'] <= va < s['addr'] + s['rawsize'] and s['offset'] > 0:
            return s['offset'] + (va - s['addr'])
    return None


def offset_to_va(sections: list[dict], off: int):
    for s in sections:
        if s['offset'] > 0 and s['offset'] <= off < s['offset'] + s['rawsize']:
            return s['addr'] + (off - s['offset'])
    return None


def parse_go_pclntab(slice_bytes: bytes, sections: list[dict]) -> dict:
    u32 = lambda o: struct.unpack_from('<I', slice_bytes, o)[0]
    u64 = lambda o: struct.unpack_from('<Q', slice_bytes, o)[0]
    header = -1
    for s in sections:
        if s['sect'] in ('__gopclntab', '.rdata', '.data', '__rodata'):
            for magic_hex in ('f1ffffff00000108', 'f1ffffff00000408'):
                pos = slice_bytes.find(bytes.fromhex(magic_hex), s['offset'], s['offset'] + s['rawsize'])
                if pos >= 0:
                    header = pos
                    break
            if header >= 0:
                break
    if header < 0:
        for magic_hex in ('f1ffffff00000108', 'f1ffffff00000408'):
            pos = slice_bytes.find(bytes.fromhex(magic_hex))
            if pos >= 0:
                header = pos
                break
    if header < 0:
        return {}
    nfunc = u64(header + 8)
    text_start = u64(header + 24)
    names = header + u64(header + 32)
    pctab = header + u64(header + 56)
    pcln = header + u64(header + 64)
    if text_start == 0:
        header_va = offset_to_va(sections, header)
        if header_va is not None:
            needle = struct.pack('<Q', header_va)
            mod = 0
            while True:
                mod = slice_bytes.find(needle, mod)
                if mod < 0:
                    break
                if u64(mod + 8) == offset_to_va(sections, names) and u64(mod + 80) == offset_to_va(sections, pctab):
                    text_start = u64(mod + 176)
                    break
                mod += 1
    funcs = {}
    for i in range(nfunc):
        entry_rel = u32(pcln + i * 8)
        end_rel = u32(pcln + (i + 1) * 8)
        foff = pcln + u32(pcln + i * 8 + 4)
        noff = names + u32(foff + 4)
        end_str = slice_bytes.find(b'\0', noff)
        if end_str < 0:
            continue
        try:
            name = slice_bytes[noff:end_str].decode('utf-8')
        except UnicodeDecodeError:
            continue
        funcs[name] = (text_start + entry_rel, text_start + end_rel, foff)
    return funcs


def find_arm64_ticker_hits(slice_bytes: bytes, fn_start_off: int, fn_end_off: int, target_ns: int) -> list[tuple]:
    hits = []
    target_lo = target_ns & 0xFFFF
    target_hi = (target_ns >> 16) & 0xFFFF
    for pos in range(fn_start_off, fn_end_off - 4, 4):
        ins1, ins2 = struct.unpack_from('<II', slice_bytes, pos)
        rd1 = ins1 & 0x1F
        rd2 = ins2 & 0x1F
        if rd1 != rd2:
            continue
        if (ins1 & 0x7F800000) == 0x52800000 and (ins2 & 0x7F800000) == 0x72800000:
            hw1 = (ins1 >> 21) & 0x3
            imm1 = (ins1 >> 5) & 0xFFFF
            hw2 = (ins2 >> 21) & 0x3
            imm2 = (ins2 >> 5) & 0xFFFF
            val = (imm1 << (hw1 * 16)) | (imm2 << (hw2 * 16))
            if val == TICKER_1S_NS and {hw1, hw2} == {0, 1}:
                new_imm1 = target_lo if hw1 == 0 else target_hi
                new_imm2 = target_lo if hw2 == 0 else target_hi
                new_ins1 = (ins1 & ~(0xFFFF << 5)) | (new_imm1 << 5)
                new_ins2 = (ins2 & ~(0xFFFF << 5)) | (new_imm2 << 5)
                hits.append((pos, struct.pack('<II', ins1, ins2), struct.pack('<II', new_ins1, new_ins2)))
    return hits


def count_tail_padding(slice_bytes: bytes, arch: str, fn_lo, fn_hi) -> int:
    if fn_lo is None or fn_hi is None or fn_hi <= fn_lo:
        return 0
    pad = 0
    if arch in ('x86_64', 'pe-x86_64'):
        cur = fn_hi - 1
        while cur >= fn_lo and slice_bytes[cur] == 0xCC:
            pad += 1
            cur -= 1
        return pad
    if arch == 'arm64':
        aligned_end = fn_hi - ((fn_hi - fn_lo) % 4)
        cur = aligned_end - 4
        while cur >= fn_lo:
            insn = struct.unpack_from('<I', slice_bytes, cur)[0]
            if insn in (0x00000000, 0xD503201F):
                pad += 4
                cur -= 4
            else:
                break
        return pad
    return 0


def lookup_symbol(funcs: dict, suffix: str, sections: list[dict], slice_offset: int) -> dict:
    candidates = TARGET_ALIASES.get(suffix, (suffix,))
    rows = []
    for cand in candidates:
        rows = [(name, bounds) for name, bounds in funcs.items() if name.endswith(cand)]
        if rows:
            break
    if len(rows) == 1:
        name, (entry, end, _foff) = rows[0]
        f_off = va_to_offset(sections, entry)
        return {
            'full_name': name,
            'entry_va': hex(entry),
            'end_va': hex(end),
            'size': end - entry,
            'file_offset': hex(slice_offset + f_off) if f_off is not None else None,
        }
    return {'matches': len(rows)}


def read_prologues(matched_funcs: dict, suffixes: tuple[str, ...], slice_bytes: bytes, sections: list[dict], slice_offset: int, width: int = 12) -> dict:
    out = {}
    for sfx in suffixes:
        info = matched_funcs.get(sfx, {})
        if 'entry_va' in info:
            lo = va_to_offset(sections, int(info['entry_va'], 16))
            if lo is not None:
                out[sfx] = {
                    'entry_va': info['entry_va'],
                    'file_offset': hex(slice_offset + lo),
                    'prologue_hex': slice_bytes[lo:lo + width].hex(),
                }
    return out


def analyze_slice(slice_bytes: bytes, arch: str, slice_offset: int, ticker_mode: str = '4s') -> dict:
    sections = parse_macho_sections(slice_bytes)
    funcs = parse_go_pclntab(slice_bytes, sections)

    matched_funcs = {sfx: lookup_symbol(funcs, sfx, sections, slice_offset) for sfx in TARGET_SUFFIXES}
    retirement_probes = {sfx: lookup_symbol(funcs, sfx, sections, slice_offset) for sfx in NATIVE_RETIREMENT_PROBES}

    patches = []
    page_hits = [m.start() for m in re.finditer(re.escape(PAGE_OLD), slice_bytes)]
    page_already = [m.start() for m in re.finditer(re.escape(PAGE_NEW), slice_bytes)]
    if len(page_hits) == 1:
        pos = page_hits[0]
        patches.append({
            'layer': 'page_size_4096',
            'file_offset': slice_offset + pos,
            'va': hex(offset_to_va(sections, pos) or 0),
            'before': PAGE_OLD.hex(),
            'after': PAGE_NEW.hex(),
        })
    elif len(page_hits) > 1:
        raise ValueError(f'PRAGMA page_size = 32768 matched {len(page_hits)} times in {arch}; refusing ambiguous patch.')

    target_ns = TICKER_TARGETS_NS[ticker_mode]
    x86_ticker_new = b'\xb8' + struct.pack('<I', target_ns)
    ticker_info = matched_funcs.get('jetbox_summaries_store.(*Store).Start.func1', {})
    tail_pad_bytes = 0
    ticker_already = False
    if 'entry_va' in ticker_info:
        entry_va = int(ticker_info['entry_va'], 16)
        end_va = int(ticker_info['end_va'], 16)
        fn_lo = va_to_offset(sections, entry_va)
        fn_hi = va_to_offset(sections, end_va)
        tail_pad_bytes = count_tail_padding(slice_bytes, arch, fn_lo, fn_hi)
        if fn_lo is not None and fn_hi is not None:
            if arch in ('x86_64', 'pe-x86_64'):
                t_hits = [p for p in range(fn_lo, fn_hi - 5) if slice_bytes[p:p + 5] == X86_TICKER_OLD]
                if len(t_hits) == 1:
                    patches.append({
                        'layer': f'ticker_{ticker_mode}',
                        'file_offset': slice_offset + t_hits[0],
                        'va': hex(offset_to_va(sections, t_hits[0]) or 0),
                        'before': X86_TICKER_OLD.hex(),
                        'after': x86_ticker_new.hex(),
                    })
                elif len(t_hits) == 0:
                    for ns in TICKER_TARGETS_NS.values():
                        if slice_bytes.find(b'\xb8' + struct.pack('<I', ns), fn_lo, fn_hi) >= 0:
                            ticker_already = True
            elif arch == 'arm64':
                arm_hits = find_arm64_ticker_hits(slice_bytes, fn_lo, fn_hi, target_ns)
                if len(arm_hits) == 1:
                    pos, before_b, after_b = arm_hits[0]
                    patches.append({
                        'layer': f'ticker_{ticker_mode}',
                        'file_offset': slice_offset + pos,
                        'va': hex(offset_to_va(sections, pos) or 0),
                        'before': before_b.hex(),
                        'after': after_b.hex(),
                    })

    j_hits = [m.start() for m in re.finditer(re.escape(JOURNAL_LIMIT_PRAGMA), slice_bytes)]
    l14d_30s_hits = []
    open_info = matched_funcs.get('dbtrajectory.openSQLiteStore', {})
    if 'entry_va' in open_info:
        lo = va_to_offset(sections, int(open_info['entry_va'], 16))
        hi = va_to_offset(sections, int(open_info['end_va'], 16))
        if lo is not None and hi is not None:
            imm30s = struct.pack('<Q', 30_000_000_000)
            pos = lo
            while True:
                pos = slice_bytes.find(imm30s, pos, hi)
                if pos < 0:
                    break
                l14d_30s_hits.append(hex(slice_offset + pos))
                pos += 1

    recon_anchors = {
        'journal_size_limit_pragma': {
            'count': len(j_hits),
            'matches': [
                {'file_offset': hex(slice_offset + p), 'va': hex(offset_to_va(sections, p) or 0)}
                for p in j_hits[:8]
            ],
            'wal_autocheckpoint_3800_present': slice_bytes.find(WAL_AUTOCHECKPOINT_PRAGMA) >= 0,
        },
        'start_func1_tail_padding_bytes': tail_pad_bytes,
        'can_fit_15b_trampoline': tail_pad_bytes >= 15,
        'ticker_already_patched': ticker_already,
        'l2_native_retired': (
            'entry_va' in retirement_probes.get('tools.(*taskLogWriter).flush', {})
            and 'entry_va' in retirement_probes.get('fs.(*BattleModeFS).AppendFile', {})
        ),
        'l14c_native_retired': 'entry_va' in retirement_probes.get('utils.hasValidAgentAPIShim', {}),
        'l4b_upsert_batch_present': 'entry_va' in retirement_probes.get('summarystore.(*StoreClient).UpsertBatch', {}),
        'l4b_legacy_upsert_deleted': 'entry_va' not in retirement_probes.get('summarystore.(*StoreClient).Upsert', {}),
        'l15_creation_options_present': 'entry_va' in retirement_probes.get('trajectorystore.(*SqliteStore).creationOptions', {}),
        'l14d_open_sqlite_30s_imm64_offsets': l14d_30s_hits,
        'clearcut_prologues': read_prologues(matched_funcs, CLEARCUT_SUFFIXES, slice_bytes, sections, slice_offset, 8),
        'l14b_prologues': read_prologues(matched_funcs, L14B_SUFFIXES, slice_bytes, sections, slice_offset, 12),
        'l14e_prologues': read_prologues(matched_funcs, L14E_SUFFIXES, slice_bytes, sections, slice_offset, 12),
        'l15_ttl_prologues': read_prologues(matched_funcs, L15_SUFFIXES, slice_bytes, sections, slice_offset, 16),
    }

    unique_hits = sum(1 for v in matched_funcs.values() if 'entry_va' in v)
    return {
        'arch': arch,
        'slice_offset': slice_offset,
        'slice_size': len(slice_bytes),
        'total_go_functions': len(funcs),
        'matched_target_count': unique_hits,
        'total_target_count': len(TARGET_SUFFIXES),
        'target_functions': matched_funcs,
        'native_retirement_probes': retirement_probes,
        'recon_anchors': recon_anchors,
        'page_size_already_patched': len(page_already) == 1 and len(page_hits) == 0,
        'patches': patches,
    }


def ensure_not_running(binary_path: Path) -> None:
    if sys.platform == 'darwin':
        res = subprocess.run(['pgrep', '-f', binary_path.name], capture_output=True, text=True)
        if res.returncode == 0 and res.stdout.strip():
            self_pids = {str(os.getpid()), str(os.getppid())}
            pids = [p.strip() for p in res.stdout.strip().splitlines() if p.strip() and p.strip() not in self_pids]
            if pids:
                raise RuntimeError(
                    f'{binary_path.name} is currently running (PIDs: {pids}); '
                    'quit Antigravity before applying or rolling back.'
                )


def codesign_mac(binary_path: Path) -> str:
    if sys.platform != 'darwin':
        return 'skipped (non-macOS host)'
    subprocess.run(['codesign', '--force', '--sign', '-', str(binary_path)], check=True, capture_output=True, text=True)
    subprocess.run(['codesign', '--verify', '--verbose=2', str(binary_path)], check=True, capture_output=True, text=True)
    return 'codesigned and verified'


def atomic_write(target_path: Path, content: bytes) -> None:
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(dir=target_path.parent, prefix='.' + target_path.name + '.stage-', delete=False) as f:
            temp_path = Path(f.name)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(temp_path, target_path.stat().st_mode)
        os.replace(temp_path, target_path)
        temp_path = None
    finally:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description='Antigravity 2.41.1 / 2.40.0 L15 macOS Mach-O/Go recon and safe baseline patcher')
    parser.add_argument('mode', choices=('preview', 'apply', 'rollback'))
    parser.add_argument('--binary', type=Path, default=None)
    parser.add_argument('--ticker', choices=('4s', '2s'), default='4s')
    args = parser.parse_args()

    binary_path = (args.binary or find_default_binary()).resolve()
    backup_path = binary_path.with_name(binary_path.name + '.original.bak')

    if args.mode == 'rollback':
        ensure_not_running(binary_path)
        if not backup_path.exists():
            raise FileNotFoundError(f'Backup file not found: {backup_path}')
        orig_bytes = backup_path.read_bytes()
        atomic_write(binary_path, orig_bytes)
        sign_status = codesign_mac(binary_path)
        print(json.dumps({
            'mode': 'rollback',
            'binary': str(binary_path),
            'restored_sha256': sha256_bytes(binary_path.read_bytes()),
            'codesign': sign_status,
        }, indent=2))
        return

    raw = binary_path.read_bytes()
    slices = parse_macho_slices(raw)
    reports = []
    all_patches = []
    for s in slices:
        sub = raw[s['offset']:s['offset'] + s['size']]
        rep = analyze_slice(sub, s['arch'], s['offset'], ticker_mode=args.ticker)
        reports.append(rep)
        all_patches.extend(rep['patches'])

    summary = {
        'mode': args.mode,
        'ticker_mode': args.ticker,
        'binary': str(binary_path),
        'source_sha256': sha256_bytes(raw),
        'size': len(raw),
        'slices': reports,
        'total_patch_spans': len(all_patches),
    }

    if args.mode == 'preview':
        print(json.dumps(summary, indent=2))
        return

    ensure_not_running(binary_path)
    if not all_patches:
        raise RuntimeError('No unpatched target spans found (binary may already be patched or incompatible).')

    if not backup_path.exists():
        atomic_write(backup_path, raw)
        if sha256_bytes(backup_path.read_bytes()) != summary['source_sha256']:
            raise RuntimeError('Backup verification failed.')

    candidate = bytearray(raw)
    all_patches.sort(key=lambda item: item['file_offset'])
    for p in all_patches:
        off = p['file_offset']
        before = bytes.fromhex(p['before'])
        after = bytes.fromhex(p['after'])
        if candidate[off:off + len(before)] != before:
            raise RuntimeError(f'Baseline mismatch at offset {off:#x}')
        candidate[off:off + len(after)] = after

    restored = bytearray(candidate)
    for p in all_patches:
        off = p['file_offset']
        before = bytes.fromhex(p['before'])
        restored[off:off + len(before)] = before
    if bytes(restored) != raw:
        raise RuntimeError('Inverse restoration check failed.')

    atomic_write(binary_path, bytes(candidate))
    sign_status = codesign_mac(binary_path)
    summary['candidate_pre_sign_sha256'] = sha256_bytes(bytes(candidate))
    summary['final_disk_sha256'] = sha256_bytes(binary_path.read_bytes())
    summary['backup_path'] = str(backup_path)
    summary['codesign'] = sign_status
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
