import hashlib
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

ROOT = Path(__file__).parent
ORIGINAL = ROOT / 'build-2.15.0' / 'language_server.original.backup.exe'
CANDIDATE = ROOT / 'build-2.15.0' / 'language_server.candidate.exe'
ORIGINAL_SHA = '3f1d5996fe3af7c2556db7f580b76b4231857a5b20d53e90b2c4135f75a297a3'
CANDIDATE_SHA = '8cb37445d81a3d92bb9ed11d86ff1b2126aba4b030bcb516bf23fb333b142bbc'
IMAGE_BASE = 0x140000000
LOG_START = 0x141040DA0
LOG_END = 0x141041040
ISLAND = 0x141040EC1
DEAD_END = 0x141040F46
CALL = 0x141040F2B
CALL_RET = 0x141040F30
APPEND = 0x1408E45A0
EPILOGUE = 0x141040F8B
WRITE_CALL = 0x141040F86
WRITE = 0x1408E4440


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def pe(data):
    u16 = lambda o: struct.unpack_from('<H', data, o)[0]
    u32 = lambda o: struct.unpack_from('<I', data, o)[0]
    u64 = lambda o: struct.unpack_from('<Q', data, o)[0]
    peoff = u32(0x3C)
    opt = peoff + 24
    base = u64(opt + 24)
    secdir = opt + u16(peoff + 20)
    sections = []
    for i in range(u16(peoff + 6)):
        o = secdir + 40 * i
        name = data[o:o + 8].rstrip(b'\0').decode('ascii', 'replace')
        vsize, rva, rawsize, raw = struct.unpack_from('<IIII', data, o + 8)
        sections.append((name, rva, vsize, raw, rawsize))
    def off(va):
        r = va - base
        for _name, rva, _vsize, raw, rawsize in sections:
            if rva <= r < rva + rawsize:
                return raw + r - rva
        raise AssertionError(f'unmapped VA {va:#x}')
    def va(offset):
        for _name, rva, _vsize, raw, rawsize in sections:
            if raw <= offset < raw + rawsize:
                return base + rva + offset - raw
        raise AssertionError(f'unmapped file offset {offset:#x}')
    return base, off, va


def go_metadata(data, off, va):
    u32 = lambda o: struct.unpack_from('<I', data, o)[0]
    u64 = lambda o: struct.unpack_from('<Q', data, o)[0]
    header = data.find(bytes.fromhex('f1ffffff00000108'))
    assert header >= 0
    nfunc = u64(header + 8)
    names = header + u64(header + 32)
    pctab = header + u64(header + 56)
    pcln = header + u64(header + 64)
    needle = struct.pack('<Q', va(header))
    module = 0
    while True:
        module = data.find(needle, module)
        assert module >= 0
        if u64(module + 8) == va(names) and u64(module + 80) == va(pctab):
            break
        module += 1
    text = u64(module + 176)
    gofunc = off(u64(module + 0x158))
    funcs = {}
    for i in range(nfunc):
        entry = u32(pcln + i * 8)
        foff = pcln + u32(pcln + i * 8 + 4)
        noff = names + u32(foff + 4)
        end = data.find(b'\0', noff)
        if end < 0:
            continue
        try:
            name = data[noff:end].decode('utf-8')
        except UnicodeDecodeError:
            continue
        funcs[name] = (text + entry, text + u32(pcln + (i + 1) * 8), foff)
    return pctab, gofunc, funcs


def uvarint(data, offset):
    value = shift = 0
    while True:
        b = data[offset]
        offset += 1
        value |= (b & 0x7F) << shift
        if not b & 0x80:
            return value, offset
        shift += 7


def pc_table(data, pctab, start, rel):
    offset, pc, value, first, rows = pctab + rel, start, -1, True, []
    while True:
        delta, offset = uvarint(data, offset)
        if delta == 0 and not first:
            return rows
        value += (delta >> 1) ^ -(delta & 1)
        span, offset = uvarint(data, offset)
        rows.append((pc, pc + span, value))
        pc += span
        first = False


def value_at(rows, pc):
    for left, right, value in rows:
        if left <= pc < right:
            return value
    raise AssertionError(f'no pcdata at {pc:#x}')


def func_maps(data, pctab, gofunc, entry, foff):
    header = struct.unpack_from('<10I4B', data, foff)
    npc, nfuncdata = header[7], data[foff + 43]
    pcs = [struct.unpack_from('<I', data, foff + 44 + i * 4)[0] for i in range(npc)]
    funcdata = [struct.unpack_from('<I', data, foff + 44 + npc * 4 + i * 4)[0] for i in range(nfuncdata)]
    stackmaps = []
    for rel in funcdata[:2]:
        if rel == 0xFFFFFFFF:
            stackmaps.append([])
            continue
        offset = gofunc + rel
        count, bits = struct.unpack_from('<ii', data, offset)
        stride = (bits + 7) // 8
        stackmaps.append([bytes(data[offset + 8 + i * stride:offset + 8 + (i + 1) * stride]) for i in range(count)])
    return header, [pc_table(data, pctab, entry, rel) for rel in pcs], stackmaps


def main():
    failures = []
    def check(condition, message):
        if not condition:
            failures.append(message)
    original = ORIGINAL.read_bytes()
    candidate = CANDIDATE.read_bytes()
    check(sha(ORIGINAL) == ORIGINAL_SHA, 'original SHA mismatch')
    check(sha(CANDIDATE) == CANDIDATE_SHA, 'candidate SHA mismatch')
    check(len(original) == len(candidate), 'size changed')
    base, off, va = pe(original)
    check(base == IMAGE_BASE, 'image base changed')
    changed = [i for i, (a, b) in enumerate(zip(original, candidate)) if a != b]
    lo, hi = off(ISLAND), off(DEAD_END)
    check(bool(changed), 'no byte changes')
    check(changed and min(changed) >= lo and max(changed) < hi, 'diff escaped append-only dead region')
    check(original[:lo] == candidate[:lo] and original[hi:] == candidate[hi:], 'outside bytes changed')
    check(candidate[lo + 116:hi] == b'\xCC' * (hi - lo - 116), 'unused island bytes are not INT3')
    call = candidate[off(CALL):off(CALL + 5)]
    check(call[:1] == b'\xE8' and CALL + 5 + struct.unpack_from('<i', call, 1)[0] == APPEND, 'AppendFile call target mismatch')
    jump = candidate[off(CALL_RET):off(CALL_RET + 5)]
    check(jump[:1] == b'\xE9' and CALL_RET + 5 + struct.unpack_from('<i', jump, 1)[0] == EPILOGUE, 'epilogue jump target mismatch')
    slots = b''.join(b'\x4c\x89\x4c\x24' + bytes([slot]) for slot in (0x50, 0x58, 0x60, 0x68, 0x70, 0x78))
    check(slots in candidate[lo:hi], 'GC-safe local slot initialization missing')
    check(b'\x4c\x89\x4c\x24\x80' not in candidate[lo:hi], 'signed disp8 stack corruption pattern present')
    original_write = original[off(WRITE_CALL):off(WRITE_CALL + 5)]
    check(original_write[:1] == b'\xE8' and WRITE_CALL + 5 + struct.unpack_from('<i', original_write, 1)[0] == WRITE, 'original WriteFile call identity mismatch')
    check(candidate[off(WRITE_CALL):off(WRITE_CALL + 5)] == original_write, 'replace-path WriteFile call changed')
    pctab, gofunc, funcs = go_metadata(original, off, va)
    log_name = 'google3/third_party/gemini_coder/framework/task/task.(*taskImpl).LogProgress'
    append_name = 'google3/third_party/jetski/fs/fs.Path.AppendFile'
    check(log_name in funcs and append_name in funcs, 'required Go functions missing')
    if log_name in funcs:
        entry, end, foff = funcs[log_name]
        header, pcs, maps = func_maps(original, pctab, gofunc, entry, foff)
        check(entry == LOG_START and end == LOG_END, 'LogProgress bounds changed')
        check(value_at(pc_table(original, pctab, entry, header[4]), CALL_RET - 1) == 144, 'call pcsp is not 144')
        check(value_at(pcs[1], CALL_RET - 1) == 3, 'call ret-1 does not select map3')
        check(len(maps[1]) > 3 and maps[1][3] == b'\x02', 'LogProgress map3 local bitmap is not 02')
        check(value_at(pcs[1], EPILOGUE) == 2, 'epilogue pcdata map changed')
    if append_name in funcs:
        entry, _end, foff = funcs[append_name]
        _header, _pcs, maps = func_maps(original, pctab, gofunc, entry, foff)
        check(maps[0] and maps[0][0] == b'\xCC', 'AppendFile argument bitmap is not cc')
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    calls = [(ins.address, ins.mnemonic, ins.op_str) for ins in md.disasm(candidate[lo:hi], ISLAND) if ins.mnemonic in ('call', 'jmp')]
    check((CALL, 'call', hex(APPEND)) in calls, f'disassembly missing AppendFile call: {calls}')
    check((CALL_RET, 'jmp', hex(EPILOGUE)) in calls, f'disassembly missing epilogue jump: {calls}')
    print(f'original_sha256={sha(ORIGINAL)}')
    print(f'candidate_sha256={sha(CANDIDATE)}')
    print(f'changed_bytes={len(changed)} diff_file={min(changed):#x}..{max(changed):#x}' if changed else 'changed_bytes=0')
    print(f'call_ret={CALL_RET:#x} pcdata=map3 local_bitmap=02 pcsp=144 append_arg_bitmap=cc')
    if failures:
        for failure in failures:
            print(f'FAIL: {failure}', file=sys.stderr)
        return 1
    print('PASS')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
