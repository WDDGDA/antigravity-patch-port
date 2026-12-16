import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('metadata_reader_verify_2411', ROOT / 'verify-2.15.0.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

BUILD = ROOT / 'build-2.41.1'
ORIGINAL = BUILD / 'language_server.original.exe'
CANDIDATE = BUILD / 'language_server.candidate-l15.exe'
LEDGER = BUILD / 'port-build.json'
STATIC_OUT = BUILD / 'port-static.json'

SOURCE_SHA = '2785daf651946782e1831d1ca6e4ad27ade7ce709c6a31a6cdfd430d3259f9e8'
CANDIDATE_SHA = '8867ed9b422e971823c68266b33b11e2783d9f5cdb5ac6f20e2715c38ff48f12'
SOURCE_SIZE = 239346328
EXPECTED_RANGES = 45
EXPECTED_PRAGMA = b'PRAGMA journal_size_limit = 67108864; PRAGMA wal_autocheckpoint = 3800'
EXPECTED_GEN_TTL_NS = 600_000_000_000
EXPECTED_STEP_TTL_NS = 1_800_000_000_000
EXPECTED_IDLE_NS = 1_800_000_000_000
EXPECTED_TICKER_NS = 2_000_000_000
STORE_RTYPE_VA = 0x14bb5bb38
DBTRAJ_RTYPE_VA = 0x14ba90940


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_func(funcs, suffix):
    matches = [(nm, row) for nm, row in funcs.items() if nm.endswith(suffix)]
    assert len(matches) == 1, f'expected unique symbol for {suffix}, got {len(matches)}'
    return matches[0]


def pc_span(data, pctab, entry, relative):
    cur = pctab + relative
    pc = entry
    while True:
        shift = 0
        val = 0
        while True:
            b = data[cur]
            cur += 1
            val |= (b & 0x7f) << shift
            if not (b & 0x80):
                break
            shift += 7
        if val == 0 and pc != entry:
            return pctab + relative, cur
        shift = 0
        delta = 0
        while True:
            b = data[cur]
            cur += 1
            delta |= (b & 0x7f) << shift
            if not (b & 0x80):
                break
            shift += 7
        pc += delta


def runtime_pc_table(data, off_fn, va_fn, pctab, entry, relative):
    return v.pc_table(data, off_fn(va_fn(pctab) + relative), entry, 0)


def pctab_slice_bounds(data, pctab_va):
    needle = struct.pack('<Q', pctab_va)
    pos = 0
    hits = []
    while True:
        idx = data.find(needle, pos)
        if idx == -1:
            break
        ln, cap = struct.unpack_from('<QQ', data, idx + 8)
        if 0x1000000 < ln < 0x20000000 and ln == cap:
            hits.append((pctab_va, pctab_va + ln))
        pos = idx + 1
    assert len(hits) == 1, f'expected unique pctab slice, got {len(hits)}'
    return hits[0]


def find_reloc_collisions(data, off_fn, va_fn, ranges):
    pe_off = struct.unpack_from('<I', data, 0x3C)[0]
    nsec = struct.unpack_from('<H', data, pe_off + 6)[0]
    opt_sz = struct.unpack_from('<H', data, pe_off + 20)[0]
    opt_off = pe_off + 24
    first_raw = min(struct.unpack_from('<I', data, opt_off + opt_sz + i * 40 + 20)[0] for i in range(nsec))
    reloc_rva, reloc_sz = struct.unpack_from('<II', data, opt_off + 112 + 5 * 8)
    reloc_off = off_fn(0x140000000 + reloc_rva)
    va_spans = [
        (
            (0x140000000 + pos if pos < first_raw else va_fn(pos)),
            (0x140000000 + pos if pos < first_raw else va_fn(pos)) + len(after),
        )
        for pos, _, after in ranges
    ]
    collisions = []
    total = 0
    pos = reloc_off
    end = reloc_off + reloc_sz
    while pos + 8 <= end:
        page_rva, blk_sz = struct.unpack_from('<II', data, pos)
        if blk_sz < 8:
            break
        for i in range(8, blk_sz, 2):
            entry = struct.unpack_from('<H', data, pos + i)[0]
            rtype = entry >> 12
            if rtype == 0:
                continue
            total += 1
            rva = page_rva + (entry & 0xFFF)
            r_lo = 0x140000000 + rva
            r_hi = r_lo + (8 if rtype == 10 else 4)
            for s_lo, s_hi in va_spans:
                if max(r_lo, s_lo) < min(r_hi, s_hi):
                    collisions.append((hex(r_lo), hex(s_lo), hex(s_hi)))
        pos += blk_sz
    return total, collisions


def section_headers(data):
    pe_off = struct.unpack_from('<I', data, 0x3C)[0]
    nsec = struct.unpack_from('<H', data, pe_off + 6)[0]
    opt_sz = struct.unpack_from('<H', data, pe_off + 20)[0]
    dir_off = pe_off + 24 + opt_sz
    out = {}
    for i in range(nsec):
        o = dir_off + 40 * i
        name = data[o:o + 8].rstrip(b'\0').decode('ascii', 'replace')
        vsize, rva, rawsize, raw = struct.unpack_from('<IIII', data, o + 8)
        chars = struct.unpack_from('<I', data, o + 36)[0]
        out[name] = {'vsize': vsize, 'rva': rva, 'rawsize': rawsize, 'raw': raw, 'chars': chars}
    return out


def verify_l1_login(cand, orig, off_fn, funcs, md):
    _, (entry, end, _) = unique_func(funcs, 'authclient.NewAuthClient')
    comp_va = unique_func(funcs, 'codeassistclient.NewCompositeTokenStorage')[1][0]
    insns = list(md.disasm(cand[off_fn(entry):off_fn(end)], entry))
    calls = [i for i in insns if i.mnemonic == 'call' and i.operands and i.operands[0].type == X86_OP_IMM and i.operands[0].imm == comp_va]
    assert len(calls) == 2
    for rel, call_ins in zip((0x4d7, 0x6a5), calls):
        site = entry + rel
        assert orig[off_fn(site):off_fn(site) + 8] == bytes.fromhex('0fb69424d9010000')
        assert cand[off_fn(site):off_fn(site) + 8] == bytes.fromhex('ba01000000909090')
        assert cand[off_fn(site + 8):off_fn(site + 8) + 7] == bytes.fromhex('88942430010000')
        li = next(idx for idx, ins in enumerate(insns) if ins.address == site)
        ci = next(idx for idx, ins in enumerate(insns) if ins.address == call_ins.address)
        seg = insns[li:ci + 1]
        assert sum(1 for ins in seg if ins.mnemonic == 'movzx' and ins.op_str == 'r9d, byte ptr [rsp + 0x130]') == 1


def verify_l2_native_logprogress(cand, orig, off_fn, funcs, md):
    _, (entry, end, _) = unique_func(funcs, 'task.(*taskImpl).LogProgress')
    assert end - entry == 608
    assert cand[off_fn(entry):off_fn(end)] == orig[off_fn(entry):off_fn(end)]
    stat_va = unique_func(funcs, 'fs.Path.Stat')[1][0]
    read_va = unique_func(funcs, 'fs.Path.ReadFile')[1][0]
    write_va = unique_func(funcs, 'fs.Path.WriteFile')[1][0]
    append_va = unique_func(funcs, 'fs.Path.AppendFile')[1][0]
    insns = list(md.disasm(cand[off_fn(entry):off_fn(end)], entry))
    call_tgts = {i.operands[0].imm for i in insns if i.mnemonic == 'call' and i.operands and i.operands[0].type == X86_OP_IMM}
    assert {stat_va, append_va, write_va}.issubset(call_tgts)
    assert read_va not in call_tgts
    _, (flush_e, flush_end, _) = unique_func(funcs, 'tools.(*taskLogWriter).flush')
    _, (wait_e, wait_end, _) = unique_func(funcs, 'tools.(*runningCommand).waitInBackground.func1')
    unique_func(funcs, 'fs.(*BattleModeFS).AppendFile')
    wait_calls = {i.operands[0].imm for i in md.disasm(cand[off_fn(wait_e):off_fn(wait_end)], wait_e)
                  if i.mnemonic == 'call' and i.operands and i.operands[0].type == X86_OP_IMM}
    assert flush_e in wait_calls
    flush_insns = list(md.disasm(cand[off_fn(flush_e):off_fn(flush_end)], flush_e))
    assert any(i.mnemonic == 'xor' and i.op_str == 'r8d, 1' for i in flush_insns)


def verify_l3_grep(cand, orig, off_fn, va_fn, pctab, gofunc, funcs, md):
    _, (entry, end, rec) = unique_func(funcs, 'handlers.(*GrepHandler).grepLineToResult')
    assert end - entry == 928
    pre_insns = list(md.disasm(cand[off_fn(entry + 0x150):off_fn(entry + 0x180)], entry + 0x150))
    post_insns = list(md.disasm(cand[off_fn(entry + 0x1a0):off_fn(entry + 0x214)], entry + 0x1a0))
    assert sum(i.size for i in pre_insns) == 0x30
    assert sum(i.size for i in post_insns) == 0x74
    orig_tgt = (entry + 0x175) + 5 + struct.unpack_from('<i', orig, off_fn(entry + 0x175) + 1)[0]
    moved_calls = [i for i in pre_insns if i.mnemonic == 'call' and i.operands and i.operands[0].type == X86_OP_IMM]
    assert len(moved_calls) == 1 and moved_calls[0].operands[0].imm == orig_tgt
    h, pcs, _ = v.func_maps(cand, pctab, gofunc, entry, rec)
    pcsp = v.pc_table(cand, pctab, entry, h[4])
    for rows in [pcsp] + pcs:
        assert v.value_at(rows, entry + 0x175 + 4) == v.value_at(rows, moved_calls[0].address + 4)


def verify_l4a_persist(cand, orig, off_fn, va_fn, pctab, gofunc, funcs, md):
    _, (pe, pend, prec) = unique_func(funcs, 'jetbox_summaries_store.(*Store).persist')
    assert cand[off_fn(pe + 0xd8)] == orig[off_fn(pe + 0xd8)] == 0xc3
    assert cand[off_fn(pe + 0x1b6)] == orig[off_fn(pe + 0x1b6)] == 0xc3
    want_calls = {
        unique_func(funcs, 'runtime.newobject')[1][0],
        unique_func(funcs, 'fs.Path.ReadFile')[1][0],
        unique_func(funcs, 'google3/third_party/golang/protobuf/v2/proto/proto.Unmarshal')[1][0],
        unique_func(funcs, 'google3/third_party/golang/protobuf/v2/proto/proto.Equal')[1][0],
        unique_func(funcs, 'google3/third_party/golang/protobuf/v2/proto/proto.Marshal')[1][0],
        unique_func(funcs, 'fs.Path.Dir')[1][0],
        unique_func(funcs, 'fs.Path.MkdirAll')[1][0],
        unique_func(funcs, 'fs.Path.AtomicWrite')[1][0],
        funcs['errors.Is'][0],
    }
    found_calls = set()
    all_ops = []
    for lo, hi in ((pe + 0x032, pe + 0x0d7), (pe + 0x0d9, pe + 0x1b5), (pe + 0x1b7, pe + 0x281)):
        insns = list(md.disasm(cand[off_fn(lo):off_fn(hi)], lo))
        assert sum(i.size for i in insns) == hi - lo
        all_ops.extend(insns)
        for i in insns:
            if i.mnemonic == 'call' and i.operands and i.operands[0].type == X86_OP_IMM:
                found_calls.add(i.operands[0].imm)
    assert found_calls == want_calls, (len(found_calls), len(want_calls))
    assert any('[rdx + 0x90]' in i.op_str for i in all_ops) and any('[rdx + 0xa8]' in i.op_str for i in all_ops)
    ph, ppcs, pmaps = v.func_maps(cand, pctab, gofunc, pe, prec)
    assert struct.unpack_from('<I', cand, prec + 44 + 8)[0] == 0
    idx = v.value_at(ppcs[1], pe + 0x050)
    assert idx >= 0 and pmaps[0][idx] == b'\x0d' and pmaps[1][idx] == b'\x01'
    for i in all_ops:
        if i.mnemonic == 'call':
            assert v.value_at(ppcs[1], i.address + i.size - 1) == idx


def verify_store_and_dbtraj_rtypes(cand, off_fn):
    p = off_fn(STORE_RTYPE_VA)
    size, ptrdata, _, _, _, _, kind = struct.unpack_from('<QQIBBBB', cand, p)
    _, gcdata_va, _, _ = struct.unpack_from('<QQii', cand, p + 24)
    assert (size, ptrdata, kind & 31) == (0x1b8, 0x1a8, 25)
    w_idx = 0x180 // 8
    assert ((cand[off_fn(gcdata_va) + w_idx // 8] >> (w_idx % 8)) & 1) == 0
    _, f_ptr, f_len, _ = struct.unpack_from('<QQQQ', cand, p + 48)
    f_offs = [struct.unpack_from('<Q', cand, off_fn(f_ptr + i * 24) + 16)[0] for i in range(f_len)]
    assert not any(0x181 <= o < 0x188 for o in f_offs)
    assert not any(0x1a9 <= o < 0x1b0 for o in f_offs)

    dp = off_fn(DBTRAJ_RTYPE_VA)
    dsize, dptr, _, _, _, _, dkind = struct.unpack_from('<QQIBBBB', cand, dp)
    _, dgcdata_va, _, _ = struct.unpack_from('<QQii', cand, dp + 24)
    assert (dsize, dptr, dkind & 31) == (136, 120, 25)
    assert (cand[off_fn(dgcdata_va)] & 1) == 0
    _, df_ptr, df_len, _ = struct.unpack_from('<QQQQ', cand, dp + 48)
    df_pairs = [
        (
            struct.unpack_from('<Q', cand, off_fn(df_ptr + i * 24) + 16)[0],
            struct.unpack_from('<Q', cand, off_fn(struct.unpack_from('<Q', cand, off_fn(df_ptr + i * 24) + 8)[0]))[0],
        )
        for i in range(df_len)
    ]
    assert (0x00, 1) in df_pairs and (0x08, 8) in df_pairs
    assert not any(0x01 <= o < 0x08 for o, _ in df_pairs)
    assert (0x40, 1) in df_pairs and (0x80, 1) in df_pairs


def verify_l6_l14a_flush_batch(cand, orig, off_fn, va_fn, pctab, gofunc, funcs, md, pctab_lo, pctab_hi):
    _, (te, _, _) = unique_func(funcs, 'jetbox_summaries_store.(*Store).Start.func1')
    t_ins = list(md.disasm(cand[off_fn(te + 0x6f):off_fn(te + 0x79)], te + 0x6f))
    assert len(t_ins) == 2 and t_ins[0].mnemonic == 'mov' and t_ins[0].operands[1].imm == EXPECTED_TICKER_NS
    assert t_ins[1].mnemonic == 'call' and t_ins[1].operands[0].imm == unique_func(funcs, 'time.NewTicker')[1][0]

    _, (fe, fend, frec) = unique_func(funcs, 'jetbox_summaries_store.(*Store).flushBatchWithFinal')
    assert (fe, fend) == (0x1436bfe80, 0x1436c17c0)
    orig_insns = list(md.disasm(orig[off_fn(fe):off_fn(fend)], fe))
    cand_insns = list(md.disasm(cand[off_fn(fe):off_fn(fend)], fe))
    assert sum(i.size for i in cand_insns) == fend - fe
    boundaries = {i.address for i in cand_insns}
    for i in cand_insns:
        if (i.mnemonic.startswith('j') or i.mnemonic == 'call') and i.operands and i.operands[0].type == X86_OP_IMM:
            t = i.operands[0].imm
            if fe <= t < fend:
                assert t in boundaries, f'branch lands off instruction boundary: {hex(i.address)} -> {hex(t)}'

    orig_call_tgts = [i.operands[0].imm for i in orig_insns if i.mnemonic == 'call' and i.operands and i.operands[0].type == X86_OP_IMM]
    cand_call_insns = [i for i in cand_insns if i.mnemonic == 'call' and i.operands and i.operands[0].type == X86_OP_IMM]
    cand_call_tgts = [i.operands[0].imm for i in cand_call_insns]
    assert cand_call_tgts == orig_call_tgts, f'call sequence changed: {len(cand_call_tgts)} vs {len(orig_call_tgts)}'

    oh = struct.unpack_from('<10I4B', orig, frec)
    ch = struct.unpack_from('<10I4B', cand, frec)
    assert oh[7] == ch[7] == 4
    orig_tables = [v.pc_table(orig, pctab, fe, oh[4]), v.pc_table(orig, pctab, fe, oh[5]), v.pc_table(orig, pctab, fe, oh[6])]
    cand_tables = [runtime_pc_table(cand, off_fn, va_fn, pctab, fe, ch[4]),
                   runtime_pc_table(cand, off_fn, va_fn, pctab, fe, ch[5]),
                   runtime_pc_table(cand, off_fn, va_fn, pctab, fe, ch[6])]
    for i in range(4):
        orig_tables.append(v.pc_table(orig, pctab, fe, struct.unpack_from('<I', orig, frec + 44 + i * 4)[0]))
        cand_tables.append(runtime_pc_table(cand, off_fn, va_fn, pctab, fe, struct.unpack_from('<I', cand, frec + 44 + i * 4)[0]))

    orig_call_insns = [i for i in orig_insns if i.mnemonic == 'call' and i.operands and i.operands[0].type == X86_OP_IMM]
    for oi, ci in zip(orig_call_insns, cand_call_insns):
        for t_idx in (0, 3, 4, 5, 6):
            want = v.value_at(orig_tables[t_idx], oi.address + oi.size - 1)
            got = v.value_at(cand_tables[t_idx], ci.address + ci.size - 1)
            assert got == want, f'call {hex(oi.address)}->{hex(ci.address)} table {t_idx}: {got} != {want}'

    rels = [ch[4], ch[5], ch[6]] + [struct.unpack_from('<I', cand, frec + 44 + i * 4)[0] for i in range(4)]
    for rel in rels:
        t_va = va_fn(pctab) + rel
        assert pctab_lo <= t_va < pctab_hi

    code_text = '\n'.join(f'{i.mnemonic} {i.op_str}' for i in cand_insns)
    assert '0x7ffe0320' in code_text
    assert '0x1c200' in code_text
    assert '0x1c160' in code_text
    assert '[rdx + 0x181]' in code_text
    assert '[rax + 0x181]' in code_text
    assert '[rsi + 0x181]' in code_text
    assert '[r10 + 0x1a9]' in code_text
    assert '[r10 + 0x1ac]' in code_text
    assert '[rdx + 0x40]' in code_text

    site1a_insns = [i for i in cand_insns if fe + 0x0f6 <= i.address < fe + 0x145]
    site1a_ops = [(i.address - fe, i.mnemonic, i.op_str) for i in site1a_insns]
    assert site1a_ops[:8] == [
        (0x0f6, 'lea', 'rcx, [rdx + 0x1a8]'),
        (0x0fd, 'mov', 'r9d, dword ptr [0x7ffe0320]'),
        (0x105, 'cmp', 'byte ptr [rcx + 3], 0'),
        (0x109, 'jne', hex(fe + 0x113)),
        (0x10b, 'mov', 'dword ptr [rcx + 4], r9d'),
        (0x10f, 'mov', 'byte ptr [rcx + 3], 1'),
        (0x113, 'xor', 'edi, edi'),
        (0x115, 'cmp', 'byte ptr [rbp + 0x18], 0'),
    ], site1a_ops[:8]
    assert site1a_ops[8:] == [
        (0x119, 'jne', hex(fe + 0x138)),
        (0x11b, 'cmp', 'byte ptr [rcx + 2], 0'),
        (0x11f, 'jne', hex(fe + 0x138)),
        (0x121, 'cmp', 'qword ptr [rdx + 0x40], 0'),
        (0x126, 'jne', hex(fe + 0x138)),
        (0x128, 'mov', 'r8d, r9d'),
        (0x12b, 'sub', 'r8d, dword ptr [rcx + 4]'),
        (0x12f, 'cmp', 'r8d, 0x1c200'),
        (0x136, 'jb', hex(fe + 0x13e)),
        (0x138, 'inc', 'edi'),
        (0x13a, 'mov', 'byte ptr [rcx + 2], 0'),
        (0x13e, 'mov', 'byte ptr [rdx + 0x181], dil'),
    ], site1a_ops[8:]
    decoded_threshold = site1a_insns[15].operands[1].imm
    assert decoded_threshold == 115200
    site1a_by_va = {i.address: i for i in site1a_insns}
    for final in (0, 1):
        for fd in (0, 1):
            for rc in (0, 1):
                for el in (0, decoded_threshold - 1, decoded_threshold):
                    pc = fe + 0x113
                    edi = 0
                    force_disk = fd
                    do_disk = -1
                    zf = cf = False
                    for _ in range(32):
                        if pc == fe + 0x145:
                            break
                        ins = site1a_by_va[pc]
                        nxt = pc + ins.size
                        if ins.mnemonic == 'xor' and ins.op_str == 'edi, edi':
                            edi = 0
                        elif ins.mnemonic == 'cmp' and ins.op_str == 'byte ptr [rbp + 0x18], 0':
                            zf = (final == 0)
                        elif ins.mnemonic == 'cmp' and ins.op_str == 'byte ptr [rcx + 2], 0':
                            zf = (force_disk == 0)
                        elif ins.mnemonic == 'cmp' and ins.op_str == 'qword ptr [rdx + 0x40], 0':
                            zf = (rc == 0)
                        elif ins.mnemonic == 'cmp' and ins.op_str.startswith('r8d, '):
                            thr = ins.operands[1].imm
                            cf = (el < thr)
                            zf = (el == thr)
                        elif ins.mnemonic == 'jne':
                            if not zf:
                                nxt = ins.operands[0].imm
                        elif ins.mnemonic == 'jb':
                            if cf:
                                nxt = ins.operands[0].imm
                        elif ins.mnemonic == 'inc' and ins.op_str == 'edi':
                            edi += 1
                        elif ins.mnemonic == 'mov' and ins.op_str == 'byte ptr [rcx + 2], 0':
                            force_disk = 0
                        elif ins.mnemonic == 'mov' and ins.op_str == 'byte ptr [rdx + 0x181], dil':
                            do_disk = edi & 0xff
                        pc = nxt
                    want = 1 if (final or fd or rc != 0 or el >= 115200) else 0
                    assert do_disk == want and (force_disk == 0 if want else force_disk == fd)

    return len(cand_call_insns)


def verify_l7_l8_l9(cand, orig, off_fn, pctab, funcs, md):
    _, (job_e, job_end, _) = unique_func(funcs, 'exebox.startNewJob')
    found_2800 = 0
    for ins in md.disasm(cand[off_fn(job_e):off_fn(job_end)], job_e):
        if ins.mnemonic == 'lea' and len(ins.operands) == 2 and ins.operands[1].type == X86_OP_MEM and ins.operands[1].mem.base == X86_REG_RIP:
            t_va = ins.address + ins.size + ins.operands[1].mem.disp
            try:
                t_off = off_fn(t_va)
            except AssertionError:
                continue
            if cand[t_off:t_off + 0x90] == b'\x00' * 16 + b'\x00\x28\x00\x00' + b'\x00' * (0x90 - 20):
                found_2800 += 1
    assert found_2800 == 1

    _, (op_e, op_end, _) = unique_func(funcs, 'net.(*OpError).Temporary')
    op_insns = list(md.disasm(cand[off_fn(op_e + 0x2c):off_fn(op_e + 0x5b)], op_e + 0x2c))
    assert sum(i.size for i in op_insns) == 0x5b - 0x2c
    assert any(i.mnemonic == 'sub' and '0x2745' in i.op_str for i in op_insns)

    for suffix, expected_hex in (
        ('wireless/android/play/playlog/go/clearcut.(*Client).Log', 'c30f1f4000'),
        ('telemetry/client/telemetryclient.(*AntigravityClient).logSanitized', 'c30f1f00'),
        ('language_server/language_server.(*Server).handleUpstreamClearcutForwarding', 'c30f1f8000000000'),
    ):
        _, (e, _, rec) = unique_func(funcs, suffix)
        exp = bytes.fromhex(expected_hex)
        assert cand[off_fn(e):off_fn(e) + len(exp)] == exp
        pcsp = v.pc_table(cand, pctab, e, struct.unpack_from('<10I4B', cand, rec)[4])
        assert v.value_at(pcsp, e) == 0


def verify_l10_opt2(cand, orig, off_fn, va_fn, funcs, md):
    secs = section_headers(cand)
    for suffix, rel, exp in (
        ('local.(*Backend).SearchConversations', 0x8d, bytes.fromhex('31c9')),
        ('language_server.(*Server).maybeInitConversationSearch', 0x8e, bytes.fromhex('31c0')),
        ('language_server.(*Server).postAuthInit.func6.1', 0x77, bytes.fromhex('31c0')),
    ):
        _, (e, _, _) = unique_func(funcs, suffix)
        assert cand[off_fn(e + rel):off_fn(e + rel) + 2] == exp

    _, (ce, cend, _) = unique_func(funcs, 'dbtrajectory.configureSQLiteConn')
    c_insns = list(md.disasm(cand[off_fn(ce):off_fn(cend)], ce))
    pragma_found = False
    for idx, ins in enumerate(c_insns):
        if ins.mnemonic == 'lea' and len(ins.operands) == 2 and ins.operands[1].type == X86_OP_MEM and ins.operands[1].mem.base == X86_REG_RIP:
            t_va = ins.address + ins.size + ins.operands[1].mem.disp
            try:
                t_off = off_fn(t_va)
            except AssertionError:
                continue
            if cand[t_off:t_off + len(EXPECTED_PRAGMA)] == EXPECTED_PRAGMA:
                pragma_found = True
                assert secs['protodes']['vsize'] >= (t_off - secs['protodes']['raw']) + len(EXPECTED_PRAGMA)
                prev_imms = [j.operands[1].imm for j in c_insns[max(0, idx - 4):idx] if j.mnemonic == 'mov' and len(j.operands) == 2 and j.operands[1].type == X86_OP_IMM]
                assert len(EXPECTED_PRAGMA) in prev_imms
    assert pragma_found


def verify_l11_l12_l13_l14(cand, orig, off_fn, va_fn, pctab, gofunc, funcs, md):
    _, (se, send, srec) = unique_func(funcs, 'dbtrajectory.(*dbTrajectory).SetStep')
    s_insns = list(md.disasm(cand[off_fn(se + 0x1a9):off_fn(se + 0x22e)], se + 0x1a9))
    assert sum(i.size for i in s_insns) == 0x22e - 0x1a9
    s_txt = '\n'.join(f'{i.mnemonic} {i.op_str}' for i in s_insns)
    assert '0x7ffe0320' in s_txt and '[rdx + 4]' in s_txt and '0x7f' in s_txt and 'setb dil' in s_txt and 'byte ptr [rax + 0x80], 1' in s_txt
    convt_va = unique_func(funcs, 'runtime.convT')[1][0]
    convt_calls = [i for i in s_insns if i.mnemonic == 'call' and i.operands and i.operands[0].type == X86_OP_IMM and i.operands[0].imm == convt_va]
    assert len(convt_calls) == 1 and convt_calls[0].address == se + 0x204
    sh, spcs, smaps = v.func_maps(cand, pctab, gofunc, se, srec)
    spcsp = v.pc_table(cand, pctab, se, sh[4])
    assert v.value_at(spcsp, se + 0x208) == 160 and v.value_at(spcs[0], se + 0x208) == -1
    assert v.value_at(spcs[1], se + 0x208) == 4 and v.value_at(spcs[2], se + 0x208) == -1 and v.value_at(spcs[3], se + 0x208) == 2
    assert smaps[0][4] == b'\x05' and smaps[1][4] == b'\x02\x01'

    _, (de, _, _) = unique_func(funcs, 'jetbox_summaries_store.detectDroppedMetadataFields')
    d_insns = list(md.disasm(cand[off_fn(de + 0x12):off_fn(de + 0x13b)], de + 0x12))
    assert sum(i.size for i in d_insns) == 0x13b - 0x12
    assert not any(i.mnemonic == 'call' for i in d_insns)
    assert any(i.mnemonic == 'repe cmpsb' or 'cmpsb' in i.mnemonic for i in d_insns)

    flush_va = unique_func(funcs, 'jetbox_summaries_store.(*Store).flushBatchWithFinal')[1][0]
    _, (pe, _, prec) = unique_func(funcs, 'jetbox_summaries_store.(*Store).putSummary')
    p_insns = list(md.disasm(cand[off_fn(pe + 0x43f):off_fn(pe + 0x45d)], pe + 0x43f))
    assert any('byte ptr [rax + 0x1aa], 1' in i.op_str for i in p_insns)
    assert any(i.address == pe + 0x450 and i.mnemonic == 'call' and i.operands[0].imm == flush_va for i in p_insns)
    _, ppcs, _ = v.func_maps(cand, pctab, gofunc, pe, prec)
    assert v.value_at(ppcs[1], pe + 0x454) == 11

    _, (del_e, _, del_rec) = unique_func(funcs, 'jetbox_summaries_store.(*Store).DeleteSummary')
    del_insns = list(md.disasm(cand[off_fn(del_e + 0x0ec):off_fn(del_e + 0x105)], del_e + 0x0ec))
    assert any('byte ptr [rax + 0x1aa], 1' in i.op_str for i in del_insns)
    assert any(i.address == del_e + 0x0fa and i.mnemonic == 'call' and i.operands[0].imm == flush_va for i in del_insns)
    _, del_pcs, _ = v.func_maps(cand, pctab, gofunc, del_e, del_rec)
    assert v.value_at(del_pcs[1], del_e + 0x0fe) == 0

    _, (ge, _, grec) = unique_func(funcs, 'dbtrajectory.(*dbTrajectory).AppendGeneratorMetadata')
    prune_va = unique_func(funcs, 'internal.PruneGeneratorMetadata')[1][0]
    g_insns = list(md.disasm(cand[off_fn(ge + 0x265):off_fn(ge + 0x2ba)], ge + 0x265))
    assert sum(i.size for i in g_insns) == 0x2ba - 0x265
    assert any(i.address == ge + 0x28e and i.mnemonic == 'call' and i.operands[0].imm == prune_va for i in g_insns)
    assert any(i.mnemonic == 'movzx' and i.op_str == 'ebx, byte ptr [rcx + 0x40]' for i in g_insns)
    assert any('byte ptr [rcx + 0x80], 1' in i.op_str for i in g_insns)
    assert cand[off_fn(ge + 0x3d3)] == 0xe8 and (ge + 0x3d8) + struct.unpack_from('<i', cand, off_fn(ge + 0x3d4))[0] == prune_va
    gh, gpcs, gmaps = v.func_maps(cand, pctab, gofunc, ge, grec)
    gpcsp = v.pc_table(cand, pctab, ge, gh[4])
    assert v.value_at(gpcsp, ge + 0x292) == 248 and v.value_at(gpcs[0], ge + 0x292) == -1
    assert v.value_at(gpcs[1], ge + 0x292) == 3 and v.value_at(gpcs[2], ge + 0x292) == -1 and v.value_at(gpcs[3], ge + 0x292) == -1
    assert v.value_at(gpcsp, ge + 0x2be) == 248 and v.value_at(gpcs[1], ge + 0x2be) == 3
    assert gmaps[0][3] == b'\x05' and gmaps[1][3] == b'\x00\x60'

    _, (w_e, _, w_rec) = unique_func(funcs, 'artifacts.WriteTranscriptChunks')
    assert cand[off_fn(w_e):off_fn(w_e) + 5] == bytes.fromhex('31c031dbc3')
    _, (a_e, _, _) = unique_func(funcs, 'artifacts.(*TranscriptAppender).Append')
    assert cand[off_fn(a_e + 0x8f):off_fn(a_e + 0x95)] == bytes.fromhex('660f1f440000')

    _, (oe, _, _) = unique_func(funcs, 'dbtrajectory.openSQLiteStore')
    o_ins = list(md.disasm(cand[off_fn(oe + 0x48a):off_fn(oe + 0x494)], oe + 0x48a))
    assert len(o_ins) == 1 and o_ins[0].mnemonic == 'movabs' and o_ins[0].operands[1].imm == EXPECTED_IDLE_NS

    _, (ce, _, _) = unique_func(funcs, 'interceptor.(*CsrfInterceptor).authorize')
    assert cand[off_fn(ce + 0xbf7):off_fn(ce + 0xbfc)] == bytes.fromhex('0f1f440000')
    _, (de2, _, drec2) = unique_func(funcs, 'codeassistclient.printDebugInfoFields')
    assert cand[off_fn(de2):off_fn(de2) + 8] == bytes.fromhex('c30f1f8000000000')
    assert v.value_at(v.pc_table(cand, pctab, de2, struct.unpack_from('<10I4B', cand, drec2)[4]), de2) == 0


def verify_native_retirements(cand, off_fn, funcs, md):
    _, (shim_e, shim_end, _) = unique_func(funcs, 'utils.ensureAgentAPIShim')
    _, (valid_e, valid_end, _) = unique_func(funcs, 'utils.hasValidAgentAPIShim')
    memeq_va = unique_func(funcs, 'runtime.memequal')[1][0]
    shim_calls = {i.operands[0].imm for i in md.disasm(cand[off_fn(shim_e):off_fn(shim_end)], shim_e)
                  if i.mnemonic == 'call' and i.operands and i.operands[0].type == X86_OP_IMM}
    valid_calls = {i.operands[0].imm for i in md.disasm(cand[off_fn(valid_e):off_fn(valid_end)], valid_e)
                   if i.mnemonic == 'call' and i.operands and i.operands[0].type == X86_OP_IMM}
    assert valid_e in shim_calls and memeq_va in valid_calls

    sched_va = unique_func(funcs, 'summarystore.(*StoreClient).ScheduleSync')[1][0]
    assert not any(nm.endswith('summarystore.(*StoreClient).Upsert') for nm in funcs)
    for fn, (fe, fend, _) in funcs.items():
        if '/jetski/' not in fn:
            continue
        buf = cand[off_fn(fe):off_fn(fend)]
        for i in range(len(buf) - 7):
            if buf[i] == 0xe8 and fe + i + 5 + struct.unpack_from('<i', buf, i + 1)[0] == sched_va:
                raise AssertionError(f'Unexpected ScheduleSync caller in {fn}')


def verify_l15_ttl(cand, orig, off_fn, va_fn, pctab, funcs, md, pctab_lo, pctab_hi):
    out_entries = {}
    for suffix, field_off, expected_ns in (
        ('trajectorystore.(*SqliteStore).StepCacheTTL-fm', 0x28, EXPECTED_STEP_TTL_NS),
        ('trajectorystore.(*SqliteStore).GenMetadataCacheTTL-fm', 0x30, EXPECTED_GEN_TTL_NS),
    ):
        nm, (entry, end, foff) = unique_func(funcs, suffix)
        assert end - entry == 32
        f_off = off_fn(entry)
        insns = list(md.disasm(cand[f_off:f_off + 32], entry))
        ops = [(ins.address - entry, ins.mnemonic, ins.op_str) for ins in insns[:6]]
        assert ops == [
            (0x00, 'mov', 'rcx, qword ptr [rdx + 8]'),
            (0x04, 'mov', f'rcx, qword ptr [rcx + {field_off:#x}]'),
            (0x08, 'test', 'rcx, rcx'),
            (0x0B, 'movabs', f'rax, {expected_ns:#x}'),
            (0x15, 'cmovg', 'rax, rcx'),
            (0x19, 'ret', ''),
        ], ops
        assert cand[f_off + 0x1A:f_off + 0x20] == b'\xcc' * 6
        decoded_imm = insns[3].operands[1].imm
        assert decoded_imm == expected_ns
        for sample in (-1_000_000_000, -1, 0, 1, 300_000_000_000, 600_000_000_000, 3_600_000_000_000):
            sim_rax = decoded_imm
            zf = sample == 0
            sf = sample < 0
            if (not zf) and (not sf):
                sim_rax = sample
            want = sample if sample > 0 else expected_ns
            assert sim_rax == want, (sample, sim_rax, want)
        hdr = struct.unpack_from('<10I4B', cand, foff)
        for rel in (hdr[4], hdr[5], hdr[6]):
            t_va = va_fn(pctab) + rel
            assert pctab_lo <= t_va < pctab_hi
        assert runtime_pc_table(cand, off_fn, va_fn, pctab, entry, hdr[4]) == [(entry, entry + 0x1A, 0)]
        fl_tbl = runtime_pc_table(cand, off_fn, va_fn, pctab, entry, hdr[5])
        ln_tbl = runtime_pc_table(cand, off_fn, va_fn, pctab, entry, hdr[6])
        assert fl_tbl[0][0] == entry and fl_tbl[-1][1] == entry + 0x1A
        assert ln_tbl[0][0] == entry and ln_tbl[-1][1] == entry + 0x1A
        out_entries[suffix] = entry

    lea_refs = {va: [] for va in out_entries.values()}
    for nm, (entry, end, _) in funcs.items():
        if '/jetski/' not in nm and '/oneharness/' not in nm:
            continue
        buf = cand[off_fn(entry):off_fn(end)]
        for i in range(len(buf) - 7):
            if buf[i] == 0x48 and buf[i + 1] == 0x8D and (buf[i + 2] & 0xC7) == 0x05:
                tgt = entry + i + 7 + struct.unpack_from('<i', buf, i + 3)[0]
                if tgt in lea_refs:
                    lea_refs[tgt].append(f'{nm.split("/")[-1]}+{i:#x}')
    for va, refs in lea_refs.items():
        assert len(refs) == 1 and refs[0].startswith('trajectorystore.(*SqliteStore).creationOptions+'), (hex(va), refs)
    _, (co_entry, _, _) = unique_func(funcs, 'trajectorystore.(*SqliteStore).creationOptions')
    co_callers = []
    for suffix in ('trajectorystore.(*SqliteStore).Load', 'trajectorystore.(*SqliteStore).Create'):
        nm, (e, end, _) = unique_func(funcs, suffix)
        buf = cand[off_fn(e):off_fn(end)]
        hits = [f'{nm.split("/")[-1]}+{i:#x}' for i in range(len(buf) - 5)
                if buf[i] == 0xe8 and e + i + 5 + struct.unpack_from('<i', buf, i + 1)[0] == co_entry]
        assert len(hits) >= 1, (suffix, hits)
        co_callers.extend(hits)
    return {
        'step_cache_ttl_fm': sorted(lea_refs[out_entries['trajectorystore.(*SqliteStore).StepCacheTTL-fm']]),
        'gen_metadata_cache_ttl_fm': sorted(lea_refs[out_entries['trajectorystore.(*SqliteStore).GenMetadataCacheTTL-fm']]),
        'creation_options_callers': sorted(co_callers),
    }


def verify_global_pctab_no_aliasing(cand, off_fn, va_fn, pctab, funcs):
    pctab_va = va_fn(pctab)
    owned_spans = []

    _, (pe, _, prec) = unique_func(funcs, 'jetbox_summaries_store.(*Store).persist')
    prel = struct.unpack_from('<I', cand, prec + 44 + 4)[0]
    ps, pe_end = pc_span(cand, pctab, pe, prel)
    owned_spans.append(('Store.persist', {prec}, va_fn(ps), va_fn(pe_end)))

    _, (fe, _, frec) = unique_func(funcs, 'jetbox_summaries_store.(*Store).flushBatchWithFinal')
    fh = struct.unpack_from('<10I4B', cand, frec)
    f_rels = [fh[4], fh[5], fh[6]] + [struct.unpack_from('<I', cand, frec + 44 + i * 4)[0] for i in range(fh[7])]
    f_spans = [pc_span(cand, pctab, fe, rel) for rel in f_rels]
    owned_spans.append(('flushBatchWithFinal', {frec}, va_fn(min(s for s, _ in f_spans)), va_fn(max(e for _, e in f_spans))))

    l15_recs = set()
    l15_va_spans = []
    for suffix in (
        'trajectorystore.(*SqliteStore).StepCacheTTL-fm',
        'trajectorystore.(*SqliteStore).GenMetadataCacheTTL-fm',
    ):
        _, (entry, _, rec) = unique_func(funcs, suffix)
        l15_recs.add(rec)
        hdr = struct.unpack_from('<10I4B', cand, rec)
        for rel in (hdr[5], hdr[6]):
            t_off = off_fn(pctab_va + rel)
            s, e = pc_span(cand, t_off, entry, 0)
            l15_va_spans.append((va_fn(s), va_fn(e)))
    owned_spans.append(('l15_flags_he', l15_recs, min(s for s, _ in l15_va_spans), max(e for _, e in l15_va_spans)))

    for nm, (_, _, rec) in funcs.items():
        hdr = struct.unpack_from('<10I4B', cand, rec)
        rels = [hdr[4], hdr[5], hdr[6]] + list(struct.unpack_from('<' + str(hdr[7]) + 'I', cand, rec + 44))
        for rel in rels:
            if not rel:
                continue
            t_va = pctab_va + rel
            for label, allowed_recs, lo, hi in owned_spans:
                if rec not in allowed_recs and lo <= t_va < hi:
                    raise AssertionError(f'PC table aliasing: {nm} references {label} [{hex(lo)}..{hex(hi)})')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=('candidate',), default='candidate', nargs='?')
    parser.add_argument('--version', choices=('2.41.1',), default='2.41.1')
    options = parser.parse_args()

    assert 'patch-2.41.1-l15' not in sys.modules and 'patch_2_41_1_l15' not in sys.modules
    original = ORIGINAL.read_bytes()
    candidate = CANDIDATE.read_bytes()
    info = json.loads(LEDGER.read_text(encoding='utf-8'))

    assert len(original) == len(candidate) == SOURCE_SIZE
    assert digest(original) == SOURCE_SHA == info['source_sha256']
    assert digest(candidate) == CANDIDATE_SHA == info['candidate_sha256']
    assert info['version'] == options.version and info['layer_count'] == 15

    ranges = [
        (int(row['offset'], 16), bytes.fromhex(row['before']), bytes.fromhex(row['after']))
        for row in info['before_after']
    ]
    assert len(ranges) == EXPECTED_RANGES, len(ranges)

    boundary = 0
    cursor = 0
    changes = 0
    restored = bytearray(candidate)
    for pos, before, after in ranges:
        assert before and len(before) == len(after) and boundary <= pos
        boundary = pos + len(after)
        assert boundary <= SOURCE_SIZE
        assert original[cursor:pos] == candidate[cursor:pos]
        assert original[pos:boundary] == before
        assert candidate[pos:boundary] == after
        restored[pos:boundary] = before
        changes += sum(a != b for a, b in zip(before, after))
        cursor = boundary
    assert original[cursor:] == candidate[cursor:]
    assert digest(bytes(restored)) == SOURCE_SHA

    assert b'PRAGMA page_size = 32768' not in candidate
    assert len([m.start() for m in re.finditer(re.escape(b'PRAGMA page_size = 4096 '), candidate)]) == 1

    base_img, off_fn, va_fn = v.pe(candidate)
    assert base_img == 0x140000000
    pctab, gofunc, funcs = v.go_metadata(candidate, off_fn, va_fn)
    pctab_lo, pctab_hi = pctab_slice_bounds(candidate, va_fn(pctab))

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True

    verify_l1_login(candidate, original, off_fn, funcs, md)
    verify_l2_native_logprogress(candidate, original, off_fn, funcs, md)
    verify_l3_grep(candidate, original, off_fn, va_fn, pctab, gofunc, funcs, md)
    verify_l4a_persist(candidate, original, off_fn, va_fn, pctab, gofunc, funcs, md)
    verify_store_and_dbtraj_rtypes(candidate, off_fn)
    flush_calls_checked = verify_l6_l14a_flush_batch(candidate, original, off_fn, va_fn, pctab, gofunc, funcs, md, pctab_lo, pctab_hi)
    verify_l7_l8_l9(candidate, original, off_fn, pctab, funcs, md)
    verify_l10_opt2(candidate, original, off_fn, va_fn, funcs, md)
    verify_l11_l12_l13_l14(candidate, original, off_fn, va_fn, pctab, gofunc, funcs, md)
    verify_native_retirements(candidate, off_fn, funcs, md)
    l15_callers = verify_l15_ttl(candidate, original, off_fn, va_fn, pctab, funcs, md, pctab_lo, pctab_hi)
    verify_global_pctab_no_aliasing(candidate, off_fn, va_fn, pctab, funcs)

    total_relocs, collisions = find_reloc_collisions(candidate, off_fn, va_fn, ranges)
    assert total_relocs > 1_000_000 and not collisions, collisions

    report = {
        'static': 'producer-checked',
        'generator_imported': False,
        'candidate_structures_independently_parsed': True,
        'version': options.version,
        'layer_count': 15,
        'source_sha256': SOURCE_SHA,
        'candidate_sha256': CANDIDATE_SHA,
        'size': SOURCE_SIZE,
        'changed_bytes': changes,
        'ranges': len(ranges),
        'restore_matches_baseline': True,
        'reloc_entries_checked': total_relocs,
        'reloc_collisions': len(collisions),
        'go_functions_scanned_for_pctab_aliasing': len(funcs),
        'pctab_aliasing_collisions': 0,
        'flush_batch_calls_metadata_verified': flush_calls_checked,
        'layers_verified': {
            'l1_login_dual_predicate': True,
            'l2_logprogress_retired_native_append': True,
            'l3_grep_windows_drive': True,
            'l4a_store_persist_dedup_and_gc_maps': True,
            'l4b_schedulesync_retired_native_sync': True,
            'l5_page_size_4096': True,
            'l6_l14a_ticker_2s_and_flush_batch_1800s': True,
            'l7_uac_breakaway_0x2800': True,
            'l8_accept_retry_wsa_10053_10054': True,
            'l9_clearcut_telemetry_disabled': True,
            'l10_fts5_disabled_and_wal_3800': True,
            'l11_l13b_setstep_stream_throttle': True,
            'l12_explicit_metadata_immediate_flush': True,
            'l13a_gen_metadata_disk_prune_scheme_a': True,
            'l14b_skip_transcript_chunks': True,
            'l14c_agentapi_bat_retired_native': True,
            'l14d_sqlite_idle_1800s': True,
            'l14e_csrf_and_debug_info_silenced': True,
            'l15_cache_ttl_600s_1800s_flags_he': True,
        },
        'l15_lea_callers': l15_callers,
        'native_behavior': 'unverified',
        'physical_write_reduction': 'unverified',
        'l15_live_600s_1800s_eviction_observation': 'unverified',
        'installed': False,
    }
    STATIC_OUT.write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
