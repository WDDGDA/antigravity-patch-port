import argparse
import bisect
import importlib.util
import json
from pathlib import Path
import re
import struct

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / 'build-2.39.0/language_server.original.exe'
OUTPUT = ROOT / 'build-2.39.0/language_server.candidate-l13.exe'
INSTALLED_SOURCE = SOURCE
SOURCE_SHA = '967e455eb334c50c37c213663dd805c78ddbf530f46c47c3ab16931541927f7c'
SOURCE_SIZE = 223221400


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


summary = load('summary_emitter', 'patch-2.39.0-summary.py')
retry = load('lock_retry_emitter', 'patch-2.39.0-lock-retry.py')
order = load('flush_order_emitter', 'patch-2.39.0-flush-order.py')
log = load('log_emitter', 'patch-2.18.1.py')
grep = load('grep_emitter', 'patch-2.18.1-grep.py')
v, PERSIST, FLUSH = summary.v, summary.PERSIST, summary.FLUSH
digest = summary.digest
LOGIN_PREV_OFFSET = 0x3e9
LOGIN_PREV_OLD = bytes.fromhex('0fb68c2441010000')
LOGIN_CURRENT_OLD = bytes.fromhex('0fb69424b9010000')
LOGIN_CURRENT_OFFSETS = (0x486, 0x64a)
LOGIN_CURRENT_SUCCESSOR = bytes.fromhex('88942428010000')
LOGIN_CURRENT_PATCH = bytes.fromhex('ba01000000909090')
log.LOGIN_NEW = LOGIN_CURRENT_PATCH
PREVIOUS_SHA = '4faa9277c25164c81036012c6aa1c8ebfa49e1aa482f51a0ba64cd5ef0bf9fd4'
PREVIOUS_SIZE = 219926168
GREP_SLOTS = {'line_ptr': 0xc0, 'line_len': 0xc8, 'base_ptr': 0xd8, 'base_len': 0xe0, 'has_base': 0xe8}


def read_image(path):
    return summary.read_image(path, SOURCE_SIZE)


def build_grep_pre():
    a = grep.Asm(grep.PRE_LO)
    a.raw('488b45 %02x' % grep.rbp(GREP_SLOTS['line_ptr']))
    a.raw('8b5d %02x' % grep.rbp(GREP_SLOTS['line_len']))
    a.raw('83fb %02x' % grep.MIN_LEN)
    a.jump('72', 'args', 1)
    a.raw('8078 01 %02x' % grep.DRIVE_COLON)
    a.jump('75', 'args', 1)
    a.raw('4883c0 %02x' % grep.SKIP)
    a.raw('83eb %02x' % grep.SKIP)
    a.mark('args')
    a.lea_rip('488d0d', grep.SEP_VA)
    a.raw('31f6')
    a.raw('8d7e01')
    a.raw('4c8d4603')
    return a.finish(grep.PRE_HI)


def build_grep_post():
    a = grep.Asm(grep.POST_LO)
    a.raw('4885db')
    a.jump('0f85', grep.ATOI_ERR, 4)
    a.raw('488b4d %02x' % grep.rbp(0x48))
    a.raw('488b55 %02x' % grep.rbp(GREP_SLOTS['line_ptr']))
    a.raw('488911')
    a.raw('488b7110')
    a.raw('4829d6')
    a.raw('48ffce')
    a.raw('48897108')
    a.raw('488945 %02x' % grep.rbp(0x30))
    a.raw('0fb655 %02x' % grep.rbp(GREP_SLOTS['has_base']))
    a.raw('84d2')
    a.jump('75', 'join', 1)
    a.raw('488b45 %02x' % grep.rbp(GREP_SLOTS['base_ptr']))
    a.raw('488b5d %02x' % grep.rbp(GREP_SLOTS['base_len']))
    a.jump('eb', grep.JOIN_MERGE, 1)
    a.mark('join')
    a.raw('488d45 %02x' % grep.rbp(0x68))
    a.raw('440f1138')
    a.raw('440f117810')
    a.raw('488b55 %02x' % grep.rbp(GREP_SLOTS['base_len']))
    a.raw('488955 %02x' % grep.rbp(0x70))
    a.raw('488b55 %02x' % grep.rbp(GREP_SLOTS['base_ptr']))
    a.raw('488955 %02x' % grep.rbp(0x68))
    a.raw('488b55 %02x' % grep.rbp(0x48))
    a.raw('488b32')
    a.raw('488b5208')
    a.raw('488955 %02x' % grep.rbp(0x80))
    a.raw('488975 %02x' % grep.rbp(0x78))
    a.raw('bb02000000')
    a.raw('89d9')
    return a.finish(grep.POST_HI)


def build_log_2_35(log_entry):
    a = log.Asm(log.PATCH_LO)
    a.raw('80bc24c000000000')
    a.j('0f84', 'append_direct')
    a.raw('488b942498000000')
    a.raw('488b02 488b5a08 488b4a10 488b7a18')
    a.raw('488bb424a0000000 4c8b8424a8000000')
    if a.pc != log_entry + 0xa2:
        raise ValueError(f'Unexpected ReadFile call PC: {a.pc - log_entry:#x}')
    a.call(log.READ)
    a.raw('4885ff')
    a.j('0f85', 'write_full')
    a.raw('483b9c24b8000000')
    a.j('0f87', 'write_full')
    a.raw('48895c2450 4889442458')
    a.raw('488b8424b0000000 488b5c2458 488b4c2450')
    if a.pc != log_entry + 0xda:
        raise ValueError(f'Unexpected memequal call PC: {a.pc - log_entry:#x}')
    a.call(log.MEMEQUAL)
    a.raw('84c0')
    a.j('0f84', 'write_full')
    a.raw('488b542450')
    a.raw('488b9c24b8000000')
    a.raw('4829d3')
    a.j('0f84', 'done_noop')
    a.raw('488b8424b0000000')
    a.raw('4803c2')
    a.raw('4889d9')
    a.lea('4c8d25', log.APPEND)
    a.raw('4c89642440 4889442468 48895c2458 48894c2460')
    a.j('e9', 'shared')
    pad_noop = (log_entry + 0x13d) - a.pc
    if pad_noop < 0:
        raise ValueError(f'Append branch overflows +0x13d boundary: {a.pc - log_entry:#x}')
    a.buf.extend(b'\x90' * pad_noop)
    a.mark('done_noop')
    a.raw('31c0 31db c9 c3')
    if a.pc != log_entry + 0x143:
        raise ValueError(f'Unexpected done_noop end PC: {a.pc - log_entry:#x}')
    a.mark('write_full')
    a.raw('488b8424b0000000 488b9c24b8000000 4889d9')
    a.lea('4c8d25', log.WRITE)
    a.raw('4c89642440 4889442468 48895c2458 48894c2460')
    a.j('e9', 'shared')
    a.mark('append_direct')
    a.raw('488b8424b0000000 488b9c24b8000000 4889d9')
    a.lea('4c8d25', log.APPEND)
    a.raw('4c89642440 4889442468 48895c2458 48894c2460')
    a.j('e9', 'shared')
    if a.pc > log_entry + 0x1b2:
        raise ValueError(f'append_direct overflows pcdata1=0 boundary +0x1b2: {a.pc - log_entry:#x}')
    pad2 = (log_entry + 0x1bb) - a.pc
    if pad2 < 0:
        raise ValueError(f'append_direct overflows +0x1bb boundary: {a.pc - log_entry:#x}')
    a.buf.extend(b'\x90' * pad2)
    a.mark('shared')
    a.raw('488b942498000000')
    a.raw('488b02 488b5a08 488b4a10 488b7a18')
    a.raw('c70424a4010000')
    a.raw('488bb424a0000000 4c8b8424a8000000')
    a.raw('4c8b8c2468000000 4c8b942458000000 4c8b9c2460000000')
    a.raw('4c8b642440')
    if a.pc != log_entry + 0x206:
        raise ValueError(f'Unexpected LogProgress tail call PC: {a.pc - log_entry:#x}')
    a.raw('41ffd4')
    if a.pc != log_entry + 0x209:
        raise ValueError(f'Unexpected LogProgress tail end PC: {a.pc - log_entry:#x}')
    return a.finish(log.PATCH_HI)


def apply_ticker_trampoline(candidate, source, funcs, pctab, gofunc, duration_ns=30_000_000_000):
    candidate = bytearray(candidate)
    _, off, va = v.pe(candidate)
    ticker_fn = 'google3/third_party/jetski/language_server/jetbox_summaries_store/jetbox_summaries_store.(*Store).Start.func1'
    ticker_entry, ticker_end, ticker_record = funcs[ticker_fn]
    ticker_va = ticker_entry + 0x6f
    call_va = ticker_entry + 0x74
    trampoline_va = ticker_entry + 0x1a5
    trampoline_end = trampoline_va + 15
    if trampoline_end > ticker_end:
        raise ValueError('Store.Start.func1 tail slack too small for 15-byte trampoline.')
    if candidate[off(trampoline_va):off(ticker_end)] != b'\xcc' * (ticker_end - trampoline_va):
        raise ValueError('Store.Start.func1 tail slack is not clean int3 padding.')

    jump_bytes = b'\xe9' + struct.pack('<i', trampoline_va - (ticker_va + 5))
    trampoline_bytes = b'\x48\xb8' + struct.pack('<Q', duration_ns) + b'\xe9' + struct.pack('<i', call_va - (trampoline_va + 15))
    if len(jump_bytes) != 5 or len(trampoline_bytes) != 15:
        raise ValueError('Ticker trampoline encoding size mismatch.')

    ticker_ranges = [
        (off(ticker_va), bytes(candidate[off(ticker_va):off(ticker_va) + 5]), jump_bytes),
        (off(trampoline_va), bytes(candidate[off(trampoline_va):off(trampoline_end)]), trampoline_bytes),
    ]
    candidate[off(ticker_va):off(ticker_va) + 5] = jump_bytes
    candidate[off(trampoline_va):off(trampoline_end)] = trampoline_bytes

    h = struct.unpack_from('<10I4B', candidate, ticker_record)
    table_specs = [
        ('pcsp', ticker_record + 16, h[4]),
        ('pcfile', ticker_record + 20, h[5]),
        ('pcln', ticker_record + 24, h[6]),
    ] + [
        (f'pcdata{which}', ticker_record + 44 + which * 4, struct.unpack_from('<I', candidate, ticker_record + 44 + which * 4)[0])
        for which in range(h[7])
    ]

    prepared = []
    for label, field, relative in table_specs:
        start, finish = summary.pc_span(candidate, pctab, ticker_entry, relative)
        rows = v.pc_table(candidate, pctab, ticker_entry, relative)
        if not rows or rows[-1][1] != trampoline_va:
            raise ValueError(f'Store.Start.func1 {label} does not end at {trampoline_va:#x}.')
        trampoline_val = -2 if label == 'pcdata0' else v.value_at(rows, ticker_va)
        ext_rows = list(rows)
        if ext_rows[-1][2] == trampoline_val:
            ext_rows[-1] = (ext_rows[-1][0], trampoline_end, trampoline_val)
        else:
            ext_rows.append((trampoline_va, trampoline_end, trampoline_val))
        encoded = summary.encode_pc(ext_rows)
        exclusive = True
        for other, (_, _, other_record) in funcs.items():
            other_h = struct.unpack_from('<10I4B', candidate, other_record)
            relatives = [other_h[i] for i in (4, 5, 6)] + list(struct.unpack_from('<' + str(other_h[7]) + 'I', candidate, other_record + 44))
            references = [value for value in relatives if start <= pctab + value < finish]
            if references and (other != ticker_fn or references != [relative]):
                exclusive = False
                break
        if exclusive and len(encoded) <= finish - start:
            mode, hit = 'inplace', None
        else:
            hit = candidate.find(encoded, pctab, gofunc)
            mode = 'dedup_pctab' if hit >= 0 else 'allocate'
        prepared.append((label, field, start, finish, encoded, mode, hit))

    need_alloc = [item for item in prepared if item[5] == 'allocate']
    alloc_cursor = None
    if need_alloc:
        total_aligned = sum((len(item[4]) + 15) & ~15 for item in need_alloc)
        alloc_cursor = order.data_padding(candidate, total_aligned, ticker_ranges, pctab)

    ticker_metadata = []
    for label, field, start, finish, encoded, mode, hit in prepared:
        if mode == 'inplace':
            after = encoded + b'\0' * (finish - start - len(encoded))
            ticker_ranges.append((start, bytes(candidate[start:finish]), after))
            candidate[start:finish] = after
            ticker_metadata.append({'table': label, 'before_bytes': finish - start, 'after_bytes': len(encoded)})
        elif mode == 'dedup_pctab':
            new_relative = va(hit) - va(pctab)
            ticker_ranges.append((field, bytes(candidate[field:field + 4]), struct.pack('<I', new_relative)))
            candidate[field:field + 4] = struct.pack('<I', new_relative)
            ticker_metadata.append({'table': label, 'deduplicated_at': hex(hit), 'after_bytes': len(encoded)})
        else:
            pos = alloc_cursor
            alloc_cursor += (len(encoded) + 15) & ~15
            ticker_ranges.append((pos, bytes(candidate[pos:pos + len(encoded)]), encoded))
            candidate[pos:pos + len(encoded)] = encoded
            new_relative = va(pos) - va(pctab)
            ticker_ranges.append((field, bytes(candidate[field:field + 4]), struct.pack('<I', new_relative)))
            candidate[field:field + 4] = struct.pack('<I', new_relative)
            ticker_metadata.append({'table': label, 'independent_at': hex(pos), 'after_bytes': len(encoded)})

    order.sync_pctab_bounds(candidate, ticker_ranges, pctab, gofunc, ticker_metadata)
    ticker_ranges_sorted = sorted(ticker_ranges)
    for left, right in zip(ticker_ranges_sorted, ticker_ranges_sorted[1:]):
        if left[0] + len(left[2]) > right[0]:
            raise ValueError('Ticker trampoline ranges overlap.')
    return candidate, ticker_ranges, {
        'duration_ns': duration_ns,
        'duration_seconds': duration_ns / 1e9,
        'jump_va': hex(ticker_va),
        'call_va': hex(call_va),
        'trampoline_va': hex(trampoline_va),
        'trampoline_end_va': hex(trampoline_end),
        'metadata_tables': ticker_metadata,
    }


def apply_logprogress_stackmap_fix(candidate, source, funcs, pctab, gofunc):
    candidate = bytearray(candidate)
    _, off, va = v.pe(candidate)
    matches = [row for name, row in funcs.items() if name.endswith('task.(*taskImpl).LogProgress')]
    if len(matches) != 1:
        raise ValueError('LogProgress symbol is not unique.')
    log_entry, log_end, log_record = matches[0]
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    from capstone.x86_const import X86_OP_IMM
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    read_call_va = log_entry + 0xa2
    read_ret = log_entry + 0xa7
    read_call_site = read_ret - 1
    probe = list(md.disasm(candidate[off(read_call_va):off(read_ret)], read_call_va))
    read_file_entry = [row[0] for name, row in funcs.items() if name.endswith('fs.Path.ReadFile')][0]
    if len(probe) != 1 or probe[0].mnemonic != 'call' or probe[0].operands[0].type != X86_OP_IMM or probe[0].operands[0].imm != read_file_entry:
        raise ValueError('LogProgress read call is not direct call fs.Path.ReadFile at +0xa2.')
    src_h, src_pcs, src_maps = v.func_maps(source, pctab, gofunc, log_entry, log_record)
    _, cand_pcs, cand_maps = v.func_maps(candidate, pctab, gofunc, log_entry, log_record)
    if src_maps != cand_maps:
        raise ValueError('LogProgress stack map contents unexpectedly differ from the original.')
    if src_maps[0] != [b'\x0d', b'\x05', b'\x00', b'\x0d', b'\x05'] or src_maps[1] != [b'\x00', b'\x00', b'\x00', b'\x02', b'\x01']:
        raise ValueError('LogProgress stack map palette changed.')
    if v.value_at(src_pcs[1], read_call_site) != 1:
        raise ValueError('Expected defective stack map index 1 at +0xa6 before fix.')
    field = log_record + 44 + 4
    relative = struct.unpack_from('<I', candidate, field)[0]
    start, finish = summary.pc_span(candidate, pctab, log_entry, relative)
    new_rows = [
        (log_entry + 0x0,   log_entry + 0x5c,  -1),
        (log_entry + 0x5c,  log_entry + 0x1b2,  0),
        (log_entry + 0x1b2, log_entry + 0x206,  4),
        (log_entry + 0x206, log_entry + 0x263,  2),
        (log_entry + 0x263, log_end,           -1),
    ]
    encoded = summary.encode_pc(new_rows)
    exclusive = True
    for other, (_, _, other_record) in funcs.items():
        other_h = struct.unpack_from('<10I4B', candidate, other_record)
        relatives = [other_h[i] for i in (4, 5, 6)] + list(struct.unpack_from('<' + str(other_h[7]) + 'I', candidate, other_record + 44))
        references = [value for value in relatives if start <= pctab + value < finish]
        if references and (other_record != log_record or references != [relative]):
            exclusive = False
            break
    log_ranges = []
    if exclusive and len(encoded) <= finish - start:
        after = encoded + b'\0' * (finish - start - len(encoded))
        log_ranges.append((start, bytes(candidate[start:finish]), after))
        candidate[start:finish] = after
        metadata = {'mode': 'inplace', 'table_va': hex(va(start)), 'before_bytes': finish - start, 'after_bytes': len(encoded)}
    else:
        hit = candidate.find(encoded, pctab, gofunc)
        if hit < 0:
            pos = order.data_padding(candidate, (len(encoded) + 15) & ~15, log_ranges, pctab)
            hit = pos
            log_ranges.append((pos, bytes(candidate[pos:pos + len(encoded)]), encoded))
            candidate[pos:pos + len(encoded)] = encoded
            metadata = {'mode': 'allocate', 'table_va': hex(va(pos)), 'after_bytes': len(encoded)}
            order.sync_pctab_bounds(candidate, log_ranges, pctab, gofunc, [metadata])
        else:
            metadata = {'mode': 'dedup_pctab', 'table_va': hex(hit), 'after_bytes': len(encoded)}
        new_relative = va(hit) - va(pctab)
        log_ranges.append((field, bytes(candidate[field:field + 4]), struct.pack('<I', new_relative)))
        candidate[field:field + 4] = struct.pack('<I', new_relative)
    fixed_pc1 = v.pc_table(candidate, pctab, log_entry, struct.unpack_from('<I', candidate, field)[0])
    if (v.value_at(fixed_pc1, read_call_site) != 0
            or v.value_at(fixed_pc1, log_entry + 0xde) != 0
            or v.value_at(fixed_pc1, log_entry + 0x142) != 0
            or v.value_at(fixed_pc1, log_entry + 0x1a8) != 0
            or v.value_at(fixed_pc1, log_entry + 0x1bb) != 4
            or v.value_at(fixed_pc1, log_entry + 0x208) != 2):
        raise ValueError('LogProgress stack map fix did not take effect across all call sites.')
    metadata.update(read_call_va=hex(read_call_va), read_return_va=hex(read_ret),
                    tail_call_va=hex(log_entry + 0x206),
                    args_map=hex(cand_maps[0][0][0]), previous_index=1, fixed_index=0)
    return candidate, log_ranges, metadata


def apply_opt2_fts_and_wal_checkpoint(candidate, source, funcs):
    candidate = bytearray(candidate)
    imagebase, off, va = v.pe(candidate)
    if imagebase != 0x140000000:
        raise ValueError(f'Unexpected image base: {hex(imagebase)}')

    def function(suffix):
        rows = [row for name, row in funcs.items() if name.endswith(suffix)]
        if len(rows) != 1:
            raise ValueError('Ambiguous function: ' + suffix)
        return rows[0]

    v2_specs = [
        ('SearchConversations', 'backend/local/local.(*Backend).SearchConversations', (0x143a0d500, 0x143a0d720), 0x8d, '89c1', '31c9'),
        ('maybeInitConversationSearch', 'language_server.(*Server).maybeInitConversationSearch', (0x143dd7140, 0x143dd7280), 0x8e, '84c0', '31c0'),
        ('postAuthInit.func5.1', 'language_server.(*Server).postAuthInit.func5.1', (0x143e05540, 0x143e056a0), 0x77, '84c0', '31c0'),
    ]
    opt2_ranges = []
    v2_sites = {}
    for label, suffix, expected_bounds, rel_off, before_hex, after_hex in v2_specs:
        entry, end, _ = function(suffix)
        if (entry, end) != expected_bounds:
            raise ValueError(f'{label} bounds changed: {(hex(entry), hex(end))}')
        site_va = entry + rel_off
        pos = off(site_va)
        before = bytes.fromhex(before_hex)
        after = bytes.fromhex(after_hex)
        if bytes(source[pos:pos + len(before)]) != before or bytes(candidate[pos:pos + len(before)]) != before:
            raise ValueError(f'{label} opcode mismatch at {hex(site_va)}')
        candidate[pos:pos + len(after)] = after
        opt2_ranges.append((pos, before, after))
        v2_sites[label] = {'va': hex(site_va), 'offset': hex(pos), 'before': before_hex, 'after': after_hex}

    conn_entry, conn_end, _ = function('dbtrajectory.configureSQLiteConn')
    if (conn_entry, conn_end) != (0x141c6e420, 0x141c6e580):
        raise ValueError(f'configureSQLiteConn bounds changed: {(hex(conn_entry), hex(conn_end))}')
    mov_va = conn_entry + 0x58
    lea_va = conn_entry + 0x64
    mov_off, lea_off = off(mov_va), off(lea_va)
    if bytes(candidate[mov_off:mov_off + 12]) != bytes.fromhex('48c78424a800000024000000'):
        raise ValueError('configureSQLiteConn PRAGMA length store changed.')
    if bytes(candidate[lea_off:lea_off + 7]) != bytes.fromhex('488d15eba08602'):
        raise ValueError('configureSQLiteConn PRAGMA lea changed.')
    orig_pragma_va = (lea_va + 7) + struct.unpack_from('<i', candidate, lea_off + 3)[0]
    if candidate[off(orig_pragma_va):off(orig_pragma_va) + 36] != b'PRAGMA journal_size_limit = 67108864':
        raise ValueError('configureSQLiteConn original PRAGMA string mismatch.')

    pragma_text = b'PRAGMA journal_size_limit = 67108864; PRAGMA wal_autocheckpoint = 3800'
    pragma_bytes = pragma_text + b'\x00'
    pragma_va = 0x14f35f5b0
    pe_off = struct.unpack_from('<I', candidate, 0x3c)[0]
    opt_sz = struct.unpack_from('<H', candidate, pe_off + 20)[0]
    nsec = struct.unpack_from('<H', candidate, pe_off + 6)[0]
    sec_off = pe_off + 24 + opt_sz
    protodes_sec = None
    protodes_hdr_off = None
    for idx in range(nsec):
        o = sec_off + idx * 40
        if candidate[o:o + 8].rstrip(b'\x00') == b'protodes':
            protodes_hdr_off = o
            protodes_sec = struct.unpack_from('<4I', candidate, o + 8) + (struct.unpack_from('<I', candidate, o + 36)[0],)
            break
    if protodes_sec is None or protodes_sec[1:] != (0xf354000, 0xb600, 0xd2a9400, 0x40000040) or protodes_sec[0] not in (0xb4f8, 0xb600):
        raise ValueError(f'Unexpected protodes section layout: {protodes_sec}')
    extended_vsize = False
    if protodes_sec[0] < protodes_sec[2]:
        vsize_off = protodes_hdr_off + 8
        vsize_before = bytes(candidate[vsize_off:vsize_off + 4])
        vsize_after = struct.pack('<I', protodes_sec[2])
        candidate[vsize_off:vsize_off + 4] = vsize_after
        opt2_ranges.append((vsize_off, vsize_before, vsize_after))
        protodes_sec = (protodes_sec[2],) + protodes_sec[1:]
        extended_vsize = True
    if not (imagebase + protodes_sec[1] <= pragma_va and pragma_va + len(pragma_bytes) <= imagebase + protodes_sec[1] + min(protodes_sec[0], protodes_sec[2])):
        raise ValueError('PRAGMA string VA falls outside protodes section.')
    pragma_off = off(pragma_va)
    if bytes(source[pragma_off:pragma_off + len(pragma_bytes)]) != b'\x00' * len(pragma_bytes):
        raise ValueError('Original protodes slack for PRAGMA string is not zero.')
    if bytes(candidate[pragma_off:pragma_off + len(pragma_bytes)]) != b'\x00' * len(pragma_bytes):
        raise ValueError('Candidate protodes slack for PRAGMA string already occupied.')
    candidate[pragma_off:pragma_off + len(pragma_bytes)] = pragma_bytes
    opt2_ranges.append((pragma_off, b'\x00' * len(pragma_bytes), pragma_bytes))

    len_off = off(conn_entry + 0x60)
    disp_off = off(conn_entry + 0x67)
    len_before = bytes(candidate[len_off:len_off + 4])
    len_after = struct.pack('<I', len(pragma_text))
    disp = pragma_va - (lea_va + 7)
    if not (-0x80000000 <= disp <= 0x7fffffff):
        raise ValueError('PRAGMA RIP displacement overflows int32.')
    disp_before = bytes(candidate[disp_off:disp_off + 4])
    disp_after = struct.pack('<i', disp)
    candidate[len_off:len_off + 4] = len_after
    candidate[disp_off:disp_off + 4] = disp_after
    opt2_ranges.append((len_off, len_before, len_after))
    opt2_ranges.append((disp_off, disp_before, disp_after))

    return candidate, opt2_ranges, {
        'pragma_va': hex(pragma_va),
        'pragma_offset': hex(pragma_off),
        'pragma_text': pragma_text.decode('ascii'),
        'protodes_vsize_extended': extended_vsize,
        'wal_autocheckpoint': 3800,
        'v2_disable_sites': v2_sites,
        'sqlite_conn_sites': {
            'len_imm_va': hex(conn_entry + 0x60),
            'len_before': len_before.hex(),
            'len_after': len_after.hex(),
            'lea_disp_va': hex(conn_entry + 0x67),
            'disp_before': disp_before.hex(),
            'disp_after': disp_after.hex(),
        },
    }


def apply_setstep_stream_throttle(candidate, source, funcs, pctab, gofunc):
    candidate = bytearray(candidate)
    imagebase, off, va = v.pe(candidate)
    if imagebase != 0x140000000:
        raise ValueError(f'Unexpected image base: {hex(imagebase)}')

    def function(suffix):
        rows = [row for name, row in funcs.items() if name.endswith(suffix)]
        if len(rows) != 1:
            raise ValueError('Ambiguous function: ' + suffix)
        return rows[0]

    entry, end, rec = function('dbtrajectory.(*dbTrajectory).SetStep')
    if (entry, end) != (0x141c64cc0, 0x141c65000):
        raise ValueError(f'SetStep bounds changed: {(hex(entry), hex(end))}')

    anchors = [
        (0x196, 0x1aa, '488b9424a8000000803a00740731ffe9f9000000'),
        (0x1d7, 0x1eb, '488d05c2e90609488d9c2480000000e8d5be3bfe'),
        (0x1f7, 0x219, '488d1d0adf5a09488bbc24c0000000488b7424584889c24889c84889d1e8e7c90000'),
    ]
    for lo, hi, expected_hex in anchors:
        expected = bytes.fromhex(expected_hex)
        p = off(entry + lo)
        if bytes(source[p:p + len(expected)]) != expected or bytes(candidate[p:p + len(expected)]) != expected:
            raise ValueError(f'SetStep anchor mismatch at +{lo:#x}..+{hi:#x}')

    type_ctx_va = (entry + 0x1de) + struct.unpack_from('<i', source, off(entry + 0x1d7) + 3)[0]
    itab_ctx_va = (entry + 0x1fe) + struct.unpack_from('<i', source, off(entry + 0x1f7) + 3)[0]
    convt_va = (entry + 0x1eb) + struct.unpack_from('<i', source, off(entry + 0x1e6) + 1)[0]
    savestep_va = (entry + 0x219) + struct.unpack_from('<i', source, off(entry + 0x214) + 1)[0]
    expected_convt = function('runtime.convT')[0]
    expected_savestep = function('dbtrajectory.(*sqliteStore).saveStepToDB')[0]
    if type_ctx_va != 0x14acd3860 or itab_ctx_va != 0x14b212dc8:
        raise ValueError(f'Unexpected SetStep context type/itab VA: {hex(type_ctx_va)} {hex(itab_ctx_va)}')
    if convt_va != expected_convt or savestep_va != expected_savestep:
        raise ValueError(f'Unexpected SetStep call targets: {hex(convt_va)} {hex(savestep_va)}')

    rtype_va = 0x14b047fd0
    rtype_size, rtype_ptrdata = struct.unpack_from('<QQ', candidate, off(rtype_va))
    if rtype_size != 112 or rtype_ptrdata != 96:
        raise ValueError(f'dbTrajectory rtype layout changed: size={rtype_size} ptrdata={rtype_ptrdata}')

    a = log.Asm(entry + 0x196)
    a.raw('488b5510')
    a.raw('803a00')
    a.j('75', 'do_skip')
    a.raw('8b4308')
    a.raw('83e80f')
    a.j('75', 'chk_generic')
    a.raw('837b0c08')
    a.j('74', 'throttle')
    a.mark('chk_generic')
    a.raw('83f875')
    a.j('75', 'do_save')
    a.raw('837b0c02')
    a.j('75', 'do_save')
    a.mark('throttle')
    a.raw('8b04252003fe7f')
    a.raw('2b426c')
    a.raw('83f87f')
    a.j('73', 'do_store')
    a.mark('do_skip')
    a.raw('400f92c7')
    a.j('e9', entry + 0x2a3)
    a.mark('do_store')
    a.raw('01426c')
    a.mark('do_save')
    a.raw('48837d1800')
    a.j('0f84', entry + 0x2cb)
    a.raw('0f104518')
    a.raw('0f1145e8')
    a.lea('488d05', type_ctx_va)
    a.raw('488d5de8')
    if a.pc != entry + 0x1f1:
        raise ValueError(f'Unexpected SetStep convT call PC: {a.pc - entry:#x}')
    a.call(convt_va)
    a.raw('4891')
    a.raw('488b4510')
    a.raw('c6406801')
    a.raw('488b4008')
    a.lea('488d1d', itab_ctx_va)
    a.raw('488b7d28')
    a.raw('488b75c0')
    if a.pc != entry + 0x213:
        raise ValueError(f'Unexpected SetStep patch end PC: {a.pc - entry:#x}')
    patch_bytes = a.finish(entry + 0x214)
    if len(patch_bytes) != 0x214 - 0x196:
        raise ValueError(f'SetStep patch size mismatch: {len(patch_bytes)}')

    patch_off = off(entry + 0x196)
    before_code = bytes(candidate[patch_off:patch_off + len(patch_bytes)])
    candidate[patch_off:patch_off + len(patch_bytes)] = patch_bytes
    l13b_ranges = [(patch_off, before_code, patch_bytes)]

    field = rec + 44 + 4
    relative = struct.unpack_from('<I', candidate, field)[0]
    start, finish = summary.pc_span(candidate, pctab, entry, relative)
    rows1 = v.pc_table(candidate, pctab, entry, relative)
    new_rows1 = [(left if left != entry + 0x1e6 else entry + 0x1f1,
                  right if right != entry + 0x1e6 else entry + 0x1f1, val)
                 for left, right, val in rows1]
    encoded = summary.encode_pc(new_rows1)
    exclusive = True
    for _, (_, _, other_rec) in funcs.items():
        other_h = struct.unpack_from('<10I4B', candidate, other_rec)
        relatives = [other_h[i] for i in (4, 5, 6)] + list(struct.unpack_from('<' + str(other_h[7]) + 'I', candidate, other_rec + 44))
        references = [value for value in relatives if start <= pctab + value < finish]
        if references and (other_rec != rec or references != [relative]):
            exclusive = False
            break
    if not exclusive or len(encoded) != finish - start:
        raise ValueError(f'SetStep pcdata1 cannot be updated in-place: excl={exclusive} len={len(encoded)} slot={finish - start}')
    before_pc1 = bytes(candidate[start:finish])
    candidate[start:finish] = encoded
    l13b_ranges.append((start, before_pc1, encoded))

    fixed_pc1 = v.pc_table(candidate, pctab, entry, relative)
    if (v.value_at(fixed_pc1, entry + 0x1f0) != 4
            or v.value_at(fixed_pc1, entry + 0x1f1) != 5
            or v.value_at(fixed_pc1, entry + 0x1f5) != 5
            or v.value_at(fixed_pc1, entry + 0x218) != 5):
        raise ValueError('SetStep pcdata1 update did not take effect across convT/saveStepToDB.')

    return candidate, l13b_ranges, {
        'function': 'dbtrajectory.(*dbTrajectory).SetStep',
        'entry': hex(entry),
        'end': hex(end),
        'patch_lo': hex(entry + 0x196),
        'patch_hi': hex(entry + 0x214),
        'convt_call_va': hex(entry + 0x1f1),
        'savestep_call_va': hex(entry + 0x214),
        'skip_target_va': hex(entry + 0x2a3),
        'tick_source': '0x7ffe0320',
        'tick_threshold': 127,
        'throttle_seconds_approx': 1.984,
        'throttled_pairs': [[132, 2], [15, 8]],
        'pin_in_cache_on_throttle': True,
        'ephemeral_pin_in_cache': False,
        'struct_pad_offset': '0x6c',
        'dirty_offset': '0x68',
        'rtype_va': hex(rtype_va),
        'rtype_size': rtype_size,
        'rtype_ptrdata': rtype_ptrdata,
        'pcdata1_mode': 'inplace',
        'pcdata1_bytes': len(encoded),
        'pcdata1_table_va': hex(va(start)),
    }


def apply_explicit_metadata_immediate_flush(candidate, source, funcs, pctab, gofunc):
    candidate = bytearray(candidate)
    imagebase, off, va = v.pe(candidate)
    if imagebase != 0x140000000:
        raise ValueError(f'Unexpected image base: {hex(imagebase)}')

    def function(suffix):
        rows = [row for name, row in funcs.items() if name.endswith(suffix)]
        if len(rows) != 1:
            raise ValueError('Ambiguous function: ' + suffix)
        return rows[0]

    det_entry, det_end, det_rec = function('jetbox_summaries_store.detectDroppedMetadataFields')
    put_entry, put_end, put_rec = function('jetbox_summaries_store.(*Store).putSummary')
    del_entry, del_end, del_rec = function('jetbox_summaries_store.(*Store).DeleteSummary')
    flush_entry, flush_end, _ = function('jetbox_summaries_store.(*Store).flushBatch')

    if (det_entry, det_end) != (0x14302eb40, 0x14302eee0):
        raise ValueError(f'detectDroppedMetadataFields bounds changed: {(hex(det_entry), hex(det_end))}')
    if (put_entry, put_end) != (0x143029b20, 0x14302a360):
        raise ValueError(f'putSummary bounds changed: {(hex(put_entry), hex(put_end))}')
    if (del_entry, del_end) != (0x14302a360, 0x14302a5a0):
        raise ValueError(f'DeleteSummary bounds changed: {(hex(del_entry), hex(del_end))}')
    if flush_entry != 0x14302dbe0:
        raise ValueError(f'flushBatch entry changed: {hex(flush_entry)}')

    anchors = [
        (det_entry, 0x00, '493b66100f866a030000554889e54883ec604885c00f84510300000f1f440000'),
        (det_entry, 0x36a, 'c9c331c031db89d9c9c3'),
        (put_entry, 0xc8, '488b8424b0000000488b9c2448010000e8434f0000'),
        (put_entry, 0x379, '488b842430010000e87ab307fd488b5c24704885db0f84f7020000488b8424c0000000488b4c2478488d3db8aad601be01000000'),
        (put_entry, 0x68b, 'b801000000c9c3'),
        (del_entry, 0xde, '488b442470e8d8ad07fd488b4c24704883b9e8000000000f84100100000f1f440000'),
        (del_entry, 0x20b, 'c9c3'),
    ]
    for base, lo, expected_hex in anchors:
        expected = bytes.fromhex(expected_hex)
        pos = off(base + lo)
        if bytes(source[pos:pos + len(expected)]) != expected or bytes(candidate[pos:pos + len(expected)]) != expected:
            raise ValueError(f'Layer 12 anchor mismatch at {hex(base + lo)}')

    _, det_pcs, _ = v.func_maps(candidate, pctab, gofunc, det_entry, det_rec)
    _, put_pcs, _ = v.func_maps(candidate, pctab, gofunc, put_entry, put_rec)
    _, del_pcs, _ = v.func_maps(candidate, pctab, gofunc, del_entry, del_rec)
    if (v.value_at(det_pcs[0], det_entry + 0x12) != -1
            or v.value_at(det_pcs[0], det_entry + 0x13a) != -1
            or v.value_at(det_pcs[1], det_entry + 0x10d) != -1
            or v.value_at(det_pcs[1], det_entry + 0x10e) != 0
            or v.value_at(det_pcs[1], det_entry + 0x13a) != 0
            or v.value_at(put_pcs[1], put_entry + 0x3a0) != 8
            or v.value_at(del_pcs[1], del_entry + 0x0f1) != 0):
        raise ValueError('Layer 12 Go pcdata metadata assumption failed.')

    a = log.Asm(det_entry + 0x12)
    a.raw('4889442470')
    a.raw('48895c2478')
    a.raw('4885c0')
    a.j('0f84', 'ret0')
    a.raw('4885db')
    a.j('0f84', 'ret0')
    a.raw('488b8898000000')
    a.raw('488b9398000000')
    a.raw('4839d1')
    a.j('0f84', 'check_title')
    for idx, fld in enumerate((0x28, 0x68, 0x38)):
        l_old_done = f'f{idx}_old_done'
        l_new_done = f'f{idx}_new_done'
        a.raw('4531d2')
        a.raw('4885c9')
        a.j('74', l_old_done)
        a.raw(f'4c8b59{fld:02x}')
        a.raw('4d85db')
        a.j('74', l_old_done)
        a.raw('41803b00')
        a.raw('410f95c2')
        a.mark(l_old_done)
        a.raw('31ff')
        a.raw('4885d2')
        a.j('74', l_new_done)
        a.raw(f'4c8b5a{fld:02x}')
        a.raw('4d85db')
        a.j('74', l_new_done)
        a.raw('41803b00')
        a.raw('400f95c7')
        a.mark(l_new_done)
        a.raw('4439d7')
        a.j('0f85' if idx < 2 else '75', 'ret1')
    a.mark('check_title')
    a.raw('488b7010')
    a.raw('488b7b10')
    a.raw('4839fe')
    a.j('75', 'ret1')
    a.raw('4885f6')
    a.j('74', 'ret0')
    a.raw('4889f1')
    a.raw('488b7008')
    a.raw('488b7b08')
    a.raw('4839fe')
    a.j('74', 'ret0')
    a.raw('4885f6')
    a.j('74', 'ret1')
    a.raw('4885ff')
    a.j('74', 'ret1')
    a.raw('fc')
    a.raw('f3a6')
    a.j('75', 'ret1')
    a.mark('ret0')
    a.j('e9', det_entry + 0x36c)
    a.mark('ret1')
    a.raw('31c0')
    a.raw('bb01000000')
    a.raw('31c9')
    a.j('e9', det_entry + 0x372)
    det_patch = a.finish(det_entry + 0x13b)

    b = log.Asm(put_entry + 0x394)
    b.raw('488b842430010000')
    if b.pc != put_entry + 0x39c:
        raise ValueError(f'Unexpected putSummary flushBatch call PC: {b.pc - put_entry:#x}')
    b.call(flush_entry)
    b.j('e9', put_entry + 0x68b)
    put_patch = b.finish(put_entry + 0x3a8)

    c = log.Asm(del_entry + 0x0e8)
    c.raw('488b442470')
    if c.pc != del_entry + 0x0ed:
        raise ValueError(f'Unexpected DeleteSummary flushBatch call PC: {c.pc - del_entry:#x}')
    c.call(flush_entry)
    c.j('e9', del_entry + 0x20b)
    del_patch = c.finish(del_entry + 0x0fb)

    patches = [
        (off(det_entry + 0x12), det_patch),
        (off(put_entry + 0x394), put_patch),
        (off(del_entry + 0x0e8), del_patch),
    ]
    l12_ranges = []
    for pos, after in patches:
        before = bytes(candidate[pos:pos + len(after)])
        candidate[pos:pos + len(after)] = after
        l12_ranges.append((pos, before, after))

    return candidate, l12_ranges, {
        'flush_batch_va': hex(flush_entry),
        'detector_function': 'jetbox_summaries_store.detectDroppedMetadataFields',
        'detector_patch_lo': hex(det_entry + 0x12),
        'detector_patch_hi': hex(det_entry + 0x13b),
        'detector_mode': 'pure_leaf_metadata_edit_check',
        'fields_checked': ['Archived@0x28', 'Pinned@0x68', 'Starred@0x38', 'Summary@0x08/0x10'],
        'put_summary_call_va': hex(put_entry + 0x39c),
        'put_summary_pcdata1_at_call': 8,
        'delete_summary_call_va': hex(del_entry + 0x0ed),
        'delete_summary_pcdata1_at_call': 0,
    }


def apply_gen_metadata_disk_prune(candidate, source, funcs, pctab, gofunc):
    candidate = bytearray(candidate)
    imagebase, off, va = v.pe(candidate)
    if imagebase != 0x140000000:
        raise ValueError(f'Unexpected image base: {hex(imagebase)}')

    def function(suffix):
        rows = [row for name, row in funcs.items() if name.endswith(suffix)]
        if len(rows) != 1:
            raise ValueError('Ambiguous function: ' + suffix)
        return rows[0]

    entry, end, rec = function('dbtrajectory.(*dbTrajectory).AppendGeneratorMetadata')
    if (entry, end) != (0x141c669c0, 0x141c66e60):
        raise ValueError(f'AppendGeneratorMetadata bounds changed: {(hex(entry), hex(end))}')

    prune_va = function('internal.PruneGeneratorMetadata')[0]
    expected_convt = function('runtime.convT')[0]
    expected_setgen = function('dbtrajectory.(*sqliteStore).SetGenMetadata')[0]
    if prune_va != 0x140d6b100:
        raise ValueError(f'PruneGeneratorMetadata VA changed: {hex(prune_va)}')

    anchors = [
        (0x000, '4c8d6424a84d3b66100f864b040000554889e54881ecd0000000'),
        (0x305, '488b8c24e00000008039000f85ef000000c6416801488b9424e80000004885d20f84ee000000488944245048899424b0000000488b8c24f000000048898c24b8000000488d0551cb0609488d9c24b0000000e864a03bfe'),
    ]
    for lo, expected_hex in anchors:
        expected = bytes.fromhex(expected_hex)
        p = off(entry + lo)
        if bytes(source[p:p + len(expected)]) != expected or bytes(candidate[p:p + len(expected)]) != expected:
            raise ValueError(f'AppendGeneratorMetadata anchor mismatch at +{lo:#x}')

    type_ctx_va = (entry + 0x34f) + struct.unpack_from('<i', source, off(entry + 0x348) + 3)[0]
    convt_va = (entry + 0x35c) + struct.unpack_from('<i', source, off(entry + 0x357) + 1)[0]
    setgen_va = (entry + 0x38a) + struct.unpack_from('<i', source, off(entry + 0x385) + 1)[0]
    if type_ctx_va != 0x14acd3860 or convt_va != expected_convt or setgen_va != expected_setgen:
        raise ValueError(f'Unexpected AppendGeneratorMetadata targets: {hex(type_ctx_va)} {hex(convt_va)} {hex(setgen_va)}')

    h, pcs, maps = v.func_maps(candidate, pctab, gofunc, entry, rec)
    pcsp = v.pc_table(candidate, pctab, entry, h[4])
    prune_probe = entry + 0x32f
    convt_probe = entry + 0x35b
    if (v.value_at(pcsp, prune_probe) != 216
            or v.value_at(pcs[0], prune_probe) != -1
            or v.value_at(pcs[1], prune_probe) != 5
            or v.value_at(pcs[2], prune_probe) != -1
            or v.value_at(pcs[3], prune_probe) != -1
            or v.value_at(pcsp, convt_probe) != 216
            or v.value_at(pcs[0], convt_probe) != -1
            or v.value_at(pcs[1], convt_probe) != 6
            or maps[0][5] != b'\x05'
            or maps[1][5] != b'\x00\x18'
            or maps[0][6] != b'\x01'
            or maps[1][6] != b'\x00\x18'):
        raise ValueError('AppendGeneratorMetadata Go metadata or stackmaps changed.')

    a = log.Asm(entry + 0x305)
    a.raw('488b4d10')
    a.raw('803900')
    a.j('0f85', entry + 0x405)
    a.raw('c6416801')
    a.raw('488b5518')
    a.raw('4885d2')
    a.j('0f84', entry + 0x419)
    a.raw('48894580')
    a.raw('488b45f0')
    if a.pc != entry + 0x32b:
        raise ValueError(f'Unexpected PruneGeneratorMetadata call PC: {a.pc - entry:#x}')
    a.call(prune_va)
    a.raw('488945f0')
    a.raw('488b5518')
    a.raw('488955e0')
    a.raw('488b4d20')
    a.raw('48894de8')
    a.lea('488d05', type_ctx_va)
    a.raw('488d5de0')
    if a.pc != entry + 0x34f:
        raise ValueError(f'Unexpected AppendGeneratorMetadata nop start PC: {a.pc - entry:#x}')
    patch_bytes = a.finish(entry + 0x357)
    if len(patch_bytes) != 0x52:
        raise ValueError(f'AppendGeneratorMetadata patch size mismatch: {len(patch_bytes)}')

    patch_off = off(entry + 0x305)
    before_code = bytes(candidate[patch_off:patch_off + len(patch_bytes)])
    candidate[patch_off:patch_off + len(patch_bytes)] = patch_bytes

    return candidate, [(patch_off, before_code, patch_bytes)], {
        'function': 'dbtrajectory.(*dbTrajectory).AppendGeneratorMetadata',
        'entry': hex(entry),
        'end': hex(end),
        'patch_lo': hex(entry + 0x305),
        'patch_hi': hex(entry + 0x357),
        'prune_call_va': hex(entry + 0x32b),
        'prune_target_va': hex(prune_va),
        'convt_call_va': hex(entry + 0x357),
        'setgen_call_va': hex(entry + 0x385),
        'pcdata1_at_prune': 5,
        'pcdata2_at_prune': -1,
        'pcdata1_at_convt': 6,
        'pc_tables_modified': False,
    }


def make_candidate(source):
    if len(source) != SOURCE_SIZE or digest(source) != SOURCE_SHA:
        raise ValueError('Source is not the pinned 2.39.0 original.')
    imagebase, off, va = v.pe(source)
    pctab, gofunc, funcs = v.go_metadata(source, off, va)
    def function(suffix):
        rows = [row for name, row in funcs.items() if name.endswith(suffix)]
        if len(rows) != 1:
            raise ValueError('Ambiguous function: ' + suffix)
        return rows[0]
    previous = summary.read_image(ROOT / 'build-2.38.0/language_server.original.exe', PREVIOUS_SIZE)
    if digest(previous) != PREVIOUS_SHA:
        raise ValueError('Previous official source changed.')
    _, oldoff, oldva = v.pe(previous)
    _, _, oldfuncs = v.go_metadata(previous, oldoff, oldva)
    owner_matches = [name for name in funcs if name.endswith('authclient.NewAuthClient')]
    if len(owner_matches) != 1 or owner_matches[0] not in oldfuncs:
        raise ValueError('authclient.NewAuthClient missing or ambiguous.')
    owner = owner_matches[0]
    old_entry, old_end, old_record = oldfuncs[owner]
    login_entry, login_end, login_record = funcs[owner]
    if previous[oldoff(old_entry + LOGIN_PREV_OFFSET):oldoff(old_entry + LOGIN_PREV_OFFSET) + len(LOGIN_PREV_OLD)] != LOGIN_PREV_OLD:
        raise ValueError('Previous 2.38.0 login predicate mismatch.')
    login_sites = [login_entry + rel for rel in LOGIN_CURRENT_OFFSETS]
    login = login_sites[0]
    for site in login_sites:
        if not (login_entry <= site < login_end):
            raise ValueError('Login predicate moved outside NewAuthClient.')
        if source[off(site):off(site) + 8] != LOGIN_CURRENT_OLD:
            raise ValueError(f'Login predicate instruction mismatch at {hex(site)}.')
        if source[off(site + 8):off(site + 8) + 7] != LOGIN_CURRENT_SUCCESSOR:
            raise ValueError(f'Login predicate successor mismatch at {hex(site)}.')
    log_entry, log_end, log_record = function('task.(*taskImpl).LogProgress')
    if (log_entry, log_end) != (0x140ec1e80, 0x140ec2140):
        raise ValueError('LogProgress frame body changed.')
    log.PATCH_LO, log.PATCH_HI = log_entry + 0x6d, log_entry + 0x20b
    log.MEMEQUAL = function('runtime.memequal')[0]
    log.READ = function('fs.Path.ReadFile')[0]
    log.WRITE = function('fs.Path.WriteFile')[0]
    log.APPEND = function('fs.Path.AppendFile')[0]
    grep_entry, grep_end, grep_record = function('handlers.(*GrepHandler).grepLineToResult')
    if grep_end - grep_entry != 928:
        raise ValueError('Grep frame body changed.')
    if (source[off(grep_entry + 0x151):off(grep_entry + 0x161)] != bytes.fromhex('488b8424c0000000488b9c24c8000000')
            or source[off(grep_entry + 0x1ae):off(grep_entry + 0x1ca)] != bytes.fromhex('0fb69424e800000084d27512488b8424d8000000488b9c24e0000000')):
        raise ValueError('Grep stack slot layout changed.')
    grep_source_pre_lo, grep_source_pre_hi = grep_entry + 0x150, grep_entry + 0x175
    grep_pre_patch_end = grep_entry + 0x180
    grep.POST_LO, grep.POST_HI = grep_entry + 0x1a0, grep_entry + 0x214
    grep.ATOI_ERR, grep.JOIN_MERGE = grep_entry + 0x2a3, grep_entry + 0x219
    grep.PRE_LO, grep.PRE_HI = grep_source_pre_lo, grep_source_pre_lo + 0x29
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    separators = set()
    for ins in md.disasm(source[off(grep_source_pre_lo):off(grep_source_pre_hi)], grep_source_pre_lo):
        for operand in ins.operands:
            if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
                target = ins.address + ins.size + operand.mem.disp
                if source[off(target):off(target) + 1] == b':':
                    separators.add(target)
    if len(separators) != 1:
        raise ValueError('Grep separator reference changed.')
    grep.SEP_VA = separators.pop()
    branch_targets = [ins.operands[0].imm for ins in md.disasm(source[off(grep_entry):off(grep_end)], grep_entry)
                      if ins.mnemonic.startswith('j') and ins.operands[0].type == X86_OP_IMM]
    if any(grep_source_pre_lo < target < grep_pre_patch_end for target in branch_targets):
        raise ValueError('Grep prelude has an interior branch target.')
    old_md = Cs(CS_ARCH_X86, CS_MODE_64)
    old_md.detail = True
    auth_instructions = list(md.disasm(source[off(login_entry):off(login_end)], login_entry))
    composite_va = function('codeassistclient.NewCompositeTokenStorage')[0]
    composite_calls = [ins for ins in auth_instructions if ins.mnemonic == 'call' and ins.operands and ins.operands[0].type == X86_OP_IMM and ins.operands[0].imm == composite_va]
    if len(composite_calls) != len(login_sites):
        raise ValueError(f'Expected {len(login_sites)} NewCompositeTokenStorage calls in NewAuthClient, found {len(composite_calls)}.')
    checked_prefix_len = 0
    for site, call_ins in zip(login_sites, composite_calls):
        li = next(idx for idx, ins in enumerate(auth_instructions) if ins.address == site)
        ci = next(idx for idx, ins in enumerate(auth_instructions) if ins.address == call_ins.address)
        seg = auth_instructions[li:ci + 1]
        prop = [ins for ins in seg if ins.mnemonic == 'movzx' and ins.op_str == 'r9d, byte ptr [rsp + 0x128]']
        if len(prop) != 1 or seg[-1].address != call_ins.address:
            raise ValueError(f'The EDX predicate at {hex(site)} no longer flows through 0x128 into NewCompositeTokenStorage.')
        checked_prefix_len += len(seg)
    old_auth = list(old_md.disasm(previous[oldoff(old_entry):oldoff(old_end)], old_entry))
    old_frame = [next(int(ins.op_str.split(', ')[1], 16) for ins in old_auth if ins.mnemonic == 'sub' and ins.op_str.startswith('rsp, '))]
    new_frame = [next(int(ins.op_str.split(', ')[1], 16) for ins in auth_instructions if ins.mnemonic == 'sub' and ins.op_str.startswith('rsp, '))]
    ordered = [(0x141, 0x1b9)]
    expected_layouts = {
        'task.(*taskImpl).LogProgress': (0x140ec1e80, 0x140ec2140),
        'handlers.(*GrepHandler).grepLineToResult': (0x143c266c0, 0x143c26a60),
        'jetbox_summaries_store.(*Store).persist': (0x14302e720, 0x14302e9e0),
        'jetbox_summaries_store.(*Store).flushBatch': (0x14302dbe0, 0x14302e720),
        'jetbox_summaries_store.(*Store).putSummary': (0x143029b20, 0x14302a360),
    }
    for suffix, bounds in expected_layouts.items():
        if function(suffix)[:2] != bounds:
            raise ValueError('Ported function layout changed: ' + suffix)
    ticker_old = bytes.fromhex('b800ca9a3b')
    ticker_fn = 'google3/third_party/jetski/language_server/jetbox_summaries_store/jetbox_summaries_store.(*Store).Start.func1'
    ticker_entry, ticker_end, _ = funcs[ticker_fn]
    ticker_hits = [p for p in range(off(ticker_entry), off(ticker_end) - 5) if source[p:p + 5] == ticker_old]
    if len(ticker_hits) != 1:
        raise ValueError('Store.Start.func1 ticker immediate not found or ambiguous.')
    ticker_va = va(ticker_hits[0])
    if ticker_va != ticker_entry + 0x6f or source[off(ticker_va + 5)] != 0xe8:
        raise ValueError('Store.Start.func1 ticker site or NewTicker call shifted.')
    new_ticker_entry = function('time.NewTicker')[0]
    call_target = (ticker_va + 10) + struct.unpack_from('<i', source, off(ticker_va + 6))[0]
    if call_target != new_ticker_entry:
        raise ValueError('Store.Start.func1 +0x74 does not call time.NewTicker.')

    page_old, page_new = b'PRAGMA page_size = 32768', b'PRAGMA page_size = 4096 '
    page_hits = [m.start() for m in re.finditer(re.escape(page_old), source)]
    if len(page_hits) != 1 or len(page_old) != len(page_new):
        raise ValueError('page_size literal is not unique or changed length.')
    page_va = va(page_hits[0])

    job_fn = 'google3/devtools/ai/sandbox/exebox.startNewJob'
    job_entry, job_end, _ = funcs[job_fn]
    job_struct_targets = []
    for ins in md.disasm(source[off(job_entry):off(job_end)], job_entry):
        if ins.mnemonic == 'lea' and len(ins.operands) == 2 and ins.operands[1].type == X86_OP_MEM and ins.operands[1].mem.base == X86_REG_RIP:
            t_va = ins.address + ins.size + ins.operands[1].mem.disp
            try:
                t_off = off(t_va)
            except AssertionError:
                t_off = None
            if t_off is not None and source[t_off:t_off + 0x90] == b'\x00' * 16 + b'\x00\x20\x00\x00' + b'\x00' * (0x90 - 20):
                job_struct_targets.append(t_va)
    if len(job_struct_targets) != 1:
        raise ValueError('exebox.startNewJob JOBOBJECT_EXTENDED_LIMIT_INFORMATION template not unique.')
    job_flags_va = job_struct_targets[0] + 16
    job_flags_old, job_flags_new = b'\x00\x20\x00\x00', b'\x00\x28\x00\x00'

    operr_entry, operr_end, _ = function('net.(*OpError).Temporary')
    if (operr_end - operr_entry != 0x180
            or source[off(operr_entry + 0x12):off(operr_entry + 0x2c)] != bytes.fromhex('48837808067549488b08813961636365753e6681790470747536')
            or source[off(operr_entry + 0x2c):off(operr_entry + 0x2f)] != b'\x48\x8d\x0d'
            or source[off(operr_entry + 0x33):off(operr_entry + 0x39)] != b'\x48\x39\x48\x40\x75\x09'
            or source[off(operr_entry + 0x5b):off(operr_entry + 0x62)] != b'\xb8\x01\x00\x00\x00\xc9\xc3'
            or source[off(operr_entry + 0x6a):off(operr_entry + 0x6d)] != b'\x48\x8d\x15'):
        raise ValueError('net.(*OpError).Temporary accept branch layout changed.')
    operr_syscall_itab_va = (operr_entry + 0x71) + struct.unpack_from('<i', source, off(operr_entry + 0x6a) + 3)[0]
    operr_patch_va = operr_entry + 0x2c
    operr_errno_itab_va = (operr_entry + 0x33) + struct.unpack_from('<i', source, off(operr_entry + 0x2c) + 3)[0]
    operr_patch_new = b''.join([
        b'\x48\x8d\x0d' + struct.pack('<i', operr_syscall_itab_va - (operr_entry + 0x33)),
        b'\x48\x39\x48\x40\x74\x22',
        b'\x48\x8d\x0d' + struct.pack('<i', operr_errno_itab_va - (operr_entry + 0x40)),
        b'\x48\x39\x48\x40\x75\x1c',
        b'\x48\x8b\x48\x48\x48\x8b\x09',
        b'\x48\x81\xe9\x45\x27\x00\x00',
        b'\x48\x83\xf9\x01\x77\x08\x90',
    ])
    if len(operr_patch_new) != 0x5b - 0x2c:
        raise ValueError('OpError accept patch must fill exactly +0x2c..+0x5b.')
    if (source[off(operr_entry + 0x39):off(operr_entry + 0x42)] != bytes.fromhex('488b4848488b09eb05')
            or source[off(operr_entry + 0x47):off(operr_entry + 0x49)] != b'\x75\x19'):
        raise ValueError('OpError.Temporary non-matching branch layout changed.')

    clearcut_log_entry, _, clearcut_log_record = function('wireless/android/play/playlog/go/clearcut.(*Client).Log')
    if (source[off(clearcut_log_entry):off(clearcut_log_entry + 5)] != bytes.fromhex('4c8d6424c8')
            or v.value_at(v.pc_table(source, pctab, clearcut_log_entry, struct.unpack_from('<10I4B', source, clearcut_log_record)[4]), clearcut_log_entry) != 0):
        raise ValueError('clearcut.(*Client).Log entry layout changed.')
    clearcut_log_new = bytes.fromhex('c30f1f4000')

    telemetry_log_entry, _, telemetry_log_record = function('telemetry/client/telemetryclient.(*AntigravityClient).logSanitized')
    if (source[off(telemetry_log_entry):off(telemetry_log_entry + 4)] != bytes.fromhex('493b6610')
            or v.value_at(v.pc_table(source, pctab, telemetry_log_entry, struct.unpack_from('<10I4B', source, telemetry_log_record)[4]), telemetry_log_entry) != 0):
        raise ValueError('telemetryclient.(*AntigravityClient).logSanitized entry layout changed.')
    telemetry_log_new = bytes.fromhex('c30f1f00')

    clearcut_fwd_entry, _, clearcut_fwd_record = function('language_server/language_server.(*Server).handleUpstreamClearcutForwarding')
    if (source[off(clearcut_fwd_entry):off(clearcut_fwd_entry + 8)] != bytes.fromhex('4c8da42408ffffff')
            or v.value_at(v.pc_table(source, pctab, clearcut_fwd_entry, struct.unpack_from('<10I4B', source, clearcut_fwd_record)[4]), clearcut_fwd_entry) != 0):
        raise ValueError('handleUpstreamClearcutForwarding entry layout changed.')
    clearcut_fwd_new = bytes.fromhex('c30f1f8000000000')

    grep_pre, grep_pre_pad = build_grep_pre()
    if grep_pre_pad != 0 or source[off(grep_source_pre_hi)] != 0xe8:
        raise ValueError('Grep prelude or genSplit call layout changed.')
    grep_call_target = grep_source_pre_hi + 5 + struct.unpack_from('<i', source, off(grep_source_pre_hi) + 1)[0]
    grep_call_va = grep_source_pre_lo + len(grep_pre)
    grep_pre_patch = grep_pre + b'\xe8' + struct.pack('<i', grep_call_target - (grep_call_va + 5))
    grep_pre_patch += b'\x90' * (grep_pre_patch_end - grep_source_pre_lo - len(grep_pre_patch))
    grep_h, grep_pcs, _ = v.func_maps(source, pctab, gofunc, grep_entry, grep_record)
    grep_pcsp = v.pc_table(source, pctab, grep_entry, grep_h[4])
    original_call_pc, moved_call_pc = grep_source_pre_hi + 4, grep_call_va + 4
    if any(v.value_at(rows, original_call_pc) != v.value_at(rows, moved_call_pc) for rows in [grep_pcsp] + grep_pcs):
        raise ValueError('Grep moved call does not preserve Go metadata values.')

    prefix, retry_ranges, retry_info = retry.make_candidate(source)
    regions = [(site, site + 8, LOGIN_CURRENT_PATCH) for site in login_sites] + [
               (page_va, page_va + len(page_old), page_new),
               (job_flags_va, job_flags_va + len(job_flags_old), job_flags_new),
               (operr_patch_va, operr_entry + 0x5b, operr_patch_new),
               (grep_source_pre_lo, grep_pre_patch_end, grep_pre_patch),
               (log.PATCH_LO, log.PATCH_HI, build_log_2_35(log_entry)),
               (grep.POST_LO, grep.POST_HI, build_grep_post()[0]),
               (clearcut_log_entry, clearcut_log_entry + 5, clearcut_log_new),
               (telemetry_log_entry, telemetry_log_entry + 4, telemetry_log_new),
               (clearcut_fwd_entry, clearcut_fwd_entry + 8, clearcut_fwd_new)]
    prefix_ranges = []
    for start, end, after in regions:
        if len(after) != end - start:
            raise ValueError('Prefix patch region changed size.')
        position = off(start)
        before = bytes(prefix[position:position + len(after)])
        prefix[position:position + len(after)] = after
        prefix_ranges.append((position, before, after))
    candidate, ranges, info = summary.make_candidate(prefix, digest(prefix), SOURCE_SIZE)
    candidate, order_ranges, order_info = order.make_candidate(candidate, info)
    candidate, ticker_ranges, ticker_info = apply_ticker_trampoline(candidate, source, funcs, pctab, gofunc)
    candidate, logmeta_ranges, logmeta_info = apply_logprogress_stackmap_fix(candidate, source, funcs, pctab, gofunc)
    candidate, opt2_ranges, opt2_info = apply_opt2_fts_and_wal_checkpoint(candidate, source, funcs)
    candidate, l11_ranges, l11_info = apply_setstep_stream_throttle(candidate, source, funcs, pctab, gofunc)
    candidate, l12_ranges, l12_info = apply_explicit_metadata_immediate_flush(candidate, source, funcs, pctab, gofunc)
    candidate, l13a_ranges, l13a_info = apply_gen_metadata_disk_prune(candidate, source, funcs, pctab, gofunc)
    info['candidate_sha256'] = digest(candidate)
    pending_ranges = sorted(prefix_ranges + retry_ranges + order_ranges + ranges + ticker_ranges + logmeta_ranges + opt2_ranges + l11_ranges + l12_ranges + l13a_ranges)
    merged_ranges = []
    for position, before, after in pending_ranges:
        if merged_ranges and position <= merged_ranges[-1][1]:
            merged_ranges[-1] = (merged_ranges[-1][0], max(merged_ranges[-1][1], position + len(after)))
        else:
            merged_ranges.append((position, position + len(after)))
    ranges = [(start, source[start:end], candidate[start:end]) for start, end in merged_ranges]
    for left, right in zip(ranges, ranges[1:]):
        if left[0] + len(left[1]) > right[0]:
            raise ValueError(f'Patch regions overlap: {left[0]:#x}+{len(left[1]):#x} -> {right[0]:#x}')
    info.pop('diff', None)
    info.update(source_sha256=SOURCE_SHA, prefix_sha256=digest(prefix),
                login_function=owner, login_pc=hex(login), login_pcs=[hex(s) for s in login_sites],
                login_composite_calls=[hex(c.address) for c in composite_calls],
                separator_pc=hex(grep.SEP_VA),
                version='2.39.0', layer_count=13, page_size_va=hex(page_va), ticker_va=hex(ticker_va),
                job_flags_va=hex(job_flags_va), operr_accept_va=hex(operr_patch_va),
                operr_syscall_itab_va=hex(operr_syscall_itab_va),
                clearcut_log_va=hex(clearcut_log_entry), telemetry_log_va=hex(telemetry_log_entry),
                telemetry_log_function='telemetryclient.(*AntigravityClient).logSanitized',
                clearcut_forward_va=hex(clearcut_fwd_entry),
                lock_retry=retry_info, flush_order=order_info,
                ticker_trampoline=ticker_info, logprogress_stackmap_fix=logmeta_info,
                opt2_fts_wal=opt2_info, setstep_stream_throttle=l11_info,
                explicit_metadata_immediate_flush=l12_info,
                gen_metadata_disk_prune=l13a_info,
                operr_miss_branch_va=hex(operr_entry + 0x39), operr_errno_itab_va=hex(operr_errno_itab_va),
                operr_errno_special_cases=['0x2745', '0x2746'], login_prefix_baseline='2.38.0',
                grep_original_call_va=hex(grep_source_pre_hi), grep_moved_call_va=hex(grep_call_va),
                grep_stack_slots={key: hex(val) for key, val in GREP_SLOTS.items()},
                ported_function_layouts_checked=len(expected_layouts),
                login_prefix_instructions_checked=checked_prefix_len,
                login_stack_slot_renaming={hex(a): hex(b) for a, b in ordered},
                login_frame_growth=hex(new_frame[0] - old_frame[0]),
                login_function_size_drift={'previous': old_end - old_entry, 'current': login_end - login_entry},
                drift_relaxation='2.39.0 vs 2.38.0: 28/36 L1-L14 target symbols keep identical normalized disassembly; authclient.NewAuthClient adds a second antigravity-unified NewCompositeTokenStorage call (+0x528 and +0x6e7), both patched (+0x486 and +0x64a edx=1 -> [rsp+0x128] -> r9d) while keeping AuthClient.headless@+0x220 untouched; dbTrajectory adds unsavedExecMetadatas@+0x58 (size 104->112, ptrdata 72->96), shifting dirty +0x60->+0x68 and L11 tick pad +0x64->+0x6c; StoreClient.Delete shifts +0x20 vs flushPending (DELETE_REBASE=0xa1cf40); L9/L10 preserve exact entries/gates; protodes PRAGMA at 0x14f35f5b0.')
    return candidate, ranges, info


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=('preview', 'build'))
    mode = parser.parse_args().mode
    source = read_image(INSTALLED_SOURCE)
    candidate, ranges, info = make_candidate(source)
    OUTPUT.parent.mkdir(exist_ok=True)
    info['before_after'] = [{'offset': hex(position), 'before': before.hex(), 'after': after.hex()}
                            for position, before, after in ranges]
    if mode == 'build':
        if INSTALLED_SOURCE.stat().st_size != SOURCE_SIZE or digest(read_image(INSTALLED_SOURCE)) != SOURCE_SHA:
            raise ValueError('Installed source changed before write.')
        if SOURCE.exists() and digest(read_image(SOURCE)) != SOURCE_SHA:
            raise ValueError('Unrelated existing source snapshot must not be overwritten.')
        if not SOURCE.exists():
            SOURCE.write_bytes(source)
        if OUTPUT.exists() and digest(read_image(OUTPUT)) != info['candidate_sha256']:
            raise ValueError('Unrelated or earlier candidate must not be overwritten.')
        if not OUTPUT.exists():
            OUTPUT.write_bytes(candidate)
        if digest(read_image(OUTPUT)) != info['candidate_sha256']:
            raise ValueError('Output verification failed.')
    OUTPUT.with_name('port-' + mode + '.json').write_text(json.dumps(info, indent=2), encoding='utf-8')
    print(json.dumps({key: value for key, value in info.items() if key != 'before_after'}))


if __name__ == '__main__':
    main()
