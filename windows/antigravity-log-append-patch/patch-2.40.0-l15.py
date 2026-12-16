import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import tempfile

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

ROOT = Path(__file__).resolve().parent


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


v = load_module('metadata_reader_240', 'verify-2.15.0.py')
log = load_module('log_emitter_240', 'patch-2.18.1.py')
grep = load_module('grep_emitter_240', 'patch-2.18.1-grep.py')

BUILD = ROOT / 'build-2.40.0'
SOURCE = BUILD / 'language_server.original.exe'
OUTPUT = BUILD / 'language_server.candidate-l15.exe'
LEDGER = BUILD / 'port-build.json'

SOURCE_SHA = '9120f81fc34ad378eabe75d378384c25397c9d8c1a58cc0de1538afad9e49489'
SOURCE_SIZE = 230495896
PREVIOUS_SOURCE = ROOT / 'build-2.39.0/language_server.original.exe'
PREVIOUS_SHA = '967e455eb334c50c37c213663dd805c78ddbf530f46c47c3ab16931541927f7c'
PREVIOUS_SIZE = 223221400
ALLOWED_OVERWRITE_SHAS = ()

LOGIN_PREV_OFFSETS = (0x486, 0x64a)
LOGIN_PREV_OLD = bytes.fromhex('0fb69424b9010000')
LOGIN_CURRENT_OFFSETS = (0x4d7, 0x6a5)
LOGIN_CURRENT_OLD = bytes.fromhex('0fb69424d9010000')
LOGIN_CURRENT_SUCCESSOR = bytes.fromhex('88942430010000')
LOGIN_CURRENT_PATCH = bytes.fromhex('ba01000000909090')

GREP_SLOTS = {'line_ptr': 0xc0, 'line_len': 0xc8, 'base_ptr': 0xd8, 'base_len': 0xe0, 'has_base': 0xe8}

L14_TICKER_DURATION_NS = 2_000_000_000
L14_DISK_FLUSH_SECONDS = 1800
L14_DISK_FLUSH_TICKS = 115_200
L14_ERROR_BACKOFF_TICKS = 160
L14_IDLE_DURATION_NS = 1_800_000_000_000

L15_GEN_METADATA_TTL_SECONDS = 600
L15_STEP_CACHE_TTL_SECONDS = 1800
L15_GEN_METADATA_TTL_NS = L15_GEN_METADATA_TTL_SECONDS * 1_000_000_000
L15_STEP_CACHE_TTL_NS = L15_STEP_CACHE_TTL_SECONDS * 1_000_000_000

STORE_RTYPE_VA = 0x14b661be0
STORE_OFF_DO_DISK = 0x181
STORE_OFF_PB_DIRTY = 0x1a9
STORE_OFF_FORCE_DISK = 0x1aa
STORE_OFF_DISK_INIT = 0x1ab
STORE_OFF_LAST_TICK = 0x1ac
TICK_SOURCE_VA = 0x7ffe0320


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_image(path, size=SOURCE_SIZE):
    if path.stat().st_size != size:
        raise ValueError(f'Image size differs from expected {size}: {path}')
    with path.open('rb') as stream:
        data = stream.read(size + 1)
    if len(data) != size:
        raise ValueError(f'Image changed during bounded read: {path}')
    return data


def encode_uvarint(value):
    if value < 0:
        raise ValueError(f'Negative uvarint: {value}')
    out = bytearray()
    while True:
        byte = value & 0x7f
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def encode_svarint(value):
    uv = (value << 1) if value >= 0 else ((-value - 1) << 1) | 1
    return encode_uvarint(uv)


def encode_pc(rows):
    out = bytearray()
    prev = -1
    for left, right, value in rows:
        if right <= left:
            raise ValueError(f'Invalid PC table row: {(left, right, value)}')
        out.extend(encode_svarint(value - prev))
        out.extend(encode_uvarint(right - left))
        prev = value
    out.append(0)
    return bytes(out)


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


def replace_intervals(rows, changes):
    cuts = sorted({point for left, right, _ in rows + changes for point in (left, right)})
    out = []
    for left, right in zip(cuts, cuts[1:]):
        override = next((val for a, b, val in changes if a <= left and right <= b), None)
        val = override if override is not None else v.value_at(rows, left)
        if out and out[-1][2] == val and out[-1][1] == left:
            out[-1] = (out[-1][0], right, val)
        else:
            out.append((left, right, val))
    return out


def unique_func(funcs, suffix):
    matches = [(name, row) for name, row in funcs.items() if name.endswith(suffix)]
    if len(matches) != 1:
        raise ValueError(f'Expected unique symbol for {suffix}, got {len(matches)}')
    return matches[0]


def upsert_range(ranges, field, before, after):
    for i, (start, prev_before, prev_after) in enumerate(ranges):
        if start == field and len(prev_after) == len(after):
            ranges[i] = (field, prev_before, after)
            return
    ranges.append((field, before, after))


def sync_pctab_bounds(buf, ranges, pctab, required_end_off):
    _, _, va = v.pe(buf)
    u64 = lambda pos: struct.unpack_from('<Q', buf, pos)[0]
    header = buf.find(bytes.fromhex('f1ffffff00000108'))
    if header < 0 or header + u64(header + 56) != pctab:
        raise ValueError('Go pclntab header/pctab binding changed.')
    names_off = header + u64(header + 32)
    needle = struct.pack('<Q', va(header))
    modules = []
    pos = 0
    while True:
        pos = buf.find(needle, pos)
        if pos < 0:
            break
        if u64(pos + 8) == va(names_off) and u64(pos + 80) == va(pctab):
            modules.append(pos)
        pos += 1
    if len(modules) != 1:
        raise ValueError(f'Could not uniquely bind moduledata: {len(modules)}')
    required = va(required_end_off - 1) + 1 - va(pctab)
    for field in (modules[0] + 0x58, modules[0] + 0x60):
        if u64(field) < required:
            before = bytes(buf[field:field + 8])
            after = struct.pack('<Q', required)
            buf[field:field + 8] = after
            upsert_range(ranges, field, before, after)


def allocate_ro_padding(buf, needed, ranges, pctab, preferred_sections=('.rdata', 'flags_he', 'protodes')):
    u16 = lambda o: struct.unpack_from('<H', buf, o)[0]
    u32 = lambda o: struct.unpack_from('<I', buf, o)[0]
    peoff = u32(0x3c)
    directory = peoff + 24 + u16(peoff + 20)
    for target_name in preferred_sections:
        for index in range(u16(peoff + 6)):
            offset = directory + 40 * index
            name = buf[offset:offset + 8].rstrip(b'\0').decode('ascii', 'replace')
            if name != target_name:
                continue
            vsize, rva, rawsize, raw = struct.unpack_from('<IIII', buf, offset + 8)
            chars = u32(offset + 36)
            if chars != 0x40000040:
                continue
            end = raw + rawsize
            start = end
            while start > raw and buf[start - 1] == 0:
                start -= 1
            start = (start + 15) & ~15
            if vsize < rawsize:
                start = max(start, (raw + vsize + 15) & ~15)
            if end - start < needed:
                continue
            if vsize < rawsize:
                field = offset + 8
                before = bytes(buf[field:field + 4])
                after = struct.pack('<I', rawsize)
                buf[field:field + 4] = after
                upsert_range(ranges, field, before, after)
            sync_pctab_bounds(buf, ranges, pctab, start + needed)
            return name, start
    raise ValueError(f'No mapped read-only alignment padding for {needed} bytes in {preferred_sections}')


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


def apply_logprogress_2_40(source, funcs, pctab, gofunc):
    _, off, va = v.pe(source)
    _, (log_entry, log_end, log_record) = unique_func(funcs, 'task.(*taskImpl).LogProgress')
    if (log_entry, log_end) != (0x14179cde0, 0x14179d0a0):
        raise ValueError(f'LogProgress bounds changed: {(hex(log_entry), hex(log_end))}')
    p239 = load_module('p239_log_helper', 'patch-2.39.0-pagesize.py')
    p239.log.PATCH_LO, p239.log.PATCH_HI = log_entry + 0x6d, log_entry + 0x20b
    p239.log.MEMEQUAL = unique_func(funcs, 'runtime.memequal')[1][0]
    p239.log.READ = unique_func(funcs, 'fs.Path.ReadFile')[1][0]
    p239.log.WRITE = unique_func(funcs, 'fs.Path.WriteFile')[1][0]
    p239.log.APPEND = unique_func(funcs, 'fs.Path.AppendFile')[1][0]
    code_bytes = p239.build_log_2_35(log_entry)
    return log_entry, log_end, log_record, code_bytes


def apply_logprogress_stackmap_fix(candidate, source, funcs, pctab, gofunc):
    candidate = bytearray(candidate)
    _, off, va = v.pe(candidate)
    _, (log_entry, log_end, log_record) = unique_func(funcs, 'task.(*taskImpl).LogProgress')
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    read_call_va = log_entry + 0xa2
    read_ret = log_entry + 0xa7
    read_call_site = read_ret - 1
    probe = list(md.disasm(candidate[off(read_call_va):off(read_ret)], read_call_va))
    read_file_entry = unique_func(funcs, 'fs.Path.ReadFile')[1][0]
    if len(probe) != 1 or probe[0].mnemonic != 'call' or probe[0].operands[0].type != X86_OP_IMM or probe[0].operands[0].imm != read_file_entry:
        raise ValueError('LogProgress read call is not direct call fs.Path.ReadFile at +0xa2.')
    _, src_pcs, src_maps = v.func_maps(source, pctab, gofunc, log_entry, log_record)
    _, _, cand_maps = v.func_maps(candidate, pctab, gofunc, log_entry, log_record)
    if src_maps != cand_maps:
        raise ValueError('LogProgress stack map contents unexpectedly differ from original.')
    if src_maps[0] != [b'\x0d', b'\x05', b'\x00', b'\x0d', b'\x05'] or src_maps[1] != [b'\x00', b'\x00', b'\x00', b'\x02', b'\x01']:
        raise ValueError('LogProgress stack map palette changed.')
    if v.value_at(src_pcs[1], read_call_site) != 1:
        raise ValueError('Expected original stack map index 1 at +0xa6 before fix.')
    field = log_record + 44 + 4
    relative = struct.unpack_from('<I', candidate, field)[0]
    start, finish = pc_span(candidate, pctab, log_entry, relative)
    new_rows = [
        (log_entry + 0x0,   log_entry + 0x5c,  -1),
        (log_entry + 0x5c,  log_entry + 0x1b2,  0),
        (log_entry + 0x1b2, log_entry + 0x206,  4),
        (log_entry + 0x206, log_entry + 0x263,  2),
        (log_entry + 0x263, log_end,           -1),
    ]
    encoded = encode_pc(new_rows)
    exclusive = True
    for _, (_, _, other_record) in funcs.items():
        other_h = struct.unpack_from('<10I4B', candidate, other_record)
        relatives = [other_h[i] for i in (4, 5, 6)] + list(struct.unpack_from('<' + str(other_h[7]) + 'I', candidate, other_record + 44))
        references = [val for val in relatives if start <= pctab + val < finish]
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
            _, pos = allocate_ro_padding(candidate, (len(encoded) + 15) & ~15, log_ranges, pctab)
            hit = pos
            log_ranges.append((pos, bytes(candidate[pos:pos + len(encoded)]), encoded))
            candidate[pos:pos + len(encoded)] = encoded
            metadata = {'mode': 'allocate', 'table_va': hex(va(pos)), 'after_bytes': len(encoded)}
        else:
            metadata = {'mode': 'dedup_pctab', 'table_va': hex(va(hit)), 'after_bytes': len(encoded)}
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
    metadata.update(
        read_call_va=hex(read_call_va),
        read_return_va=hex(read_ret),
        tail_call_va=hex(log_entry + 0x206),
        args_map=hex(cand_maps[0][0][0]),
        previous_index=1,
        fixed_index=0,
    )
    return candidate, log_ranges, metadata


def apply_store_persist_dedup(candidate, source, funcs, pctab, gofunc):
    candidate = bytearray(candidate)
    _, off, va = v.pe(candidate)
    persist_name, (pe, pend, prec) = unique_func(funcs, 'jetbox_summaries_store.(*Store).persist')
    flush_name, (fe, fend, _) = unique_func(funcs, 'jetbox_summaries_store.(*Store).flushBatchWithFinal')
    if (pe, pend) != (0x14352c160, 0x14352c440):
        raise ValueError(f'Store.persist bounds changed: {(hex(pe), hex(pend))}')

    def rip_target(pc, opcode_hex):
        at = off(pc)
        if source[at:at + 3] != bytes.fromhex(opcode_hex):
            raise ValueError(f'Runtime pointer instruction changed at {hex(pc)}')
        return pc + 7 + struct.unpack_from('<i', source, at + 3)[0]

    proto_type = rip_target(fe + 0x8fb, '488d1d')
    proto_itab = rip_target(pe + 0x32, '488d05')
    if source[off(fe + 0x8f6)] != 0xb8 or struct.unpack_from('<I', source, off(fe + 0x8f7))[0] != 0x28:
        raise ValueError('flushBatchWithFinal SummariesState allocation size changed.')
    if (source[off(proto_type) + 23] & 31) != 25 or struct.unpack_from('<Q', source, off(proto_type))[0] != 0x28:
        raise ValueError('SummariesState rtype mismatch.')

    missing_error = unique_func(funcs, 'securejoin.IsNotExist')[1][0]
    missing_itab = rip_target(missing_error + 0x18, '488b0d')
    missing_data = rip_target(missing_error + 0x1f, '488b3d')
    if missing_data != missing_itab + 8:
        raise ValueError('securejoin.IsNotExist error layout changed.')

    if (source[off(pe + 0x281):off(pe + 0x287)] != bytes.fromhex('4889c14889df')
            or source[off(pe + 0x293):off(pe + 0x29f)] != bytes.fromhex('c9c331c031db31c989c7c9c3')):
        raise ValueError('Store.persist return epilogues changed.')

    primitives = {
        'alloc': unique_func(funcs, 'runtime.newobject')[1][0],
        'read': unique_func(funcs, 'fs.Path.ReadFile')[1][0],
        'unmarshal': unique_func(funcs, 'google3/third_party/golang/protobuf/v2/proto/proto.Unmarshal')[1][0],
        'equal': unique_func(funcs, 'google3/third_party/golang/protobuf/v2/proto/proto.Equal')[1][0],
        'marshal': unique_func(funcs, 'google3/third_party/golang/protobuf/v2/proto/proto.Marshal')[1][0],
        'dir': unique_func(funcs, 'fs.Path.Dir')[1][0],
        'mkdir': unique_func(funcs, 'fs.Path.MkdirAll')[1][0],
        'write': unique_func(funcs, 'fs.Path.AtomicWrite')[1][0],
        'is': funcs['errors.Is'][0],
    }

    ph, ppcs, _ = v.func_maps(source, pctab, gofunc, pe, prec)
    ppcsp = v.pc_table(source, pctab, pe, ph[4])
    for probe_rel in (0x32, 0xd7, 0xd9, 0x1b5, 0x1b7, 0x280):
        if v.value_at(ppcsp, pe + probe_rel) != 160:
            raise ValueError(f'Store.persist pcsp at +{probe_rel:#x} != 160')

    labels = {}
    fixups = []
    calls = []

    def emit_block(start_va, end_va):
        return {'start': start_va, 'end': end_va, 'data': bytearray()}

    def pc(blk):
        return blk['start'] + len(blk['data'])

    def emit(blk, hx):
        blk['data'].extend(bytes.fromhex(hx))

    def mark(blk, name):
        assert name not in labels
        labels[name] = pc(blk)

    def branch(blk, op_hex, target):
        op = bytes.fromhex(op_hex)
        blk['data'].extend(op)
        if isinstance(target, str):
            fixups.append((blk, len(blk['data']), target))
            blk['data'].extend(b'\0\0\0\0')
        else:
            if op == b'\xe8':
                calls.append({'pc': hex(pc(blk) - 1), 'target': hex(target)})
            disp = target - (pc(blk) + 4)
            blk['data'].extend(struct.pack('<i', disp))

    def load_path(blk):
        emit(blk, '488b9424a8000000 488b8290000000 488b9a98000000 488b8aa0000000 488bbaa8000000')

    def load_context(blk):
        emit(blk, '488bb424b0000000 4c8b8424b8000000')

    def finish_blk(blk):
        pad = (blk['end'] - blk['start']) - len(blk['data'])
        if pad < 0:
            raise ValueError(f'Store.persist block {hex(blk["start"])}..{hex(blk["end"])} overflowed by {-pad}B')
        blk['data'].extend(b'\x90' * pad)

    err_stub = pe + 0x281
    ok_stub = pe + 0x295

    bp = emit_block(pe + 0x032, pe + 0x0d7)
    emit(bp, '4889bc24c0000000 48c784249000000000000000')
    branch(bp, '488d05', proto_type)
    branch(bp, 'e8', primitives['alloc'])
    emit(bp, '4889842490000000')
    load_path(bp)
    load_context(bp)
    branch(bp, 'e8', primitives['read'])
    emit(bp, '4885ff')
    branch(bp, '0f85', 'read_error')
    branch(bp, 'e9', 'decode')
    finish_blk(bp)

    bq = emit_block(pe + 0x0d9, pe + 0x1b5)
    mark(bq, 'decode')
    branch(bq, '488d3d', proto_itab)
    emit(bq, '488bb42490000000')
    branch(bq, 'e8', primitives['unmarshal'])
    emit(bq, '4885c0')
    branch(bq, '0f85', err_stub)
    branch(bq, '488d05', proto_itab)
    emit(bq, '488b9c24c0000000')
    branch(bq, '488d0d', proto_itab)
    emit(bq, '488bbc2490000000')
    branch(bq, 'e8', primitives['equal'])
    emit(bq, '84c0')
    branch(bq, '0f85', 'ack')
    mark(bq, 'marshal')
    branch(bq, '488d05', proto_itab)
    emit(bq, '488b9c24c0000000')
    branch(bq, 'e8', primitives['marshal'])
    emit(bq, '4885ff')
    branch(bq, '0f85', 'marshal_error')
    emit(bq, '4889842490000000 48895c2450 48894c2458')
    load_path(bq)
    branch(bq, 'e8', primitives['dir'])
    load_context(bq)
    emit(bq, '41b9ed010000')
    branch(bq, 'e8', primitives['mkdir'])
    emit(bq, '4885c0')
    branch(bq, '0f85', err_stub)
    branch(bq, 'e9', pe + 0x1b7)
    mark(bq, 'marshal_error')
    emit(bq, '4889f8 4889f3')
    branch(bq, 'e9', err_stub)
    finish_blk(bq)

    bs = emit_block(pe + 0x1b7, pe + 0x281)
    load_path(bs)
    load_context(bs)
    emit(bs, 'c7042480010000 4c8b8c2490000000 4c8b542450 4c8b5c2458')
    branch(bs, 'e8', primitives['write'])
    emit(bs, '4885c0')
    branch(bs, '0f85', err_stub)
    mark(bs, 'ack')
    branch(bs, 'e9', ok_stub)
    mark(bs, 'read_error')
    emit(bs, '48897c2470 4889b42490000000 4889f8 4889f3')
    branch(bs, '488b0d', missing_itab)
    branch(bs, '488b3d', missing_data)
    branch(bs, 'e8', primitives['is'])
    emit(bs, '84c0')
    branch(bs, '0f85', 'marshal')
    emit(bs, '488b442470 488b9c2490000000')
    branch(bs, 'e9', err_stub)
    finish_blk(bs)

    blocks = [bp, bq, bs]
    for blk, pos, name in fixups:
        disp = labels[name] - (blk['start'] + pos + 4)
        blk['data'][pos:pos + 4] = struct.pack('<i', disp)

    stack_tables = []
    for _, (_, _, rec) in funcs.items():
        h = struct.unpack_from('<10I4B', source, rec)
        for which in (0, 1):
            if h[13] <= which:
                continue
            rel = struct.unpack_from('<I', source, rec + 44 + h[7] * 4 + which * 4)[0]
            if rel == 0xffffffff:
                continue
            count, bits = struct.unpack_from('<ii', source, gofunc + rel)
            if bits != (4 if which == 0 else 1):
                continue
            stride = (bits + 7) // 8
            rows = source[gofunc + rel + 8:gofunc + rel + 8 + stride * count]
            stack_tables.append((which, rel, count, bits, rows))
    choices = []
    for index in range(1, 4):
        args_c = [rel for w, rel, c, _, r in stack_tables if w == 0 and c > index and r[index] == 0x0d]
        locs_c = [rel for w, rel, c, _, r in stack_tables if w == 1 and c > index and r[index] == 1]
        if args_c and locs_c:
            choices.append((index, min(args_c), min(locs_c)))
    if not choices:
        raise ValueError('No existing exact-width GC maps cover Store.persist live roots.')
    live_index, args_rel, locals_rel = choices[0]

    ranges = []
    for blk in blocks:
        pos = off(blk['start'])
        before = bytes(candidate[pos:pos + len(blk['data'])])
        candidate[pos:pos + len(blk['data'])] = blk['data']
        ranges.append((pos, before, bytes(blk['data'])))

    fd_off = prec + 44 + ph[7] * 4
    fd_after = struct.pack('<II', args_rel, locals_rel)
    ranges.append((fd_off, bytes(candidate[fd_off:fd_off + 8]), fd_after))
    candidate[fd_off:fd_off + 8] = fd_after

    pc2_field = prec + 44 + 8
    ranges.append((pc2_field, bytes(candidate[pc2_field:pc2_field + 4]), struct.pack('<I', 0)))
    candidate[pc2_field:pc2_field + 4] = struct.pack('<I', 0)

    pc1_rel = struct.unpack_from('<I', source, prec + 44 + 4)[0]
    s1, e1 = pc_span(source, pctab, pe, pc1_rel)
    for other_nm, (_, _, other_rec) in funcs.items():
        if other_rec == prec:
            continue
        oh = struct.unpack_from('<10I4B', source, other_rec)
        rels = [oh[4], oh[5], oh[6]] + list(struct.unpack_from('<' + str(oh[7]) + 'I', source, other_rec + 44))
        if any(s1 <= pctab + rv < e1 for rv in rels):
            raise ValueError(f'Store.persist pcdata1 is shared with {other_nm}')
    new_pc1 = encode_pc(replace_intervals(ppcs[1], [(pe + 0x032, pe + 0x29f, live_index)]))
    if len(new_pc1) > e1 - s1:
        raise ValueError(f'Store.persist pcdata1 overflow: {len(new_pc1)} > {e1 - s1}')
    pc1_after = new_pc1 + b'\0' * (e1 - s1 - len(new_pc1))
    ranges.append((s1, bytes(candidate[s1:e1]), pc1_after))
    candidate[s1:e1] = pc1_after

    return candidate, ranges, {
        'function': persist_name,
        'entry': hex(pe),
        'end': hex(pend),
        'proto_type_va': hex(proto_type),
        'proto_itab_va': hex(proto_itab),
        'live_index': live_index,
        'args_map_relative': hex(args_rel),
        'locals_map_relative': hex(locals_rel),
        'labels': {k: hex(val) for k, val in labels.items()},
        'calls': calls,
        'pcdata1_before_bytes': e1 - s1,
        'pcdata1_after_bytes': len(new_pc1),
    }


def verify_store_padding_gcdata(source, off):
    p = off(STORE_RTYPE_VA)
    size, ptrdata, _, _, _, _, kind = struct.unpack_from('<QQIBBBB', source, p)
    _, gcdata_va, _, _ = struct.unpack_from('<QQii', source, p + 24)
    if (size, ptrdata, kind & 31) != (0x1b8, 0x1a8, 25):
        raise ValueError(f'Store rtype mismatch: size={hex(size)} ptrdata={hex(ptrdata)} kind={kind & 31}')
    w_idx = 0x180 // 8
    gc_bit = (source[off(gcdata_va) + w_idx // 8] >> (w_idx % 8)) & 1
    if gc_bit != 0:
        raise ValueError('Store word +0x180 has GC pointer bit == 1!')
    _, f_ptr, f_len, _ = struct.unpack_from('<QQQQ', source, p + 48)
    fields = []
    for i in range(f_len):
        fp = off(f_ptr + i * 24)
        _, typ_ptr, foff = struct.unpack_from('<QQQ', source, fp)
        tsize = struct.unpack_from('<Q', source, off(typ_ptr))[0]
        fields.append((foff, tsize))
    if (0x180, 1) not in fields or not any(fo == 0x188 for fo, _ in fields):
        raise ValueError('Store +0x180..+0x188 padding boundary changed.')
    if any(0x181 <= fo < 0x188 for fo, _ in fields):
        raise ValueError('Store field found inside +0x181..+0x188 padding.')
    if (0x1a8, 1) not in fields or not any(fo == 0x1b0 for fo, _ in fields):
        raise ValueError('Store +0x1a8..+0x1b0 padding boundary changed.')
    if any(0x1a9 <= fo < 0x1b0 for fo, _ in fields):
        raise ValueError('Store field found inside +0x1a9..+0x1b0 padding.')
    if not (ptrdata <= STORE_OFF_PB_DIRTY and STORE_OFF_LAST_TICK + 4 <= 0x1b0):
        raise ValueError('Store L14A trailing fields fall outside non-pointer gap.')
    return {
        'rtype_va': hex(STORE_RTYPE_VA),
        'size': size,
        'ptrdata': ptrdata,
        'gcdata_va': hex(gcdata_va),
        'do_disk_offset': hex(STORE_OFF_DO_DISK),
        'do_disk_gc_bit': gc_bit,
        'trailing_fields': {
            'pb_dirty': hex(STORE_OFF_PB_DIRTY),
            'force_disk': hex(STORE_OFF_FORCE_DISK),
            'disk_init': hex(STORE_OFF_DISK_INIT),
            'last_disk_tick': hex(STORE_OFF_LAST_TICK),
        },
    }


def _try_compact_rsp_to_rbp_5e0(ins):
    raw = bytes(ins.bytes)
    modrm_pos = None
    if len(raw) >= 8 and raw[0] in (0x48, 0x4c) and raw[1] in (0x8b, 0x89, 0x8d, 0x83):
        modrm_pos = 2
    elif len(raw) == 7 and raw[0] == 0x88:
        modrm_pos = 1
    elif len(raw) == 8 and raw[0] == 0x0f and raw[1] == 0xb6:
        modrm_pos = 2
    elif len(raw) == 9 and raw[0] == 0x44 and raw[1] == 0x0f and raw[2] == 0x11:
        modrm_pos = 3
    elif len(raw) == 10 and raw[0] == 0x66 and raw[1] == 0x44 and raw[2] == 0x0f and raw[3] == 0xd6:
        modrm_pos = 4
    if modrm_pos is None:
        return None
    if (raw[modrm_pos] & 0xc7) != 0x84 or raw[modrm_pos + 1] != 0x24:
        return None
    disp = struct.unpack_from('<i', raw, modrm_pos + 2)[0]
    rbp_disp = disp - 0x5e0
    if not (-0x80 <= rbp_disp <= 0x7f):
        return None
    return raw[:modrm_pos] + bytes([(raw[modrm_pos] & 0x38) | 0x45, rbp_disp & 0xff]) + raw[modrm_pos + 6:]


def apply_l14a_flush_batch_with_final(candidate, source, funcs, pctab, gofunc):
    candidate = bytearray(candidate)
    _, off, va = v.pe(candidate)
    pad_meta = verify_store_padding_gcdata(source, off)

    flush_name, (fe, fend, frec) = unique_func(funcs, 'jetbox_summaries_store.(*Store).flushBatchWithFinal')
    if (fe, fend) != (0x14352a820, 0x14352c160):
        raise ValueError(f'flushBatchWithFinal bounds changed: {(hex(fe), hex(fend))}')

    anchor_checks = [
        (0x0115, '4885f6743b'),
        (0x01a6, '48898c2478020000'),
        (0x024c, '88942469010000750884d20f8540010000'),
        (0x02d3, '0f84ba000000488b5628'),
        (0x08e5, '488bb424780200004885f60f84da000000b828000000'),
        (0x0969, '4885c97427'),
        (0x16ba, '488b9424f0050000488d7220'),
    ]
    for rel, hx in anchor_checks:
        exp = bytes.fromhex(hx)
        if bytes(source[off(fe + rel):off(fe + rel) + len(exp)]) != exp:
            raise ValueError(f'flushBatchWithFinal anchor mismatch at +{rel:#x}')

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    orig_insns = list(md.disasm(source[off(fe):off(fend)], fe))
    if sum(ins.size for ins in orig_insns) != fend - fe:
        raise ValueError('flushBatchWithFinal did not decode cleanly.')

    first_tail_int3 = next(ins.address for ins in orig_insns if ins.address >= fe + 0x1920 and ins.mnemonic == 'int3')

    def build_site1a(pc, tgts):
        a = log.Asm(pc)
        a.raw('488d8aa8010000')
        a.raw('448b0c252003fe7f')
        a.raw('80790300')
        a.j('75', 'init_done')
        a.raw('44894904')
        a.raw('c6410301')
        a.mark('init_done')
        a.raw('31ff')
        a.raw('807d1800')
        a.j('75', 'set_disk')
        a.raw('80790200')
        a.j('75', 'set_disk')
        a.raw('48837a4000')
        a.j('75', 'set_disk')
        a.raw('4589c8')
        a.raw('442b4104')
        a.raw('4181f8' + struct.pack('<I', L14_DISK_FLUSH_TICKS).hex())
        a.j('72', 'got_flag')
        a.mark('set_disk')
        a.raw('ffc7')
        a.raw('c6410200')
        a.mark('got_flag')
        a.raw('4088ba81010000')
        a.raw('4885f6')
        a.j('75', 'dirty_nonempty')
        a.raw('80790100')
        a.j('74', tgts['early_155'])
        a.raw('85ff')
        a.j('74', tgts['early_155'])
        a.mark('dirty_nonempty')
        return a.finish(a.pc)

    def build_site1b(pc, tgts):
        a = log.Asm(pc)
        a.raw('4885c9')
        a.j('75', 'done')
        a.raw('4c8b4510')
        a.raw('4180b88101000000')
        a.j('74', 'done')
        a.raw('4180b8a901000000')
        a.j('74', 'done')
        a.raw('4c89c1')
        a.mark('done')
        return a.finish(a.pc)

    def build_site1c(pc, tgts):
        a = log.Asm(pc)
        a.raw('440fb68081010000')
        a.raw('4183f001')
        a.raw('4408c2')
        a.raw('4885c9')
        return a.finish(a.pc)

    def build_site2(pc, tgts):
        a = log.Asm(pc)
        a.raw('80be8101000000')
        a.j('75', 'do_snap')
        a.raw('31c0')
        a.raw('4889842488020000')
        a.raw('48898424c8020000')
        a.j('e9', tgts['sub_snap'])
        a.mark('do_snap')
        return a.finish(a.pc)

    def build_site3a(pc, tgts):
        a = log.Asm(pc)
        a.raw('488b5510')
        a.raw('80ba8101000000')
        a.j('75', 'do_persist')
        a.raw('c682a901000001')
        a.j('e9', tgts['after_persist'])
        a.mark('do_persist')
        return a.finish(a.pc)

    def build_site3b(pc, tgts):
        a = log.Asm(pc)
        a.raw('4c8b5510')
        a.raw('448b1c252003fe7f')
        a.raw('41c682ab01000001')
        a.raw('4885c9')
        a.j('75', 'p_err')
        a.raw('41c682a901000000')
        a.raw('45899aac010000')
        a.j('eb', tgts['after_persist'])
        a.mark('p_err')
        a.raw('41c682a901000001')
        a.raw('4181eb' + struct.pack('<I', L14_DISK_FLUSH_TICKS - L14_ERROR_BACKOFF_TICKS).hex())
        a.raw('45899aac010000')
        return a.finish(a.pc)

    dummy_tgts = {'early_155': fe + 0x155, 'sub_snap': fe + 0x16ba, 'after_persist': fe + 0x995}
    site_builders = {
        'site1a': (build_site1a, len(build_site1a(fe + 0x118, dummy_tgts))),
        'site1b': (build_site1b, len(build_site1b(fe + 0x1a6, dummy_tgts))),
        'site1c': (build_site1c, len(build_site1c(fe + 0x24c, dummy_tgts))),
        'site2':  (build_site2,  len(build_site2(fe + 0x2d9, dummy_tgts))),
        'site3a': (build_site3a, len(build_site3a(fe + 0x8f6, dummy_tgts))),
        'site3b': (build_site3b, len(build_site3b(fe + 0x969, dummy_tgts))),
    }

    entries = []
    compacted_count = 0
    dropped_nops = 0
    for ins in orig_insns:
        if ins.address >= first_tail_int3:
            continue
        rel = ins.address - fe
        if rel == 0x0118:
            entries.append({'kind': 'site1a', 'old_alias': ins.address, 'size': site_builders['site1a'][1]})
            continue
        if rel == 0x0969:
            entries.append({'kind': 'site3b', 'old_alias': ins.address, 'size': site_builders['site3b'][1]})
            continue
        if rel == 0x096c:
            continue
        if rel == 0x01a6:
            entries.append({'kind': 'site1b', 'size': site_builders['site1b'][1], 'own_old': ins.address})
            entries.append({'old': ins.address, 'ins': ins, 'raw': bytes(ins.bytes), 'widen': False})
            continue
        if rel == 0x024c:
            entries.append({'kind': 'site1c', 'size': site_builders['site1c'][1], 'own_old': ins.address})
            entries.append({'old': ins.address, 'ins': ins, 'raw': bytes(ins.bytes), 'widen': False})
            continue
        if rel == 0x02d9:
            entries.append({'kind': 'site2', 'size': site_builders['site2'][1], 'own_old': ins.address})
            entries.append({'old': ins.address, 'ins': ins, 'raw': bytes(ins.bytes), 'widen': False})
            continue
        if rel == 0x08f6:
            entries.append({'kind': 'site3a', 'size': site_builders['site3a'][1], 'own_old': ins.address})
            entries.append({'old': ins.address, 'ins': ins, 'raw': bytes(ins.bytes), 'widen': False})
            continue
        if ins.mnemonic == 'nop' and 0x001d <= rel < 0x1905:
            dropped_nops += 1
            continue
        raw = bytes(ins.bytes)
        if 0x001d <= rel < 0x1905:
            compacted = _try_compact_rsp_to_rbp_5e0(ins)
            if compacted is not None:
                raw = compacted
                compacted_count += 1
        entries.append({'old': ins.address, 'ins': ins, 'raw': raw, 'widen': False})

    def item_size(item):
        if 'kind' in item:
            return item['size']
        if item['widen']:
            b0 = item['raw'][0]
            return 5 if b0 == 0xeb else 6
        return len(item['raw'])

    for _round in range(16):
        cursor = fe
        for item in entries:
            item['new'] = cursor
            cursor += item_size(item)
        if cursor > fend:
            raise ValueError(f'Relocated flushBatchWithFinal overflowed by {cursor - fend} bytes')
        new_by_old = {}
        for item in entries:
            if 'own_old' in item:
                new_by_old[item['own_old']] = item['new']
            elif 'old_alias' in item:
                new_by_old[item['old_alias']] = item['new']
            elif 'old' in item and item['old'] not in new_by_old:
                new_by_old[item['old']] = item['new']
        for ins in orig_insns:
            if ins.address not in new_by_old:
                nxt = next((it['new'] for it in entries if ('old' in it and it['old'] > ins.address) or ('old_alias' in it and it['old_alias'] > ins.address)), cursor)
                new_by_old[ins.address] = nxt
        new_by_old[fend] = fend

        widened_any = False
        for item in entries:
            if 'ins' not in item or item['widen']:
                continue
            ins = item['ins']
            if ins.mnemonic.startswith('j') and len(item['raw']) == 2 and ins.operands and ins.operands[0].type == X86_OP_IMM:
                t = ins.operands[0].imm
                nt = new_by_old[t] if fe <= t <= fend else t
                disp = nt - (item['new'] + 2)
                if not (-128 <= disp <= 127):
                    item['widen'] = True
                    widened_any = True
        if not widened_any:
            break
    else:
        raise ValueError('Short-jump widening did not converge in flushBatchWithFinal.')

    by_kind = {item['kind']: item['new'] for item in entries if 'kind' in item}
    tgts = {
        'early_155': new_by_old[fe + 0x0155],
        'sub_snap': new_by_old[fe + 0x16ba],
        'after_persist': new_by_old[fe + 0x0995],
    }

    body = bytearray()
    for item in entries:
        pc_now = item['new']
        if 'kind' in item:
            encoded = site_builders[item['kind']][0](pc_now, tgts)
            if len(encoded) != item['size']:
                raise ValueError(f'Site {item["kind"]} size drift: {len(encoded)} != {item["size"]}')
            body.extend(encoded)
            continue
        ins = item['ins']
        if item['widen']:
            b0 = item['raw'][0]
            t = ins.operands[0].imm
            nt = new_by_old[t] if fe <= t <= fend else t
            if b0 == 0xeb:
                disp = nt - (pc_now + 5)
                body.extend(b'\xe9' + struct.pack('<i', disp))
            elif 0x70 <= b0 <= 0x7f:
                disp = nt - (pc_now + 6)
                body.extend(bytes([0x0f, b0 + 0x10]) + struct.pack('<i', disp))
            else:
                raise ValueError(f'Unexpected widened jump opcode {b0:#x}')
            continue
        encoded = bytearray(item['raw'])
        for op in ins.operands:
            if op.type == X86_OP_IMM and (ins.mnemonic.startswith('j') or ins.mnemonic == 'call'):
                t = op.imm
                nt = new_by_old[t] if fe <= t <= fend else t
                disp = nt - (pc_now + len(encoded))
                encoded[ins.imm_offset:ins.imm_offset + ins.imm_size] = disp.to_bytes(ins.imm_size, 'little', signed=True)
            elif op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                t = ins.address + ins.size + op.mem.disp
                disp = t - (pc_now + len(encoded))
                encoded[ins.disp_offset:ins.disp_offset + ins.disp_size] = disp.to_bytes(ins.disp_size, 'little', signed=True)
        body.extend(encoded)

    tail_pad = (fend - fe) - len(body)
    if tail_pad < 0:
        raise ValueError('Relocated flushBatchWithFinal exceeded bounds.')
    body.extend(b'\xcc' * tail_pad)

    reloc_insns = list(md.disasm(bytes(body), fe))
    if sum(ins.size for ins in reloc_insns) != fend - fe:
        raise ValueError('Relocated flushBatchWithFinal did not decode completely.')
    boundaries = {ins.address for ins in reloc_insns}
    for ins in reloc_insns:
        if (ins.mnemonic.startswith('j') or ins.mnemonic == 'call') and ins.operands and ins.operands[0].type == X86_OP_IMM:
            t = ins.operands[0].imm
            if fe <= t < fend and t not in boundaries:
                raise ValueError(f'Relocated branch target not on instruction boundary: {hex(ins.address)} -> {hex(t)}')

    orig_calls = {}
    for ins in orig_insns:
        if ins.mnemonic == 'call' and ins.operands and ins.operands[0].type == X86_OP_IMM:
            orig_calls[ins.address] = (ins.address + ins.size - 1, ins.operands[0].imm)

    ranges = [(off(fe), bytes(candidate[off(fe):off(fend)]), bytes(body))]
    candidate[off(fe):off(fend)] = body

    fh = struct.unpack_from('<10I4B', source, frec)
    table_specs = [
        ('pcsp', frec + 16, fh[4]),
        ('pcfile', frec + 20, fh[5]),
        ('pcln', frec + 24, fh[6]),
    ] + [
        (f'pcdata{i}', frec + 44 + i * 4, struct.unpack_from('<I', source, frec + 44 + i * 4)[0])
        for i in range(fh[7])
    ]

    orig_spans = {}
    orig_tables = {}
    encoded_tables = {}
    for lbl, fld, rel in table_specs:
        s, e = pc_span(source, pctab, fe, rel)
        orig_spans[lbl] = (s, e)
        rows = v.pc_table(source, pctab, fe, rel)
        orig_tables[lbl] = rows
        remapped = []
        for left, right, val in rows:
            nl = new_by_old[left]
            nr = new_by_old[right]
            if nr <= nl:
                continue
            if remapped and remapped[-1][2] == val and remapped[-1][1] == nl:
                remapped[-1] = (remapped[-1][0], nr, val)
            else:
                if remapped and remapped[-1][1] != nl:
                    raise ValueError(f'Gap in relocated {lbl}: {hex(remapped[-1][1])} != {hex(nl)}')
                remapped.append((nl, nr, val))
        if remapped[0][0] != fe or remapped[-1][1] != cursor:
            raise ValueError(f'Relocated {lbl} does not cover full code bounds: {hex(remapped[-1][1])} != {hex(cursor)}')
        if lbl in ('pcsp', 'pcdata0', 'pcdata1'):
            for a, b, _ in remapped:
                if a not in boundaries:
                    raise ValueError(f'{lbl} start {hex(a)} not on instruction boundary!')
                if b != cursor and b not in boundaries:
                    raise ValueError(f'{lbl} end {hex(b)} not on instruction boundary!')
        encoded_tables[lbl] = (fld, encode_pc(remapped), remapped)

    span_lo = min(s for s, _ in orig_spans.values())
    span_hi = max(e for _, e in orig_spans.values())
    if sum(e - s for s, e in orig_spans.values()) != span_hi - span_lo:
        raise ValueError('Original flushBatchWithFinal PC tables are not contiguous.')
    for other_nm, (_, _, other_rec) in funcs.items():
        if other_rec == frec:
            continue
        oh = struct.unpack_from('<10I4B', source, other_rec)
        rels = [oh[4], oh[5], oh[6]] + list(struct.unpack_from('<' + str(oh[7]) + 'I', source, other_rec + 44))
        if any(span_lo <= pctab + rv < span_hi for rv in rels):
            raise ValueError(f'flushBatchWithFinal PC storage shared with {other_nm}')

    owned_cur = span_lo
    owned_buf = bytearray()
    table_meta = []
    for lbl, _, _ in table_specs:
        fld, enc, expected_rows = encoded_tables[lbl]
        if owned_cur + len(enc) <= span_hi:
            at = owned_cur
            owned_buf.extend(enc)
            owned_cur += len(enc)
            sec_lbl = 'owned_pctab'
        else:
            sec_lbl, at = allocate_ro_padding(candidate, (len(enc) + 15) & ~15, ranges, pctab)
            before_pad = bytes(candidate[at:at + len(enc)])
            candidate[at:at + len(enc)] = enc
            ranges.append((at, before_pad, enc))
        new_rel = va(at) - va(pctab)
        before_fld = bytes(candidate[fld:fld + 4])
        after_fld = struct.pack('<I', new_rel)
        if before_fld != after_fld:
            candidate[fld:fld + 4] = after_fld
            upsert_range(ranges, fld, before_fld, after_fld)
        table_meta.append({'table': lbl, 'where': sec_lbl, 'offset': hex(at), 'rel': hex(new_rel), 'bytes': len(enc)})

    owned_buf.extend(b'\0' * (span_hi - span_lo - len(owned_buf)))
    ranges.append((span_lo, bytes(candidate[span_lo:span_hi]), bytes(owned_buf)))
    candidate[span_lo:span_hi] = owned_buf

    for item in entries:
        if 'ins' not in item:
            continue
        ins = item['ins']
        if ins.address in orig_calls:
            old_probe, old_tgt = orig_calls[ins.address]
            new_probe = item['new'] + item_size(item) - 1
            for lbl in ('pcsp', 'pcdata0', 'pcdata1', 'pcdata2', 'pcdata3'):
                want = v.value_at(orig_tables[lbl], old_probe)
                got_rows = encoded_tables[lbl][2]
                got = v.value_at(got_rows, new_probe)
                if got != want:
                    raise ValueError(f'Call at old {hex(ins.address)} -> new {hex(item["new"])} {lbl} mismatch: {got} != {want}')

    return candidate, ranges, {
        'function': flush_name,
        'entry': hex(fe),
        'end': hex(fend),
        'store_padding': pad_meta,
        'sites': {k: hex(val) for k, val in by_kind.items()},
        'dropped_nops': dropped_nops,
        'compacted_rsp_to_rbp': compacted_count,
        'widened_short_jumps': sum(1 for it in entries if it.get('widen')),
        'tail_int3_bytes': tail_pad,
        'disk_flush_seconds': L14_DISK_FLUSH_SECONDS,
        'disk_flush_ticks': L14_DISK_FLUSH_TICKS,
        'error_backoff_ticks': L14_ERROR_BACKOFF_TICKS,
        'metadata_tables': table_meta,
    }


def apply_opt2_fts_and_wal_checkpoint(candidate, source, funcs):
    candidate = bytearray(candidate)
    imagebase, off, va = v.pe(candidate)
    v2_specs = [
        ('SearchConversations', 'backend/local/local.(*Backend).SearchConversations', (0x143cdaf60, 0x143cdb180), 0x8d, '89c1', '31c9'),
        ('maybeInitConversationSearch', 'language_server.(*Server).maybeInitConversationSearch', (0x1440cd4e0, 0x1440cd620), 0x8e, '84c0', '31c0'),
        ('postAuthInit.func6.1', 'language_server.(*Server).postAuthInit.func6.1', (0x144103b00, 0x144103c60), 0x77, '84c0', '31c0'),
    ]
    opt2_ranges = []
    v2_sites = {}
    for label, suffix, expected_bounds, rel_off, before_hex, after_hex in v2_specs:
        _, (entry, end, _) = unique_func(funcs, suffix)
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

    _, (conn_entry, conn_end, _) = unique_func(funcs, 'dbtrajectory.configureSQLiteConn')
    if (conn_entry, conn_end) != (0x142939c20, 0x142939d80):
        raise ValueError(f'configureSQLiteConn bounds changed: {(hex(conn_entry), hex(conn_end))}')
    mov_va = conn_entry + 0x58
    lea_va = conn_entry + 0x64
    mov_off, lea_off = off(mov_va), off(lea_va)
    if bytes(candidate[mov_off:mov_off + 12]) != bytes.fromhex('48c78424a800000024000000'):
        raise ValueError('configureSQLiteConn PRAGMA length store changed.')
    if bytes(candidate[lea_off:lea_off + 7]) != bytes.fromhex('488d158f98ea01'):
        raise ValueError('configureSQLiteConn PRAGMA lea changed.')
    orig_pragma_va = (lea_va + 7) + struct.unpack_from('<i', candidate, lea_off + 3)[0]
    if candidate[off(orig_pragma_va):off(orig_pragma_va) + 36] != b'PRAGMA journal_size_limit = 67108864':
        raise ValueError('configureSQLiteConn original PRAGMA string mismatch.')

    pragma_text = b'PRAGMA journal_size_limit = 67108864; PRAGMA wal_autocheckpoint = 3800'
    pragma_bytes = pragma_text + b'\x00'
    pragma_va = 0x14da475b0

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
    if protodes_sec is None or protodes_sec[4] != 0x40000040 or protodes_sec[2] != 0xb600:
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
    _, off, va = v.pe(candidate)
    _, (entry, end, rec) = unique_func(funcs, 'dbtrajectory.(*dbTrajectory).SetStep')
    if (entry, end) != (0x142930000, 0x142930360):
        raise ValueError(f'SetStep bounds changed: {(hex(entry), hex(end))}')

    anchors = [
        (0x1a9, '488b9424a8000000803a00740731ffe9f9000000c6427801'),
        (0x1ea, '488d05d7b48a08488d9c2480000000e862186ffd'),
        (0x20a, '488d1deffcde08488bbc24c0000000488b7424584889c24889c84889d1e8d4d00000'),
    ]
    for lo, hx in anchors:
        exp = bytes.fromhex(hx)
        p = off(entry + lo)
        if bytes(source[p:p + len(exp)]) != exp or bytes(candidate[p:p + len(exp)]) != exp:
            raise ValueError(f'SetStep anchor mismatch at +{lo:#x}')

    type_ctx_va = (entry + 0x1f1) + struct.unpack_from('<i', source, off(entry + 0x1ea) + 3)[0]
    itab_ctx_va = (entry + 0x211) + struct.unpack_from('<i', source, off(entry + 0x20a) + 3)[0]
    convt_va = (entry + 0x1fe) + struct.unpack_from('<i', source, off(entry + 0x1f9) + 1)[0]
    savestep_va = (entry + 0x22c) + struct.unpack_from('<i', source, off(entry + 0x227) + 1)[0]
    if type_ctx_va != 0x14b1db6c8 or itab_ctx_va != 0x14b71ff00:
        raise ValueError(f'Unexpected SetStep context type/itab VA: {hex(type_ctx_va)} {hex(itab_ctx_va)}')
    if convt_va != unique_func(funcs, 'runtime.convT')[1][0] or savestep_va != unique_func(funcs, 'dbtrajectory.(*sqliteStore).saveStepToDB')[1][0]:
        raise ValueError('Unexpected SetStep call targets.')

    rtype_va = 0x14b580058
    rtype_size, rtype_ptrdata = struct.unpack_from('<QQ', candidate, off(rtype_va))
    if (rtype_size, rtype_ptrdata) != (128, 112):
        raise ValueError(f'dbTrajectory rtype layout changed: size={rtype_size} ptrdata={rtype_ptrdata}')

    a = log.Asm(entry + 0x1a9)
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
    a.raw('2b427c')
    a.raw('83f87f')
    a.j('73', 'do_store')
    a.mark('do_skip')
    a.raw('400f92c7')
    a.j('e9', entry + 0x2b6)
    a.mark('do_store')
    a.raw('01427c')
    a.mark('do_save')
    a.raw('48837d1800')
    a.j('0f84', entry + 0x2e8)
    a.raw('0f104518')
    a.raw('0f1145e8')
    a.lea('488d05', type_ctx_va)
    a.raw('488d5de8')
    if a.pc != entry + 0x204:
        raise ValueError(f'Unexpected SetStep convT call PC: {a.pc - entry:#x}')
    a.call(convt_va)
    a.raw('4891')
    a.raw('488b4510')
    a.raw('c6407801')
    a.raw('488b4008')
    a.lea('488d1d', itab_ctx_va)
    a.raw('488b7d28')
    a.raw('488b75c0')
    if a.pc != entry + 0x226:
        raise ValueError(f'Unexpected SetStep patch end PC: {a.pc - entry:#x}')
    patch_bytes = a.finish(entry + 0x227)

    patch_off = off(entry + 0x1a9)
    before_code = bytes(candidate[patch_off:patch_off + len(patch_bytes)])
    candidate[patch_off:patch_off + len(patch_bytes)] = patch_bytes
    l13b_ranges = [(patch_off, before_code, patch_bytes)]

    field = rec + 44 + 4
    relative = struct.unpack_from('<I', candidate, field)[0]
    start, finish = pc_span(candidate, pctab, entry, relative)
    rows1 = v.pc_table(candidate, pctab, entry, relative)
    new_rows1 = [(left if left != entry + 0x1f9 else entry + 0x204,
                  right if right != entry + 0x1f9 else entry + 0x204, val)
                 for left, right, val in rows1]
    encoded = encode_pc(new_rows1)
    for _, (_, _, other_rec) in funcs.items():
        if other_rec == rec:
            continue
        oh = struct.unpack_from('<10I4B', candidate, other_rec)
        rels = [oh[4], oh[5], oh[6]] + list(struct.unpack_from('<' + str(oh[7]) + 'I', candidate, other_rec + 44))
        if any(start <= pctab + rv < finish for rv in rels):
            raise ValueError('SetStep pcdata1 is shared.')
    if len(encoded) != finish - start:
        raise ValueError(f'SetStep pcdata1 size changed: {len(encoded)} != {finish - start}')
    before_pc1 = bytes(candidate[start:finish])
    candidate[start:finish] = encoded
    l13b_ranges.append((start, before_pc1, encoded))

    fixed_pc1 = v.pc_table(candidate, pctab, entry, relative)
    if (v.value_at(fixed_pc1, entry + 0x203) != 4
            or v.value_at(fixed_pc1, entry + 0x204) != 5
            or v.value_at(fixed_pc1, entry + 0x208) != 5
            or v.value_at(fixed_pc1, entry + 0x22b) != 5):
        raise ValueError('SetStep pcdata1 update verification failed.')

    return candidate, l13b_ranges, {
        'function': 'dbtrajectory.(*dbTrajectory).SetStep',
        'entry': hex(entry),
        'end': hex(end),
        'patch_lo': hex(entry + 0x1a9),
        'patch_hi': hex(entry + 0x227),
        'convt_call_va': hex(entry + 0x204),
        'savestep_call_va': hex(entry + 0x227),
        'skip_target_va': hex(entry + 0x2b6),
        'tick_source': '0x7ffe0320',
        'tick_threshold': 127,
        'throttle_seconds_approx': 1.984,
        'throttled_pairs': [[132, 2], [15, 8]],
        'pin_in_cache_on_throttle': True,
        'ephemeral_pin_in_cache': False,
        'struct_pad_offset': '0x7c',
        'dirty_offset': '0x78',
        'rtype_va': hex(rtype_va),
        'rtype_size': rtype_size,
        'rtype_ptrdata': rtype_ptrdata,
        'pcdata1_mode': 'inplace',
        'pcdata1_bytes': len(encoded),
        'pcdata1_table_va': hex(va(start)),
    }


def apply_explicit_metadata_immediate_flush(candidate, source, funcs, pctab, gofunc):
    candidate = bytearray(candidate)
    _, off, _ = v.pe(candidate)
    _, (det_entry, det_end, det_rec) = unique_func(funcs, 'jetbox_summaries_store.detectDroppedMetadataFields')
    _, (put_entry, put_end, put_rec) = unique_func(funcs, 'jetbox_summaries_store.(*Store).putSummary')
    _, (del_entry, del_end, del_rec) = unique_func(funcs, 'jetbox_summaries_store.(*Store).DeleteSummary')
    _, (flush_entry, _, _) = unique_func(funcs, 'jetbox_summaries_store.(*Store).flushBatchWithFinal')

    if (det_entry, det_end) != (0x14352c5a0, 0x14352c940):
        raise ValueError('detectDroppedMetadataFields bounds changed.')
    if (put_entry, put_end) != (0x143521340, 0x143521e20):
        raise ValueError('putSummary bounds changed.')
    if (del_entry, del_end) != (0x143521e20, 0x143522060):
        raise ValueError('DeleteSummary bounds changed.')
    if flush_entry != 0x14352a820:
        raise ValueError('flushBatchWithFinal entry changed.')

    anchors = [
        (det_entry, 0x00, '493b66100f866a030000554889e54883ec604885c00f84510300000f1f440000'),
        (det_entry, 0x36a, 'c9c331c031db89d9c9c3'),
        (put_entry, 0x106, '488b8424c0000000488b9c24a8000000e845b10000'),
        (put_entry, 0x424, '488b842440010000e8af5bb8fc488b5c24704885db0f84fb020000488b8424d0000000488b4c2478488d3d5535ae01be01000000e80366c9fc'),
        (put_entry, 0x73a, 'b801000000c9c3'),
        (del_entry, 0xe2, '488b442470e81454b8fc488b4c24704883b940010000000f840c01000090e83b55dffd'),
        (del_entry, 0x20b, 'c9c3'),
    ]
    for base_va, lo, hx in anchors:
        exp = bytes.fromhex(hx)
        pos = off(base_va + lo)
        if bytes(source[pos:pos + len(exp)]) != exp or bytes(candidate[pos:pos + len(exp)]) != exp:
            raise ValueError(f'Layer 12 anchor mismatch at {hex(base_va + lo)}')

    _, det_pcs, _ = v.func_maps(candidate, pctab, gofunc, det_entry, det_rec)
    _, put_pcs, _ = v.func_maps(candidate, pctab, gofunc, put_entry, put_rec)
    _, del_pcs, _ = v.func_maps(candidate, pctab, gofunc, del_entry, del_rec)
    if (v.value_at(det_pcs[0], det_entry + 0x12) != -1
            or v.value_at(det_pcs[0], det_entry + 0x13a) != -1
            or v.value_at(det_pcs[1], det_entry + 0x10d) != -1
            or v.value_at(det_pcs[1], det_entry + 0x10e) != 0
            or v.value_at(det_pcs[1], det_entry + 0x13a) != 0
            or v.value_at(put_pcs[1], put_entry + 0x454) != 11
            or v.value_at(del_pcs[1], del_entry + 0x0fe) != 0):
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

    b = log.Asm(put_entry + 0x43f)
    b.raw('488b842440010000')
    b.raw('c680aa01000001')
    b.raw('31db')
    if b.pc != put_entry + 0x450:
        raise ValueError(f'Unexpected putSummary flushBatchWithFinal call PC: {b.pc - put_entry:#x}')
    b.call(flush_entry)
    b.j('e9', put_entry + 0x73a)
    put_patch = b.finish(put_entry + 0x45d)

    c = log.Asm(del_entry + 0x0ec)
    c.raw('488b442470')
    c.raw('c680aa01000001')
    c.raw('31db')
    if c.pc != del_entry + 0x0fa:
        raise ValueError(f'Unexpected DeleteSummary flushBatchWithFinal call PC: {c.pc - del_entry:#x}')
    c.call(flush_entry)
    c.j('e9', del_entry + 0x20b)
    del_patch = c.finish(del_entry + 0x105)

    patches = [
        (off(det_entry + 0x12), det_patch),
        (off(put_entry + 0x43f), put_patch),
        (off(del_entry + 0x0ec), del_patch),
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
        'force_disk_offset': hex(STORE_OFF_FORCE_DISK),
        'put_summary_call_va': hex(put_entry + 0x450),
        'put_summary_pcdata1_at_call': 11,
        'delete_summary_call_va': hex(del_entry + 0x0fa),
        'delete_summary_pcdata1_at_call': 0,
    }


def apply_gen_metadata_disk_prune(candidate, source, funcs, pctab, gofunc):
    candidate = bytearray(candidate)
    _, off, _ = v.pe(candidate)
    _, (entry, end, rec) = unique_func(funcs, 'dbtrajectory.(*dbTrajectory).AppendGeneratorMetadata')
    if (entry, end) != (0x142931ee0, 0x142932380):
        raise ValueError(f'AppendGeneratorMetadata bounds changed: {(hex(entry), hex(end))}')

    prune_va = unique_func(funcs, 'internal.PruneGeneratorMetadata')[1][0]
    expected_convt = unique_func(funcs, 'runtime.convT')[1][0]
    expected_setgen = unique_func(funcs, 'dbtrajectory.(*sqliteStore).SetGenMetadata')[1][0]
    if prune_va != 0x140c58e00:
        raise ValueError(f'PruneGeneratorMetadata VA changed: {hex(prune_va)}')

    anchors = [
        (0x000, '4c8d6424a84d3b66100f8658040000554889e54881ecd0000000'),
        (0x305, '488b8c24e00000008039000f85ef000000c6417801488b9424e80000004885d20f84f9000000488944245048899424b0000000488b8c24f000000048898c24b8000000488d0599948a08488d9c24b0000000e824f86efd'),
    ]
    for lo, hx in anchors:
        exp = bytes.fromhex(hx)
        p = off(entry + lo)
        if bytes(source[p:p + len(exp)]) != exp or bytes(candidate[p:p + len(exp)]) != exp:
            raise ValueError(f'AppendGeneratorMetadata anchor mismatch at +{lo:#x}')

    type_ctx_va = (entry + 0x34f) + struct.unpack_from('<i', source, off(entry + 0x348) + 3)[0]
    convt_va = (entry + 0x35c) + struct.unpack_from('<i', source, off(entry + 0x357) + 1)[0]
    setgen_va = (entry + 0x38a) + struct.unpack_from('<i', source, off(entry + 0x385) + 1)[0]
    if type_ctx_va != 0x14b1db6c8 or convt_va != expected_convt or setgen_va != expected_setgen:
        raise ValueError('Unexpected AppendGeneratorMetadata targets.')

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
    a.raw('c6417801')
    a.raw('488b5518')
    a.raw('4885d2')
    a.j('0f84', entry + 0x424)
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
        'dirty_offset': '0x78',
        'pcdata1_at_prune': 5,
        'pcdata2_at_prune': -1,
        'pcdata1_at_convt': 6,
        'pc_tables_modified': False,
    }


def apply_l14b_skip_transcript_chunks(candidate, source, funcs, pctab):
    candidate = bytearray(candidate)
    _, off, _ = v.pe(candidate)
    _, (entry, end, rec) = unique_func(funcs, 'artifacts.WriteTranscriptChunks')
    _, (chunk_dir_entry, chunk_dir_end, _) = unique_func(funcs, 'artifacts.transcriptChunkDir')
    _, (app_entry, app_end, _) = unique_func(funcs, 'artifacts.(*TranscriptAppender).Append')
    resolve_entry = unique_func(funcs, 'artifacts.resolveLocalOSPath')[1][0]
    local_append_entry = unique_func(funcs, 'artifacts.(*TranscriptAppender).appendLocalOSTranscript')[1][0]
    append_file_entry = unique_func(funcs, 'fs.Path.AppendFile')[1][0]
    if (entry, end) != (0x141448600, 0x141448860):
        raise ValueError(f'WriteTranscriptChunks bounds changed: {(hex(entry), hex(end))}')
    if (chunk_dir_entry, chunk_dir_end) != (0x14144b820, 0x14144b940):
        raise ValueError(f'transcriptChunkDir bounds changed: {(hex(chunk_dir_entry), hex(chunk_dir_end))}')
    if (app_entry, app_end) != (0x141442ce0, 0x141442ee0):
        raise ValueError(f'TranscriptAppender.Append bounds changed: {(hex(app_entry), hex(app_end))}')

    h = struct.unpack_from('<10I4B', candidate, rec)
    if v.value_at(v.pc_table(candidate, pctab, entry, h[4]), entry) != 0:
        raise ValueError('WriteTranscriptChunks entry pcsp is not 0.')
    before = bytes.fromhex('4c8d6424f8')
    after = bytes.fromhex('31c031dbc3')
    pos = off(entry)
    if bytes(source[pos:pos + 5]) != before or bytes(candidate[pos:pos + 5]) != before:
        raise ValueError('WriteTranscriptChunks entry bytes changed.')
    if bytes(source[off(entry + 0x1de):off(entry + 0x1e4)]) != bytes.fromhex('31c031dbc9c3'):
        raise ValueError('WriteTranscriptChunks nil-error return sequence changed.')

    app_call_res = app_entry + 0x88
    if source[off(app_call_res)] != 0xe8 or (app_call_res + 5) + struct.unpack_from('<i', source, off(app_call_res) + 1)[0] != resolve_entry:
        raise ValueError('TranscriptAppender.Append +0x88 does not call resolveLocalOSPath.')
    if bytes(source[off(app_entry + 0x8d):off(app_entry + 0x8f)]) != bytes.fromhex('84c9'):
        raise ValueError('TranscriptAppender.Append +0x8d anchor changed.')
    app_jne_va = app_entry + 0x8f
    app_jne_off = off(app_jne_va)
    app_jne_before = bytes.fromhex('0f8599000000')
    app_jne_after = bytes.fromhex('660f1f440000')
    if bytes(source[app_jne_off:app_jne_off + 6]) != app_jne_before or bytes(candidate[app_jne_off:app_jne_off + 6]) != app_jne_before:
        raise ValueError('TranscriptAppender.Append +0x8f jne anchor changed.')
    app_fallthrough_call = app_entry + 0xd8
    if source[off(app_fallthrough_call)] != 0xe8 or (app_fallthrough_call + 5) + struct.unpack_from('<i', source, off(app_fallthrough_call) + 1)[0] != append_file_entry:
        raise ValueError('TranscriptAppender.Append +0xd8 does not call fs.Path.AppendFile.')
    app_chunks_call = app_entry + 0x127
    if source[off(app_chunks_call)] != 0xe8 or (app_chunks_call + 5) + struct.unpack_from('<i', source, off(app_chunks_call) + 1)[0] != entry:
        raise ValueError('TranscriptAppender.Append +0x127 does not call WriteTranscriptChunks.')
    app_local_call = app_entry + 0x186
    if source[off(app_local_call)] != 0xe8 or (app_local_call + 5) + struct.unpack_from('<i', source, off(app_local_call) + 1)[0] != local_append_entry:
        raise ValueError('TranscriptAppender.Append +0x186 does not call appendLocalOSTranscript.')

    candidate[pos:pos + 5] = after
    candidate[app_jne_off:app_jne_off + 6] = app_jne_after
    return candidate, [(app_jne_off, app_jne_before, app_jne_after), (pos, before, after)], {
        'function': 'artifacts.WriteTranscriptChunks',
        'entry': hex(entry),
        'end': hex(end),
        'offset': hex(pos),
        'before': before.hex(),
        'after': after.hex(),
        'nil_error_abi': 'xor eax,eax; xor ebx,ebx; ret',
        'transcript_chunk_dir_entry': hex(chunk_dir_entry),
        'local_os_append_bypass_nop': {
            'function': 'artifacts.(*TranscriptAppender).Append',
            'entry': hex(app_entry),
            'end': hex(app_end),
            'site_va': hex(app_jne_va),
            'offset': hex(app_jne_off),
            'before': app_jne_before.hex(),
            'after': app_jne_after.hex(),
            'bypassed_target': hex(local_append_entry),
            'fallthrough_append_file_va': hex(app_fallthrough_call),
            'fallthrough_write_chunks_va': hex(app_chunks_call),
        },
        'pc_tables_modified': False,
    }


def apply_l14d_sqlite_idle_1800s(candidate, source, funcs, duration_ns=L14_IDLE_DURATION_NS):
    candidate = bytearray(candidate)
    _, off, _ = v.pe(candidate)
    _, (entry, end, _) = unique_func(funcs, 'dbtrajectory.openSQLiteStore')
    set_idle_va = unique_func(funcs, 'database/sql.(*DB).SetConnMaxIdleTime')[1][0]
    if (entry, end) != (0x14293a160, 0x14293aac0):
        raise ValueError(f'openSQLiteStore bounds changed: {(hex(entry), hex(end))}')
    mov_va = entry + 0x48a
    imm_va = entry + 0x48c
    call_va = entry + 0x494
    mov_off = off(mov_va)
    imm_off = off(imm_va)
    before_full = bytes.fromhex('48bb00ac23fc06000000')
    if bytes(source[mov_off:mov_off + 10]) != before_full or bytes(candidate[mov_off:mov_off + 10]) != before_full:
        raise ValueError('openSQLiteStore SetConnMaxIdleTime movabs anchor changed.')
    if source[off(call_va)] != 0xe8 or (call_va + 5) + struct.unpack_from('<i', source, off(call_va) + 1)[0] != set_idle_va:
        raise ValueError('openSQLiteStore +0x494 does not call SetConnMaxIdleTime.')
    before = struct.pack('<Q', 30_000_000_000)
    after = struct.pack('<Q', duration_ns)
    candidate[imm_off:imm_off + 8] = after
    return candidate, [(imm_off, before, after)], {
        'function': 'dbtrajectory.openSQLiteStore',
        'entry': hex(entry),
        'end': hex(end),
        'mov_va': hex(mov_va),
        'imm_va': hex(imm_va),
        'call_va': hex(call_va),
        'offset': hex(imm_off),
        'before_ns': 30_000_000_000,
        'after_ns': duration_ns,
        'after_seconds': duration_ns / 1e9,
        'pc_tables_modified': False,
    }


def apply_l14e_log_silence(candidate, source, funcs, pctab):
    candidate = bytearray(candidate)
    _, off, _ = v.pe(candidate)
    _, (csrf_entry, csrf_end, _) = unique_func(funcs, 'interceptor.(*CsrfInterceptor).authorize')
    ctxlogf_va = unique_func(funcs, 'google3/base/go/log.ctxlogf')[1][0]
    if (csrf_entry, csrf_end) != (0x1423cbae0, 0x1423cc9a0):
        raise ValueError(f'CsrfInterceptor.authorize bounds changed: {(hex(csrf_entry), hex(csrf_end))}')
    csrf_call_va = csrf_entry + 0xbf7
    csrf_off = off(csrf_call_va)
    csrf_before = bytes.fromhex('e844fa0afe')
    csrf_after = bytes.fromhex('0f1f440000')
    if bytes(source[csrf_off:csrf_off + 5]) != csrf_before or bytes(candidate[csrf_off:csrf_off + 5]) != csrf_before:
        raise ValueError('CsrfInterceptor.authorize +0xbf7 call bytes changed.')
    if (csrf_call_va + 5) + struct.unpack_from('<i', source, csrf_off + 1)[0] != ctxlogf_va:
        raise ValueError('CsrfInterceptor.authorize +0xbf7 does not call log.ctxlogf.')
    if bytes(source[csrf_off + 5:csrf_off + 11]) != bytes.fromhex('31c031dbc9c3'):
        raise ValueError('CsrfInterceptor.authorize +0xbfc epilogue changed.')
    candidate[csrf_off:csrf_off + 5] = csrf_after

    _, (dbg_entry, dbg_end, dbg_rec) = unique_func(funcs, 'codeassistclient.printDebugInfoFields')
    if (dbg_entry, dbg_end) != (0x142323e40, 0x142324720):
        raise ValueError(f'printDebugInfoFields bounds changed: {(hex(dbg_entry), hex(dbg_end))}')
    dbg_h = struct.unpack_from('<10I4B', candidate, dbg_rec)
    if v.value_at(v.pc_table(candidate, pctab, dbg_entry, dbg_h[4]), dbg_entry) != 0:
        raise ValueError('printDebugInfoFields entry pcsp is not 0.')
    dbg_off = off(dbg_entry)
    dbg_before = bytes.fromhex('4c8da42448ffffff')
    dbg_after = bytes.fromhex('c30f1f8000000000')
    if bytes(source[dbg_off:dbg_off + 8]) != dbg_before or bytes(candidate[dbg_off:dbg_off + 8]) != dbg_before:
        raise ValueError('printDebugInfoFields entry bytes changed.')
    candidate[dbg_off:dbg_off + 8] = dbg_after

    return candidate, [(csrf_off, csrf_before, csrf_after), (dbg_off, dbg_before, dbg_after)], {
        'csrf_authorize': {
            'function': 'interceptor.(*CsrfInterceptor).authorize',
            'entry': hex(csrf_entry),
            'end': hex(csrf_end),
            'site_va': hex(csrf_call_va),
            'offset': hex(csrf_off),
            'before': csrf_before.hex(),
            'after': csrf_after.hex(),
            'target_silenced': hex(ctxlogf_va),
        },
        'print_debug_info_fields': {
            'function': 'codeassistclient.printDebugInfoFields',
            'entry': hex(dbg_entry),
            'end': hex(dbg_end),
            'offset': hex(dbg_off),
            'before': dbg_before.hex(),
            'after': dbg_after.hex(),
        },
        'pc_tables_modified': False,
    }


def apply_l15_cache_ttl(candidate, source, funcs, pctab):
    candidate = bytearray(candidate)
    _, off, va = v.pe(candidate)
    pctab_va = va(pctab)

    step_name, (step_entry, step_end, step_foff) = unique_func(funcs, 'trajectorystore.(*SqliteStore).StepCacheTTL-fm')
    gen_name, (gen_entry, gen_end, gen_foff) = unique_func(funcs, 'trajectorystore.(*SqliteStore).GenMetadataCacheTTL-fm')
    if (step_end - step_entry) != 32 or (gen_end - gen_entry) != 32:
        raise ValueError('Unexpected TTL-fm function size.')

    step_orig_full = bytes.fromhex('488b4a08488b49284885c9b800000000480f4fc1c3') + b'\xcc' * 11
    gen_orig_full = bytes.fromhex('488b4a08488b49304885c9b800000000480f4fc1c3') + b'\xcc' * 11
    step_off = off(step_entry)
    gen_off = off(gen_entry)
    if bytes(candidate[step_off:step_off + 32]) != step_orig_full:
        raise ValueError('StepCacheTTL-fm bytes drifted.')
    if bytes(candidate[gen_off:gen_off + 32]) != gen_orig_full:
        raise ValueError('GenMetadataCacheTTL-fm bytes drifted.')

    step_patch = b'\x48\xb8' + struct.pack('<Q', L15_STEP_CACHE_TTL_NS) + bytes.fromhex('480f4fc1c3')
    gen_patch = b'\x48\xb8' + struct.pack('<Q', L15_GEN_METADATA_TTL_NS) + bytes.fromhex('480f4fc1c3')

    step_hdr = struct.unpack_from('<10I4B', candidate, step_foff)
    gen_hdr = struct.unpack_from('<10I4B', candidate, gen_foff)
    orig_step_pcfile = v.pc_table(candidate, pctab, step_entry, step_hdr[5])
    orig_gen_pcfile = v.pc_table(candidate, pctab, gen_entry, gen_hdr[5])
    orig_step_pcln = v.pc_table(candidate, pctab, step_entry, step_hdr[6])
    orig_gen_pcln = v.pc_table(candidate, pctab, gen_entry, gen_hdr[6])

    file_wrap, file_body = orig_step_pcfile[0][2], orig_step_pcfile[1][2]
    if orig_gen_pcfile[0][2] != file_wrap or orig_gen_pcfile[1][2] != file_body:
        raise ValueError('Unexpected pcfile mismatch between TTL-fm functions.')
    step_line_wrap, step_line_body = orig_step_pcln[0][2], orig_step_pcln[1][2]
    gen_line_wrap, gen_line_body = orig_gen_pcln[0][2], orig_gen_pcln[1][2]

    pcsp_bytes = encode_pc([(0, 0x1a, 0)])
    pcsp_rel = candidate[pctab:pctab + 0x200000].find(pcsp_bytes)
    if pcsp_rel < 0:
        raise ValueError('Could not locate deduplicated pcsp [0..0x1a)=0 in pctab.')

    pcfile_bytes = encode_pc([(0, 4, file_wrap), (4, 0x1a, file_body)])
    pcln_step_bytes = encode_pc([(0, 4, step_line_wrap), (4, 0x1a, step_line_body)])
    pcln_gen_bytes = encode_pc([(0, 4, gen_line_wrap), (4, 0x1a, gen_line_body)])
    table_blob = pcfile_bytes + pcln_step_bytes + pcln_gen_bytes

    l15_ranges = []
    sec_name, free_start = allocate_ro_padding(candidate, (len(table_blob) + 15) & ~15, l15_ranges, pctab, preferred_sections=('flags_he', '.rdata', 'protodes'))
    if bytes(source[free_start:free_start + len(table_blob)]) != b'\0' * len(table_blob):
        raise ValueError('L15 table padding region is not zeroed in original.')

    pcfile_off = free_start
    pcln_step_off = free_start + len(pcfile_bytes)
    pcln_gen_off = pcln_step_off + len(pcln_step_bytes)
    pcfile_rel = va(pcfile_off) - pctab_va
    pcln_step_rel = va(pcln_step_off) - pctab_va
    pcln_gen_rel = va(pcln_gen_off) - pctab_va

    step_hdr_off = step_foff + 16
    gen_hdr_off = gen_foff + 16
    step_hdr_new = struct.pack('<3I', pcsp_rel, pcfile_rel, pcln_step_rel)
    gen_hdr_new = struct.pack('<3I', pcsp_rel, pcfile_rel, pcln_gen_rel)

    writes = [
        (step_off + 0x0b, step_patch),
        (gen_off + 0x0b, gen_patch),
        (step_hdr_off, step_hdr_new),
        (gen_hdr_off, gen_hdr_new),
        (free_start, table_blob),
    ]
    for pos, after in writes:
        before = bytes(candidate[pos:pos + len(after)])
        candidate[pos:pos + len(after)] = after
        l15_ranges.append((pos, before, after))

    for fn_entry, exp_fl, exp_ln, rels in [
        (step_entry, [file_wrap, file_body], [step_line_wrap, step_line_body], (pcsp_rel, pcfile_rel, pcln_step_rel)),
        (gen_entry, [file_wrap, file_body], [gen_line_wrap, gen_line_body], (pcsp_rel, pcfile_rel, pcln_gen_rel)),
    ]:
        t_sp = v.pc_table(candidate, off(pctab_va + rels[0]), fn_entry, 0)
        t_fl = v.pc_table(candidate, off(pctab_va + rels[1]), fn_entry, 0)
        t_ln = v.pc_table(candidate, off(pctab_va + rels[2]), fn_entry, 0)
        if t_sp != [(fn_entry, fn_entry + 0x1a, 0)]:
            raise ValueError(f'L15 pcsp round-trip mismatch: {t_sp}')
        if t_fl != [(fn_entry, fn_entry + 4, exp_fl[0]), (fn_entry + 4, fn_entry + 0x1a, exp_fl[1])]:
            raise ValueError(f'L15 pcfile round-trip mismatch: {t_fl}')
        if t_ln != [(fn_entry, fn_entry + 4, exp_ln[0]), (fn_entry + 4, fn_entry + 0x1a, exp_ln[1])]:
            raise ValueError(f'L15 pcln round-trip mismatch: {t_ln}')

    return candidate, l15_ranges, {
        'gen_metadata_cache_ttl_fm': {
            'symbol': gen_name,
            'entry_va': hex(gen_entry),
            'patch_va': hex(gen_entry + 0x0b),
            'default_ttl_seconds': L15_GEN_METADATA_TTL_SECONDS,
            'default_ttl_ns': L15_GEN_METADATA_TTL_NS,
            'pcsp_rel': hex(pcsp_rel),
            'pcfile_rel': hex(pcfile_rel),
            'pcln_rel': hex(pcln_gen_rel),
            'pcfile_at': hex(pcfile_off),
            'pcln_at': hex(pcln_gen_off),
        },
        'step_cache_ttl_fm': {
            'symbol': step_name,
            'entry_va': hex(step_entry),
            'patch_va': hex(step_entry + 0x0b),
            'default_ttl_seconds': L15_STEP_CACHE_TTL_SECONDS,
            'default_ttl_ns': L15_STEP_CACHE_TTL_NS,
            'pcsp_rel': hex(pcsp_rel),
            'pcfile_rel': hex(pcfile_rel),
            'pcln_rel': hex(pcln_step_rel),
            'pcfile_at': hex(pcfile_off),
            'pcln_at': hex(pcln_step_off),
        },
        'tables_section': sec_name,
        'tables_offset': hex(free_start),
        'tables_size': len(table_blob),
    }


def make_candidate(source):
    if len(source) != SOURCE_SIZE or digest(source) != SOURCE_SHA:
        raise ValueError('Source is not the pinned 2.40.0 original.')
    imagebase, off, va = v.pe(source)
    if imagebase != 0x140000000:
        raise ValueError('Unexpected image base.')
    pctab, gofunc, funcs = v.go_metadata(source, off, va)

    _, (shim_entry, shim_end, _) = unique_func(funcs, 'utils.ensureAgentAPIShim')
    _, (valid_shim_entry, _, _) = unique_func(funcs, 'utils.hasValidAgentAPIShim')
    sched_entry = unique_func(funcs, 'summarystore.(*StoreClient).ScheduleSync')[1][0]
    for fn, (fe, fnd, _) in funcs.items():
        if '/jetski/' not in fn:
            continue
        buf = source[off(fe):off(fnd)]
        for i in range(len(buf) - 7):
            if buf[i] == 0xe8 and fe + i + 5 + struct.unpack_from('<i', buf, i + 1)[0] == sched_entry:
                raise ValueError(f'Unexpected caller of StoreClient.ScheduleSync in {fn}')

    previous = read_image(PREVIOUS_SOURCE, PREVIOUS_SIZE)
    if digest(previous) != PREVIOUS_SHA:
        raise ValueError('Previous 2.39.0 official source changed.')
    _, oldoff, oldva = v.pe(previous)
    _, _, oldfuncs = v.go_metadata(previous, oldoff, oldva)
    owner, (login_entry, login_end, _) = unique_func(funcs, 'authclient.NewAuthClient')
    old_entry, old_end, _ = oldfuncs[owner]
    for rel in LOGIN_PREV_OFFSETS:
        if previous[oldoff(old_entry + rel):oldoff(old_entry + rel) + 8] != LOGIN_PREV_OLD:
            raise ValueError(f'Previous 2.39.0 login predicate mismatch at +{rel:#x}')
    login_sites = [login_entry + rel for rel in LOGIN_CURRENT_OFFSETS]
    for site in login_sites:
        if source[off(site):off(site) + 8] != LOGIN_CURRENT_OLD:
            raise ValueError(f'Login predicate mismatch at {hex(site)}')
        if source[off(site + 8):off(site + 8) + 7] != LOGIN_CURRENT_SUCCESSOR:
            raise ValueError(f'Login successor mismatch at {hex(site)}')
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    auth_insns = list(md.disasm(source[off(login_entry):off(login_end)], login_entry))
    composite_va = unique_func(funcs, 'codeassistclient.NewCompositeTokenStorage')[1][0]
    composite_calls = [ins for ins in auth_insns if ins.mnemonic == 'call' and ins.operands and ins.operands[0].type == X86_OP_IMM and ins.operands[0].imm == composite_va]
    if len(composite_calls) != len(login_sites):
        raise ValueError(f'Expected {len(login_sites)} NewCompositeTokenStorage calls, found {len(composite_calls)}')
    for site, call_ins in zip(login_sites, composite_calls):
        li = next(idx for idx, ins in enumerate(auth_insns) if ins.address == site)
        ci = next(idx for idx, ins in enumerate(auth_insns) if ins.address == call_ins.address)
        seg = auth_insns[li:ci + 1]
        prop = [ins for ins in seg if ins.mnemonic == 'movzx' and ins.op_str == 'r9d, byte ptr [rsp + 0x130]']
        if len(prop) != 1:
            raise ValueError(f'Login EDX predicate at {hex(site)} does not flow via [rsp+0x130] -> r9d.')

    log_entry, log_end, _, log_code = apply_logprogress_2_40(source, funcs, pctab, gofunc)
    log_lo, log_hi = log_entry + 0x6d, log_entry + 0x20b

    _, (grep_entry, grep_end, grep_record) = unique_func(funcs, 'handlers.(*GrepHandler).grepLineToResult')
    if (grep_entry, grep_end) != (0x143efb180, 0x143efb520):
        raise ValueError(f'grepLineToResult bounds changed: {(hex(grep_entry), hex(grep_end))}')
    if (source[off(grep_entry + 0x151):off(grep_entry + 0x161)] != bytes.fromhex('488b8424c0000000488b9c24c8000000')
            or source[off(grep_entry + 0x1ae):off(grep_entry + 0x1ca)] != bytes.fromhex('0fb69424e800000084d27512488b8424d8000000488b9c24e0000000')):
        raise ValueError('Grep stack slot layout changed.')
    grep_source_pre_lo, grep_source_pre_hi = grep_entry + 0x150, grep_entry + 0x175
    grep_pre_patch_end = grep_entry + 0x180
    grep.POST_LO, grep.POST_HI = grep_entry + 0x1a0, grep_entry + 0x214
    grep.ATOI_ERR, grep.JOIN_MERGE = grep_entry + 0x2a3, grep_entry + 0x219
    grep.PRE_LO, grep.PRE_HI = grep_source_pre_lo, grep_source_pre_lo + 0x29
    separators = set()
    for ins in md.disasm(source[off(grep_source_pre_lo):off(grep_source_pre_hi)], grep_source_pre_lo):
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                t = ins.address + ins.size + op.mem.disp
                if source[off(t):off(t) + 1] == b':':
                    separators.add(t)
    if len(separators) != 1:
        raise ValueError('Grep separator reference changed.')
    grep.SEP_VA = separators.pop()
    grep_pre, grep_pre_pad = build_grep_pre()
    if grep_pre_pad != 0 or source[off(grep_source_pre_hi)] != 0xe8:
        raise ValueError('Grep prelude or genSplit call layout changed.')
    grep_call_target = grep_source_pre_hi + 5 + struct.unpack_from('<i', source, off(grep_source_pre_hi) + 1)[0]
    grep_call_va = grep_source_pre_lo + len(grep_pre)
    grep_pre_patch = grep_pre + b'\xe8' + struct.pack('<i', grep_call_target - (grep_call_va + 5))
    grep_pre_patch += b'\x90' * (grep_pre_patch_end - grep_source_pre_lo - len(grep_pre_patch))
    grep_h, grep_pcs, _ = v.func_maps(source, pctab, gofunc, grep_entry, grep_record)
    grep_pcsp = v.pc_table(source, pctab, grep_entry, grep_h[4])
    if any(v.value_at(rows, grep_source_pre_hi + 4) != v.value_at(rows, grep_call_va + 4) for rows in [grep_pcsp] + grep_pcs):
        raise ValueError('Grep moved call does not preserve Go metadata values.')

    page_old, page_new = b'PRAGMA page_size = 32768', b'PRAGMA page_size = 4096 '
    page_hits = [m.start() for m in re.finditer(re.escape(page_old), source)]
    if len(page_hits) != 1:
        raise ValueError(f'Expected unique page_size literal, got {len(page_hits)}')
    page_va = va(page_hits[0])

    _, (ticker_entry, ticker_end, _) = unique_func(funcs, 'jetbox_summaries_store.(*Store).Start.func1')
    ticker_va = ticker_entry + 0x6f
    ticker_old = bytes.fromhex('b800ca9a3b')
    ticker_new = b'\xb8' + struct.pack('<I', L14_TICKER_DURATION_NS)
    if bytes(source[off(ticker_va):off(ticker_va) + 5]) != ticker_old or source[off(ticker_va + 5)] != 0xe8:
        raise ValueError('Store.Start.func1 +0x6f ticker immediate anchor changed.')
    if (ticker_va + 10) + struct.unpack_from('<i', source, off(ticker_va + 6))[0] != unique_func(funcs, 'time.NewTicker')[1][0]:
        raise ValueError('Store.Start.func1 +0x74 does not call time.NewTicker.')

    _, (job_entry, job_end, _) = unique_func(funcs, 'exebox.startNewJob')
    job_targets = []
    for ins in md.disasm(source[off(job_entry):off(job_end)], job_entry):
        if ins.mnemonic == 'lea' and len(ins.operands) == 2 and ins.operands[1].type == X86_OP_MEM and ins.operands[1].mem.base == X86_REG_RIP:
            t_va = ins.address + ins.size + ins.operands[1].mem.disp
            try:
                t_off = off(t_va)
            except AssertionError:
                continue
            if source[t_off:t_off + 0x90] == b'\x00' * 16 + b'\x00\x20\x00\x00' + b'\x00' * (0x90 - 20):
                job_targets.append(t_va)
    if len(job_targets) != 1:
        raise ValueError('exebox.startNewJob job template not unique.')
    job_flags_va = job_targets[0] + 16
    job_flags_old, job_flags_new = b'\x00\x20\x00\x00', b'\x00\x28\x00\x00'

    _, (operr_entry, operr_end, _) = unique_func(funcs, 'net.(*OpError).Temporary')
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

    _, (clearcut_log_entry, _, clearcut_log_rec) = unique_func(funcs, 'wireless/android/play/playlog/go/clearcut.(*Client).Log')
    if (source[off(clearcut_log_entry):off(clearcut_log_entry + 5)] != bytes.fromhex('4c8d6424e0')
            or v.value_at(v.pc_table(source, pctab, clearcut_log_entry, struct.unpack_from('<10I4B', source, clearcut_log_rec)[4]), clearcut_log_entry) != 0):
        raise ValueError('clearcut.(*Client).Log entry layout changed.')
    clearcut_log_new = bytes.fromhex('c30f1f4000')

    _, (telemetry_log_entry, _, telemetry_log_rec) = unique_func(funcs, 'telemetry/client/telemetryclient.(*AntigravityClient).logSanitized')
    if (source[off(telemetry_log_entry):off(telemetry_log_entry + 4)] != bytes.fromhex('493b6610')
            or v.value_at(v.pc_table(source, pctab, telemetry_log_entry, struct.unpack_from('<10I4B', source, telemetry_log_rec)[4]), telemetry_log_entry) != 0):
        raise ValueError('telemetryclient.(*AntigravityClient).logSanitized entry layout changed.')
    telemetry_log_new = bytes.fromhex('c30f1f00')

    _, (clearcut_fwd_entry, _, clearcut_fwd_rec) = unique_func(funcs, 'language_server/language_server.(*Server).handleUpstreamClearcutForwarding')
    if (source[off(clearcut_fwd_entry):off(clearcut_fwd_entry + 8)] != bytes.fromhex('4c8da424e0feffff')
            or v.value_at(v.pc_table(source, pctab, clearcut_fwd_entry, struct.unpack_from('<10I4B', source, clearcut_fwd_rec)[4]), clearcut_fwd_entry) != 0):
        raise ValueError('handleUpstreamClearcutForwarding entry layout changed.')
    clearcut_fwd_new = bytes.fromhex('c30f1f8000000000')

    candidate = bytearray(source)
    regions = [(site, site + 8, LOGIN_CURRENT_PATCH) for site in login_sites] + [
        (page_va, page_va + len(page_old), page_new),
        (ticker_va, ticker_va + 5, ticker_new),
        (job_flags_va, job_flags_va + len(job_flags_old), job_flags_new),
        (operr_patch_va, operr_entry + 0x5b, operr_patch_new),
        (grep_source_pre_lo, grep_pre_patch_end, grep_pre_patch),
        (log_lo, log_hi, log_code),
        (grep.POST_LO, grep.POST_HI, build_grep_post()[0]),
        (clearcut_log_entry, clearcut_log_entry + 5, clearcut_log_new),
        (telemetry_log_entry, telemetry_log_entry + 4, telemetry_log_new),
        (clearcut_fwd_entry, clearcut_fwd_entry + 8, clearcut_fwd_new),
    ]
    prefix_ranges = []
    for start, end, after in regions:
        if len(after) != end - start:
            raise ValueError('Prefix patch region size mismatch.')
        pos = off(start)
        before = bytes(candidate[pos:pos + len(after)])
        candidate[pos:pos + len(after)] = after
        prefix_ranges.append((pos, before, after))

    candidate, logmeta_ranges, logmeta_info = apply_logprogress_stackmap_fix(candidate, source, funcs, pctab, gofunc)
    candidate, persist_ranges, persist_info = apply_store_persist_dedup(candidate, source, funcs, pctab, gofunc)
    candidate, l14a_ranges, l14a_info = apply_l14a_flush_batch_with_final(candidate, source, funcs, pctab, gofunc)
    candidate, opt2_ranges, opt2_info = apply_opt2_fts_and_wal_checkpoint(candidate, source, funcs)
    candidate, l11_ranges, l11_info = apply_setstep_stream_throttle(candidate, source, funcs, pctab, gofunc)
    candidate, l12_ranges, l12_info = apply_explicit_metadata_immediate_flush(candidate, source, funcs, pctab, gofunc)
    candidate, l13a_ranges, l13a_info = apply_gen_metadata_disk_prune(candidate, source, funcs, pctab, gofunc)
    candidate, l14b_ranges, l14b_info = apply_l14b_skip_transcript_chunks(candidate, source, funcs, pctab)
    candidate, l14d_ranges, l14d_info = apply_l14d_sqlite_idle_1800s(candidate, source, funcs)
    candidate, l14e_ranges, l14e_info = apply_l14e_log_silence(candidate, source, funcs, pctab)
    candidate, l15_ranges, l15_info = apply_l15_cache_ttl(candidate, source, funcs, pctab)

    candidate = bytes(candidate)

    all_groups = [
        ('prefix', prefix_ranges),
        ('logmeta', logmeta_ranges),
        ('persist', persist_ranges),
        ('l14a', l14a_ranges),
        ('opt2', opt2_ranges),
        ('l11', l11_ranges),
        ('l12', l12_ranges),
        ('l13a', l13a_ranges),
        ('l14b', l14b_ranges),
        ('l14d', l14d_ranges),
        ('l14e', l14e_ranges),
        ('l15', l15_ranges),
    ]
    pending = sorted((pos, pos + len(after), grp_name) for grp_name, grp in all_groups for pos, _, after in grp)
    merged = []
    for start, end, grp_name in pending:
        if merged and start < merged[-1][1]:
            if start == merged[-1][0] and end == merged[-1][1] and (end - start) in (4, 8):
                continue
            raise ValueError(f'Overlapping ranges across layers at {start:#x}..{end:#x} ({grp_name} vs {merged[-1][2]})')
        if merged and start == merged[-1][1]:
            merged[-1] = (merged[-1][0], end, merged[-1][2])
        else:
            merged.append((start, end, grp_name))
    ranges = [(start, source[start:end], candidate[start:end]) for start, end, _ in merged]
    for left, right in zip(ranges, ranges[1:]):
        if left[0] + len(left[1]) > right[0]:
            raise ValueError(f'Merged ranges overlap at {left[0]:#x}')

    changed_bytes = sum(sum(a != b for a, b in zip(bef, aft)) for _, bef, aft in ranges)
    info = {
        'version': '2.40.0',
        'layer_count': 15,
        'source_sha256': SOURCE_SHA,
        'candidate_sha256': digest(candidate),
        'size': SOURCE_SIZE,
        'changed_bytes': changed_bytes,
        'range_count': len(ranges),
        'installed': False,
        'retired_native_in_2_40_0': {
            'l14c_agentapi_bat_guard': {
                'status': 'retired_native',
                'native_symbols': ['utils.ensureAgentAPIShim', 'utils.hasValidAgentAPIShim'],
                'ensure_entry_va': hex(shim_entry),
                'has_valid_entry_va': hex(valid_shim_entry),
                'reason': '2.40.0 natively performs Stat + regular-file check + Size + ReadFile + runtime.memequal before writing agentapi.bat.',
            },
            'l4b_storeclient_lock_retry_and_delete_preflush_and_schedulesync_defer': {
                'status': 'retired_obsolete_native_sync',
                'schedule_sync_va': hex(sched_entry),
                'schedule_sync_callers': 0,
                'reason': '2.40.0 deleted StoreClient.Upsert and removed all ScheduleSync callers; flushBatchWithFinal calls StoreClient.UpsertBatch/Delete synchronously under Store.flushMu + StoreClient.flushMu/pendingMu with built-in sqliteOnly re-queue and 1s..30s exponential backoff in flushBatchWithFinal.func2.',
            },
        },
        'login_function': owner,
        'login_pcs': [hex(s) for s in login_sites],
        'login_composite_calls': [hex(c.address) for c in composite_calls],
        'separator_pc': hex(grep.SEP_VA),
        'grep_original_call_va': hex(grep_source_pre_hi),
        'grep_moved_call_va': hex(grep_call_va),
        'grep_stack_slots': {k: hex(val) for k, val in GREP_SLOTS.items()},
        'logprogress_stackmap_fix': logmeta_info,
        'store_persist_dedup': persist_info,
        'page_size_va': hex(page_va),
        'ticker_inplace_2s': {
            'function': 'jetbox_summaries_store.(*Store).Start.func1',
            'site_va': hex(ticker_va),
            'before': ticker_old.hex(),
            'after': ticker_new.hex(),
            'duration_ns': L14_TICKER_DURATION_NS,
            'trampoline_needed': False,
        },
        'job_flags_va': hex(job_flags_va),
        'operr_accept_va': hex(operr_patch_va),
        'operr_syscall_itab_va': hex(operr_syscall_itab_va),
        'operr_errno_itab_va': hex(operr_errno_itab_va),
        'clearcut_log_va': hex(clearcut_log_entry),
        'telemetry_log_va': hex(telemetry_log_entry),
        'clearcut_forward_va': hex(clearcut_fwd_entry),
        'opt2_fts_wal': opt2_info,
        'setstep_stream_throttle': l11_info,
        'explicit_metadata_immediate_flush': l12_info,
        'gen_metadata_disk_prune': l13a_info,
        'l14_patches': {
            'l14a_decoupled_ui_disk': l14a_info,
            'l14b_skip_transcript_chunks': l14b_info,
            'l14c_agentapi_bat_guard': 'retired_native_in_2.40.0',
            'l14d_sqlite_idle_1800s': l14d_info,
            'l14e_log_silence': l14e_info,
        },
        'l15_patches': l15_info,
        'before_after': [{'offset': hex(pos), 'before': bef.hex(), 'after': aft.hex()} for pos, bef, aft in ranges],
    }
    return candidate, ranges, info


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=('preview', 'build'))
    mode = parser.parse_args().mode
    source = read_image(SOURCE)
    candidate, _, info = make_candidate(source)
    OUTPUT.parent.mkdir(exist_ok=True)
    if mode == 'build':
        if OUTPUT.exists():
            existing_sha = digest(read_image(OUTPUT))
            if existing_sha not in (info['candidate_sha256'],) + ALLOWED_OVERWRITE_SHAS:
                raise ValueError(f'Existing 2.40.0 candidate SHA unexpected ({existing_sha}); refusing blind overwrite.')
        if not OUTPUT.exists() or digest(read_image(OUTPUT)) != info['candidate_sha256']:
            tmp_path = None
            try:
                with tempfile.NamedTemporaryFile(dir=OUTPUT.parent, prefix='.l15-240-', delete=False) as fh:
                    tmp_path = Path(fh.name)
                    fh.write(candidate)
                    fh.flush()
                    os.fsync(fh.fileno())
                if digest(read_image(tmp_path)) != info['candidate_sha256']:
                    raise ValueError('Staged candidate digest mismatch.')
                os.replace(tmp_path, OUTPUT)
                tmp_path = None
            finally:
                if tmp_path is not None:
                    tmp_path.unlink(missing_ok=True)
        if digest(read_image(OUTPUT)) != info['candidate_sha256']:
            raise ValueError('Final output verification failed.')
        LEDGER.write_text(json.dumps(info, indent=2), encoding='utf-8')
    else:
        OUTPUT.with_name('port-preview.json').write_text(json.dumps(info, indent=2), encoding='utf-8')
    print(json.dumps({k: val for k, val in info.items() if k != 'before_after'}, indent=2))


if __name__ == '__main__':
    main()
