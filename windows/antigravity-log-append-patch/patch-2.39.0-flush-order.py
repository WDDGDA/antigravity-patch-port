import importlib.util
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

ROOT = Path(__file__).resolve().parent
REBASE = 0xa1dbc0
CLIENT_REBASE = 0xa1cf20
DELETE_REBASE = 0xa1cf40


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


summary = load('flush_order_summary_support', 'patch-2.39.0-summary.py')
v = summary.v


def relocate(source, function, additions, call_values, pctab, gofunc, funcs, skipped=frozenset(), tracked=frozenset(), branch_overrides=frozenset(), retarget=None):
    _, off, va = v.pe(source)
    entry, end, record = funcs[function]
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    instructions = list(md.disasm(source[off(entry):off(end)], entry))
    if sum(ins.size for ins in instructions) != end - entry:
        raise ValueError('Function does not decode completely: ' + function)
    entries = []
    branch_entries = {}
    trailing_start = max(ins.address + ins.size for ins in instructions if ins.mnemonic != 'int3')
    for ins in instructions:
        if ins.address in skipped or (ins.mnemonic == 'int3' and ins.address >= trailing_start):
            continue
        branch_entries[ins.address] = len(entries)
        entries.extend(additions('before', ins.address, ins))
        entries.append({'old': ins.address, 'ins': ins})
        entries.extend(additions('after', ins.address, ins))
    cursor = entry
    for item in entries:
        item['new'] = cursor
        cursor += item['size'] if 'size' in item else item['ins'].size
    if cursor > end:
        raise ValueError(f'Relocated function exceeds its original extent: {function} {cursor-entry} > {end-entry}')
    padding = end - cursor
    if padding:
        entries.append({'kind': 'padding', 'new': cursor, 'size': padding})
    new_by_old = {item['old']: item['new'] for item in entries if 'old' in item}
    branch_by_old = {old: entries[index]['new'] for old, index in branch_entries.items()}
    for ins in instructions:
        if ins.address not in new_by_old:
            new_by_old[ins.address] = next((item['new'] for item in entries if 'old' in item and item['old'] > ins.address), end)
    new_by_old[end] = end
    def map_pc(value):
        if value in new_by_old:
            return new_by_old[value]
        owner = next((ins for ins in instructions if ins.address < value < ins.address + ins.size), None)
        if owner is None or owner.address not in new_by_old:
            raise ValueError('Unable to map PC boundary: ' + hex(value))
        return new_by_old[owner.address] + (value - owner.address)
    for ins in instructions:
        if (ins.mnemonic.startswith('j') or ins.mnemonic == 'call') and ins.operands and ins.operands[0].type == X86_OP_IMM:
            target = ins.operands[0].imm
            if entry <= target < end and target not in new_by_old:
                raise ValueError('A branch target was removed: ' + hex(target))
    by_kind = {item['kind']: item['new'] for item in entries if 'kind' in item and item['kind'] != 'padding'}
    body = bytearray()
    for item in entries:
        if 'kind' in item:
            kind = item['kind']
            pc = item['new']
            if kind == 'padding':
                encoded = b'\xcc' * item['size']
            elif kind == 'preflush_receiver':
                encoded = bytes.fromhex('488b8230010000')
            elif kind == 'preflush_call':
                encoded = b'\xe8' + struct.pack('<i', int(call_values['flush_target'], 0) - (pc + 5))
            elif kind == 'preflush_test':
                encoded = bytes.fromhex('4885db')
            elif kind == 'preflush_error_branch':
                encoded = b'\x0f\x85' + struct.pack('<i', by_kind['preflush_error_rax'] - (pc + 6))
            elif kind == 'preflush_reload':
                encoded = bytes.fromhex('488bbc24a8040000')
            elif kind == 'preflush_error_rax':
                encoded = bytes.fromhex('4889d8')
            elif kind == 'preflush_error_rbx':
                encoded = bytes.fromhex('4889cb')
            elif kind == 'delete_test':
                encoded = bytes.fromhex('4885c0')
            elif kind == 'delete_error_branch':
                encoded = b'\x0f\x85' + struct.pack('<i', new_by_old[(0x1426102f9 + REBASE)] - (pc + 6))
            elif kind == 'final_mapclear_store':
                encoded = bytes.fromhex('488b9424c0040000')
            elif kind == 'final_mapclear_load':
                encoded = bytes.fromhex('488b5a20')
            elif kind == 'final_mapclear_type':
                encoded = b'\x48\x8d\x05' + struct.pack('<i', int(call_values['dirty_type'], 0) - (pc + 7))
            elif kind == 'final_mapclear_call':
                encoded = b'\xe8' + struct.pack('<i', funcs['runtime.mapclear'][0] - (pc + 5))
            elif kind == 'final_unlock_load':
                encoded = bytes.fromhex('488b9424b8010000')
            elif kind == 'final_unlock_call':
                encoded = bytes.fromhex('ff12')
            else:
                raise ValueError('Unknown added instruction: ' + kind)
            if len(encoded) != item['size']:
                raise ValueError('Added instruction size mismatch: ' + kind)
            body.extend(encoded)
            continue
        ins = item['ins']
        pc = item['new']
        encoded = bytearray(ins.bytes)
        for operand in ins.operands:
            if operand.type == X86_OP_IMM and (ins.mnemonic.startswith('j') or ins.mnemonic == 'call'):
                target = (retarget or {}).get(ins.address, operand.imm)
                if entry <= target <= end:
                    target = new_by_old[target] if target in branch_overrides else branch_by_old.get(target, new_by_old[target])
                displacement = target - (pc + ins.size)
                encoded[ins.imm_offset:ins.imm_offset + ins.imm_size] = displacement.to_bytes(ins.imm_size, 'little', signed=True)
            elif operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
                target = ins.address + ins.size + operand.mem.disp
                displacement = target - (pc + ins.size)
                encoded[ins.disp_offset:ins.disp_offset + ins.disp_size] = displacement.to_bytes(ins.disp_size, 'little', signed=True)
        body.extend(encoded)
    if len(body) != end - entry:
        raise ValueError('Relocated body size mismatch: ' + function)
    decoded = list(md.disasm(bytes(body), entry))
    if sum(ins.size for ins in decoded) != end - entry:
        raise ValueError('Relocated function does not decode completely: ' + function)
    boundaries = {ins.address for ins in decoded}
    for ins in decoded:
        if (ins.mnemonic.startswith('j') or ins.mnemonic == 'call') and ins.operands and ins.operands[0].type == X86_OP_IMM:
            target = ins.operands[0].imm
            if entry <= target < end and target not in boundaries:
                raise ValueError('Relocated branch target is not an instruction boundary.')
    candidate = bytearray(source)
    ranges = [(off(entry), source[off(entry):off(end)], bytes(body))]
    candidate[off(entry):off(end)] = body
    h = struct.unpack_from('<10I4B', source, record)
    table_specs = [('pcsp', h[4]), ('pcfile', h[5]), ('pcln', h[6])]
    table_specs += [('pcdata' + str(which), struct.unpack_from('<I', source, record + 44 + which * 4)[0]) for which in range(h[7])]
    metadata = []
    retired_slots = []
    for label, relative in table_specs:
        start, finish = summary.pc_span(source, pctab, entry, relative)
        rows = v.pc_table(source, pctab, entry, relative)
        relocated = [(map_pc(left), map_pc(right), value) for left, right, value in rows]
        replacements = []
        if label.startswith('pcdata'):
            which = int(label.removeprefix('pcdata'))
            for kind, values in call_values.get('safepoints', {}).items():
                if kind in by_kind:
                    size = call_values.get('safepoint_sizes', {}).get(kind, 5)
                    replacements.append((by_kind[kind], by_kind[kind] + size, values[which]))
        if label == 'pcsp':
            for kind, (size, value) in call_values.get('pcsp_intervals', {}).items():
                if kind in by_kind:
                    replacements.append((by_kind[kind], by_kind[kind] + size, value))
        if label in ('pcfile', 'pcln'):
            for kind, (size, source_pc) in call_values.get('location_intervals', {}).items():
                if kind in by_kind:
                    replacements.append((by_kind[kind], by_kind[kind] + size, v.value_at(rows, source_pc)))
        if replacements:
            relocated = summary.replace_intervals(relocated, replacements)
        if label == 'pcln' and 'final_line' in call_values:
            relocated = summary.replace_intervals(relocated, [(
                by_kind['final_mapclear_store'], by_kind['final_unlock_call'] + 2, call_values['final_line'])])
        merged = []
        for left, right, value in relocated:
            if merged and merged[-1][2] == value and merged[-1][1] == left:
                merged[-1] = (merged[-1][0], right, value)
            else:
                merged.append((left, right, value))
        encoded = summary.encode_pc(merged)
        exclusive = True
        for other, (_, _, other_record) in funcs.items():
            other_h = struct.unpack_from('<10I4B', source, other_record)
            relatives = [other_h[i] for i in (4, 5, 6)] + list(struct.unpack_from('<' + str(other_h[7]) + 'I', source, other_record + 44))
            references = [value for value in relatives if start <= pctab + value < finish]
            if references and (other != function or references != [relative]):
                exclusive = False
                break
        independent = (len(encoded) > finish - start) or (not exclusive)
        if independent:
            hit = source.find(encoded, pctab, gofunc)
            if hit < 0:
                padding_start = gofunc
                while padding_start > pctab and source[padding_start - 1] == 0:
                    padding_start -= 1
                if gofunc - padding_start >= len(encoded):
                    hit = padding_start
                else:
                    slot = next((s for s in retired_slots if s[1] - s[0] >= len(encoded)), None)
                    if slot is not None:
                        hit = slot[0]
                        slot[0] = (hit + len(encoded) + 15) & ~15
                    else:
                        hit = data_padding(candidate, len(encoded), ranges, pctab)
                ranges.append((hit, source[hit:hit + len(encoded)], encoded))
                candidate[hit:hit + len(encoded)] = encoded
            if exclusive and label == 'pcln':
                retired_slots.append([(start + 16 + 15) & ~15, finish])
            if label == 'pcsp':
                field = record + 16
            elif label == 'pcfile':
                field = record + 20
            elif label == 'pcln':
                field = record + 24
            else:
                field = record + 44 + int(label.removeprefix('pcdata')) * 4
            new_relative = va(hit) - va(pctab)
            ranges.append((field, source[field:field + 4], struct.pack('<I', new_relative)))
            candidate[field:field + 4] = struct.pack('<I', new_relative)
            metadata.append({'table': label, 'independent_at': hex(hit), 'after_bytes': len(encoded)})
            continue
        after = encoded + b'\0' * (finish - start - len(encoded))
        ranges.append((start, source[start:finish], after))
        candidate[start:finish] = after
        metadata.append({'table': label, 'before_bytes': finish - start, 'after_bytes': len(encoded)})
    ranges.sort()
    for left, right in zip(ranges, ranges[1:]):
        if left[0] + len(left[2]) > right[0]:
            raise ValueError('Relocated ranges overlap: ' + function)
    sync_pctab_bounds(candidate, ranges, pctab, gofunc, metadata)
    return candidate, ranges, by_kind, metadata, {old: new_by_old[old] for old in tracked}


def upsert_range(ranges, field, before, after):
    for i, (start, prev_before, prev_after) in enumerate(ranges):
        if start == field and len(prev_after) == len(after):
            ranges[i] = (field, prev_before, after)
            return
    ranges.append((field, before, after))


def sync_pctab_bounds(source, ranges, pctab, gofunc, metadata):
    _, _, va = v.pe(source)
    u64 = lambda position: struct.unpack_from('<Q', source, position)[0]
    header = source.find(bytes.fromhex('f1ffffff00000108'))
    names = header + u64(header + 32)
    needle = struct.pack('<Q', va(header))
    modules = []
    module = 0
    while True:
        module = source.find(needle, module)
        if module < 0:
            break
        if u64(module + 8) == va(names) and u64(module + 80) == va(pctab):
            modules.append(module)
        module += 1
    assert len(modules) == 1
    table_end = gofunc
    for row in metadata:
        if 'independent_at' in row:
            table_end = max(table_end, int(row['independent_at'], 0) + row['after_bytes'])
    required = va(table_end) - va(pctab)
    for field in (modules[0] + 0x58, modules[0] + 0x60):
        if u64(field) < required:
            before = bytes(source[field:field + 8])
            after = struct.pack('<Q', required)
            source[field:field + 8] = after
            upsert_range(ranges, field, before, after)
    ranges.sort()


def data_padding(source, needed, ranges, pctab):
    u16 = lambda offset: struct.unpack_from('<H', source, offset)[0]
    u32 = lambda offset: struct.unpack_from('<I', source, offset)[0]
    peoff = u32(0x3c)
    optional = peoff + 24
    directory = optional + u16(peoff + 20)
    for index in range(u16(peoff + 6)):
        offset = directory + 40 * index
        name = source[offset:offset + 8].rstrip(b'\0').decode('ascii', 'replace')
        vsize, rva, rawsize, raw = struct.unpack_from('<IIII', source, offset + 8)
        chars = u32(offset + 36)
        if name not in ('.rdata', 'flags_he', 'protodes') or chars != 0x40000040:
            continue
        end = raw + rawsize
        start = end
        while start > raw and source[start - 1] == 0:
            start -= 1
        start = max((start + 15) & ~15, (raw + min(vsize, rawsize) + 15) & ~15 if vsize < rawsize else (start + 15) & ~15)
        if end - start < needed:
            continue
        if vsize < rawsize:
            field = offset + 8
            before = bytes(source[field:field + 4])
            after = struct.pack('<I', rawsize)
            source[field:field + 4] = after
            ranges.append((field, before, after))
        _, off, va = v.pe(source)
        u64 = lambda position: struct.unpack_from('<Q', source, position)[0]
        header = source.find(bytes.fromhex('f1ffffff00000108'))
        if header < 0 or header + u64(header + 56) != pctab:
            raise ValueError('Go header/pctab binding changed.')
        names = header + u64(header + 32)
        needle = struct.pack('<Q', va(header))
        module = 0
        modules = []
        while True:
            module = source.find(needle, module)
            if module < 0:
                break
            if u64(module + 8) == va(names) and u64(module + 80) == va(pctab):
                modules.append(module)
            module += 1
        if len(modules) != 1:
            raise ValueError('Could not uniquely bind moduledata.')
        required = va(end - 1) + 1 - va(pctab)
        for field in (modules[0] + 0x58, modules[0] + 0x60):
            if u64(field) < required:
                before = source[field:field + 8]
                after = struct.pack('<Q', required)
                source[field:field + 8] = after
                upsert_range(ranges, field, bytes(before), after)
        return start
    raise ValueError('No mapped read-only alignment padding is available.')


def apply_delete_preflush(source, flush_target, pctab, gofunc, funcs):
    _, off, va = v.pe(source)
    function = 'google3/third_party/jetski/summarystore/summarystore.(*StoreClient).Delete'
    entry, end, record = funcs[function]
    if (entry, end) != ((0x142600060 + DELETE_REBASE), (0x1426001c0 + DELETE_REBASE)):
        raise ValueError('StoreClient.Delete layout changed.')
    candidate = bytearray(source)
    preflush = bytearray()
    preflush.extend(bytes.fromhex('488b842480000000'))
    preflush.extend(b'\xe8' + struct.pack('<i', flush_target - ((0x1426000d8 + DELETE_REBASE) + 5)))
    preflush.extend(bytes.fromhex('4885db'))
    preflush.extend(b'\x0f\x84' + struct.pack('<i', (0x1426001a7 + DELETE_REBASE) - ((0x1426000e0 + DELETE_REBASE) + 6)))
    preflush.extend(bytes.fromhex('4889d8 4889cb'))
    preflush.extend(b'\xe9' + struct.pack('<i', (0x142600171 + DELETE_REBASE) - ((0x1426000ec + DELETE_REBASE) + 5)))
    if len(preflush) != 33:
        raise ValueError('Delete preflush size mismatch.')
    preflush.extend(b'\x90' * ((0x1426000f4 + DELETE_REBASE) - (0x1426000d0 + DELETE_REBASE) - len(preflush)))
    tail = bytearray(b'\xe8' + struct.pack('<i', funcs['time.Now'][0] - ((0x1426001a7 + DELETE_REBASE) + 5)))
    tail.extend(bytes.fromhex('4889442450 48895c2448 48894c2468'))
    tail.extend(b'\xe9' + struct.pack('<i', (0x1426000f4 + DELETE_REBASE) - ((0x1426001bb + DELETE_REBASE) + 5)))
    if len(tail) != 25:
        raise ValueError('Delete tail size mismatch.')
    ranges = [(off(0x1426000d0 + DELETE_REBASE), source[off(0x1426000d0 + DELETE_REBASE):off(0x1426000f4 + DELETE_REBASE)], bytes(preflush)),
              (off(0x1426001a7 + DELETE_REBASE), source[off(0x1426001a7 + DELETE_REBASE):off(0x1426001c0 + DELETE_REBASE)], bytes(tail)),
              (off(0x1426000c7 + DELETE_REBASE), source[off(0x1426000c7 + DELETE_REBASE):off(0x1426000c9 + DELETE_REBASE)], bytes.fromhex('7d07')),
              (off(0x142600177 + DELETE_REBASE), source[off(0x142600177 + DELETE_REBASE):off(0x142600179 + DELETE_REBASE)], bytes.fromhex('ebf8')),
              (off(0x14260017d + DELETE_REBASE), source[off(0x14260017d + DELETE_REBASE):off(0x14260017f + DELETE_REBASE)], bytes.fromhex('ebf2'))]
    candidate[off(0x1426000d0 + DELETE_REBASE):off(0x1426000f4 + DELETE_REBASE)] = preflush
    candidate[off(0x1426000c7 + DELETE_REBASE):off(0x1426000c9 + DELETE_REBASE)] = bytes.fromhex('7d07')
    candidate[off(0x1426001a7 + DELETE_REBASE):off(0x1426001c0 + DELETE_REBASE)] = tail
    candidate[off(0x142600177 + DELETE_REBASE):off(0x142600179 + DELETE_REBASE)] = bytes.fromhex('ebf8')
    candidate[off(0x14260017d + DELETE_REBASE):off(0x14260017f + DELETE_REBASE)] = bytes.fromhex('ebf2')
    h = struct.unpack_from('<10I4B', source, record)
    table_specs = [('pcsp', h[4], 120)]
    for label, relative in (('pcfile', h[5]), ('pcln', h[6])):
        rows = v.pc_table(source, pctab, entry, relative)
        table_specs.append((label, relative, v.value_at(rows, (0x1426000e0 + DELETE_REBASE))))
    table_specs += [('pcdata' + str(which), struct.unpack_from('<I', source, record + 44 + which * 4)[0],
                     1 if which == 1 else -1) for which in range(h[7])]
    metadata = []
    for label, relative, value in table_specs:
        start, finish = summary.pc_span(source, pctab, entry, relative)
        rows = v.pc_table(source, pctab, entry, relative)
        replacements = [((0x1426001a7 + DELETE_REBASE), (0x1426001c0 + DELETE_REBASE), value)]
        if label == 'pcsp':
            replacements.append(((0x142600173 + DELETE_REBASE), (0x14260017e + DELETE_REBASE), 120))
        rows = summary.replace_intervals(rows, replacements)
        encoded = summary.encode_pc(rows)
        independent = len(encoded) > finish - start
        if not independent:
            for other, (_, _, other_record) in funcs.items():
                other_h = struct.unpack_from('<10I4B', source, other_record)
                relatives = [other_h[i] for i in (4, 5, 6)] + list(struct.unpack_from('<' + str(other_h[7]) + 'I', source, other_record + 44))
                references = [item for item in relatives if start <= pctab + item < finish]
                if references and (other != function or references != [relative]):
                    independent = True
                    break
        if independent:
            hit = source.find(encoded, pctab, gofunc)
            if hit < 0:
                padding_start = gofunc
                while padding_start > pctab and source[padding_start - 1] == 0:
                    padding_start -= 1
                if gofunc - padding_start < len(encoded):
                    hit = data_padding(candidate, len(encoded), ranges, pctab)
                else:
                    hit = padding_start
                ranges.append((hit, source[hit:hit + len(encoded)], encoded))
                candidate[hit:hit + len(encoded)] = encoded
            if label == 'pcsp':
                field = record + 16
            elif label == 'pcfile':
                field = record + 20
            elif label == 'pcln':
                field = record + 24
            else:
                field = record + 44 + int(label.removeprefix('pcdata')) * 4
            new_relative = va(hit) - va(pctab)
            ranges.append((field, source[field:field + 4], struct.pack('<I', new_relative)))
            candidate[field:field + 4] = struct.pack('<I', new_relative)
            metadata.append({'table': label, 'independent_at': hex(hit), 'after_bytes': len(encoded)})
            continue
        after = encoded + b'\0' * (finish - start - len(encoded))
        ranges.append((start, source[start:finish], after))
        candidate[start:finish] = after
        metadata.append({'table': label, 'before_bytes': finish - start, 'after_bytes': len(encoded)})
    return candidate, ranges, {'preflush_va': hex(0x1426000d8 + DELETE_REBASE), 'tail_time_now_va': hex(0x1426001a7 + DELETE_REBASE), 'metadata_tables': metadata}


def make_candidate(source, info):
    _, off, _ = v.pe(source)
    pctab, gofunc, funcs = v.go_metadata(source, off, _)
    flush_name = 'google3/third_party/jetski/language_server/jetbox_summaries_store/jetbox_summaries_store.(*Store).flushBatch'
    flush_target = hex(funcs['google3/third_party/jetski/summarystore/summarystore.(*StoreClient).flush'][0])

    def flush_additions(position, address, ins):
        if position == 'before' and address == (0x1426108f4 + REBASE):
            return [{'kind': 'preflush_receiver', 'size': 7}, {'kind': 'preflush_call', 'size': 5},
                    {'kind': 'preflush_test', 'size': 3}, {'kind': 'preflush_error_branch', 'size': 6}]
        if position == 'after' and address == (0x142610924 + REBASE):
            return [{'kind': 'delete_test', 'size': 3}, {'kind': 'delete_error_branch', 'size': 6}]
        if position == 'before' and address == (0x1426102f9 + REBASE):
            return [{'kind': 'preflush_error_rax', 'size': 3}, {'kind': 'preflush_error_rbx', 'size': 3}]
        if position == 'before' and address == (0x1426108f2 + REBASE):
            return [
                {'kind': 'final_mapclear_store', 'size': 8},
                {'kind': 'final_mapclear_load', 'size': 4},
                {'kind': 'final_mapclear_type', 'size': 7},
                {'kind': 'final_mapclear_call', 'size': 5},
                {'kind': 'final_unlock_load', 'size': 8},
                {'kind': 'final_unlock_call', 'size': 2},
            ]
        return []

    tracked = {(0x1426102d4 + REBASE), (0x142610627 + REBASE), (0x142610685 + REBASE), (0x142610692 + REBASE), (0x142610700 + REBASE),
               (0x142610308 + REBASE), (0x142610705 + REBASE), (0x142610731 + REBASE), (0x142610739 + REBASE), (0x142610861 + REBASE), (0x142610b0d + REBASE)}
    candidate, flush_ranges, flush_sites, flush_metadata, flush_old_map = relocate(
        source, flush_name, flush_additions,
        {'dirty_type': info['dirty_type'], 'flush_target': flush_target, 'final_line': 1359,
         'safepoints': {'preflush_call': [-1, 18, -1, -1], 'final_mapclear_call': [-1, 18, -1, -1], 'final_unlock_call': [-2, 18, -1, -1]},
         'safepoint_sizes': {'final_unlock_call': 2},
         'pcsp_intervals': {'preflush_receiver': (21, 1208)},
         'location_intervals': {'preflush_receiver': (21, (0x142610924 + REBASE))}}, pctab, gofunc, funcs,
        skipped={(0x1426100bf + REBASE), (0x1426101ba + REBASE), (0x1426101db + REBASE),
                 (0x14261029b + REBASE), (0x1426103ff + REBASE), (0x14261051e + REBASE), (0x142610736 + REBASE),
                 (0x14261023d + REBASE), (0x14261027c + REBASE), (0x1426104bc + REBASE), (0x1426105bc + REBASE),
                 (0x1426102e2 + REBASE), (0x1426102ea + REBASE), (0x14261055c + REBASE),
                 (0x14261065e + REBASE), (0x14261075b + REBASE), (0x1426107de + REBASE),
                 (0x14261081e + REBASE), (0x1426108bb + REBASE), (0x1426109be + REBASE),
                 (0x142610abc + REBASE), (0x142610b45 + REBASE)}, tracked=tracked,
        branch_overrides={(0x1426102f9 + REBASE)},
        retarget={(0x142610904 + REBASE): (0x142610940 + REBASE)})
    clear_pc = hex(funcs['runtime.mapclear'][0])
    clear_row = next((row for row in info['calls'] if row['target'] == clear_pc), None)
    if clear_row is None:
        info['calls'].insert(9, {'pc': hex(flush_sites['final_mapclear_call']), 'target': clear_pc})
    else:
        clear_row['pc'] = hex(flush_sites['final_mapclear_call'])
    unlock_rows = [row for row in info['calls'] if row['target'] == 'unlock']
    if len(unlock_rows) != 2:
        raise ValueError('Expected exactly two flush unlock call records.')
    unlock_rows[0]['pc'] = hex(flush_sites['final_unlock_call'])
    error_md = Cs(CS_ARCH_X86, CS_MODE_64)
    error_md.detail = True
    delete_test = flush_sites['delete_test']
    delete_block = list(error_md.disasm(candidate[off(delete_test):off(delete_test + 16)], delete_test))
    delete_branch = next(ins for ins in delete_block if ins.mnemonic == 'jne')
    error_unlock = delete_branch.operands[0].imm
    info['labels']['flush_error_unlock'] = hex(error_unlock)
    result_site = flush_old_map[(0x142610705 + REBASE)]
    result_branch = next(error_md.disasm(candidate[off(result_site):off(result_site + 7)], result_site))
    info['labels']['flush_result'] = hex(result_branch.operands[0].imm)
    error_calls = [ins for ins in error_md.disasm(candidate[off(error_unlock):off(error_unlock + 16)], error_unlock) if ins.mnemonic == 'call']
    if len(error_calls) != 1:
        raise ValueError('Could not uniquely identify the relocated error unlock.')
    unlock_rows[1]['pc'] = hex(error_calls[0].address)
    result = {
        'flush_batch': {'preflush_call_va': hex(flush_sites['preflush_call']),
                        'delete_test_va': hex(flush_sites['delete_test']),
                        'final_cleanup_va': hex(flush_sites['final_mapclear_store']),
                        'final_mapclear_va': hex(flush_sites['final_mapclear_call']),
                        'metadata_tables': flush_metadata,
                        'old_to_new': {hex(old): hex(new) for old, new in flush_old_map.items()}},
    }
    return candidate, flush_ranges, result
