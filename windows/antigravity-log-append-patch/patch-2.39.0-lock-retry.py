import importlib.util
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

ROOT = Path(__file__).resolve().parent
SOURCE_SHA = '967e455eb334c50c37c213663dd805c78ddbf530f46c47c3ab16931541927f7c'
SOURCE_SIZE = 223221400
FUNCTION = 'google3/third_party/jetski/summarystore/summarystore.(*StoreClient).flushPending'
REBASE = 0xa1cf20
ENTRY = (0x1426014a0 + REBASE)
END = (0x1426015a0 + REBASE)
RETRY_SECONDS = 4


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


summary = load('lock_retry_summary_support', 'patch-2.39.0-summary.py')
v = summary.v


def make_candidate(source):
    if len(source) != SOURCE_SIZE or summary.digest(source) != SOURCE_SHA:
        raise ValueError('Lock-retry source is not the pinned 2.39.0 original.')
    _, off, _ = v.pe(source)
    pctab, gofunc, funcs = v.go_metadata(source, off, _)
    entry, end, record = funcs[FUNCTION]
    if (entry, end) != (ENTRY, END):
        raise ValueError('flushPending layout changed.')
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    instructions = list(md.disasm(source[off(entry):off(end)], entry))
    if sum(ins.size for ins in instructions) != end - entry:
        raise ValueError('flushPending did not decode completely.')
    by_address = {ins.address: ins for ins in instructions}
    removed_nops = {(0x1426014bc + REBASE), (0x14260155c + REBASE)}
    entries = []
    for ins in instructions:
        if ins.address >= (0x142601595 + REBASE) or ins.address in removed_nops:
            continue
        if (0x1426014f6 + REBASE) <= ins.address < (0x142601501 + REBASE):
            continue
        if ins.address == (0x1426014f3 + REBASE):
            entries.append({'old': ins.address, 'ins': by_address[(0x1426014f8 + REBASE)]})
            continue
        if ins.address == (0x14260157e + REBASE):
            entries.extend([
                {'kind': 'sleep_duration', 'size': 5},
                {'kind': 'sleep_call', 'size': 5},
                {'kind': 'receiver_reload', 'size': 5},
                {'kind': 'closed_compare', 'size': 7},
                {'kind': 'closed_branch', 'size': 2},
                {'kind': 'retry_jump', 'size': 5},
            ])
        entries.append({'old': ins.address, 'ins': ins})
    cursor = entry
    for item in entries:
        item['new'] = cursor
        cursor += item['size'] if 'size' in item else item['ins'].size
    if cursor != end:
        raise ValueError(f'Compacted flushPending size changed: {cursor-entry} != {end-entry}')
    new_by_old = {item['old']: item['new'] for item in entries if 'old' in item}
    new_by_old[(0x1426014f6 + REBASE)] = new_by_old[(0x1426014f3 + REBASE)]
    new_by_old[(0x1426014f8 + REBASE)] = new_by_old[(0x1426014f3 + REBASE)]
    new_by_old[(0x1426014fc + REBASE)] = new_by_old[(0x142601501 + REBASE)]
    new_by_old[(0x1426014fe + REBASE)] = new_by_old[(0x142601501 + REBASE)]
    for ins in instructions:
        if ins.address not in new_by_old:
            following = next((item['new'] for item in entries if 'old' in item and item['old'] > ins.address), end)
            new_by_old[ins.address] = following
    new_by_old[end] = end
    for ins in instructions:
        if (ins.mnemonic.startswith('j') or ins.mnemonic == 'call') and ins.operands and ins.operands[0].type == X86_OP_IMM:
            target = ins.operands[0].imm
            if entry <= target < end and target not in new_by_old:
                raise ValueError('Branch target was removed without a mapped instruction: ' + hex(target))
    by_kind = {item['kind']: item['new'] for item in entries if 'kind' in item}
    body = bytearray()
    sleep_target = funcs['time.Sleep'][0]
    for item in entries:
        if 'kind' in item:
            kind = item['kind']
            pc = item['new']
            if kind == 'sleep_duration':
                encoded = b'\xb8' + struct.pack('<I', RETRY_SECONDS * 1_000_000_000)
            elif kind == 'sleep_call':
                encoded = b'\xe8' + struct.pack('<i', sleep_target - (pc + 5))
            elif kind == 'receiver_reload':
                encoded = bytes.fromhex('488b442470')
            elif kind == 'closed_compare':
                encoded = bytes.fromhex('80b89c00000000')
            elif kind == 'closed_branch':
                displacement = new_by_old[(0x14260157e + REBASE)] - (pc + 2)
                encoded = b'\x75' + struct.pack('<b', displacement)
            elif kind == 'retry_jump':
                encoded = b'\xe9' + struct.pack('<i', new_by_old[(0x1426014b2 + REBASE)] - (pc + 5))
            else:
                raise ValueError('Unknown retry instruction: ' + kind)
            if len(encoded) != item['size']:
                raise ValueError('Retry instruction size mismatch: ' + kind)
            body.extend(encoded)
            continue
        ins = item['ins']
        pc = item['new']
        encoded = bytearray(ins.bytes)
        for operand in ins.operands:
            if operand.type == X86_OP_IMM and (ins.mnemonic.startswith('j') or ins.mnemonic == 'call'):
                target = operand.imm
                if entry <= target <= end:
                    target = new_by_old[target]
                displacement = target - (pc + ins.size)
                encoded[ins.imm_offset:ins.imm_offset + ins.imm_size] = displacement.to_bytes(ins.imm_size, 'little', signed=True)
            elif operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
                target = ins.address + ins.size + operand.mem.disp
                displacement = target - (pc + ins.size)
                encoded[ins.disp_offset:ins.disp_offset + ins.disp_size] = displacement.to_bytes(ins.disp_size, 'little', signed=True)
        body.extend(encoded)
    if len(body) != end - entry:
        raise ValueError('Relocated flushPending body size mismatch.')
    decoded = list(md.disasm(bytes(body), entry))
    if sum(ins.size for ins in decoded) != end - entry:
        raise ValueError('Relocated flushPending does not decode completely.')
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
    for label, relative in table_specs:
        start, finish = summary.pc_span(source, pctab, entry, relative)
        rows = v.pc_table(source, pctab, entry, relative)
        relocated = []
        for left, right, value in rows:
            if label == 'pcdata1' and value == 2:
                value = 1
            relocated.append((new_by_old[left], new_by_old[right], value))
        merged = []
        for left, right, value in relocated:
            if merged and merged[-1][2] == value and merged[-1][1] == left:
                merged[-1] = (merged[-1][0], right, value)
            else:
                merged.append((left, right, value))
        encoded = summary.encode_pc(merged)
        if len(encoded) > finish - start:
            raise ValueError(f'Relocated {label} exceeds its owned storage: {len(encoded)} > {finish-start}')
        deduplicated = False
        for other, (other_entry, _, other_record) in funcs.items():
            other_h = struct.unpack_from('<10I4B', source, other_record)
            relatives = [other_h[i] for i in (4, 5, 6)] + list(struct.unpack_from('<' + str(other_h[7]) + 'I', source, other_record + 44))
            references = [value for value in relatives if start <= pctab + value < finish]
            if references and (other != FUNCTION or references != [relative]):
                if label.startswith('pcdata'):
                    which = int(label.removeprefix('pcdata'))
                    limit = gofunc if gofunc > pctab else len(source)
                    hit = source.find(encoded, pctab, limit)
                    allocated = False
                    if hit < 0:
                        padding_start = gofunc
                        while padding_start > pctab and source[padding_start - 1] == 0:
                            padding_start -= 1
                        if gofunc - padding_start < len(encoded):
                            raise ValueError('No owned pclntab padding is available for ' + label)
                        for other_name, (_, _, other_record) in funcs.items():
                            other_h = struct.unpack_from('<10I4B', source, other_record)
                            relatives = [other_h[i] for i in (4, 5, 6)] + list(struct.unpack_from('<' + str(other_h[7]) + 'I', source, other_record + 44))
                            if any(padding_start <= pctab + value < gofunc for value in relatives):
                                raise ValueError('pclntab trailing padding is referenced by ' + other_name)
                        hit = padding_start
                        ranges.append((hit, source[hit:hit + len(encoded)], encoded))
                        candidate[hit:hit + len(encoded)] = encoded
                        allocated = True
                    new_relative = hit - pctab
                    field = record + 44 + which * 4
                    before_pointer = source[field:field + 4]
                    after_pointer = struct.pack('<I', new_relative)
                    ranges.append((field, before_pointer, after_pointer))
                    candidate[field:field + 4] = after_pointer
                    metadata.append({'table': label, 'allocated_at' if allocated else 'deduplicated_at': hex(hit), 'before_bytes': len(encoded) if allocated else 0, 'after_bytes': len(encoded)})
                    deduplicated = True
                    break
                raise ValueError(f'PC table {label} is shared or has an interior reference: {other} {references}; metadata={metadata}')
        if deduplicated:
            continue
        after = encoded + b'\0' * (finish - start - len(encoded))
        ranges.append((start, source[start:finish], after))
        candidate[start:finish] = after
        metadata.append({'table': label, 'before_bytes': finish - start, 'after_bytes': len(encoded)})
    ranges.sort()
    for left, right in zip(ranges, ranges[1:]):
        if left[0] + len(left[2]) > right[0]:
            raise ValueError('Lock-retry ranges overlap.')
    info = {
        'function': FUNCTION,
        'entry': hex(entry),
        'end': hex(end),
        'sleep_va': hex(by_kind['sleep_call']),
        'sleep_seconds': RETRY_SECONDS,
        'closed_compare_va': hex(by_kind['closed_compare']),
        'closed_branch_va': hex(by_kind['closed_branch']),
        'retry_jump_va': hex(by_kind['retry_jump']),
        'retry_target_va': hex(new_by_old[(0x1426014b2 + REBASE)]),
        'leave_va': hex(new_by_old[(0x14260157e + REBASE)]),
        'metadata_tables': metadata,
    }
    return candidate, ranges, info
