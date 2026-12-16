import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import tempfile

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / 'build-2.39.0/language_server.original.exe'
OUTPUT = ROOT / 'build-2.39.0/language_server.candidate-summary.exe'
SOURCE_SHA = '967e455eb334c50c37c213663dd805c78ddbf530f46c47c3ab16931541927f7c'
SOURCE_SIZE = 223221400
REBASE = 0xa1dbc0
PREFIX = 'google3/third_party/jetski/language_server/jetbox_summaries_store/jetbox_summaries_store.'
PERSIST, FLUSH = PREFIX + '(*Store).persist', PREFIX + '(*Store).flushBatch'
LAYOUT = {
    0x142253520: 0x142610020,
    0x14225362b: 0x14261012b,
    0x1422537d4: 0x1426102d4,
    0x1422537d9: 0x1426102d9,
    0x142253808: 0x142610308,
    0x142253b27: 0x142610627,
    0x142253b29: 0x142610629,
    0x142253b85: 0x142610685,
    0x142253b92: 0x142610692,
    0x142253b97: 0x142610697,
    0x142253c00: 0x142610700,
    0x142253c05: 0x142610705,
    0x142253c0a: 0x14261070a,
    0x142253c31: 0x142610731,
    0x142253c39: 0x142610739,
    0x14225402d: 0x142610b0d,
    0x1422540a0: 0x142610b60,
    0x1422540d2: 0x142610b92,
    0x142254177: 0x142610c37,
    0x142254181: 0x142610c39,
    0x142254253: 0x142610d13,
    0x14225425c: 0x142610d15,
    0x142254318: 0x142610dc8,
    0x142254333: 0x142610ddc,
    0x142254344: 0x142610de6,
    0x142254380: 0x142610e20,
}
LAYOUT = {key: value + REBASE for key, value in LAYOUT.items()}
spec = importlib.util.spec_from_file_location('summary_metadata', ROOT / 'verify-2.15.0.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def relocate(value):
    if value in LAYOUT:
        return LAYOUT[value]
    if 0x142253520 <= value <= 0x142254380:
        raise ValueError('Unmapped 2.39.0 summary layout address: ' + hex(value))
    return value


def read_image(path, size=SOURCE_SIZE):
    if path.stat().st_size != size:
        raise ValueError('Image size differs from the supported build.')
    with path.open('rb') as stream:
        data = stream.read(size + 1)
    if len(data) != size:
        raise ValueError('Image changed during its bounded read.')
    return data


class Block:
    def __init__(self, start, end, labels, fixups, calls, relocate):
        self.start, self.end, self.data = start, end, bytearray()
        self.labels, self.fixups, self.calls, self.relocate = labels, fixups, calls, relocate

    @property
    def pc(self):
        return self.start + len(self.data)

    def emit(self, code):
        self.data.extend(bytes.fromhex(code))

    def label(self, name):
        if name in self.labels:
            raise ValueError('Duplicate instruction label.')
        self.labels[name] = self.pc

    def branch(self, opcode, target):
        if isinstance(target, int):
            target = self.relocate(target)
        opcode = bytes.fromhex(opcode)
        if opcode == b'\xe8':
            self.calls.append((self.pc, target))
        self.data.extend(opcode)
        if isinstance(target, str):
            self.fixups.append((self, len(self.data), target))
            self.data.extend(b'\0' * 4)
        else:
            self.data.extend((target - (self.pc + 4)).to_bytes(4, 'little', signed=True))

    def finish(self):
        if self.pc > self.end:
            raise ValueError(f'Instruction region overflow: {self.pc:#x} > {self.end:#x}')
        self.data.extend(b'\x90' * (self.end - self.pc))


def varint(value):
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return result


def encode_pc(rows):
    result, prior = bytearray(), -1
    for start, end, value in rows:
        delta = value - prior
        zigzag = (-delta << 1) - 1 if delta < 0 else delta << 1
        result.extend(varint(zigzag))
        result.extend(varint(end - start))
        prior = value
    result.append(0)
    return bytes(result)


def pc_span(data, pctab, entry, relative):
    pos = start = pctab + relative
    while True:
        val, shift = 0, 0
        while True:
            byte = data[pos]; pos += 1
            val |= (byte & 127) << shift
            if not (byte & 128):
                break
            shift += 7
        if val == 0 and pos > start + 1:
            return start, pos
        while data[pos] & 128:
            pos += 1
        pos += 1


def replace_intervals(rows, changes):
    cuts = sorted({point for a, b, _ in rows + changes for point in (a, b)})
    result = []
    for left, right in zip(cuts, cuts[1:]):
        chosen = None
        for a, b, value in rows:
            if a <= left and right <= b:
                chosen = value
        for a, b, value in changes:
            if a <= left and right <= b:
                chosen = value
        if result and result[-1][2] == chosen and result[-1][1] == left:
            result[-1] = (result[-1][0], right, chosen)
        else:
            result.append((left, right, chosen))
    return result


def make_candidate(source, source_sha=SOURCE_SHA, source_size=SOURCE_SIZE):
    if len(source) != source_size or digest(source) != source_sha:
        raise ValueError('Source is not the exact grep/login/log-progress baseline.')
    base, offset, address = v.pe(source)
    if base != 0x140000000:
        raise ValueError('Unexpected PE image base.')
    pctab, gofunc, funcs = v.go_metadata(source, offset, address)
    expected = {PERSIST: (0x142610b60 + REBASE, 0x142610e20 + REBASE),
                FLUSH: (0x142610020 + REBASE, 0x142610b60 + REBASE)}
    for name, bounds in expected.items():
        if funcs[name][:2] != bounds:
            raise ValueError('Go function layout changed: ' + name)
    def intervals(rows):
        return [(relocate(a), relocate(b), value) for a, b, value in rows]
    def rip_target(pc, opcode):
        at = offset(pc)
        if source[at:at + 3] != bytes.fromhex(opcode):
            raise ValueError('Runtime pointer instruction changed at ' + hex(pc))
        return pc + 7 + struct.unpack_from('<i', source, at + 3)[0]
    def function(suffix):
        matches = [row[0] for name, row in funcs.items() if name.endswith(suffix)]
        if len(matches) != 1:
            raise ValueError('Primitive must resolve uniquely: ' + suffix)
        return matches[0]
    primitives = {key: function(suffix) for key, suffix in {
        'alloc': 'runtime.newobject', 'read': 'fs.Path.ReadFile',
        'unmarshal': 'google3/third_party/golang/protobuf/v2/proto/proto.Unmarshal',
        'equal': 'google3/third_party/golang/protobuf/v2/proto/proto.Equal',
        'marshal': 'google3/third_party/golang/protobuf/v2/proto/proto.Marshal',
        'dir': 'fs.Path.Dir', 'mkdir': 'fs.Path.MkdirAll',
        'write': 'fs.Path.AtomicWrite', 'clear': 'runtime.mapclear', 'is': 'errors.Is'
    }.items()}
    labels, fixups, calls = {}, [], []
    blocks = []
    def block(start, end):
        item = Block(relocate(start), relocate(end), labels, fixups, calls, relocate)
        blocks.append(item)
        return item
    def load_path(p):
        p.emit('488b9424a8000000 488b4258 488b5a60 488b4a68 488b7a70')
    def load_context(p):
        p.emit('488bb424b0000000 4c8b8424b8000000')
    proto_type = rip_target(relocate(0x142253b97), '488d1d')
    proto_itab = rip_target(relocate(0x1422540d2), '488d05')
    dirty_type = rip_target(function('jetbox_summaries_store.(*Store).putSummary') + 0x172, '488d05')
    missing_error = function('securejoin.IsNotExist')
    missing_itab = rip_target(missing_error + 0x18, '488b0d')
    missing_data = rip_target(missing_error + 0x1f, '488b3d')
    if missing_data != missing_itab + 8 or source[offset(dirty_type) + 23] & 31 != 21:
        raise ValueError('Dirty-map type or missing-file error layout changed.')
    native_alloc = offset(relocate(0x142253b92))
    if source[native_alloc] != 0xb8:
        raise ValueError('Native snapshot allocation size instruction changed.')
    native_size = struct.unpack_from('<I', source, native_alloc + 1)[0]
    if source[offset(proto_type) + 23] & 31 != 25 or struct.unpack_from('<Q', source, offset(proto_type))[0] != native_size:
        raise ValueError('Snapshot runtime type differs from the native allocation.')
    p = block(0x1422540d2, 0x142254177)
    p.emit('4889bc24c0000000 48c784249000000000000000')
    p.branch('488d05', proto_type)
    p.branch('e8', primitives['alloc'])
    p.emit('4889842490000000')
    load_path(p)
    load_context(p)
    p.branch('e8', primitives['read'])
    p.emit('4885ff')
    p.branch('0f84', 'decode')
    p.emit('48897c2470 4889b42490000000 4889f8 4889f3')
    p.branch('488b0d', missing_itab)
    p.branch('488b3d', missing_data)
    p.branch('e8', primitives['is'])
    p.emit('84c0')
    p.branch('0f85', 'marshal')
    p.emit('488b442470 488b9c2490000000')
    p.branch('e9', 0x142254318)
    p.finish()
    q = block(0x142254181, 0x142254253)
    q.label('decode')
    q.branch('488d3d', proto_itab)
    q.emit('488bb42490000000')
    q.branch('e8', primitives['unmarshal'])
    q.emit('4885c0')
    q.branch('0f85', 0x142254318)
    q.branch('488d05', proto_itab)
    q.emit('488b9c24c0000000')
    q.branch('488d0d', proto_itab)
    q.emit('488bbc2490000000')
    q.branch('e8', primitives['equal'])
    q.emit('84c0')
    q.branch('0f85', 'ack')
    q.label('marshal')
    q.branch('488d05', proto_itab)
    q.emit('488b9c24c0000000')
    q.branch('e8', primitives['marshal'])
    q.emit('4885ff')
    q.branch('0f85', 'marshal_error')
    q.emit('4889842490000000 48895c2450 48894c2458')
    load_path(q)
    q.branch('e8', primitives['dir'])
    load_context(q)
    q.emit('41b9ed010000')
    q.branch('e8', primitives['mkdir'])
    q.emit('4885c0')
    q.branch('0f85', 0x142254318)
    q.branch('e9', 0x14225425c)
    q.label('marshal_error')
    q.emit('4889f8 4889f3')
    q.branch('e9', 0x142254318)
    q.finish()
    s = block(0x14225425c, 0x142254318)
    load_path(s)
    load_context(s)
    s.emit('c7042480010000 4c8b8c2490000000 4c8b542450 4c8b5c2458')
    s.branch('e8', primitives['write'])
    s.emit('4885c0')
    q_err = 0x142254318
    s.branch('0f85', q_err)
    s.label('ack')
    s.branch('e9', 0x142254333)
    s.finish()
    t = block(0x1422537d4, 0x142253808)
    t.branch('e9', 0x142253b85)
    t.label('flush_result')
    t.emit('4885c9')
    t.branch('0f85', 0x142253c0a)
    t.emit('488b9424b8010000 ff12 488b9424c0040000')
    calls.append((t.pc - 10, 'unlock'))
    t.branch('e9', 0x142253c39)
    t.label('flush_error_unlock')
    t.emit('488b9424b8010000 ff12')
    calls.append((t.pc - 2, 'unlock'))
    t.branch('e9', 0x14225362b)
    t.finish()
    u = block(0x142253b85, 0x142253b92)
    u.emit('488b9424c0040000')
    u.branch('e9', 0x142253808)
    u.finish()
    w = block(0x142253c05, 0x142253c0a)
    w.branch('e9', 'flush_result')
    w.finish()
    x = block(0x142253c31, 0x142253c39)
    x.branch('e9', 'flush_error_unlock')
    x.finish()
    y = block(0x142253b27, 0x142253b29)
    y.emit('7469')
    y.finish()
    for item, position, name in fixups:
        item.data[position:position + 4] = (labels[name] - (item.start + position + 4)).to_bytes(4, 'little', signed=True)
    ranges = [(offset(item.start), bytes(source[offset(item.start):offset(item.end)]), bytes(item.data)) for item in blocks]
    def add_range(start, after):
        ranges.append((start, bytes(source[start:start + len(after)]), bytes(after)))
    stack_tables = []
    for name, (entry, end, record) in funcs.items():
        h = struct.unpack_from('<10I4B', source, record)
        for which in (0, 1):
            if h[13] <= which:
                continue
            rel = struct.unpack_from('<I', source, record + 44 + h[7] * 4 + which * 4)[0]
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
        args = [rel for which, rel, count, bits, rows in stack_tables if which == 0 and count > index and rows[index] == 0x0d]
        locals_ = [rel for which, rel, count, bits, rows in stack_tables if which == 1 and count > index and rows[index] == 1]
        if args and locals_:
            choices.append((index, min(args), min(locals_)))
    if not choices:
        raise ValueError('No existing exact-width GC argument/local maps cover the new live roots.')
    live_index, args_rel, locals_rel = choices[0]
    persist_entry, _, persist_record = funcs[PERSIST]
    h, pcs, maps = v.func_maps(source, pctab, gofunc, persist_entry, persist_record)
    add_range(persist_record + 44 + h[7] * 4, struct.pack('<II', args_rel, locals_rel))
    metadata_changes = []
    flush_entry, _, flush_record = funcs[FLUSH]
    flush_h, flush_pcs, flush_maps = v.func_maps(source, pctab, gofunc, flush_entry, flush_record)
    flush_locals_rel = struct.unpack_from('<I', source, flush_record + 44 + flush_h[7] * 4 + 4)[0]
    count, bits = struct.unpack_from('<ii', source, gofunc + flush_locals_rel)
    if (count, bits) != (25, 97):
        raise ValueError('Flush local-map layout changed.')
    for name, (_, _, record) in funcs.items():
        other_h = struct.unpack_from('<10I4B', source, record)
        if other_h[13] > 1 and name != FLUSH:
            other_rel = struct.unpack_from('<I', source, record + 44 + other_h[7] * 4 + 4)[0]
            if other_rel == flush_locals_rel:
                raise ValueError('Flush local maps are shared: ' + name)
    for index in range(17, 25):
        where = gofunc + flush_locals_rel + 8 + index * 13
        add_range(where, bytes([source[where] | 4]))
    persist_inline_rel = struct.unpack_from('<I', source, persist_record + 44 + 8)[0]
    flush_inline_rel = struct.unpack_from('<I', source, flush_record + 44 + 8)[0]
    persist_inline_start, persist_inline_end = pc_span(source, pctab, persist_entry, persist_inline_rel)
    flush_inline_start, flush_inline_end = pc_span(source, pctab, flush_entry, flush_inline_rel)
    flush_inline_bytes = source[flush_inline_start:flush_inline_end]
    persist_stack_rel = struct.unpack_from('<I', source, persist_record + 44 + 4)[0]
    _, persist_stack_end = pc_span(source, pctab, persist_entry, persist_stack_rel)
    inline_storage_start = persist_inline_start - 1
    if (persist_stack_end != persist_inline_start or source[inline_storage_start] != 0 or flush_inline_bytes[:1] != b'\0'
            or len(flush_inline_bytes) > persist_inline_end - inline_storage_start):
        raise ValueError('Retired persist inline storage cannot share the adjacent pcdata1 padding.')
    for name, (_, _, record) in funcs.items():
        other_h = struct.unpack_from('<10I4B', source, record)
        relatives = [other_h[i] for i in (4, 5, 6)] + list(struct.unpack_from('<' + str(other_h[7]) + 'I', source, record + 44))
        for lo, hi, owner, relative in ((inline_storage_start, persist_inline_end, PERSIST, persist_inline_rel), (flush_inline_start, flush_inline_end, FLUSH, flush_inline_rel)):
            refs = [value for value in relatives if lo <= pctab + value < hi]
            if refs and (name != owner or refs != [relative]):
                raise ValueError('Inline table is shared: ' + name)
    add_range(inline_storage_start, flush_inline_bytes + b'\0' * (persist_inline_end - inline_storage_start - len(flush_inline_bytes)))
    add_range(persist_record + 44 + 8, struct.pack('<I', 0))
    add_range(flush_record + 44 + 8, struct.pack('<I', persist_inline_rel - 1))
    flush_zero_rel, flush_one_rel = struct.unpack_from('<II', source, flush_record + 44)
    flush_arglive_rel = struct.unpack_from('<I', source, flush_record + 44 + 12)[0]
    flush_zero_start, flush_zero_end = pc_span(source, pctab, flush_entry, flush_zero_rel)
    flush_one_start, flush_one_end = pc_span(source, pctab, flush_entry, flush_one_rel)
    flush_arglive_start, flush_arglive_end = pc_span(source, pctab, flush_entry, flush_arglive_rel)
    flush_arglive_bytes = source[flush_arglive_start:flush_arglive_end]
    if (flush_zero_end != flush_one_start or flush_one_end != flush_arglive_start
            or flush_arglive_end != flush_inline_start):
        raise ValueError('Flush unsafe/stack/pcdata3/inline tables are not contiguous.')
    zero_rows = replace_intervals(flush_pcs[0], intervals([(0x1422537d4, 0x1422537d9, -2), (0x1422537d9, 0x142253808, -1), (0x142253b85, 0x142253b92, -2)]))
    one_rows = replace_intervals(flush_pcs[1], intervals([(0x1422537d4, 0x1422537d9, 6), (0x1422537d9, 0x142253808, 18)]))
    zero_bytes, one_bytes = encode_pc(zero_rows), encode_pc(one_rows)
    combined = zero_bytes + one_bytes + flush_arglive_bytes
    if len(combined) > flush_inline_end - flush_zero_start:
        raise ValueError('Repacked flush PC tables exceed their owned storage.')
    for name, (_, _, record) in funcs.items():
        other_h = struct.unpack_from('<10I4B', source, record)
        relatives = [other_h[i] for i in (4, 5, 6)] + list(struct.unpack_from('<' + str(other_h[7]) + 'I', source, record + 44))
        refs = [value for value in relatives if flush_zero_start <= pctab + value < flush_inline_end]
        if refs and (name != FLUSH or refs != [flush_zero_rel, flush_one_rel, flush_inline_rel, flush_arglive_rel]):
            raise ValueError('Repacked flush PC tables have an external or interior reference: ' + name)
    add_range(flush_zero_start, combined + b'\0' * (flush_inline_end - flush_zero_start - len(combined)))
    add_range(flush_record + 44 + 4, struct.pack('<I', flush_zero_rel + len(zero_bytes)))
    add_range(flush_record + 44 + 12, struct.pack('<I', flush_zero_rel + len(zero_bytes) + len(one_bytes)))
    metadata_changes.append({'function': FLUSH, 'table': 'repacked unsafe/stack/pcdata3 tables', 'before_bytes': flush_inline_end - flush_zero_start, 'after_bytes': len(combined)})
    for name, which, changes in ((PERSIST, 1, [(0x1422540d2, 0x142254344, live_index)]),):
        entry, _, record = funcs[name]
        h, pcs, maps = v.func_maps(source, pctab, gofunc, entry, record)
        relative = struct.unpack_from('<I', source, record + 44 + which * 4)[0]
        start, end = pc_span(source, pctab, entry, relative)
        write_end = min(end, inline_storage_start) if start < inline_storage_start < end else end
        new_rows = replace_intervals(pcs[which], intervals(changes))
        encoded = encode_pc(new_rows)
        if len(encoded) > write_end - start:
            raise ValueError(f'PCDATA region is too small: {name} table{which} {len(encoded)} > {write_end-start}')
        for other, (other_entry, _, other_record) in funcs.items():
            other_h = struct.unpack_from('<10I4B', source, other_record)
            relatives = [other_h[i] for i in (4, 5, 6)] + list(struct.unpack_from('<' + str(other_h[7]) + 'I', source, other_record + 44))
            references = [value for value in relatives if start <= pctab + value < end]
            if references and (other != name or references != [relative]):
                raise ValueError('PCDATA bytes are shared or have an interior reference: ' + other)
        add_range(start, encoded + b'\0' * (write_end - start - len(encoded)))
        metadata_changes.append({'function': name, 'table': which, 'before_bytes': write_end - start, 'after_bytes': len(encoded)})
    ranges.sort()
    for left, right in zip(ranges, ranges[1:]):
        if left[0] + len(left[2]) > right[0]:
            raise ValueError('Patch ranges overlap.')
    candidate = bytearray(source)
    for start, before, after in ranges:
        candidate[start:start + len(after)] = after
    info = {'source_sha256': source_sha, 'candidate_sha256': digest(candidate),
            'size': len(candidate), 'installed': False, 'live_index': live_index,
            'dirty_type': hex(dirty_type),
            'args_map_relative': hex(args_rel), 'locals_map_relative': hex(locals_rel),
            'labels': {k: hex(val) for k, val in labels.items()},
            'calls': [{'pc': hex(pc), 'target': target if isinstance(target, str) else hex(target)} for pc, target in calls],
            'metadata_changes': metadata_changes,
            'diff': [{'offset': hex(start), 'before': before.hex(), 'after': after.hex()} for start, before, after in ranges]}
    return candidate, ranges, info


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=('preview', 'build'))
    mode = parser.parse_args().mode
    source = read_image(SOURCE)
    candidate, ranges, info = make_candidate(source)
    if mode == 'build':
        if os.name != 'nt':
            raise RuntimeError('Windows no-overwrite rename semantics are required.')
        if OUTPUT.exists():
            if read_image(OUTPUT) != candidate:
                raise ValueError('Existing output differs; no overwrite is authorized.')
        else:
            temporary = None
            try:
                with tempfile.NamedTemporaryFile(dir=OUTPUT.parent, prefix='.summary-', delete=False) as stream:
                    temporary = Path(stream.name)
                    stream.write(candidate)
                    stream.flush()
                    os.fsync(stream.fileno())
                if read_image(temporary) != candidate or digest(read_image(SOURCE)) != SOURCE_SHA:
                    raise ValueError('Staged candidate or source baseline changed.')
                os.rename(temporary, OUTPUT)
                temporary = None
            finally:
                if temporary is not None:
                    temporary.unlink(missing_ok=True)
        info['output'] = str(OUTPUT)
    report = OUTPUT.with_name('summary-2.39.0-' + mode + '.json')
    report.write_text(json.dumps(info, indent=2), encoding='utf-8')
    print(json.dumps({k: val for k, val in info.items() if k != 'diff'}))
    print('Exact before/after diff: ' + str(report))


if __name__ == '__main__':
    main()
