import copy
import hashlib
import json
import os
import struct
import sys
from pathlib import Path

BOOTSTRAP_LINE = (
    b'"use strict";const __zwtBoot=require("path").join('
    b'process.resourcesPath,"toast-overlay","bootstrap.js");'
    b'if(require("fs").existsSync(__zwtBoot)){require(__zwtBoot);}\n'
)
BLOCK_SIZE = 4 * 1024 * 1024


def read_asar(path: Path) -> tuple[dict, bytes, int]:
    raw = path.read_bytes()
    if len(raw) < 16:
        raise ValueError(f'ASAR file too small: {path}')
    pickle_sz, hdr_size, hdr_pickle_sz, str_len = struct.unpack_from('<IIII', raw, 0)
    if pickle_sz != 4 or hdr_size < 8 or hdr_pickle_sz < 4 + str_len:
        raise ValueError(f'Invalid ASAR pickle header in {path}')
    header = json.loads(raw[16 : 16 + str_len].decode('utf-8'))
    base_offset = 8 + hdr_size
    if base_offset > len(raw):
        raise ValueError(f'Corrupt ASAR header size in {path}')
    return header, raw, base_offset


def compute_integrity(content: bytes) -> dict:
    full_hash = hashlib.sha256(content).hexdigest()
    if len(content) == 0:
        blocks = [full_hash]
    else:
        blocks = [
            hashlib.sha256(content[i : i + BLOCK_SIZE]).hexdigest()
            for i in range(0, len(content), BLOCK_SIZE)
        ]
    return {
        'algorithm': 'SHA256',
        'hash': full_hash,
        'blockSize': BLOCK_SIZE,
        'blocks': blocks,
    }


def walk_files(node: dict, prefix: str = ''):
    files = node.get('files')
    if not isinstance(files, dict):
        return
    for name, meta in files.items():
        rel = f'{prefix}/{name}' if prefix else name
        if 'files' in meta:
            yield from walk_files(meta, rel)
        else:
            yield rel, meta


def find_leaf(header: dict, rel_path: str) -> dict:
    node = header
    for part in rel_path.split('/'):
        node = node['files'][part]
    return node


def read_packed_file(raw: bytes, base_offset: int, meta: dict) -> bytes:
    start = base_offset + int(meta['offset'])
    size = int(meta['size'])
    return raw[start : start + size]


def patch_asar(src_asar: Path, dst_asar: Path) -> dict:
    header, raw, base_offset = read_asar(src_asar)
    try:
        main_meta = find_leaf(header, 'dist/main.js')
    except KeyError as exc:
        raise RuntimeError(f'Missing dist/main.js in {src_asar}') from exc

    if main_meta.get('unpacked') or 'offset' not in main_meta:
        raise RuntimeError(f'dist/main.js must be packed in {src_asar}')

    orig_main = read_packed_file(raw, base_offset, main_meta)
    if b'__zwtBoot' in orig_main:
        raise RuntimeError(f'Source ASAR is already patched: {src_asar}')

    patched_main = BOOTSTRAP_LINE + orig_main
    new_header = copy.deepcopy(header)
    blobs = bytearray()
    current_offset = 0
    file_count = 0

    for rel, meta in walk_files(new_header):
        file_count += 1
        if meta.get('unpacked') or 'offset' not in meta:
            continue
        if rel == 'dist/main.js':
            content = patched_main
            meta['size'] = len(content)
            meta['integrity'] = compute_integrity(content)
        else:
            content = read_packed_file(raw, base_offset, meta)
        meta['offset'] = str(current_offset)
        blobs.extend(content)
        current_offset += len(content)

    hdr_json = json.dumps(new_header, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    pad_len = (4 - (len(hdr_json) % 4)) % 4
    padded_str = hdr_json + (b'\x00' * pad_len)
    hdr_pickle_sz = 4 + len(padded_str)
    hdr_size = 4 + hdr_pickle_sz
    prefix = struct.pack('<IIII', 4, hdr_size, hdr_pickle_sz, len(hdr_json))

    tmp_path = dst_asar.with_name(f'.{dst_asar.name}.tmp-{os.getpid()}')
    dst_asar.parent.mkdir(parents=True, exist_ok=True)
    with open(tmp_path, 'wb') as f:
        f.write(prefix)
        f.write(padded_str)
        f.write(blobs)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, dst_asar)

    return {
        'src': str(src_asar),
        'dst': str(dst_asar),
        'files': file_count,
        'orig_main_size': len(orig_main),
        'patched_main_size': len(patched_main),
        'dst_sha256': hashlib.sha256(dst_asar.read_bytes()).hexdigest(),
    }


def verify_asar(orig_asar: Path, patched_asar: Path) -> dict:
    orig_hdr, orig_raw, orig_base = read_asar(orig_asar)
    pat_hdr, pat_raw, pat_base = read_asar(patched_asar)

    orig_leaves = list(walk_files(orig_hdr))
    pat_leaves = list(walk_files(pat_hdr))

    if [r for r, _ in orig_leaves] != [r for r, _ in pat_leaves]:
        raise AssertionError('File tree mismatch between original and patched ASAR')

    unpacked_count = 0
    packed_checked = 0
    for (rel, om), (_, pm) in zip(orig_leaves, pat_leaves):
        if bool(om.get('unpacked')) != bool(pm.get('unpacked')):
            raise AssertionError(f'Unpacked flag mismatch for {rel}')
        if bool(om.get('executable')) != bool(pm.get('executable')):
            raise AssertionError(f'Executable flag mismatch for {rel}')
        if pm.get('unpacked') or 'offset' not in pm:
            unpacked_count += 1
            continue
        orig_bytes = read_packed_file(orig_raw, orig_base, om)
        pat_bytes = read_packed_file(pat_raw, pat_base, pm)
        if rel == 'dist/main.js':
            expected = BOOTSTRAP_LINE + orig_bytes
            if pat_bytes != expected:
                raise AssertionError('dist/main.js content does not match BOOTSTRAP_LINE + original')
            expected_integrity = compute_integrity(pat_bytes)
            if pm.get('integrity') != expected_integrity:
                raise AssertionError('dist/main.js integrity metadata mismatch')
        else:
            if pat_bytes != orig_bytes:
                raise AssertionError(f'Unexpected byte difference in {rel}')
            if 'integrity' in om and pm.get('integrity') != om.get('integrity'):
                raise AssertionError(f'Integrity metadata mismatch in {rel}')
        packed_checked += 1

    return {
        'verified': True,
        'total_files': len(pat_leaves),
        'packed_checked': packed_checked,
        'unpacked_count': unpacked_count,
        'patched_sha256': hashlib.sha256(pat_raw).hexdigest(),
    }


def status_asar(target_asar: Path) -> str:
    header, raw, base_offset = read_asar(target_asar)
    try:
        main_meta = find_leaf(header, 'dist/main.js')
    except KeyError as exc:
        raise RuntimeError(f'Missing dist/main.js in {target_asar}') from exc
    if main_meta.get('unpacked') or 'offset' not in main_meta:
        raise RuntimeError(f'dist/main.js must be packed in {target_asar}')
    main_bytes = read_packed_file(raw, base_offset, main_meta)
    return 'PATCHED' if b'__zwtBoot' in main_bytes else 'ORIG'


def main() -> None:
    if len(sys.argv) == 3 and sys.argv[1] == 'status':
        print(status_asar(Path(sys.argv[2])))
        return
    if len(sys.argv) != 4 or sys.argv[1] not in ('patch', 'verify'):
        raise SystemExit('Usage: asar_patch.py <patch|verify|status> <orig_asar> [target_asar]')
    cmd = sys.argv[1]
    p1 = Path(sys.argv[2])
    p2 = Path(sys.argv[3])
    if cmd == 'patch':
        res = patch_asar(p1, p2)
    else:
        res = verify_asar(p1, p2)
    print(json.dumps(res))


if __name__ == '__main__':
    main()
