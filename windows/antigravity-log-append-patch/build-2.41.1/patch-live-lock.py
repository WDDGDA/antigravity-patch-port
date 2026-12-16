import argparse
import os
from pathlib import Path

LOCK_PS1 = Path(r'C:\antigravity-patch-port\antigravity-patch-lock\patch-lock.ps1')

ANCHOR = "    'C:\\antigravity-patch-port\\antigravity-log-append-patch\\build-2.40.0\\app.asar.official',"
NEW_ENTRIES = [
    "    'C:\\antigravity-patch-port\\antigravity-log-append-patch\\build-2.41.1\\language_server.candidate-l15.exe',",
    "    'C:\\antigravity-patch-port\\antigravity-log-append-patch\\build-2.41.1\\language_server.original.exe',",
    "    'C:\\antigravity-patch-port\\antigravity-log-append-patch\\build-2.41.1\\app.asar.candidate',",
    "    'C:\\antigravity-patch-port\\antigravity-log-append-patch\\build-2.41.1\\app.asar.official',",
]


def apply_updates(text):
    norm = text.replace('\r\n', '\n').replace('\r', '\n')
    missing = [line for line in NEW_ENTRIES if line not in norm]
    if not missing:
        return norm, []
    if norm.count(ANCHOR) != 1:
        raise ValueError(f'expected 1 anchor occurrence in patch-lock.ps1, got {norm.count(ANCHOR)}')
    insertion = ANCHOR + '\n' + '\n'.join(missing)
    return norm.replace(ANCHOR, insertion, 1), missing


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--lock-script', type=Path, default=LOCK_PS1)
    args = parser.parse_args()

    raw = args.lock_script.read_bytes()
    if not raw.startswith(b'\xef\xbb\xbf') or raw.startswith(b'\xef\xbb\xbf\xef\xbb\xbf'):
        raise ValueError(f'unexpected BOM state on patch-lock.ps1: {args.lock_script}')

    text = raw.decode('utf-8-sig')
    norm, added = apply_updates(text)
    if args.dry_run:
        print(f'DRYRUN patch-lock.ps1 add_count={len(added)}')
        for line in added:
            print('  +', line.strip())
        return 0

    if not added:
        print('PATCHED_LIVE_LOCK_2411_ALREADY_PRESENT 0')
        return 0

    crlf_text = '\r\n'.join(norm.split('\n'))
    tmp = args.lock_script.with_suffix('.ps1.tmp')
    with tmp.open('w', encoding='utf-8-sig', newline='') as fh:
        fh.write(crlf_text)
    os.replace(tmp, args.lock_script)

    written = args.lock_script.read_bytes()
    if not written.startswith(b'\xef\xbb\xbf') or written.startswith(b'\xef\xbb\xbf\xef\xbb\xbf'):
        raise ValueError('written patch-lock.ps1 failed single UTF-8 BOM check')
    if b'\n' in written.replace(b'\r\n', b''):
        raise ValueError('written patch-lock.ps1 contains bare LF')
    decoded = written.decode('utf-8-sig')
    for line in NEW_ENTRIES:
        if line not in decoded:
            raise ValueError(f'missing target line after write: {line}')
    print('PATCHED_LIVE_LOCK_2411_OK', len(added))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
