import argparse
import os
import re
from pathlib import Path

SENTINEL = Path(r'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-patch-sentinel.ps1')

TARGETS = [
    (
        'ExpectedLsSha',
        r"^(\$ExpectedLsSha\s*=\s*')([^']+)(')$",
        '8867ED9B422E971823C68266B33B11E2783D9F5CDB5AC6F20E2715C38FF48F12',
    ),
    (
        'ExpectedOrigLsSha',
        r"^(\$ExpectedOrigLsSha\s*=\s*')([^']+)(')$",
        '2785DAF651946782E1831D1CA6E4AD27ADE7CE709C6A31A6CDFD430D3259F9E8',
    ),
    (
        'ExpectedAsarSha',
        r"^(\$ExpectedAsarSha\s*=\s*')([^']+)(')$",
        '789E2F81AA0A32A196EF5659AED081007BBAEB71CEAB74DEDF5487B11DA269FC',
    ),
    (
        'ExpectedOrigAsarSha',
        r"^(\$ExpectedOrigAsarSha\s*=\s*')([^']+)(')$",
        'E9B27E4583B0809D7A9B209B09553BB65B31BEB0E8B9EBC1857CA0A85FE1F123',
    ),
]


def apply_updates(text):
    norm = text.replace('\r\n', '\n').replace('\r', '\n')
    changes = []
    for label, pattern, new_val in TARGETS:
        def _repl(match, val=new_val, name=label):
            changes.append((name, match.group(2), val))
            return match.group(1) + val + match.group(3)

        norm, count = re.subn(pattern, _repl, norm, flags=re.MULTILINE)
        if count != 1:
            raise ValueError(f'{label}: expected 1 match, got {count}')
    return norm, changes


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--sentinel', type=Path, default=SENTINEL)
    args = parser.parse_args()

    raw = args.sentinel.read_bytes()
    if not raw.startswith(b'\xef\xbb\xbf') or raw.startswith(b'\xef\xbb\xbf\xef\xbb\xbf'):
        raise ValueError(f'unexpected BOM state on live sentinel: {args.sentinel}')

    text = raw.decode('utf-8-sig')
    norm, changes = apply_updates(text)
    if args.dry_run:
        for name, old_v, new_v in changes:
            print(f'DRYRUN {name}: {old_v} -> {new_v}')
        return 0

    crlf_text = '\r\n'.join(norm.split('\n'))
    tmp = args.sentinel.with_suffix('.ps1.tmp')
    with tmp.open('w', encoding='utf-8-sig', newline='') as fh:
        fh.write(crlf_text)
    os.replace(tmp, args.sentinel)

    written = args.sentinel.read_bytes()
    if not written.startswith(b'\xef\xbb\xbf') or written.startswith(b'\xef\xbb\xbf\xef\xbb\xbf'):
        raise ValueError('written sentinel failed single UTF-8 BOM check')
    if b'\n' in written.replace(b'\r\n', b''):
        raise ValueError('written sentinel contains bare LF')
    for _, _, new_v in changes:
        if new_v not in written.decode('utf-8-sig'):
            raise ValueError(f'missing target value after write: {new_v}')
    print('PATCHED_LIVE_SENTINEL_2411_L15_OK', len(changes))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
