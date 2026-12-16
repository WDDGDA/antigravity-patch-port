from contextlib import closing
import os
from pathlib import Path
import shutil
import sqlite3
import struct
import subprocess
import sys
import time

sys.stdout.reconfigure(encoding='utf-8')
BASE = Path(os.environ.get('AGY_GEMINI_DIR') or (Path.home() / '.gemini' / 'antigravity')).expanduser()
LOG = Path(__file__).resolve().parent / 'migrate-32k-pagesize.log'
SUFFIX = '.bak-pre-pagesize-' + time.strftime('%Y%m%d')


def log(msg: str) -> None:
    line = time.strftime('%H:%M:%S ') + msg
    print(line)
    with LOG.open('a', encoding='utf-8') as f:
        f.write(line + '\n')


def pagesize(path: Path):
    with path.open('rb') as f:
        h = f.read(100)
    if h[:16] != b'SQLite format 3\x00':
        return None
    ps = struct.unpack('>H', h[16:18])[0]
    return 65536 if ps == 1 else ps


def rowcounts(path: Path) -> dict:
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro&immutable=1', uri=True)) as con:
        out = {}
        for (t,) in con.execute("select name from sqlite_master where type='table'"):
            out[t] = con.execute('select count(*) from "%s"' % t).fetchone()[0]
        return out


def check_no_running_writers() -> None:
    self_pids = {os.getpid(), os.getppid()}
    try:
        import psutil
        blockers = [
            p.info['name'] for p in psutil.process_iter(['pid', 'name'])
            if p.info['pid'] not in self_pids
            and p.info['name']
            and ('antigravity' in p.info['name'].lower() or 'language_server' in p.info['name'].lower())
        ]
        if blockers:
            log('ABORT: app processes still running: %s (close Antigravity fully first)' % sorted(set(blockers)))
            sys.exit(2)
        return
    except ImportError:
        pass
    if sys.platform in ('darwin', 'linux'):
        res = subprocess.run(['pgrep', '-if', 'antigravity|language_server'], capture_output=True, text=True)
        self_str = {str(p) for p in self_pids}
        pids = [x.strip() for x in res.stdout.strip().splitlines() if x.strip() and x.strip() not in self_str]
        if res.returncode == 0 and pids:
            log('ABORT: app processes still running (PIDs: %s)' % ','.join(pids))
            sys.exit(2)
        return
    log('ABORT: cannot verify whether Antigravity is closed (install psutil)')
    sys.exit(2)


def main() -> None:
    check_no_running_writers()
    conv_dir = BASE / 'conversations'
    dbs = sorted(conv_dir.glob('*.db')) if conv_dir.is_dir() else []
    summary_db = BASE / 'conversation_summaries.db'
    if summary_db.exists():
        dbs.append(summary_db)
    legacy = [p for p in dbs if pagesize(p) == 32768]
    log('legacy 32K dbs found: %d' % len(legacy))
    fails = 0
    for p in legacy:
        name = p.name
        bak = Path(str(p) + SUFFIX)
        try:
            if bak.exists():
                raise RuntimeError('backup already exists: %s' % bak.name)
            with closing(sqlite3.connect(str(p), timeout=30)) as con:
                ck = con.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
                if ck and ck[0] != 0:
                    raise RuntimeError('checkpoint busy/failed: %s' % (ck,))
            for s in ('', '-wal', '-shm'):
                src_f = Path(str(p) + s)
                if src_f.exists():
                    shutil.copy2(src_f, str(bak) + s)
            before = rowcounts(p)
            with closing(sqlite3.connect(str(p), timeout=30)) as con:
                jm = con.execute('PRAGMA journal_mode=DELETE').fetchone()[0]
                if jm.lower() != 'delete':
                    raise RuntimeError('journal_mode->DELETE refused: %s' % jm)
                con.execute('PRAGMA page_size=4096')
                con.execute('VACUUM')
                jm2 = con.execute('PRAGMA journal_mode=WAL').fetchone()[0]
                if jm2.lower() != 'wal':
                    raise RuntimeError('journal_mode->WAL refused: %s' % jm2)
                ok = con.execute('PRAGMA integrity_check').fetchone()[0]
            after = rowcounts(p)
            ps = pagesize(p)
            if ps != 4096:
                raise RuntimeError('page size still %s' % ps)
            if ok != 'ok':
                raise RuntimeError('integrity_check: %s' % ok)
            if before != after:
                raise RuntimeError('rowcount mismatch: %s vs %s' % (before, after))
            log('OK  %s  rows=%d' % (name, sum(after.values())))
        except Exception as e:
            fails += 1
            log('FAIL %s: %s' % (name, e))
    log('done. failures=%d' % fails)
    sys.exit(1 if fails else 0)


if __name__ == '__main__':
    main()
