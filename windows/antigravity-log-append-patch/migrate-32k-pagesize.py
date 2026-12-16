import struct, glob, os, shutil, sqlite3, sys, time

BASE = 'D:/AntigravityData/Profile/.gemini/antigravity'
LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'migrate-32k-pagesize.log')
SUFFIX = '.bak-pre-pagesize-' + time.strftime('%Y%m%d')

def log(m):
    line = time.strftime('%H:%M:%S ') + m
    print(line)
    with open(LOG, 'a', encoding='utf-8') as f:
        f.write(line + '\n')

def pagesize(path):
    with open(path, 'rb') as f:
        h = f.read(100)
    if h[:16] != b'SQLite format 3\x00':
        return None
    ps = struct.unpack('>H', h[16:18])[0]
    return 65536 if ps == 1 else ps

def rowcounts(path):
    con = sqlite3.connect('file:' + path + '?mode=ro', uri=True)
    out = {}
    for (t,) in con.execute("select name from sqlite_master where type='table'"):
        out[t] = con.execute('select count(*) from "%s"' % t).fetchone()[0]
    con.close()
    return out

try:
    import psutil
    blockers = [p.info['name'] for p in psutil.process_iter(['name'])
                if p.info['name'] and ('antigravity' in p.info['name'].lower() or 'language_server' in p.info['name'].lower())]
    if blockers:
        log('ABORT: app processes still running: %s (close Antigravity fully first)' % sorted(set(blockers)))
        sys.exit(2)
except ImportError:
    log('ABORT: psutil unavailable, cannot prove app is closed')
    sys.exit(2)

dbs = glob.glob(BASE + '/conversations/*.db') + [BASE + '/conversation_summaries.db']
legacy = [p for p in dbs if pagesize(p) == 32768]
log('legacy 32K dbs found: %d' % len(legacy))
fails = 0
for p in legacy:
    name = os.path.basename(p)
    bak = p + SUFFIX
    try:
        if os.path.exists(bak):
            raise RuntimeError('backup already exists: %s' % os.path.basename(bak))
        con = sqlite3.connect(p, timeout=30)
        ck = con.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
        if ck and ck[0] != 0:
            raise RuntimeError('checkpoint busy/failed: %s' % (ck,))
        con.close()
        for s in ('', '-wal', '-shm'):
            if os.path.exists(p + s):
                shutil.copy2(p + s, bak + s)
        before = rowcounts(p)
        con = sqlite3.connect(p, timeout=30)
        jm = con.execute('PRAGMA journal_mode=DELETE').fetchone()[0]
        if jm.lower() != 'delete':
            raise RuntimeError('journal_mode->DELETE refused: %s' % jm)
        con.execute('PRAGMA page_size=4096')
        con.execute('VACUUM')
        jm2 = con.execute('PRAGMA journal_mode=WAL').fetchone()[0]
        if jm2.lower() != 'wal':
            raise RuntimeError('journal_mode->WAL refused: %s' % jm2)
        ok = con.execute('PRAGMA integrity_check').fetchone()[0]
        con.close()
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
