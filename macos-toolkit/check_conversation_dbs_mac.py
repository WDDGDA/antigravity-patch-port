from contextlib import closing
import os
import pathlib
import sqlite3
import sys

sys.stdout.reconfigure(encoding='utf-8')
base = pathlib.Path(os.environ.get('AGY_GEMINI_DIR') or (pathlib.Path.home() / '.gemini' / 'antigravity')).expanduser()
root = base / 'conversations'
total = 0
sizes = {}
bad = []
no_index = []

gm_total_rows = 0
gm_global_max = 0
gm_gt_10k_dbs = 0
gm_top5 = []
gm_errs = 0
exec_meta_bytes = 0
freelist_bytes = 0
total_db_bytes = 0
wal_nonzero_cnt = 0
wal_nonzero_bytes = 0

if not root.is_dir():
    print(f'conversations directory not found: {root}')
    sys.exit(0)

for p in sorted(root.glob('*.db')):
    total += 1
    try:
        total_db_bytes += p.stat().st_size
    except OSError:
        pass
    wal_p = p.with_name(p.name + '-wal')
    if wal_p.is_file():
        try:
            wsz = wal_p.stat().st_size
            if wsz > 0:
                wal_nonzero_cnt += 1
                wal_nonzero_bytes += wsz
        except OSError:
            pass
    try:
        with closing(sqlite3.connect(p.as_uri() + '?mode=ro&immutable=1', uri=True, timeout=2.0)) as c:
            ps = c.execute('PRAGMA page_size').fetchone()[0]
            fl = c.execute('PRAGMA freelist_count').fetchone()[0]
            freelist_bytes += fl * ps
            sizes[ps] = sizes.get(ps, 0) + 1
            if ps != 4096:
                bad.append((p.name, ps))
            idx = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='index'")}
            if not {'idx_steps_status', 'idx_steps_step_type'} <= idx:
                no_index.append(p.name)
            tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if 'gen_metadata' in tables:
                mx, cnt = c.execute('SELECT COALESCE(MAX(length(data)), 0), COUNT(*) FROM gen_metadata').fetchone()
                gm_total_rows += cnt
                if mx > gm_global_max:
                    gm_global_max = mx
                if mx > 10240:
                    gm_gt_10k_dbs += 1
                if cnt > 0:
                    gm_top5.append((mx, cnt, p.name))
            if 'executor_metadata' in tables:
                em = c.execute('SELECT COALESCE(SUM(length(data)), 0) FROM executor_metadata').fetchone()[0]
                exec_meta_bytes += em
    except Exception as e:
        err = 'ERR ' + type(e).__name__ + ': ' + str(e)[:80]
        bad.append((p.name, err))
        gm_errs += 1

gm_top5.sort(reverse=True)
gm_top5 = [(name, mx, cnt) for mx, cnt, name in gm_top5[:5]]
fl_pct = (freelist_bytes / total_db_bytes * 100.0) if total_db_bytes else 0.0

print('total', total, 'page_size histogram', sizes)
print(f'total_size={total_db_bytes / 1048576:.2f} MiB freelist={freelist_bytes / 1048576:.2f} MiB ({fl_pct:.2f}%) executor_metadata={exec_meta_bytes / 1048576:.2f} MiB')
print(f'active_wal: nonzero={wal_nonzero_cnt} total={wal_nonzero_bytes / 1048576:.2f} MiB')
print('non-4096 or unreadable:', len(bad), bad[:20])
print('missing secondary index:', len(no_index), no_index[:10])
print(f'gen_metadata: rows={gm_total_rows} global_max={gm_global_max}B dbs_gt_10KiB={gm_gt_10k_dbs} read_errs={gm_errs} top5={gm_top5}')

sum_db = base / 'conversation_summaries.db'
if sum_db.is_file():
    try:
        sum_mib = sum_db.stat().st_size / 1048576
        with closing(sqlite3.connect(sum_db.as_uri() + '?mode=ro&immutable=1', uri=True, timeout=2.0)) as c:
            sps = c.execute('PRAGMA page_size').fetchone()[0]
            sum_cnt = c.execute('SELECT COUNT(*) FROM conversation_summaries').fetchone()[0]
            tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            fts_cnt = c.execute('SELECT COUNT(*) FROM conversations_fts').fetchone()[0] if 'conversations_fts' in tables else None
            fts_data_mib = (c.execute('SELECT COALESCE(SUM(length(block)), 0) FROM conversations_fts_data').fetchone()[0] / 1048576) if 'conversations_fts_data' in tables else 0.0
            print(f'conversation_summaries.db: {sum_mib:.2f} MiB page_size={sps} summaries={sum_cnt} conversations_fts_rows={fts_cnt} fts_data={fts_data_mib:.2f} MiB')
    except Exception as e:
        print(f'conversation_summaries.db: err={type(e).__name__}: {str(e)[:80]}')
else:
    print('conversation_summaries.db: not found')

pb = base / 'agyhub_summaries_proto.pb'
if pb.is_file():
    sz = pb.stat().st_size
    print(f'agyhub_summaries_proto.pb: {sz} B ({sz / 1048576:.2f} MiB)')
else:
    print('agyhub_summaries_proto.pb: not found')

sys.exit(1 if bad or no_index else 0)
