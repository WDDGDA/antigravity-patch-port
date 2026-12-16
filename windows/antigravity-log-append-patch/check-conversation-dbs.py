import sqlite3, pathlib, sys
from contextlib import closing
sys.stdout.reconfigure(encoding='utf-8')
root = pathlib.Path.home() / '.gemini' / 'antigravity' / 'conversations'
total = 0
sizes = {}
bad = []
no_index = []
for p in sorted(root.glob('*.db')):
    total += 1
    try:
        with closing(sqlite3.connect(p.as_uri() + '?mode=ro&immutable=1', uri=True)) as c:
            ps = c.execute('PRAGMA page_size').fetchone()[0]
            sizes[ps] = sizes.get(ps, 0) + 1
            if ps != 4096:
                bad.append((p.name, ps))
            idx = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='index'")}
            if not {'idx_steps_status', 'idx_steps_step_type'} <= idx:
                no_index.append(p.name)
    except Exception as e:
        bad.append((p.name, 'ERR ' + type(e).__name__ + ': ' + str(e)[:80]))
print('total', total, 'page_size histogram', sizes)
print('non-4096 or unreadable:', len(bad), bad[:20])
print('missing secondary index:', len(no_index), no_index[:10])
sys.exit(1 if bad or no_index else 0)
