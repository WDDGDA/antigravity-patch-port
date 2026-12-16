import json
from pathlib import Path

root = Path(r'C:\AntigravityData\Profile\AppData\Roaming\Antigravity\logs')
logs = {}
for name in ('main.log', 'language_server.log'):
    p = root / name
    if p.exists():
        s = p.stat()
        logs[name] = {'size': s.st_size, 'inode': s.st_ino, 'mtime': s.st_mtime}
    else:
        logs[name] = {'size': 0, 'inode': 0, 'mtime': 0}
Path(__file__).with_name('startup-baseline.json').write_text(json.dumps({'logs': logs}, indent=2), encoding='utf-8')
print(logs)
