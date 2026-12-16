import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import time

sys.stdout.reconfigure(encoding='utf-8')


def default_summaries_db() -> Path:
    base = Path(os.environ.get('AGY_GEMINI_DIR') or (Path.home() / '.gemini' / 'antigravity')).expanduser()
    return base / 'conversation_summaries.db'


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def inspect_ro(db_path: Path) -> dict:
    with closing(sqlite3.connect(db_path.as_uri() + '?mode=ro&immutable=1', uri=True)) as con:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if 'conversation_summaries' not in tables:
            raise RuntimeError(f'Missing conversation_summaries table in {db_path}')
        sum_cnt = con.execute('SELECT COUNT(*) FROM conversation_summaries').fetchone()[0]
        par_cnt = con.execute('SELECT COUNT(*) FROM conversation_parents').fetchone()[0] if 'conversation_parents' in tables else 0
        fts_present = 'conversations_fts' in tables
        fts_cnt = con.execute('SELECT COUNT(*) FROM conversations_fts').fetchone()[0] if fts_present else 0
        fts_data_bytes = con.execute('SELECT COALESCE(SUM(length(block)), 0) FROM conversations_fts_data').fetchone()[0] if 'conversations_fts_data' in tables else 0
        search_ver = con.execute('SELECT version FROM search_schema_version').fetchall() if 'search_schema_version' in tables else []
        user_ver = con.execute('PRAGMA user_version').fetchone()[0]
        page_size = con.execute('PRAGMA page_size').fetchone()[0]
        return {
            'file_mib': round(db_path.stat().st_size / 1048576, 3),
            'summaries_cnt': sum_cnt,
            'parents_cnt': par_cnt,
            'fts_present': fts_present,
            'fts_rows': fts_cnt,
            'fts_data_mib': round(fts_data_bytes / 1048576, 3),
            'search_schema_version': [r[0] for r in search_ver],
            'user_version': user_ver,
            'page_size': page_size,
        }


def main() -> None:
    parser = argparse.ArgumentParser(
        description='Safely purge frozen FTS5 rows and VACUUM conversation_summaries.db (preserves schema & all summaries)'
    )
    parser.add_argument('--db', type=Path, default=None)
    parser.add_argument('--backup-dir', type=Path, default=None)
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--timeout', type=float, default=20.0)
    args = parser.parse_args()

    db_path = (args.db or default_summaries_db()).expanduser().resolve()
    if not db_path.is_file():
        raise FileNotFoundError(f'Database not found: {db_path}')

    before = inspect_ro(db_path)
    if args.dry_run:
        print(json.dumps({'mode': 'dry-run', 'db': str(db_path), 'before': before}, indent=2))
        return

    if not before['fts_present']:
        print(json.dumps({'mode': 'noop', 'reason': 'conversations_fts table not present', 'db': str(db_path), 'before': before}, indent=2))
        return

    bak_dir = (args.backup_dir or db_path.parent).expanduser().resolve()
    bak_dir.mkdir(parents=True, exist_ok=True)
    bak_path = bak_dir / f'{db_path.name}.bak-pre-fts-compact-{time.strftime("%Y%m%d-%H%M%S")}'
    if bak_path.exists():
        raise FileExistsError(f'Backup already exists: {bak_path}')

    with closing(sqlite3.connect(str(db_path), timeout=args.timeout)) as src_con:
        src_sum = src_con.execute('SELECT COUNT(*) FROM conversation_summaries').fetchone()[0]
        src_par = src_con.execute('SELECT COUNT(*) FROM conversation_parents').fetchone()[0] if before['parents_cnt'] >= 0 else 0
        with closing(sqlite3.connect(str(bak_path))) as dst_con:
            src_con.backup(dst_con)

    with closing(sqlite3.connect(bak_path.as_uri() + '?mode=ro&immutable=1', uri=True)) as bcon:
        b_sum = bcon.execute('SELECT COUNT(*) FROM conversation_summaries').fetchone()[0]
        b_par = bcon.execute('SELECT COUNT(*) FROM conversation_parents').fetchone()[0] if before['parents_cnt'] >= 0 else 0
        b_ic = bcon.execute('PRAGMA integrity_check').fetchone()[0]
        if b_sum != src_sum or b_par != src_par or b_ic != 'ok':
            raise RuntimeError(f'Backup verification failed: summaries={b_sum}/{src_sum} parents={b_par}/{src_par} ic={b_ic}')

    bak_sha = sha256_file(bak_path)

    t0 = time.perf_counter()
    with closing(sqlite3.connect(str(db_path), timeout=args.timeout)) as con:
        con.execute('DELETE FROM conversations_fts')
        con.execute("INSERT INTO conversations_fts(conversations_fts) VALUES('rebuild')")
        con.commit()
        con.execute('VACUUM')
        ck = con.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
    elapsed = round(time.perf_counter() - t0, 3)

    after = inspect_ro(db_path)
    with closing(sqlite3.connect(db_path.as_uri() + '?mode=ro&immutable=1', uri=True)) as vcon:
        ic = vcon.execute('PRAGMA integrity_check').fetchone()[0]

    if after['summaries_cnt'] < src_sum or after['parents_cnt'] < src_par or after['fts_rows'] != 0 or ic != 'ok':
        raise RuntimeError(f'Post-compact verification failed: after={after} integrity={ic}')

    print(json.dumps({
        'mode': 'compacted',
        'db': str(db_path),
        'backup_path': str(bak_path),
        'backup_sha256': bak_sha,
        'elapsed_s': elapsed,
        'checkpoint': list(ck) if ck else None,
        'integrity_check': ic,
        'before': before,
        'after': after,
        'reclaimed_mib': round(before['file_mib'] - after['file_mib'], 3),
    }, indent=2))


if __name__ == '__main__':
    main()
