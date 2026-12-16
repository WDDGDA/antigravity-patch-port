from contextlib import closing
import importlib.util
import json
from pathlib import Path
import shutil
import sqlite3
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
BUILD = Path(__file__).resolve().parent
CANDIDATE = '8867ed9b422e971823c68266b33b11e2783d9f5cdb5ac6f20e2715c38ff48f12'

spec = importlib.util.spec_from_file_location('native_cases', ROOT / 'verify-2.38.0-native.py')
cases = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cases)
m = cases.m

IMAGES = {
    '2.40.0': (
        ROOT / 'build-2.40.0/language_server.candidate-l15.exe',
        '91f6cd80364a23a607d5a07d3a02e90a98be7cd844dbbc9b5b8d338dcfd94a4e',
        230495896,
    ),
    '2.41.1': (
        BUILD / 'language_server.candidate-l15.exe',
        CANDIDATE,
        239346328,
    ),
}


def select_image(version):
    image, sha, size = IMAGES[version]
    m.IMAGE = image
    m.SHA = sha
    m.SIZE = size
    m.VERSION = version
    m.image_check()


def storage_state(summary, session_dbs, expected, payload):
    with closing(sqlite3.connect(summary.as_uri() + '?mode=ro', uri=True)) as connection:
        rows = dict(connection.execute('SELECT conversation_id,step_count FROM conversation_summaries').fetchall())
        integrity = connection.execute('PRAGMA integrity_check').fetchone()[0]
        schema = connection.execute(
            "SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name"
        ).fetchall()
        user_version = connection.execute('PRAGMA user_version').fetchone()[0]
    sessions = []
    for db in session_dbs:
        with closing(sqlite3.connect(db.as_uri() + '?mode=ro', uri=True)) as connection:
            sessions.append({
                'path': db.name,
                'page_size': connection.execute('PRAGMA page_size').fetchone()[0],
                'integrity_check': connection.execute('PRAGMA integrity_check').fetchone()[0],
                'indexes': [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='index'")],
            })
    for conversation_id, step_count in expected.items():
        assert rows.get(conversation_id) == step_count, (rows, expected)
    assert integrity == 'ok', integrity
    assert all(row['page_size'] == 4096 and row['integrity_check'] == 'ok' for row in sessions)
    assert all({'idx_steps_status', 'idx_steps_step_type'}.issubset(row['indexes']) for row in sessions)
    pb_sample, _ = m.snapshot(payload)
    assert set(expected).issubset(pb_sample['records'])
    return {
        'rows': rows,
        'integrity_check': integrity,
        'schema': schema,
        'user_version': user_version,
        'sessions': sessions,
        'summary_db_bytes': summary.stat().st_size,
        'pb_bytes': payload.stat().st_size,
    }


def run():
    started = time.monotonic()
    result = {
        'candidate_sha256': CANDIDATE,
        'previous_sha256': IMAGES['2.40.0'][1],
        'round_trip_passed': False,
        'phases': [],
        'production_data_modified': False,
    }
    owner = None
    case = None
    try:
        tmp_root = ROOT.parent / '.tmp'
        tmp_root.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='data-compatibility-', dir=tmp_root, ignore_cleanup_errors=True) as directory:
            case = Path(directory)
            m.native.private_directory(case)
            workspace = case / 'workspace'
            workspace.mkdir()
            summary = case / 'gemini/antigravity/conversation_summaries.db'
            payload = case / 'gemini/antigravity/agyhub_summaries_proto.pb'
            summary_id = 'summary:round-trip-2411'
            expected = {}
            session_dbs = []
            cascade_id = None
            last_marker = None
            last_cascade_count = 0

            def open_phase(version, label, expected_rows):
                nonlocal owner, session_dbs, cascade_id, last_marker, last_cascade_count
                select_image(version)
                owner, port, csrf = m.launch(case, False)
                if cascade_id is None:
                    created = m.native.rpc(port, csrf, 'StartCascade', {
                        'source': 'CORTEX_TRAJECTORY_SOURCE_INTERACTIVE_CASCADE',
                        'workspaceUris': [workspace.as_uri()],
                    })
                    cascade_id = created['cascadeId']
                    session_dbs.append(case / 'gemini/antigravity/conversations' / (cascade_id + '.db'))
                readback = None
                if last_marker is not None:
                    read_started = time.monotonic()
                    deadline = read_started + 60
                    while True:
                        response = m.native.rpc(port, csrf, 'GetCascadeTrajectory', {'cascadeId': cascade_id})
                        if last_marker in json.dumps(response, ensure_ascii=False):
                            readback = {
                                'rpc': 'GetCascadeTrajectory',
                                'cascade_id': cascade_id,
                                'before_write': True,
                                'matched_count': json.dumps(response, ensure_ascii=False).count(last_marker),
                                'observed_title': last_marker,
                                'elapsed_seconds': time.monotonic() - read_started,
                            }
                            break
                        m.alive(owner)
                        if time.monotonic() >= deadline:
                            raise RuntimeError(f'LS did not read previous-version marker before write: {last_marker}')
                        time.sleep(0.5)
                m.native.rpc(port, csrf, 'SendUserCascadeMessage', {
                    'cascadeId': cascade_id,
                    'items': [{'text': label}],
                })
                write_started = time.monotonic()
                while True:
                    written = m.native.rpc(port, csrf, 'GetCascadeTrajectory', {'cascadeId': cascade_id})
                    if label in json.dumps(written, ensure_ascii=False):
                        break
                    m.alive(owner)
                    if time.monotonic() - write_started >= 60:
                        raise RuntimeError('LS did not return the newly-written unique message: ' + label)
                    time.sleep(0.5)
                m.write(port, csrf, {'cascadeId': summary_id, 'summary': {'summary': label, 'stepCount': expected_rows}})
                expected[summary_id] = expected_rows
                expected.pop(cascade_id, None)
                try:
                    m.native.rpc(port, csrf, 'Exit', {})
                except Exception:
                    pass
                exit_rc = owner.proc.wait(timeout=15)
                owner.close()
                owner = None
                if exit_rc != 0:
                    raise RuntimeError(f'LS graceful Exit failed with rc={exit_rc}')
                rows = cases.read_rows(summary)
                observed_cascade = rows.get(cascade_id)
                if observed_cascade is None or not all(rows.get(key) == value for key, value in expected.items()):
                    raise RuntimeError('summary rows missing after graceful L14A shutdown flush: ' + repr(rows))
                expected[cascade_id] = observed_cascade
                if observed_cascade < last_cascade_count:
                    raise RuntimeError('LS-owned trajectory summary row regressed: ' + repr(observed_cascade))
                last_cascade_count = observed_cascade
                state = storage_state(summary, session_dbs, expected, payload)
                result['phases'].append({'action': label, 'version': version, 'ls_readback_before_write': readback, 'storage': state})
                last_marker = label

            open_phase('2.40.0', 'RT_2400_CREATE_ALPHA', 1)
            open_phase('2.41.1', 'RT_2411_WRITE_BRAVO', 2)
            open_phase('2.40.0', 'RT_2400_WRITE_CHARLIE', 3)
            open_phase('2.41.1', 'RT_2411_FINAL_DELTA', 3)
            result['round_trip_passed'] = True
            result['proof_scope'] = 'real StartCascade trajectory steps via LS SendUserCascadeMessage and GetCascadeTrajectory read-before-next-write, plus graceful-shutdown persisted summary DB, trajectory DB, protobuf summary store, schema, indexes, page size and integrity checks across 2.40.0 L15 -> 2.41.1 L15 -> 2.40.0 L15 -> 2.41.1 L15'
    except BaseException as error:
        result['error_type'] = type(error).__name__
        result['error'] = str(error)
        raise
    finally:
        if owner is not None:
            result['cleanup_exit_code'] = owner.close()
        cleanup_errors = []
        if case is not None:
            for _ in range(5):
                if not case.exists():
                    break
                try:
                    shutil.rmtree(case)
                    break
                except PermissionError as error:
                    cleanup_errors.append(str(error))
                    time.sleep(0.5)
            result['case_directory_removed'] = not case.exists()
        else:
            result['case_directory_removed'] = True
        result['cleanup_errors'] = cleanup_errors
        result['elapsed_seconds'] = time.monotonic() - started
        (BUILD / 'data-compatibility.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
        print(json.dumps(result, indent=2), flush=True)
        if result['round_trip_passed'] and not result['case_directory_removed']:
            raise RuntimeError('data compatibility fixture cleanup did not complete')


if __name__ == '__main__':
    run()
