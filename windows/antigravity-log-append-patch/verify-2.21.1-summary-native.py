"""Owned, offline Hub persistence regressions; all fixtures and output stay on F:."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import socket
import tempfile
import time
import uuid

import win32con
import win32file

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('summary_native_support', ROOT / 'verify-2.15.1-native.py')
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)
IMAGE = ROOT / 'build-2.18.1/language_server.candidate-summary-v2.exe'
SHA = '9360da68a78fe536f4ea92d9160ef71fe363e7b5db0dbbbd33079f70451f1f90'
SIZE = 163640320
VERSION = '2.18.1'


def image_check():
    assert IMAGE.stat().st_size == SIZE
    with IMAGE.open('rb') as stream:
        data = stream.read(SIZE + 1)
    assert len(data) == SIZE and hashlib.sha256(data).hexdigest() == SHA


def varint(data, position):
    value, shift = 0, 0
    while position < len(data) and shift < 70:
        byte = data[position]
        position += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, position
        shift += 7
    raise ValueError('Invalid fixture protobuf varint.')


def fields(data):
    position, result = 0, []
    while position < len(data):
        tag, position = varint(data, position)
        number, wire = tag >> 3, tag & 7
        if number == 0:
            raise ValueError('Zero protobuf field number.')
        if wire == 0:
            value, position = varint(data, position)
        elif wire == 2:
            size, position = varint(data, position)
            if size > len(data) - position:
                raise ValueError('Truncated fixture protobuf.')
            value = data[position:position + size]
            position += size
        elif wire in (1, 5):
            size = 8 if wire == 1 else 4
            if size > len(data)-position:
                raise ValueError('Truncated fixed fixture field.')
            value = data[position:position + size]
            position += size
        else:
            raise ValueError('Unexpected fixture protobuf wire type.')
        result.append((number, wire, value))
    return result


def snapshot(path):
    size = path.stat().st_size
    if size > native.DIAGNOSTIC_BYTES:
        raise ValueError('Fixture snapshot exceeds the existing diagnostic bound.')
    with path.open('rb') as stream:
        data = stream.read(size + 1)
    if len(data) != size:
        raise ValueError('Fixture snapshot changed during read.')
    records = {}
    for number, wire, value in fields(data):
        if number != 1:
            continue
        assert wire == 2
        entry = fields(value)
        key = [content.decode() for n, w, content in entry if n == 1 and w == 2]
        summary = [content for n, w, content in entry if n == 2 and w == 2]
        assert len(key) == len(summary) == 1 and key[0] not in records
        records[key[0]] = fields(summary[0])
    return {'mtime': path.stat().st_mtime_ns, 'sha256': hashlib.sha256(data).hexdigest(),
            'bytes': len(data), 'records': records}, data


def launch(case, gc_stress):
    environment = native.isolated_environment(case)
    if gc_stress:
        environment['GOGC'] = '1'
        environment['GODEBUG'] = 'clobberfree=1,invalidptr=1,gctrace=1'
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    csrf = uuid.uuid4().hex
    args = [str(IMAGE), '--standalone=true', '--headless=true',
            '--override_ide_name=antigravity', '--override_ide_version=' + VERSION,
            '--override_user_agent_name=antigravity', '--gemini_dir=' + str(case / 'gemini'),
            '--config_dir=config', '--app_data_dir=antigravity', '--http_server_port=' + str(port),
            '--csrf_token=' + csrf, '--disable_telemetry=true', '--subclient_type=hub',
            '--use_ls_chrome_devtools_mcp=false', '--enable_sidecars=false',
            '--host_bridge_url=', '--host_bridge_token=', '--api_server_url=https://127.0.0.1:0',
            '--cloud_code_endpoint=https://127.0.0.1:0']
    owner = native.OwnedProcess(args, case / 'workspace', environment)
    try:
        owner.wait_ready(port)
    except BaseException as error:
        error.native_cleanup_exit_code = owner.close()
        error.native_output_tail = bytes(owner.capture).decode('utf-8', 'replace')[-12000:]
        raise
    return owner, port, csrf


def alive(owner):
    if owner.reader_error or owner.proc.poll() is not None:
        raise RuntimeError('Owned native server exited or its diagnostic reader failed.')
    if any(marker in owner.capture for marker in (b'fatal error:', b'panic:', b'runtime: pointer')):
        raise RuntimeError('Native Go runtime failure appeared in the isolated diagnostic window.')


def write(port, csrf, payload):
    return native.rpc(port, csrf, 'JetboxWriteSummary', payload)


def wait_snapshot(owner, path, predicate):
    deadline = time.monotonic() + native.RPC_SECONDS
    while True:
        alive(owner)
        if path.exists():
            sample, content = snapshot(path)
            if predicate(sample):
                return sample, content
        if time.monotonic() >= deadline:
            raise TimeoutError('Existing RPC-sized fixture observation window expired.')
        time.sleep(1)


def record_counts(sample, tag):
    return {key: next((value for number, wire, value in data if number == tag and wire == 0), 0)
            for key, data in sample['records'].items()}


def run_case(gc_stress):
    started = time.monotonic()
    result = {'candidate_sha256': SHA, 'installed': False, 'model_tasks_sent': 0,
              'gc_stress': gc_stress, 'accepted': False, 'checks': {}, 'owned_processes_released': False}
    owner, handle = None, None
    with tempfile.TemporaryDirectory(prefix='summary-regression-', dir=IMAGE.parent) as directory:
        case = Path(directory)
        native.private_directory(case)
        (case / 'gemini').mkdir()
        (case / 'workspace').mkdir()
        path = case / 'gemini/antigravity/agyhub_summaries_proto.pb'
        payloads = [{'cascadeId': str(uuid.uuid4()), 'summary': {
            'summary': 'SUMMARY_NATIVE_' + str(i), 'stepCount': 1}} for i in range(len(native.EVENTS))]
        try:
            owner, port, csrf = launch(case, gc_stress)
            for payload in payloads:
                write(port, csrf, payload)
            first, content = wait_snapshot(owner, path, lambda sample: len(sample['records']) == len(payloads))
            result['checks']['initial_create'] = 'producer-checked'
            for payload in payloads:
                write(port, csrf, payload)
            time.sleep(1)
            same, _ = snapshot(path)
            assert same['mtime'] == first['mtime'] and same['sha256'] == first['sha256']
            result['checks']['unchanged_skips_write'] = 'producer-checked'
            payloads[0]['summary']['stepCount'] = 2
            write(port, csrf, payloads[0])
            changed, content = wait_snapshot(owner, path, lambda sample: sample['sha256'] != same['sha256'])
            old_fields = first['records'][payloads[0]['cascadeId']]
            changed_fields = changed['records'][payloads[0]['cascadeId']]
            delta = [(number, value) for number, wire, value in changed_fields if wire == 0 and (number, wire, value) not in old_fields]
            assert len(delta) == 1 and delta[0][1] == 2
            count_tag = delta[0][0]
            expected_counts = {payload['cascadeId']: payload['summary']['stepCount'] for payload in payloads}
            assert record_counts(changed, count_tag) == expected_counts
            result['checks']['changed_is_durable'] = 'producer-checked'
            for label, share, count in (('read_failure', 0, 3), ('write_failure', win32con.FILE_SHARE_READ, 4)):
                before, content = snapshot(path)
                handle = win32file.CreateFile(str(path), win32con.GENERIC_READ, share, None,
                                              win32con.OPEN_EXISTING, win32con.FILE_ATTRIBUTE_NORMAL, None)
                payloads[0]['summary']['stepCount'] = count
                write(port, csrf, payloads[0])
                time.sleep(2)
                alive(owner)
                handle.Close()
                handle = None
                blocked, _ = snapshot(path)
                assert blocked['sha256'] == before['sha256'], label + ' changed the blocked durable snapshot.'
                expected_counts[payloads[0]['cascadeId']] = count
                recovered, content = wait_snapshot(owner, path, lambda sample: record_counts(sample, count_tag) == expected_counts)
                result['checks'][label + '_retains_pending_without_resubmission'] = 'producer-checked'
            before, good = snapshot(path)
            path.write_bytes(b'\xff')
            payloads[0]['summary']['stepCount'] = 5
            write(port, csrf, payloads[0])
            time.sleep(2)
            alive(owner)
            assert path.read_bytes() == b'\xff', 'Corrupt disk state was silently replaced.'
            path.write_bytes(good)
            expected_counts[payloads[0]['cascadeId']] = 5
            recovered, content = wait_snapshot(owner, path, lambda sample: record_counts(sample, count_tag) == expected_counts)
            result['checks']['decode_failure_retains_pending_without_resubmission'] = 'producer-checked'
            handle = win32file.CreateFile(str(path), win32con.GENERIC_READ, win32con.FILE_SHARE_READ, None,
                                          win32con.OPEN_EXISTING, win32con.FILE_ATTRIBUTE_NORMAL, None)
            def update(payload):
                payload = copy.deepcopy(payload)
                for count in range(len(native.EVENTS)):
                    payload['summary']['stepCount'] = count + len(native.EVENTS)
                    write(port, csrf, payload)
                return payload
            with ThreadPoolExecutor() as workers:
                payloads = list(workers.map(update, payloads))
            time.sleep(2)
            alive(owner)
            handle.Close()
            handle = None
            expected_counts = {payload['cascadeId']: payload['summary']['stepCount'] for payload in payloads}
            recovered, content = wait_snapshot(owner, path, lambda sample: record_counts(sample, count_tag) == expected_counts)
            result['checks']['concurrent_updates_during_write_failure'] = 'producer-checked'
            deleted = payloads.pop()
            native.rpc(port, csrf, 'JetboxDeleteSummary', {'cascadeId': deleted['cascadeId']})
            expected_counts.pop(deleted['cascadeId'])
            final, content = wait_snapshot(owner, path, lambda sample: record_counts(sample, count_tag) == expected_counts)
            result['checks']['delete_is_durable'] = 'producer-checked'
            gc_events = bytes(owner.capture).count(b'gc ')
            owner.close()
            owner = None
            owner, port, csrf = launch(case, gc_stress)
            write(port, csrf, payloads[0])
            time.sleep(1)
            alive(owner)
            reloaded, _ = snapshot(path)
            assert record_counts(reloaded, count_tag) == expected_counts
            assert reloaded['mtime'] == final['mtime'] and reloaded['sha256'] == final['sha256']
            result['checks']['restart_loads_all_saved_records_without_rewrite'] = 'producer-checked'
            result['gc_events_in_bounded_window'] = gc_events + bytes(owner.capture).count(b'gc ')
            if gc_stress:
                assert result['gc_events_in_bounded_window'] > 0
            result['accepted'] = True
        except Exception as error:
            result['error_type'] = type(error).__name__
            result['error'] = str(error)
            if owner is not None:
                result['native_diagnostic_tail'] = bytes(owner.capture)[-native.DIAGNOSTIC_BYTES:].decode('utf-8', 'replace').replace(csrf, '<redacted>')
            raise
        finally:
            if handle is not None:
                handle.Close()
            if owner is not None:
                result['cleanup_exit_code'] = owner.close()
            result['owned_processes_released'] = True
            result['elapsed_seconds'] = time.monotonic() - started
            report = IMAGE.with_name(('summary-v2' if VERSION == '2.18.1' else 'port') + '-native-' + ('gc' if gc_stress else 'regular') + '.json')
            report.write_text(json.dumps(result, indent=2), encoding='utf-8')
            print(json.dumps({key: value for key, value in result.items() if key != 'native_diagnostic_tail'}), flush=True)


def main():
    global IMAGE, SHA, SIZE, VERSION
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--gc-stress', action='store_true')
    parser.add_argument('--version', choices=('2.18.1', '2.19.1', '2.21.1'), default='2.18.1')
    args = parser.parse_args()
    VERSION = args.version
    if VERSION == '2.19.1':
        IMAGE = ROOT / 'build-2.19.1/language_server.candidate-summary.exe'
        SHA = 'db54d23b2fa1772b88add0c16ed75e121341688c9bf2a82982bf993b7ba47125'
        SIZE = 164331008
    elif VERSION == '2.21.1':
        IMAGE = ROOT / 'build-2.21.1/language_server.candidate-summary.exe'
        SHA = '9dce67366adc24a610f32ff9a00c33abca6dbc3671a6875f56cba9f96d3d5dc1'
        SIZE = 165675008
    image_check()
    run_case(args.gc_stress)


if __name__ == '__main__':
    main()
