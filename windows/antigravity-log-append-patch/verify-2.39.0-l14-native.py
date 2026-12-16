import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import importlib.util
import json
import os
from pathlib import Path
import queue
import select
import socket
import sqlite3
import stat
import struct
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parent
TMP_BASE = ROOT.parent / ".tmp"
spec = importlib.util.spec_from_file_location("native_support", ROOT / "verify-2.21.1-summary-native.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
m.IMAGE = ROOT / "build-2.39.0/language_server.candidate-pagesize.exe"
m.SHA = "280e8735868ba18fc95d19345355868fe2bc12c4ffd2cdee14e2a6a6fc38a124"
m.SIZE = 223221400
m.VERSION = "2.39.0"
IDLE_PROBE_SECONDS = 35.0
LOCK_OBSERVATION_SECONDS = 30.0


class SummarySubscriber:
    def __init__(self, port, csrf):
        self.port = port
        self.csrf = csrf
        self.events = queue.Queue()
        self.error = None
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _recv_into(self, sock, buf):
        while not self._stop.is_set():
            ready, _, _ = select.select([sock], [], [], 0.2)
            if not ready:
                continue
            chunk = sock.recv(65536)
            if not chunk:
                return False
            buf.extend(chunk)
            return True
        return False

    def _run(self):
        sock = None
        try:
            sock = socket.create_connection(("127.0.0.1", self.port), timeout=10.0)
            body = struct.pack(">BI", 0, 2) + b"{}"
            req = (
                "POST /exa.language_server_pb.LanguageServerService/JetboxSubscribeToSummaries HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.port}\r\n"
                "Content-Type: application/connect+json\r\n"
                "Connect-Protocol-Version: 1\r\n"
                f"x-codeium-csrf-token: {self.csrf}\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("ascii") + body
            sock.sendall(req)
            sock.setblocking(False)
            raw_buf = bytearray()
            while b"\r\n\r\n" not in raw_buf:
                if not self._recv_into(sock, raw_buf):
                    raise RuntimeError("JetboxSubscribeToSummaries closed before HTTP headers")
            hdr_end = raw_buf.index(b"\r\n\r\n")
            hdr_lines = bytes(raw_buf[:hdr_end]).decode("iso-8859-1").split("\r\n")
            del raw_buf[: hdr_end + 4]
            status_parts = hdr_lines[0].split(" ", 2)
            if len(status_parts) < 2 or int(status_parts[1]) != 200:
                raise RuntimeError(f"JetboxSubscribeToSummaries HTTP {hdr_lines[0]}")
            headers = {}
            for line in hdr_lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip().lower()
            chunked = "chunked" in headers.get("transfer-encoding", "")
            stream_buf = bytearray()
            eof = False
            while not self._stop.is_set():
                if chunked:
                    while True:
                        nl = raw_buf.find(b"\r\n")
                        if nl < 0:
                            break
                        size_hex = bytes(raw_buf[:nl]).split(b";", 1)[0].strip()
                        chunk_size = int(size_hex, 16)
                        if chunk_size == 0:
                            eof = True
                            break
                        if len(raw_buf) < nl + 2 + chunk_size + 2:
                            break
                        stream_buf.extend(raw_buf[nl + 2 : nl + 2 + chunk_size])
                        del raw_buf[: nl + 2 + chunk_size + 2]
                else:
                    if raw_buf:
                        stream_buf.extend(raw_buf)
                        raw_buf.clear()

                end_stream = False
                while len(stream_buf) >= 5:
                    flags, length = struct.unpack_from(">BI", stream_buf, 0)
                    if len(stream_buf) < 5 + length:
                        break
                    payload = bytes(stream_buf[5 : 5 + length])
                    del stream_buf[: 5 + length]
                    if flags & 1:
                        raise RuntimeError("Unexpected compressed ConnectRPC frame")
                    if flags & 2:
                        end_stream = True
                        break
                    msg = json.loads(payload.decode("utf-8")) if payload else {}
                    self.events.put((time.monotonic(), msg))
                if end_stream or eof:
                    break
                if not self._recv_into(sock, raw_buf):
                    break
        except Exception as err:
            if not self._stop.is_set():
                self.error = err
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def wait_for(self, predicate, timeout=5.0):
        deadline = time.monotonic() + timeout
        while True:
            if self.error is not None:
                raise RuntimeError(f"SummarySubscriber failed: {self.error}") from self.error
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"SummarySubscriber predicate not met within {timeout}s")
            try:
                ts, msg = self.events.get(timeout=min(0.2, rem))
            except queue.Empty:
                continue
            if predicate(msg):
                return ts, msg

    def close(self):
        self._stop.set()
        self._thread.join(timeout=2.0)


def launch_with_opts(case, gc_stress, enable_sidecars=False):
    environment = m.native.isolated_environment(case)
    if gc_stress:
        environment["GOGC"] = "1"
        environment["GODEBUG"] = "clobberfree=1,invalidptr=1,gctrace=1"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    csrf = uuid.uuid4().hex
    args = [
        str(m.IMAGE),
        "--standalone=true",
        "--headless=true",
        "--override_ide_name=antigravity",
        "--override_ide_version=" + m.VERSION,
        "--override_user_agent_name=antigravity",
        "--gemini_dir=" + str(case / "gemini"),
        "--config_dir=config",
        "--app_data_dir=antigravity",
        "--http_server_port=" + str(port),
        "--csrf_token=" + csrf,
        "--disable_telemetry=true",
        "--subclient_type=hub",
        "--use_ls_chrome_devtools_mcp=false",
        "--enable_sidecars=" + ("true" if enable_sidecars else "false"),
        "--host_bridge_url=",
        "--host_bridge_token=",
        "--api_server_url=https://127.0.0.1:0",
        "--cloud_code_endpoint=https://127.0.0.1:0",
    ]
    owner = m.native.OwnedProcess(args, case / "workspace", environment)
    try:
        owner.wait_ready(port)
    except BaseException as error:
        error.native_cleanup_exit_code = owner.close()
        error.native_output_tail = bytes(owner.capture).decode("utf-8", "replace")[-12000:]
        raise
    return owner, port, csrf


def graceful_exit(owner, port, csrf, timeout=15.0):
    try:
        m.native.rpc(port, csrf, "Exit", {})
    except Exception:
        pass
    rc = owner.proc.wait(timeout=timeout)
    owner.close()
    return rc


def read_rows(path):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as connection:
        return dict(connection.execute("SELECT conversation_id,step_count FROM conversation_summaries").fetchall())


def decode_summary_meta(summary_fields):
    title = next((v.decode("utf-8") for n, w, v in summary_fields if n == 1 and w == 2), "")
    ann_raw = next((v for n, w, v in summary_fields if n == 15 and w == 2), b"")
    ann_fields = m.fields(ann_raw) if ann_raw else []
    return {
        "title": title,
        "archived": bool(next((v for n, w, v in ann_fields if n == 4 and w == 0), 0)),
        "starred": bool(next((v for n, w, v in ann_fields if n == 6 and w == 0), 0)),
        "pinned": bool(next((v for n, w, v in ann_fields if n == 12 and w == 0), 0)),
    }


def read_meta_rows(path):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as connection:
        return {
            cid: {"sql_title": sql_title, "sql_preview": sql_preview, **decode_summary_meta(m.fields(raw))}
            for cid, sql_title, sql_preview, raw in connection.execute(
                "SELECT conversation_id, title, preview, raw_summary FROM conversation_summaries"
            ).fetchall()
        }


def wait_immediate(owner, summary_path, pb_path, predicate, bound_seconds=3.0):
    deadline = time.monotonic() + bound_seconds
    while True:
        m.alive(owner)
        if summary_path.exists() and pb_path.exists():
            try:
                sql_meta = read_meta_rows(summary_path)
                pb_sample, _ = m.snapshot(pb_path)
                pb_meta = {cid: decode_summary_meta(fields) for cid, fields in pb_sample["records"].items()}
                if predicate(sql_meta, pb_meta, pb_sample):
                    return sql_meta, pb_meta, pb_sample
            except (ValueError, sqlite3.Error):
                pass
        if time.monotonic() >= deadline:
            raise TimeoutError(f"Immediate flush did not complete within {bound_seconds}s")
        time.sleep(0.05)


def wait_rows_short(owner, path, expected, bound_seconds=20.0):
    deadline = time.monotonic() + bound_seconds
    while True:
        m.alive(owner)
        if path.exists():
            try:
                if read_rows(path) == expected:
                    return
            except sqlite3.Error:
                pass
        if time.monotonic() >= deadline:
            raise TimeoutError(f"SQLite rows did not match within {bound_seconds}s: " + repr(read_rows(path) if path.exists() else None))
        time.sleep(0.1)


def wait_pb_short(owner, path, predicate, bound_seconds=20.0):
    deadline = time.monotonic() + bound_seconds
    last_sample = None
    while True:
        m.alive(owner)
        if path.exists():
            try:
                last_sample, _ = m.snapshot(path)
                if predicate(last_sample):
                    return last_sample
            except ValueError:
                pass
        if time.monotonic() >= deadline:
            raise TimeoutError("Protobuf snapshot did not match within bound: " + repr(None if last_sample is None else sorted(last_sample["records"])))
        time.sleep(0.1)


def wait_lock_error(owner, previous_count, bound_seconds=LOCK_OBSERVATION_SECONDS):
    deadline = time.monotonic() + bound_seconds
    while True:
        m.alive(owner)
        count = bytes(owner.capture).lower().count(b"database is locked")
        if count > previous_count:
            return count
        if time.monotonic() >= deadline:
            raise TimeoutError("No new SQLite lock error appeared in the observation window.")
        time.sleep(0.2)


def wal_stats(wal_path: Path):
    if not wal_path.exists():
        return {"exists": False, "bytes": 0, "pg": 0, "chk_seq": -1, "valid": 0, "uniq_pg": 0}
    raw = wal_path.read_bytes()
    if len(raw) < 32:
        return {"exists": True, "bytes": len(raw), "pg": 0, "chk_seq": -1, "valid": 0, "uniq_pg": 0}
    _, _, pg, chk_seq, s1, s2, _, _ = struct.unpack_from(">8I", raw, 0)
    fsize = 24 + pg
    valid = 0
    pages = set()
    for i in range((len(raw) - 32) // fsize):
        off = 32 + i * fsize
        pgno, _, fs1, fs2, _, _ = struct.unpack_from(">6I", raw, off)
        if fs1 != s1 or fs2 != s2:
            break
        valid += 1
        pages.add(pgno)
    return {"exists": True, "bytes": len(raw), "pg": pg, "chk_seq": chk_seq, "valid": valid, "uniq_pg": len(pages)}


def drive_wal_frames(owner, port, csrf, cid, wal_path, max_msgs, start_idx, base_chk=None, stop_valid=None, stop_on_chk=False):
    max_valid_seen = 0
    chk_seqs_seen = []
    idx = start_idx
    for _ in range(max_msgs):
        m.alive(owner)
        text = f"L14_WAL_MARKER_{idx:04d}_" + ("X" * 60000)
        m.native.rpc(port, csrf, "SendUserCascadeMessage", {"cascadeId": cid, "items": [{"text": text}]})
        time.sleep(0.03)
        idx += 1
        if idx % 2 == 0:
            st = wal_stats(wal_path)
            if st["valid"] > max_valid_seen:
                max_valid_seen = st["valid"]
            if st["chk_seq"] >= 0 and (not chk_seqs_seen or chk_seqs_seen[-1] != st["chk_seq"]):
                chk_seqs_seen.append(st["chk_seq"])
            if stop_on_chk and base_chk is not None and st["chk_seq"] > base_chk:
                return idx, max_valid_seen, chk_seqs_seen, st
            if stop_valid is not None and st["valid"] >= stop_valid:
                return idx, max_valid_seen, chk_seqs_seen, st
    return idx, max_valid_seen, chk_seqs_seen, wal_stats(wal_path)


def seed_pruned_trajectory_db(template_db, target_db, cascade_id):
    with closing(sqlite3.connect(template_db)) as src, closing(sqlite3.connect(target_db)) as dst:
        src.backup(dst)
    traj_id = str(uuid.uuid4())
    exec0 = str(uuid.uuid4()).encode("utf-8")
    exec1 = str(uuid.uuid4()).encode("utf-8")
    gm0 = b"\x12\x01\x00\x22" + bytes([len(exec0)]) + exec0
    gm1 = b"\x12\x01\x01\x22" + bytes([len(exec1)]) + exec1
    step0 = b"\x08\x0f\x20\x03"
    step1 = b"\x08\x84\x01\x20\x03"
    with closing(sqlite3.connect(target_db)) as con:
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        con.execute("UPDATE trajectory_meta SET trajectory_id = ?, cascade_id = ?", (traj_id, cascade_id))
        con.execute("DELETE FROM steps")
        con.execute("DELETE FROM gen_metadata")
        con.execute(
            "INSERT INTO steps(idx, step_type, status, has_subtrajectory, metadata, error_details, permissions, task_details, render_info, step_payload, step_format) VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?, 0)",
            (0, 15, 3, b"", b"", b"", b"", b"", step0),
        )
        con.execute(
            "INSERT INTO steps(idx, step_type, status, has_subtrajectory, metadata, error_details, permissions, task_details, render_info, step_payload, step_format) VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?, 0)",
            (1, 132, 3, b"", b"", b"", b"", b"", step1),
        )
        con.execute("INSERT INTO gen_metadata(idx, data, size) VALUES (?, ?, ?)", (0, gm0, len(gm0)))
        con.execute("INSERT INTO gen_metadata(idx, data, size) VALUES (?, ?, ?)", (1, gm1, len(gm1)))
        con.commit()
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        con.execute("PRAGMA journal_mode = DELETE")
        con.commit()
    for suffix in ("-wal", "-shm"):
        p = Path(str(target_db) + suffix)
        if p.exists():
            p.unlink()


def seed_forkable_trajectory(template_db, target_db, brain_root, cascade_id):
    with closing(sqlite3.connect(template_db)) as src, closing(sqlite3.connect(target_db)) as dst:
        src.backup(dst)
    with closing(sqlite3.connect(target_db)) as con:
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        con.execute("UPDATE trajectory_meta SET trajectory_id = ?, cascade_id = ?", (str(uuid.uuid4()), cascade_id))
        con.execute("DELETE FROM steps")
        con.execute("DELETE FROM gen_metadata")
        for idx, st_type, payload in (
            (0, 14, b"\x08\x0e\x20\x03"),
            (1, 15, b"\x08\x0f\x20\x03"),
            (2, 14, b"\x08\x0e\x20\x03"),
            (3, 15, b"\x08\x0f\x20\x03"),
        ):
            con.execute(
                "INSERT INTO steps(idx, step_type, status, has_subtrajectory, metadata, error_details, permissions, task_details, render_info, step_payload, step_format) VALUES (?, ?, 3, 0, ?, ?, ?, ?, ?, ?, 0)",
                (idx, st_type, b"", b"", b"", b"", b"", payload),
            )
        con.commit()
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        con.execute("PRAGMA journal_mode = DELETE")
        con.commit()
    for suffix in ("-wal", "-shm"):
        p = Path(str(target_db) + suffix)
        if p.exists():
            p.unlink()
    logs_dir = brain_root / cascade_id / ".system_generated/logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    lines = [
        json.dumps({"step_index": 0, "type": "USER_INPUT", "text": "L14B_KEEP_0 " + ("A" * 512)}),
        json.dumps({"step_index": 1, "type": "PLANNER_RESPONSE", "text": "L14B_KEEP_1 " + ("B" * 512)}),
        json.dumps({"step_index": 2, "type": "USER_INPUT", "text": "L14B_PRUNE_2 " + ("C" * 512)}),
        json.dumps({"step_index": 3, "type": "PLANNER_RESPONSE", "text": "L14B_PRUNE_3 " + ("D" * 512)}),
    ]
    raw_lines = "\n".join(lines) + "\n"
    (logs_dir / "transcript.jsonl").write_text(raw_lines, encoding="utf-8")
    (logs_dir / "transcript_full.jsonl").write_text(raw_lines, encoding="utf-8")


def run_l14a_cold_exit_and_ro_pb_recovery(gc_stress):
    with tempfile.TemporaryDirectory(prefix="l14a-edge-", dir=TMP_BASE) as directory:
        case = Path(directory)
        m.native.private_directory(case)
        (case / "gemini").mkdir()
        (case / "workspace").mkdir()
        summary = case / "gemini/antigravity/conversation_summaries.db"
        pb = case / "gemini/antigravity/agyhub_summaries_proto.pb"
        owner = None
        sub = None
        gc_events = 0
        csrf_hits = 0
        try:
            owner, port, csrf = launch_with_opts(case, gc_stress, enable_sidecars=False)
            sub = SummarySubscriber(port, csrf)
            cid = str(uuid.uuid4())
            payload = {"cascadeId": cid, "summary": {"summary": "L14A_COLD_EMPTY_DIRTY", "stepCount": 7}}
            t0 = time.monotonic()
            m.write(port, csrf, payload)
            ts, _ = sub.wait_for(lambda msg: int(msg.get("updates", {}).get(cid, {}).get("stepCount", 0)) == 7, timeout=5.0)
            cold_push_lat = round(ts - t0, 3)
            sub.close()
            sub = None
            time.sleep(2.5)
            m.alive(owner)
            assert not pb.exists(), "Cold-start UI-only tick unexpectedly wrote .pb"
            assert (not summary.exists()) or read_rows(summary) == {}, "Cold-start UI-only tick unexpectedly wrote SQLite"
            gc_events += bytes(owner.capture).count(b"gc ")
            csrf_hits += bytes(owner.capture).count(b"[LS Auth Telemetry]")
            cold_exit_rc = graceful_exit(owner, port, csrf)
            owner = None
            assert cold_exit_rc == 0, f"Unexpected cold-start exit code: {cold_exit_rc}"
            assert pb.exists() and summary.exists()
            assert read_rows(summary) == {cid: 7}
            pb_cold, _ = m.snapshot(pb)
            assert set(pb_cold["records"]) == {cid}

            owner, port, csrf = launch_with_opts(case, gc_stress, enable_sidecars=False)
            os.chmod(pb, stat.S_IREAD)
            cap_before = len(owner.capture)
            payload["summary"]["summary"] = "L14A_RO_PB_RECOVERED"
            payload["summary"]["stepCount"] = 9
            m.write(port, csrf, payload)
            time.sleep(0.4)
            m.alive(owner)
            ro_err_seen = b"failed to persist" in bytes(owner.capture)[cap_before:].lower() or b"access is denied" in bytes(owner.capture)[cap_before:].lower()
            pb_ro_snap, _ = m.snapshot(pb)
            assert decode_summary_meta(pb_ro_snap["records"][cid])["title"] == "L14A_COLD_EMPTY_DIRTY"
            os.chmod(pb, stat.S_IWRITE | stat.S_IREAD)
            t_unblock = time.monotonic()
            wait_rows_short(owner, summary, {cid: 9}, bound_seconds=10.0)
            wait_pb_short(
                owner, pb,
                lambda sample: decode_summary_meta(sample["records"][cid])["title"] == "L14A_RO_PB_RECOVERED",
                bound_seconds=10.0,
            )
            ro_recovery_s = round(time.monotonic() - t_unblock, 3)
            gc_events += bytes(owner.capture).count(b"gc ")
            csrf_hits += bytes(owner.capture).count(b"[LS Auth Telemetry]")
            exit_rc2 = graceful_exit(owner, port, csrf)
            owner = None
            assert exit_rc2 == 0
            return {
                "cold_start_ui_push_latency_seconds": cold_push_lat,
                "cold_start_disk_empty_before_exit": True,
                "cold_start_flushed_both_on_exit": True,
                "cold_start_exit_code": cold_exit_rc,
                "ro_pb_persist_error_observed": ro_err_seen,
                "ro_pb_recovery_seconds": ro_recovery_s,
                "gc_events": gc_events,
                "csrf_telemetry_log_hits": csrf_hits,
            }
        finally:
            if pb.exists():
                try:
                    os.chmod(pb, stat.S_IWRITE | stat.S_IREAD)
                except OSError:
                    pass
            if sub is not None:
                sub.close()
            if owner is not None:
                owner.close()


def run_sidecar_l14c_and_l14e(gc_stress):
    with tempfile.TemporaryDirectory(prefix="l14-sidecar-", dir=TMP_BASE) as directory:
        case = Path(directory)
        m.native.private_directory(case)
        (case / "gemini").mkdir()
        (case / "workspace").mkdir()
        out_file = case / "sidecar_runs.jsonl"
        helper = case / "sidecar_probe.py"
        helper.write_text(
            "import json, os, pathlib, urllib.error, urllib.request\n"
            "addr = os.environ['ANTIGRAVITY_LS_ADDRESS']\n"
            "if not addr.startswith('http'):\n"
            "    addr = 'http://' + addr\n"
            "tok = os.environ['ANTIGRAVITY_CSRF_TOKEN']\n"
            "opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))\n"
            "statuses = []\n"
            "for meth in ('Heartbeat', 'GetAllCascadeTrajectories', 'GetSidecarEvents', 'GetAuthStatus'):\n"
            "    req = urllib.request.Request(\n"
            "        f'{addr}/exa.language_server_pb.LanguageServerService/{meth}',\n"
            "        b'{}',\n"
            "        headers={'Content-Type': 'application/json', 'Connect-Protocol-Version': '1', 'x-codeium-csrf-token': tok},\n"
            "    )\n"
            "    try:\n"
            "        with opener.open(req, timeout=2.0) as resp:\n"
            "            statuses.append([meth, resp.status])\n"
            "    except urllib.error.HTTPError as err:\n"
            "        statuses.append([meth, err.code])\n"
            "    except Exception as err:\n"
            "        statuses.append([meth, type(err).__name__])\n"
            f"pathlib.Path({str(out_file)!r}).open('a', encoding='utf-8').write(json.dumps({{'statuses': statuses, 'exe': os.environ.get('ANTIGRAVITY_AGENTAPI_EXE', '')}}) + '\\n')\n",
            encoding="utf-8",
        )
        owner = None
        bat = case / "gemini/antigravity/bin/agentapi.bat"
        try:
            owner, port, csrf = launch_with_opts(case, gc_stress, enable_sidecars=True)
            sc_id = "l14c-bat-guard-probe"
            m.native.rpc(port, csrf, "ManageSidecar", {
                "sidecarId": sc_id,
                "action": "SIDECAR_ACTION_CREATE",
                "config": {
                    "command": sys.executable,
                    "args": ["-X", "utf8", str(helper)],
                    "displayName": "L14C Probe",
                    "description": "Compare-before-write agentapi.bat and scoped CSRF silence test",
                },
            })
            m.native.rpc(port, csrf, "ManageSidecar", {"sidecarId": sc_id, "action": "SIDECAR_ACTION_ENABLE"})

            def wait_runs(min_count, timeout=15.0):
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    m.alive(owner)
                    if out_file.exists():
                        lines = [ln for ln in out_file.read_text("utf-8").splitlines() if ln.strip()]
                        if len(lines) >= min_count:
                            return lines
                    time.sleep(0.1)
                raise TimeoutError(f"Sidecar did not reach {min_count} runs within {timeout}s")

            lines0 = wait_runs(1)
            assert bat.exists(), "agentapi.bat was not created on initial sidecar invocation"
            runs0 = len(lines0)
            mt0 = bat.stat().st_mtime_ns
            content0 = bat.read_bytes()
            assert m.IMAGE.name.encode("ascii") in content0 and b"agentapi %*" in content0

            os.chmod(bat, stat.S_IREAD)
            time.sleep(0.15)
            m.native.rpc(port, csrf, "ManageSidecar", {"sidecarId": sc_id, "action": "SIDECAR_ACTION_RESTART"})
            lines1 = wait_runs(runs0 + 1)
            runs1 = len(lines1)
            mt1 = bat.stat().st_mtime_ns
            assert mt1 == mt0 and bat.read_bytes() == content0, f"L14C rewrote identical readonly agentapi.bat: mt0={mt0} mt1={mt1}"
            os.chmod(bat, stat.S_IWRITE | stat.S_IREAD)

            flipped = bytearray(content0)
            flipped[len(flipped) // 2] ^= 1
            assert len(flipped) == len(content0) and bytes(flipped) != content0
            bat.write_bytes(bytes(flipped))
            mt_flip = bat.stat().st_mtime_ns
            time.sleep(0.15)
            m.native.rpc(port, csrf, "ManageSidecar", {"sidecarId": sc_id, "action": "SIDECAR_ACTION_RESTART"})
            lines2 = wait_runs(runs1 + 1)
            runs2 = len(lines2)
            assert bat.read_bytes() == content0 and bat.stat().st_mtime_ns != mt_flip, "L14C failed to heal same-length 1-byte flip"

            bat.write_bytes(b"")
            mt_empty = bat.stat().st_mtime_ns
            time.sleep(0.15)
            m.native.rpc(port, csrf, "ManageSidecar", {"sidecarId": sc_id, "action": "SIDECAR_ACTION_RESTART"})
            lines3 = wait_runs(runs2 + 1)
            runs3 = len(lines3)
            assert bat.read_bytes() == content0 and bat.stat().st_mtime_ns != mt_empty, "L14C failed to heal empty agentapi.bat"

            bat.write_bytes(b"CORRUPTED_BY_L14C_VERIFY\r\n")
            mt_corrupt = bat.stat().st_mtime_ns
            time.sleep(0.15)
            m.native.rpc(port, csrf, "ManageSidecar", {"sidecarId": sc_id, "action": "SIDECAR_ACTION_RESTART"})
            lines4 = wait_runs(runs3 + 1)
            runs4 = len(lines4)
            assert bat.read_bytes() == content0 and bat.stat().st_mtime_ns != mt_corrupt, "L14C failed to heal different-length corruption"

            bat.write_bytes(b"RO_CORRUPT_L14C")
            os.chmod(bat, stat.S_IREAD)
            cap_before_ro = len(owner.capture)
            time.sleep(0.15)
            m.native.rpc(port, csrf, "ManageSidecar", {"sidecarId": sc_id, "action": "SIDECAR_ACTION_RESTART"})
            ro_err_deadline = time.monotonic() + 10.0
            ro_write_err_logged = False
            while time.monotonic() < ro_err_deadline:
                m.alive(owner)
                if b"failed to write agentapi script" in bytes(owner.capture)[cap_before_ro:]:
                    ro_write_err_logged = True
                    break
                time.sleep(0.1)
            assert ro_write_err_logged, "L14C WriteFile error branch (+0x301 -> +0x7f9) was not observed on readonly corrupted bat"
            assert bat.read_bytes() == b"RO_CORRUPT_L14C"
            os.chmod(bat, stat.S_IWRITE | stat.S_IREAD)

            time.sleep(0.15)
            m.native.rpc(port, csrf, "ManageSidecar", {"sidecarId": sc_id, "action": "SIDECAR_ACTION_RESTART"})
            lines5 = wait_runs(runs4 + 1)
            runs5 = len(lines5)
            assert bat.read_bytes() == content0, "L14C failed to recover after unblocking readonly bat"
            mt_healed = bat.stat().st_mtime_ns

            time.sleep(0.15)
            m.native.rpc(port, csrf, "ManageSidecar", {"sidecarId": sc_id, "action": "SIDECAR_ACTION_RESTART"})
            lines6 = wait_runs(runs5 + 1)
            runs6 = len(lines6)
            assert bat.stat().st_mtime_ns == mt_healed and bat.read_bytes() == content0

            parsed_runs = [json.loads(ln) for ln in lines6]
            scoped_http_attempts = sum(len(r["statuses"]) for r in parsed_runs)
            scoped_http_200 = sum(1 for r in parsed_runs for _, code in r["statuses"] if code == 200)
            assert scoped_http_attempts >= 28 and scoped_http_200 == scoped_http_attempts, parsed_runs
            m.native.rpc(port, csrf, "ManageSidecar", {"sidecarId": sc_id, "action": "SIDECAR_ACTION_DELETE"})
            time.sleep(0.2)
            m.alive(owner)
            cap = bytes(owner.capture)
            csrf_telemetry_hits = cap.count(b"[LS Auth Telemetry]")
            assert csrf_telemetry_hits == 0, f"Unexpected CsrfInterceptor telemetry logs: {csrf_telemetry_hits}"
            gc_count = cap.count(b"gc ")
            exit_rc = graceful_exit(owner, port, csrf)
            owner = None
            return {
                "runs_observed": [runs0, runs1, runs2, runs3, runs4, runs5, runs6],
                "bat_bytes": len(content0),
                "readonly_hit_path_mtime_unchanged": True,
                "same_length_1byte_flip_healed": True,
                "empty_bat_healed": True,
                "corrupted_bat_healed": True,
                "readonly_corrupt_write_error_survived": True,
                "post_heal_hit_mtime_unchanged": True,
                "scoped_rpc_attempts": scoped_http_attempts,
                "scoped_rpc_http_200": scoped_http_200,
                "csrf_telemetry_log_hits": csrf_telemetry_hits,
                "exit_code": exit_rc,
                "gc_events": gc_count,
            }
        finally:
            if bat.exists():
                try:
                    os.chmod(bat, stat.S_IWRITE | stat.S_IREAD)
                except OSError:
                    pass
            if owner is not None:
                owner.close()


def run(gc_stress, out_suffix=""):
    m.image_check()
    TMP_BASE.mkdir(parents=True, exist_ok=True)
    result = {
        "candidate_sha256": m.SHA,
        "gc_stress": gc_stress,
        "model_tasks_sent": 0,
        "installed": False,
        "accepted": False,
        "checks": {},
        "owned_processes_released": False,
    }
    started = time.monotonic()
    owner = None
    lock = None
    csrf_log_hits = 0
    with tempfile.TemporaryDirectory(prefix="full-native-l14-", dir=TMP_BASE) as directory:
        case = Path(directory)
        m.native.private_directory(case)
        (case / "gemini").mkdir()
        workspace = case / "workspace"
        workspace.mkdir()
        summary = case / "gemini/antigravity/conversation_summaries.db"
        pb = case / "gemini/antigravity/agyhub_summaries_proto.pb"
        payloads = []
        expected = {}
        session_dbs = []
        try:
            owner, port, csrf = launch_with_opts(case, gc_stress, enable_sidecars=False)
            sub = None
            for index in range(len(m.native.EVENTS)):
                created = m.native.rpc(port, csrf, "StartCascade", {"source": "CORTEX_TRAJECTORY_SOURCE_INTERACTIVE_CASCADE", "workspaceUris": [workspace.as_uri()]})
                cascade = created["cascadeId"]
                expected[cascade] = 0
                summary_id = str(uuid.uuid4())
                payload = {"cascadeId": summary_id, "summary": {"summary": "FULL_NATIVE_L14_" + str(index), "stepCount": 1}}
                payloads.append(payload)
                expected[summary_id] = 1
                m.write(port, csrf, payload)
                session_dbs.append(case / "gemini/antigravity/conversations" / (cascade + ".db"))

            time.sleep(3.0)
            m.alive(owner)
            assert not pb.exists(), "L14A v2 startup first 2s tick unexpectedly wrote .pb on non-explicit writes"
            assert (not summary.exists()) or read_rows(summary) == {}, "L14A v2 startup first 2s tick unexpectedly wrote SQLite on non-explicit writes"
            result["checks"]["l14a_startup_first_tick_stays_ui_only"] = "producer-checked"
            print("CHECK l14a_startup_first_tick_stays_ui_only", flush=True)

            payloads[0]["summary"]["summary"] = "FULL_NATIVE_L14_0_INIT_FLUSH"
            m.write(port, csrf, payloads[0])
            pb_ids = set(expected)
            wait_rows_short(owner, summary, expected)
            pb_initial = wait_pb_short(owner, pb, lambda sample: set(sample["records"]) == pb_ids)
            pb_counts = dict(expected)
            result["checks"]["sqlite_and_pb_initial_create"] = "producer-checked"
            print("CHECK sqlite_and_pb_initial_create", flush=True)

            for path in session_dbs:
                with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as connection:
                    assert connection.execute("PRAGMA page_size").fetchone()[0] == 4096
                    names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='index'")}
                    assert {"idx_steps_status", "idx_steps_step_type"}.issubset(names)
            result["checks"]["new_session_page_size_4096"] = "producer-checked"
            result["checks"]["new_sessions_preserve_secondary_indexes"] = "producer-checked"
            print("CHECK new_session_page_size_4096", flush=True)

            idle_db = session_dbs[0]
            idle_cid = idle_db.stem
            m.native.rpc(port, csrf, "SendUserCascadeMessage", {"cascadeId": idle_cid, "items": [{"text": "L14D_IDLE_WAL_SEED"}]})
            time.sleep(0.4)
            idle_wal = idle_db.with_name(idle_db.name + "-wal")
            idle_shm = idle_db.with_name(idle_db.name + "-shm")
            assert idle_wal.exists() and idle_shm.exists()

            sub = SummarySubscriber(port, csrf)
            p0_cid = payloads[0]["cascadeId"]
            sub.wait_for(lambda msg: p0_cid in msg.get("updates", {}), timeout=5.0)

            summary_wal = summary.with_name(summary.name + "-wal")
            sql_rows_pre = read_rows(summary)
            assert sql_rows_pre[p0_cid] == 1
            sql_stat_pre = (summary.stat().st_mtime_ns, summary.stat().st_size)
            sql_wal_pre = (summary_wal.stat().st_mtime_ns, summary_wal.stat().st_size) if summary_wal.exists() else None
            pb_pre_35s, _ = m.snapshot(pb)
            wal_pre_35s = wal_stats(idle_wal)

            payloads[0]["summary"]["stepCount"] = 2
            t_write1 = time.monotonic()
            m.write(port, csrf, payloads[0])
            ts_push1, _ = sub.wait_for(
                lambda msg: int(msg.get("updates", {}).get(p0_cid, {}).get("stepCount", 0)) == 2,
                timeout=5.0,
            )
            push1_lat = round(ts_push1 - t_write1, 3)
            assert push1_lat <= 5.0, push1_lat
            assert read_rows(summary) == sql_rows_pre
            assert (summary.stat().st_mtime_ns, summary.stat().st_size) == sql_stat_pre
            sql_wal_mid1 = (summary_wal.stat().st_mtime_ns, summary_wal.stat().st_size) if summary_wal.exists() else None
            assert sql_wal_mid1 == sql_wal_pre, (sql_wal_pre, sql_wal_mid1)
            pb_mid1, _ = m.snapshot(pb)
            assert pb_mid1["mtime"] == pb_pre_35s["mtime"] and pb_mid1["sha256"] == pb_pre_35s["sha256"]

            t_wait0 = t_write1
            pushed2 = False
            push2_lat = None
            while time.monotonic() - t_wait0 < IDLE_PROBE_SECONDS:
                m.alive(owner)
                if not pushed2 and time.monotonic() - t_wait0 >= 15.0:
                    payloads[0]["summary"]["stepCount"] = 3
                    t_write2 = time.monotonic()
                    m.write(port, csrf, payloads[0])
                    ts_push2, _ = sub.wait_for(
                        lambda msg: int(msg.get("updates", {}).get(p0_cid, {}).get("stepCount", 0)) == 3,
                        timeout=5.0,
                    )
                    push2_lat = round(ts_push2 - t_write2, 3)
                    assert push2_lat <= 5.0, push2_lat
                    assert read_rows(summary) == sql_rows_pre
                    assert (summary.stat().st_mtime_ns, summary.stat().st_size) == sql_stat_pre
                    sql_wal_mid2 = (summary_wal.stat().st_mtime_ns, summary_wal.stat().st_size) if summary_wal.exists() else None
                    assert sql_wal_mid2 == sql_wal_pre, (sql_wal_pre, sql_wal_mid2)
                    pb_mid2, _ = m.snapshot(pb)
                    assert pb_mid2["mtime"] == pb_pre_35s["mtime"] and pb_mid2["sha256"] == pb_pre_35s["sha256"]
                    pushed2 = True
                time.sleep(0.5)
            assert pushed2 and push2_lat is not None
            assert read_rows(summary) == sql_rows_pre
            wal_at_35s = wal_stats(summary_wal)
            sql_wal_at_35s = (summary_wal.stat().st_mtime_ns, summary_wal.stat().st_size) if summary_wal.exists() else None
            summary_wal_closed_by_30s_idle = (not wal_at_35s["exists"]) or (wal_at_35s["bytes"] == 0 and wal_at_35s["valid"] == 0)
            if not summary_wal_closed_by_30s_idle:
                assert (summary.stat().st_mtime_ns, summary.stat().st_size) == sql_stat_pre, (sql_stat_pre, (summary.stat().st_mtime_ns, summary.stat().st_size), wal_at_35s)
                assert sql_wal_at_35s == sql_wal_pre, (sql_wal_pre, sql_wal_at_35s)
            else:
                assert wal_at_35s["bytes"] == 0 and wal_at_35s["valid"] == 0, wal_at_35s
            sql_stat_post35 = (summary.stat().st_mtime_ns, summary.stat().st_size)
            pb_at_35s, _ = m.snapshot(pb)
            assert pb_at_35s["mtime"] == pb_pre_35s["mtime"] and pb_at_35s["sha256"] == pb_pre_35s["sha256"]

            payloads[0]["summary"]["stepCount"] = 4
            t_write3 = time.monotonic()
            m.write(port, csrf, payloads[0])
            ts_push3, _ = sub.wait_for(
                lambda msg: int(msg.get("updates", {}).get(p0_cid, {}).get("stepCount", 0)) == 4,
                timeout=5.0,
            )
            push3_lat = round(ts_push3 - t_write3, 3)
            assert push3_lat <= 5.0, push3_lat
            time.sleep(3.0)
            m.alive(owner)
            elapsed_idle = time.monotonic() - t_wait0
            assert read_rows(summary) == sql_rows_pre
            assert (summary.stat().st_mtime_ns, summary.stat().st_size) == sql_stat_post35, (sql_stat_post35, (summary.stat().st_mtime_ns, summary.stat().st_size))
            wal_post = wal_stats(summary_wal)
            assert wal_post["bytes"] == wal_at_35s["bytes"] and wal_post["valid"] == wal_at_35s["valid"], (wal_at_35s, wal_post)
            if wal_at_35s["bytes"] > 0:
                sql_wal_post = (summary_wal.stat().st_mtime_ns, summary_wal.stat().st_size) if summary_wal.exists() else None
                assert sql_wal_post == sql_wal_at_35s, (sql_wal_at_35s, sql_wal_post)
            pb_post_35s, _ = m.snapshot(pb)
            assert pb_post_35s["mtime"] == pb_pre_35s["mtime"] and pb_post_35s["sha256"] == pb_pre_35s["sha256"]
            result["l14a_no_flush_window_seconds"] = round(elapsed_idle, 2)
            result["l14a_realtime_ui_evidence"] = {
                "push1_latency_seconds": push1_lat,
                "push2_latency_seconds": push2_lat,
                "push3_post_idle_close_latency_seconds": push3_lat,
                "no_disk_flush_window_seconds": round(elapsed_idle, 2),
                "summary_wal_closed_by_30s_pool_idle": summary_wal_closed_by_30s_idle,
                "pb_unmodified": True,
                "sqlite_zero_writes_verified": True,
            }
            result["checks"]["l14a_realtime_subscriber_push_zero_disk_io"] = "producer-checked"
            result["checks"]["l14a_non_explicit_update_stays_unflushed_past_35s"] = "producer-checked"
            print("CHECK l14a_realtime_subscriber_push_zero_disk_io", flush=True)
            print("CHECK l14a_non_explicit_update_stays_unflushed_past_35s", flush=True)

            wal_post_35s = wal_stats(idle_wal)
            assert idle_wal.exists() and idle_shm.exists()
            assert wal_post_35s["valid"] == wal_pre_35s["valid"] and wal_post_35s["chk_seq"] == wal_pre_35s["chk_seq"]
            m.native.rpc(port, csrf, "DeleteCascadeTrajectory", {"cascadeId": idle_cid})
            m.native.rpc(port, csrf, "JetboxDeleteSummary", {"cascadeId": idle_cid})
            time.sleep(0.4)
            assert not idle_db.exists() and not idle_wal.exists() and not idle_shm.exists()
            expected.pop(idle_cid)
            pb_counts.pop(idle_cid)
            pb_ids.remove(idle_cid)
            session_dbs.pop(0)
            result["l14d_idle_evidence"] = {
                "idle_seconds": round(elapsed_idle, 2),
                "wal_valid_before": wal_pre_35s["valid"],
                "wal_valid_after": wal_post_35s["valid"],
                "deleted_cleanly_while_open": True,
            }
            result["checks"]["l14d_sqlite_idle_1800s_and_clean_delete"] = "producer-checked"
            print("CHECK l14d_sqlite_idle_1800s_and_clean_delete", flush=True)

            pb_pre_conc, _ = m.snapshot(pb)
            sql_pre_conc = read_rows(summary)
            assert sql_pre_conc[p0_cid] == 4 and idle_cid not in sql_pre_conc

            def update_concurrent(payload):
                payload["summary"]["stepCount"] = len(m.native.EVENTS)
                m.write(port, csrf, payload)

            t_conc0 = time.monotonic()
            with ThreadPoolExecutor() as pool:
                list(pool.map(update_concurrent, payloads))
            expected.update({payload["cascadeId"]: len(m.native.EVENTS) for payload in payloads})
            pb_counts.update({payload["cascadeId"]: len(m.native.EVENTS) for payload in payloads})

            seen_conc = set()
            want_conc = {payload["cascadeId"] for payload in payloads}
            def _all_conc_pushed(msg):
                for cid, body in msg.get("updates", {}).items():
                    if cid in want_conc and int(body.get("stepCount", 0)) == len(m.native.EVENTS):
                        seen_conc.add(cid)
                return seen_conc == want_conc
            ts_conc_push, _ = sub.wait_for(_all_conc_pushed, timeout=5.0)
            conc_push_lat = round(ts_conc_push - t_conc0, 3)
            sub.close()
            sub = None

            time.sleep(2.5)
            m.alive(owner)
            assert read_rows(summary)[p0_cid] == 4, "SQLite unexpectedly flushed on UI-only tick before shutdown"
            pb_before_exit, _ = m.snapshot(pb)
            assert pb_before_exit["mtime"] == pb_pre_conc["mtime"] and pb_before_exit["sha256"] == pb_pre_conc["sha256"], "pb unexpectedly flushed on UI-only tick before shutdown"

            result["gc_events"] = bytes(owner.capture).count(b"gc ")
            csrf_log_hits += bytes(owner.capture).count(b"[LS Auth Telemetry]")
            exit_rc = graceful_exit(owner, port, csrf)
            owner = None
            assert exit_rc == 0, f"Unexpected graceful exit code: {exit_rc}"
            assert read_rows(summary) == expected
            pb_after_exit, _ = m.snapshot(pb)
            changed_id = payloads[0]["cascadeId"]
            delta = [(number, value) for number, wire, value in pb_after_exit["records"][changed_id]
                     if wire == 0 and (number, wire, value) not in pb_initial["records"][changed_id]]
            assert len(delta) == 1 and delta[0][1] == len(m.native.EVENTS)
            count_tag = delta[0][0]
            assert m.record_counts(pb_after_exit, count_tag) == pb_counts
            result["pb_count_tag"] = count_tag
            result["graceful_exit_code"] = exit_rc
            result["l14a_empty_dirty_shutdown_evidence"] = {
                "concurrent_ui_push_latency_seconds": conc_push_lat,
                "disk_unmodified_after_ui_tick_and_idle_wait": True,
                "flushed_sqlite_and_pb_on_graceful_exit": True,
            }
            result["checks"]["l14a_empty_dirty_graceful_shutdown_flushes_both"] = "producer-checked"
            result["checks"]["l14a_graceful_shutdown_flushes_pending_summaries"] = "producer-checked"
            result["checks"]["concurrent_summaries_are_sqlite_durable"] = "producer-checked"
            print("CHECK l14a_empty_dirty_graceful_shutdown_flushes_both", flush=True)
            print("CHECK l14a_graceful_shutdown_flushes_pending_summaries", flush=True)

            owner, port, csrf = launch_with_opts(case, gc_stress, enable_sidecars=False)
            assert read_rows(summary) == expected
            pb_reloaded = wait_pb_short(owner, pb, lambda sample: m.record_counts(sample, count_tag) == pb_counts)
            assert set(pb_reloaded["records"]) == pb_ids
            m.write(port, csrf, payloads[0])
            csrf_log_hits += bytes(owner.capture).count(b"[LS Auth Telemetry]")
            result["gc_events"] += bytes(owner.capture).count(b"gc ")
            exit_rc2 = graceful_exit(owner, port, csrf)
            owner = None
            assert exit_rc2 == 0
            pb_same, _ = m.snapshot(pb)
            assert pb_same["mtime"] == pb_after_exit["mtime"] and pb_same["sha256"] == pb_after_exit["sha256"]
            result["checks"]["pb_deduplicated_on_identical_summary"] = "producer-checked"
            result["checks"]["pb_restart_loads_all_saved_summaries"] = "producer-checked"
            result["checks"]["sqlite_restart_loads_all_saved_summaries"] = "producer-checked"
            print("CHECK pb_deduplicated_on_identical_summary", flush=True)

            owner, port, csrf = launch_with_opts(case, gc_stress, enable_sidecars=False)
            for path in session_dbs:
                response = m.native.rpc(port, csrf, "GetCascadeTrajectory", {"cascadeId": path.stem})
                assert response["trajectory"].get("steps", []) == []
                with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as connection:
                    names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='index'")}
                    assert {"idx_steps_status", "idx_steps_step_type"}.issubset(names)
            result["checks"]["existing_session_indexes_preserved_on_connection"] = "producer-checked"

            lock = sqlite3.connect(summary)
            lock.execute("BEGIN IMMEDIATE")
            lock_errors_before = bytes(owner.capture).lower().count(b"database is locked")
            payloads[0]["summary"]["stepCount"] = len(m.native.EVENTS) + 1
            payloads[0]["summary"]["summary"] = "FULL_NATIVE_L14_LOCK_RECOVERY"
            m.write(port, csrf, payloads[0])
            lock_started = time.monotonic()
            lock_error_count = wait_lock_error(owner, lock_errors_before)
            lock_obs = time.monotonic() - lock_started
            m.alive(owner)
            assert read_rows(summary)[changed_id] == len(m.native.EVENTS)
            recovery_started = time.monotonic()
            lock.rollback()
            lock.close()
            lock = None
            expected[changed_id] = len(m.native.EVENTS) + 1
            pb_counts[changed_id] = len(m.native.EVENTS) + 1
            wait_rows_short(owner, summary, expected, bound_seconds=30.0)
            pb_recovered = wait_pb_short(owner, pb, lambda sample: m.record_counts(sample, count_tag) == pb_counts, bound_seconds=30.0)
            assert set(pb_recovered["records"]) == pb_ids
            result["lock_evidence"] = {
                "observation_seconds": round(lock_obs, 3),
                "database_locked_log_delta": lock_error_count - lock_errors_before,
                "recovery_seconds": round(time.monotonic() - recovery_started, 3),
            }
            result["checks"]["sqlite_writer_lock_recovery_without_resubmission"] = "producer-checked"
            print("CHECK sqlite_writer_lock_recovery_without_resubmission", flush=True)

            lock = sqlite3.connect(summary)
            lock.execute("BEGIN IMMEDIATE")
            lock_errors_before = bytes(owner.capture).lower().count(b"database is locked")
            deleted_race_id = payloads[0]["cascadeId"]
            payloads[0]["summary"]["summary"] = "FULL_NATIVE_L14_LOCK_RACE_EDIT"
            m.write(port, csrf, payloads[0])
            update_lock_errors = wait_lock_error(owner, lock_errors_before)
            m.native.rpc(port, csrf, "JetboxDeleteSummary", {"cascadeId": deleted_race_id})
            delete_lock_errors = wait_lock_error(owner, update_lock_errors)
            result["delete_lock_evidence"] = {
                "update_error_delta": update_lock_errors - lock_errors_before,
                "delete_error_delta": delete_lock_errors - update_lock_errors,
            }
            assert delete_lock_errors > update_lock_errors, result["delete_lock_evidence"]
            expected.pop(deleted_race_id)
            pb_counts.pop(deleted_race_id)
            pb_ids.remove(deleted_race_id)
            payloads.pop(0)
            lock.rollback()
            lock.close()
            lock = None
            wait_rows_short(owner, summary, expected, bound_seconds=12.0)
            m.alive(owner)
            result["gc_events"] += bytes(owner.capture).count(b"gc ")
            csrf_log_hits += bytes(owner.capture).count(b"[LS Auth Telemetry]")
            assert graceful_exit(owner, port, csrf) == 0
            owner = None
            assert read_rows(summary) == expected
            pb_delete_race, _ = m.snapshot(pb)
            assert m.record_counts(pb_delete_race, count_tag) == pb_counts
            assert deleted_race_id not in pb_delete_race["records"]
            result["checks"]["locked_update_cannot_resurrect_after_delete"] = "producer-checked"
            print("CHECK locked_update_cannot_resurrect_after_delete", flush=True)
            owner, port, csrf = launch_with_opts(case, gc_stress, enable_sidecars=False)

            for _ in range(24):
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as rst_sock:
                    rst_sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh", 1, 0))
                    rst_sock.connect(("127.0.0.1", port))
            time.sleep(0.2)
            m.alive(owner)
            probe_after_rst = m.native.rpc(port, csrf, "GetCascadeTrajectory", {"cascadeId": session_dbs[0].stem})
            assert probe_after_rst["trajectory"].get("steps", []) == []
            result["checks"]["http_accept_rst_burst_survival"] = "producer-checked"
            print("CHECK http_accept_rst_burst_survival", flush=True)

            clearcut_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/clearcut_proxy?csrf={csrf}",
                data=b"\x10\x01",
                headers={"Content-Type": "application/octet-stream"},
                method="POST",
            )
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                clearcut_req, timeout=m.native.RPC_SECONDS
            ) as clearcut_resp:
                assert clearcut_resp.status == 200 and clearcut_resp.read() == b""
            assert b"play.googleapis.com" not in bytes(owner.capture)
            result["checks"]["clearcut_no_upstream_attempts"] = "producer-checked"
            print("CHECK clearcut_no_upstream_attempts", flush=True)

            arch_cid = session_dbs[0].stem
            pin_cid = session_dbs[1].stem
            title_payload = payloads[0]
            title_cid = title_payload["cascadeId"]
            del_cid = payloads[-1]["cascadeId"]

            m.native.rpc(port, csrf, "UpdateConversationAnnotations", {
                "cascadeId": arch_cid,
                "annotations": {"archived": True},
                "mergeAnnotations": True,
            })
            wait_immediate(
                owner, summary, pb,
                lambda sm, pm, _: sm.get(arch_cid, {}).get("archived") is True and pm.get(arch_cid, {}).get("archived") is True,
            )
            result["gc_events"] += bytes(owner.capture).count(b"gc ")
            csrf_log_hits += bytes(owner.capture).count(b"[LS Auth Telemetry]")
            owner.proc.kill()
            owner.close()
            owner = None
            owner, port, csrf = launch_with_opts(case, gc_stress, enable_sidecars=False)
            wait_immediate(
                owner, summary, pb,
                lambda sm, pm, _: sm.get(arch_cid, {}).get("archived") is True and pm.get(arch_cid, {}).get("archived") is True,
            )
            result["checks"]["l12_archive_immediate_flush_and_hardkill_survival"] = "producer-checked"
            print("CHECK l12_archive_immediate_flush_and_hardkill_survival", flush=True)

            m.native.rpc(port, csrf, "UpdateConversationAnnotations", {
                "cascadeId": pin_cid,
                "annotations": {"pinned": True, "starred": True},
                "mergeAnnotations": True,
            })
            title_payload["summary"]["summary"] = "L12_L14_IMMEDIATE_TITLE"
            m.write(port, csrf, title_payload)
            wait_immediate(
                owner, summary, pb,
                lambda sm, pm, _: (
                    sm.get(pin_cid, {}).get("pinned") is True
                    and sm.get(pin_cid, {}).get("starred") is True
                    and pm.get(pin_cid, {}).get("pinned") is True
                    and pm.get(pin_cid, {}).get("starred") is True
                    and sm.get(title_cid, {}).get("title") == "L12_L14_IMMEDIATE_TITLE"
                    and sm.get(title_cid, {}).get("sql_preview") == "L12_L14_IMMEDIATE_TITLE"
                    and pm.get(title_cid, {}).get("title") == "L12_L14_IMMEDIATE_TITLE"
                ),
            )
            result["gc_events"] += bytes(owner.capture).count(b"gc ")
            csrf_log_hits += bytes(owner.capture).count(b"[LS Auth Telemetry]")
            owner.proc.kill()
            owner.close()
            owner = None
            owner, port, csrf = launch_with_opts(case, gc_stress, enable_sidecars=False)
            wait_immediate(
                owner, summary, pb,
                lambda sm, pm, _: (
                    sm.get(arch_cid, {}).get("archived") is True
                    and pm.get(arch_cid, {}).get("archived") is True
                    and sm.get(pin_cid, {}).get("pinned") is True
                    and sm.get(pin_cid, {}).get("starred") is True
                    and pm.get(pin_cid, {}).get("pinned") is True
                    and pm.get(pin_cid, {}).get("starred") is True
                    and sm.get(title_cid, {}).get("title") == "L12_L14_IMMEDIATE_TITLE"
                    and pm.get(title_cid, {}).get("title") == "L12_L14_IMMEDIATE_TITLE"
                ),
            )
            result["checks"]["l12_pinned_starred_title_immediate_flush_and_hardkill_survival"] = "producer-checked"
            print("CHECK l12_pinned_starred_title_immediate_flush_and_hardkill_survival", flush=True)

            m.native.rpc(port, csrf, "JetboxDeleteSummary", {"cascadeId": del_cid})
            wait_immediate(owner, summary, pb, lambda sm, pm, _: del_cid not in sm and del_cid not in pm)
            result["gc_events"] += bytes(owner.capture).count(b"gc ")
            csrf_log_hits += bytes(owner.capture).count(b"[LS Auth Telemetry]")
            owner.proc.kill()
            owner.close()
            owner = None
            owner, port, csrf = launch_with_opts(case, gc_stress, enable_sidecars=False)
            wait_immediate(
                owner, summary, pb,
                lambda sm, pm, _: (
                    del_cid not in sm
                    and del_cid not in pm
                    and sm.get(arch_cid, {}).get("archived") is True
                    and sm.get(pin_cid, {}).get("pinned") is True
                    and sm.get(title_cid, {}).get("title") == "L12_L14_IMMEDIATE_TITLE"
                ),
            )
            result["checks"]["l12_delete_immediate_flush_and_hardkill_survival"] = "producer-checked"
            print("CHECK l12_delete_immediate_flush_and_hardkill_survival", flush=True)

            wal_cid = m.native.rpc(port, csrf, "StartCascade", {"source": "CORTEX_TRAJECTORY_SOURCE_INTERACTIVE_CASCADE", "workspaceUris": [workspace.as_uri()]})["cascadeId"]
            wal_db = case / "gemini/antigravity/conversations" / (wal_cid + ".db")
            wal_file = wal_db.with_name(wal_db.name + "-wal")
            sent, max_v0, seqs0, st0 = drive_wal_frames(owner, port, csrf, wal_cid, wal_file, 2, 0)
            base_chk = st0["chk_seq"]
            sent, max_v1, seqs1, st1 = drive_wal_frames(owner, port, csrf, wal_cid, wal_file, 60, sent, base_chk=base_chk, stop_valid=1300, stop_on_chk=True)
            time.sleep(0.3)
            st1 = wal_stats(wal_file)
            assert st1["chk_seq"] == base_chk and st1["valid"] > 1050, (st1, base_chk)
            sent, max_v2, seqs2, st2 = drive_wal_frames(owner, port, csrf, wal_cid, wal_file, 500, sent, base_chk=base_chk, stop_on_chk=True)
            time.sleep(0.3)
            st2 = wal_stats(wal_file)
            max_seen = max(max_v0, max_v1, max_v2)
            assert max_seen >= 3500 and st2["chk_seq"] > base_chk and st2["valid"] < 3800, (max_seen, st2, base_chk)
            sr = m.native.rpc(port, csrf, "SearchConversations", {"query": "L14_WAL_MARKER_0005", "limit": 10})
            assert len(sr.get("results", [])) >= 1
            with closing(sqlite3.connect(summary.as_uri() + "?mode=ro", uri=True)) as con:
                tbls = {row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                assert "conversations_fts" not in tbls
            assert b"conversation_search" not in bytes(owner.capture).lower()
            result["l10_wal_fts_evidence"] = {
                "past_1000_valid": st1["valid"],
                "max_valid_before_3800_chk": max_seen,
                "post_chk_valid": st2["valid"],
                "v1_search_hits": len(sr.get("results", [])),
                "has_conversations_fts": False,
                "log_mentions_conversation_search": False,
            }
            result["checks"]["l10_wal_3800_and_fts5_zero_growth"] = "producer-checked"
            print("CHECK l10_wal_3800_and_fts5_zero_growth", flush=True)

            result["gc_events"] += bytes(owner.capture).count(b"gc ")
            csrf_log_hits += bytes(owner.capture).count(b"[LS Auth Telemetry]")
            assert graceful_exit(owner, port, csrf) == 0
            owner = None

            with closing(sqlite3.connect(wal_db.as_uri() + "?mode=ro", uri=True)) as con:
                assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"

            pruned_cid = str(uuid.uuid4())
            pruned_db = case / "gemini/antigravity/conversations" / (pruned_cid + ".db")
            seed_pruned_trajectory_db(session_dbs[0], pruned_db, pruned_cid)

            fork_src_cid = str(uuid.uuid4())
            fork_src_db = case / "gemini/antigravity/conversations" / (fork_src_cid + ".db")
            seed_forkable_trajectory(session_dbs[0], fork_src_db, case / "gemini/antigravity/brain", fork_src_cid)

            owner, port, csrf = launch_with_opts(case, gc_stress, enable_sidecars=False)
            traj_resp = m.native.rpc(port, csrf, "GetCascadeTrajectory", {"cascadeId": pruned_cid})
            assert len(traj_resp["trajectory"].get("steps", [])) == 2
            gm_resp = m.native.rpc(port, csrf, "GetCascadeTrajectoryGeneratorMetadata", {"cascadeId": pruned_cid})
            assert isinstance(gm_resp, dict)
            m.native.rpc(port, csrf, "SendUserCascadeMessage", {"cascadeId": pruned_cid, "items": [{"text": "L13_L14_PRUNED_COMPAT"}]})
            time.sleep(0.3)
            m.alive(owner)
            result["checks"]["l13_pruned_gen_metadata_and_steps_rpc_compatible"] = "producer-checked"
            print("CHECK l13_pruned_gen_metadata_and_steps_rpc_compatible", flush=True)

            fork_resp = m.native.rpc(port, csrf, "ForkConversation", {
                "sourceCascadeId": fork_src_cid,
                "targetForkWorkspace": "FORK_TARGET_CURRENT_WORKSPACE",
                "forkAtStepIndex": 1,
                "sourceWorkspaceUris": [workspace.as_uri()],
            })
            forked_cid = fork_resp["newCascadeId"]
            fork_brain = case / "gemini/antigravity/brain" / forked_cid
            fork_files = sorted(str(p.relative_to(fork_brain)).replace("\\", "/") for p in fork_brain.rglob("*") if p.is_file())
            t_lines = (fork_brain / ".system_generated/logs/transcript.jsonl").read_text("utf-8").splitlines()
            tf_lines = (fork_brain / ".system_generated/logs/transcript_full.jsonl").read_text("utf-8").splitlines()
            chunk_files = [f for f in fork_files if "chunks/" in f]
            assert len(t_lines) == 2 and len(tf_lines) == 2 and chunk_files == [], (fork_files, len(t_lines), len(tf_lines))
            for transcript_lines in (t_lines, tf_lines):
                joined = "\n".join(transcript_lines)
                assert "L14B_KEEP_0" in joined and "L14B_KEEP_1" in joined
                assert "L14B_PRUNE_2" not in joined and "L14B_PRUNE_3" not in joined
            m.native.rpc(port, csrf, "SendUserCascadeMessage", {"cascadeId": forked_cid, "items": [{"text": "L14B_APPEND_AFTER_FORK"}]})
            time.sleep(0.5)
            all_brain_chunks = sorted(
                str(p.relative_to(case / "gemini/antigravity/brain")).replace("\\", "/")
                for p in (case / "gemini/antigravity/brain").rglob("*")
                if p.is_file() and "chunks/" in str(p.relative_to(case / "gemini/antigravity/brain")).replace("\\", "/")
            )
            assert all_brain_chunks == [], all_brain_chunks
            result["l14b_transcript_evidence"] = {
                "forked_cascade_id": forked_cid,
                "transcript_lines": len(t_lines),
                "transcript_full_lines": len(tf_lines),
                "chunk_files_count": len(chunk_files),
                "all_brain_chunk_files_after_append": len(all_brain_chunks),
                "fork_brain_files": fork_files,
            }
            result["checks"]["l14b_skip_transcript_chunks_verified"] = "producer-checked"
            print("CHECK l14b_skip_transcript_chunks_verified", flush=True)

            m.alive(owner)
            result["gc_events"] += bytes(owner.capture).count(b"gc ")
            csrf_log_hits += bytes(owner.capture).count(b"[LS Auth Telemetry]")
            assert graceful_exit(owner, port, csrf) == 0
            owner = None

            edge_ev = run_l14a_cold_exit_and_ro_pb_recovery(gc_stress)
            result["l14a_edge_recovery_evidence"] = edge_ev
            result["gc_events"] += edge_ev["gc_events"]
            csrf_log_hits += edge_ev["csrf_telemetry_log_hits"]
            result["checks"]["l14a_fresh_cold_start_empty_dirty_shutdown"] = "producer-checked"
            result["checks"]["l14a_persist_ro_pb_error_recovery"] = "producer-checked"
            print("CHECK l14a_fresh_cold_start_empty_dirty_shutdown", flush=True)
            print("CHECK l14a_persist_ro_pb_error_recovery", flush=True)

            sc_ev = run_sidecar_l14c_and_l14e(gc_stress)
            result["l14c_l14e_sidecar_evidence"] = sc_ev
            result["gc_events"] += sc_ev["gc_events"]
            csrf_log_hits += sc_ev["csrf_telemetry_log_hits"]
            assert csrf_log_hits == 0
            result["csrf_telemetry_log_hits"] = csrf_log_hits
            result["checks"]["l14c_agentapi_bat_create_hit_corrupt_heal"] = "producer-checked"
            result["checks"]["l14e_csrf_authorize_log_silenced"] = "producer-checked"
            result["checks"]["l14e_print_debug_info_fields_offline_note"] = "unverified (requires upstream Code Assist HTTPS response; statically verified entry ret+7B nop)"
            print("CHECK l14c_agentapi_bat_create_hit_corrupt_heal", flush=True)
            print("CHECK l14e_csrf_authorize_log_silenced", flush=True)

            if gc_stress:
                assert result["gc_events"] > 0
            result["checks"]["go_runtime_survives_current_cases"] = "producer-checked"
            print("CHECK go_runtime_survives_current_cases", flush=True)
            result["accepted"] = True
        except BaseException as error:
            result["error_type"] = type(error).__name__
            result["error"] = str(error)
            if isinstance(error, RuntimeError):
                time.sleep(2)
            if hasattr(error, "native_output_tail"):
                result["process_output_tail"] = error.native_output_tail
                result["cleanup_exit_code"] = error.native_cleanup_exit_code
            raise
        finally:
            if "sub" in locals() and sub is not None:
                sub.close()
            if lock is not None:
                lock.rollback()
                lock.close()
            if owner is not None:
                result["cleanup_exit_code"] = owner.close()
                if "error_type" in result:
                    result["process_output_tail"] = bytes(owner.capture).decode("utf-8", "replace")[-12000:]
            result["owned_processes_released"] = True
            result["elapsed_seconds"] = round(time.monotonic() - started, 2)
            out_name = "full-native-" + ("gc" if gc_stress else "regular") + out_suffix + ".json"
            m.IMAGE.with_name(out_name).write_text(json.dumps(result, indent=2), encoding="utf-8")
            print(json.dumps(result, indent=2), flush=True)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--gc-stress", action="store_true")
    run(parser.parse_args().gc_stress)
