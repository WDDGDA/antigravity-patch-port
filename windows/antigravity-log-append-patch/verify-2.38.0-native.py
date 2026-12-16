import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import importlib.util
import json
from pathlib import Path
import socket
import sqlite3
import struct
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("native_support", ROOT / "verify-2.21.1-summary-native.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
m.IMAGE = ROOT / "build-2.38.0/language_server.candidate-pagesize.exe"
m.SHA = "eb8d5d4c8331a41e14503f469b2c41dbe220517c74c08271f93e0b21cdba2b7f"
m.SIZE = 219926168
m.VERSION = "2.38.0"
TICKER_SECONDS = int.from_bytes(bytes.fromhex("00ac23fc06000000"), "little") / 1_000_000_000
OBSERVATION_SECONDS = max(m.native.RPC_SECONDS, int(TICKER_SECONDS * 2 + 20))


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
            raise TimeoutError(f"Layer 12 immediate flush did not complete within {bound_seconds}s")
        time.sleep(0.05)


def wait_rows(owner, path, expected, observation_seconds=None):
    deadline = time.monotonic() + (OBSERVATION_SECONDS if observation_seconds is None else observation_seconds)
    while True:
        m.alive(owner)
        if path.exists() and read_rows(path) == expected:
            return
        if time.monotonic() >= deadline:
            raise TimeoutError("The SQLite observation window elapsed before the submitted summaries matched: " + repr(read_rows(path)))
        owner.output_event.wait(min(TICKER_SECONDS, deadline - time.monotonic()))
        owner.output_event.clear()


def wait_pb(owner, path, predicate):
    deadline = time.monotonic() + OBSERVATION_SECONDS
    last_sample = None
    while True:
        m.alive(owner)
        if path.exists():
            last_sample, _ = m.snapshot(path)
            if predicate(last_sample):
                return last_sample
        if time.monotonic() >= deadline:
            detail = None if last_sample is None else {"record_count": len(last_sample["records"]),
                                                       "record_keys": sorted(last_sample["records"]),
                                                       "sha256": last_sample["sha256"]}
            raise TimeoutError("The existing RPC window elapsed before the protobuf snapshot matched the expected records: " + repr(detail))
        time.sleep(1)


def wait_lock_error(owner, previous_count):
    deadline = time.monotonic() + OBSERVATION_SECONDS
    while True:
        m.alive(owner)
        count = bytes(owner.capture).lower().count(b"database is locked")
        if count > previous_count:
            return count
        if time.monotonic() >= deadline:
            raise TimeoutError("No new SQLite lock error appeared in the observation window.")
        time.sleep(1)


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


def run(gc_stress):
    m.image_check()
    result = {"candidate_sha256": m.SHA, "gc_stress": gc_stress, "model_tasks_sent": 0, "installed": False, "accepted": False, "checks": {}, "owned_processes_released": False}
    started = time.monotonic()
    owner = None
    lock = None
    with tempfile.TemporaryDirectory(prefix="full-native-", dir=m.IMAGE.parent) as directory:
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
            owner, port, csrf = m.launch(case, gc_stress)
            for index in range(len(m.native.EVENTS)):
                created = m.native.rpc(port, csrf, "StartCascade", {"source": "CORTEX_TRAJECTORY_SOURCE_INTERACTIVE_CASCADE", "workspaceUris": [workspace.as_uri()]})
                cascade = created["cascadeId"]
                expected[cascade] = 0
                summary_id = str(uuid.uuid4())
                payload = {"cascadeId": summary_id, "summary": {"summary": "FULL_NATIVE_" + str(index), "stepCount": 1}}
                payloads.append(payload)
                expected[summary_id] = 1
                m.write(port, csrf, payload)
                session_dbs.append(case / "gemini/antigravity/conversations" / (cascade + ".db"))
            wait_rows(owner, summary, expected)
            pb_ids = set(expected)
            pb_initial = wait_pb(owner, pb, lambda sample: set(sample["records"]) == pb_ids)
            pb_counts = dict(expected)
            result["checks"]["sqlite_and_pb_initial_create"] = "producer-checked"
            print("CHECK sqlite_and_pb_initial_create", flush=True)
            m.write(port, csrf, payloads[0])
            time.sleep(TICKER_SECONDS * 2 + 1)
            m.alive(owner)
            pb_same, _ = m.snapshot(pb)
            assert pb_same["mtime"] == pb_initial["mtime"]
            assert pb_same["sha256"] == pb_initial["sha256"] and pb_same["records"] == pb_initial["records"]
            result["pb_dedup_observation_seconds"] = TICKER_SECONDS * 2 + 1
            result["checks"]["pb_deduplicated_on_identical_summary"] = "producer-checked"
            print("CHECK pb_deduplicated_on_identical_summary", flush=True)
            for path in session_dbs:
                with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as connection:
                    assert connection.execute("PRAGMA page_size").fetchone()[0] == 4096
                    names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='index'")}
                    assert {"idx_steps_status", "idx_steps_step_type"}.issubset(names)
            result["checks"]["new_session_page_size_4096"] = "producer-checked"
            print("CHECK new_session_page_size_4096", flush=True)
            result["checks"]["new_sessions_preserve_secondary_indexes"] = "producer-checked"
            print("CHECK new_sessions_preserve_secondary_indexes", flush=True)
            payloads[0]["summary"]["stepCount"] = 2
            expected[payloads[0]["cascadeId"]] = 2
            m.write(port, csrf, payloads[0])
            wait_rows(owner, summary, expected)
            pb_changed = wait_pb(owner, pb, lambda sample: sample["sha256"] != pb_same["sha256"])
            changed_id = payloads[0]["cascadeId"]
            old_fields = pb_initial["records"][changed_id]
            new_fields = pb_changed["records"][changed_id]
            delta = [(number, value) for number, wire, value in new_fields if wire == 0 and (number, wire, value) not in old_fields]
            assert len(delta) == 1 and delta[0][1] == 2
            count_tag = delta[0][0]
            initial_pb_counts = dict(pb_counts)
            pb_counts[changed_id] = 2
            assert m.record_counts(pb_initial, count_tag) == initial_pb_counts
            assert m.record_counts(pb_changed, count_tag) == pb_counts
            result["pb_count_tag"] = count_tag
            result["checks"]["changed_summary_is_sqlite_and_pb_durable"] = "producer-checked"
            print("CHECK changed_summary_is_sqlite_and_pb_durable", flush=True)
            lock = sqlite3.connect(summary)
            lock.execute("BEGIN IMMEDIATE")
            lock_errors_before = bytes(owner.capture).lower().count(b"database is locked")
            payloads[0]["summary"]["stepCount"] = 3
            m.write(port, csrf, payloads[0])
            lock_started = time.monotonic()
            lock_error_count = wait_lock_error(owner, lock_errors_before)
            lock_observation_seconds = time.monotonic() - lock_started
            m.alive(owner)
            assert read_rows(summary) == expected
            pb_locked, _ = m.snapshot(pb)
            assert set(pb_locked["records"]) == pb_ids
            lock_error_delta = lock_error_count - lock_errors_before
            result["lock_evidence"] = {"observation_seconds": lock_observation_seconds,
                                       "database_locked_log_delta": lock_error_delta,
                                       "sqlite_step_count_while_locked": 2,
                                       "pb_step_count_while_locked": m.record_counts(pb_locked, count_tag)[changed_id],
                                       "pb_sha256_while_locked": pb_locked["sha256"]}
            assert lock_error_delta > 0, result["lock_evidence"]
            recovery_started = time.monotonic()
            lock.rollback()
            lock.close()
            lock = None
            expected[payloads[0]["cascadeId"]] = 3
            pb_counts[payloads[0]["cascadeId"]] = 3
            wait_rows(owner, summary, expected, observation_seconds=120)
            result["lock_evidence"]["recovery_seconds"] = time.monotonic() - recovery_started
            result["lock_evidence"]["recovery_observation_bound_seconds"] = 120
            pb_recovered = wait_pb(owner, pb, lambda sample: m.record_counts(sample, count_tag) == pb_counts)
            assert set(pb_recovered["records"]) == pb_ids
            result["checks"]["sqlite_writer_lock_recovery_without_resubmission"] = "producer-checked"
            print("CHECK sqlite_writer_lock_recovery_without_resubmission", flush=True)

            def update(payload):
                payload["summary"]["stepCount"] = len(m.native.EVENTS)
                m.write(port, csrf, payload)

            with ThreadPoolExecutor() as pool:
                list(pool.map(update, payloads))
            expected.update({payload["cascadeId"]: len(m.native.EVENTS) for payload in payloads})
            pb_counts.update({payload["cascadeId"]: len(m.native.EVENTS) for payload in payloads})
            wait_rows(owner, summary, expected)
            pb_concurrent = wait_pb(owner, pb, lambda sample: m.record_counts(sample, count_tag) == pb_counts)
            assert set(pb_concurrent["records"]) == pb_ids
            result["checks"]["concurrent_summaries_are_sqlite_durable"] = "producer-checked"
            print("CHECK concurrent_summaries_are_sqlite_durable", flush=True)
            result["gc_events"] = bytes(owner.capture).count(b"gc ")
            result["cleanup_exit_code_before_restart"] = owner.close()
            owner = None

            owner, port, csrf = m.launch(case, gc_stress)
            loaded = read_rows(summary)
            assert loaded == expected
            pb_reloaded = wait_pb(owner, pb, lambda sample: m.record_counts(sample, count_tag) == pb_counts)
            assert set(pb_reloaded["records"]) == pb_ids
            result["checks"]["pb_restart_loads_all_saved_summaries"] = "producer-checked"
            for path in session_dbs:
                response = m.native.rpc(port, csrf, "GetCascadeTrajectory", {"cascadeId": path.stem})
                assert response["trajectory"].get("steps", []) == []
                expected[path.stem] = 0
                with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as connection:
                    names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='index'")}
                    assert {"idx_steps_status", "idx_steps_step_type"}.issubset(names)
            result["checks"]["existing_session_indexes_preserved_on_connection"] = "producer-checked"
            print("CHECK existing_session_indexes_preserved_on_connection", flush=True)
            result["checks"]["sqlite_restart_loads_all_saved_summaries"] = "producer-checked"
            print("CHECK sqlite_restart_loads_all_saved_summaries", flush=True)

            wait_rows(owner, summary, expected)
            pb_reconciled = wait_pb(owner, pb, lambda sample: m.record_counts(sample, count_tag) == pb_counts)
            assert set(pb_reconciled["records"]) == pb_ids
            result["checks"]["loaded_empty_trajectories_reconcile_summary_counts"] = "producer-checked"
            print("CHECK loaded_empty_trajectories_reconcile_summary_counts", flush=True)
            deleted = payloads.pop()
            m.native.rpc(port, csrf, "JetboxDeleteSummary", {"cascadeId": deleted["cascadeId"]})
            expected.pop(deleted["cascadeId"])
            pb_counts.pop(deleted["cascadeId"])
            wait_rows(owner, summary, expected)
            pb_deleted = wait_pb(owner, pb, lambda sample: m.record_counts(sample, count_tag) == pb_counts)
            assert deleted["cascadeId"] not in pb_deleted["records"]
            assert set(pb_deleted["records"]) == pb_ids - {deleted["cascadeId"]}
            assert pb_deleted["sha256"] != pb_reconciled["sha256"]
            result["checks"]["sqlite_summary_delete_is_durable"] = "producer-checked"
            result["checks"]["pb_summary_delete_is_durable"] = "producer-checked"
            print("CHECK sqlite_summary_delete_is_durable", flush=True)
            lock = sqlite3.connect(summary)
            lock.execute("BEGIN IMMEDIATE")
            lock_errors_before = bytes(owner.capture).lower().count(b"database is locked")
            payloads[0]["summary"]["stepCount"] = len(m.native.EVENTS) + 1
            m.write(port, csrf, payloads[0])
            update_lock_errors = wait_lock_error(owner, lock_errors_before)
            deleted_race_id = payloads[0]["cascadeId"]
            m.native.rpc(port, csrf, "JetboxDeleteSummary", {"cascadeId": deleted_race_id})
            delete_lock_errors = wait_lock_error(owner, update_lock_errors)
            result["delete_lock_evidence"] = {"update_error_delta": update_lock_errors - lock_errors_before,
                                              "delete_error_delta": delete_lock_errors - update_lock_errors}
            assert delete_lock_errors > update_lock_errors, result["delete_lock_evidence"]
            expected.pop(deleted_race_id)
            pb_counts.pop(deleted_race_id)
            payloads.pop(0)
            lock.rollback()
            lock.close()
            lock = None
            wait_rows(owner, summary, expected)
            pb_delete_race = wait_pb(owner, pb, lambda sample: m.record_counts(sample, count_tag) == pb_counts)
            assert deleted_race_id not in pb_delete_race["records"]
            assert set(pb_delete_race["records"]) == set(pb_counts)
            result["checks"]["locked_update_cannot_resurrect_after_delete"] = "producer-checked"
            print("CHECK locked_update_cannot_resurrect_after_delete", flush=True)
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
            clearcut_req = m.native.urllib.request.Request(
                f"http://127.0.0.1:{port}/clearcut_proxy?csrf={csrf}",
                data=b"\x10\x01",
                headers={"Content-Type": "application/octet-stream"},
                method="POST",
            )
            with m.native.urllib.request.build_opener(m.native.urllib.request.ProxyHandler({})).open(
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
            owner.proc.kill()
            owner.close()
            owner = None
            owner, port, csrf = m.launch(case, gc_stress)
            wait_immediate(
                owner, summary, pb,
                lambda sm, pm, _: sm.get(arch_cid, {}).get("archived") is True and pm.get(arch_cid, {}).get("archived") is True,
            )
            result["checks"]["l12_archive_immediate_flush_and_hardkill_survival"] = "producer-checked"
            print("CHECK l12_archive_immediate_flush_and_hardkill_survival", flush=True)

            pb_pre_throttle, _ = m.snapshot(pb)
            step_pre_throttle = read_rows(summary)[title_cid]
            title_payload["summary"]["stepCount"] = step_pre_throttle + 10
            m.write(port, csrf, title_payload)
            time.sleep(2.0)
            m.alive(owner)
            assert read_rows(summary)[title_cid] == step_pre_throttle
            assert m.snapshot(pb)[0]["sha256"] == pb_pre_throttle["sha256"]
            result["checks"]["l12_non_metadata_update_respects_30s_throttle"] = "producer-checked"
            print("CHECK l12_non_metadata_update_respects_30s_throttle", flush=True)

            m.native.rpc(port, csrf, "UpdateConversationAnnotations", {
                "cascadeId": pin_cid,
                "annotations": {"pinned": True, "starred": True},
                "mergeAnnotations": True,
            })
            title_payload["summary"]["summary"] = "L12_IMMEDIATE_TITLE_EDITED"
            m.write(port, csrf, title_payload)
            wait_immediate(
                owner, summary, pb,
                lambda sm, pm, _: (
                    sm.get(pin_cid, {}).get("pinned") is True
                    and sm.get(pin_cid, {}).get("starred") is True
                    and pm.get(pin_cid, {}).get("pinned") is True
                    and pm.get(pin_cid, {}).get("starred") is True
                    and sm.get(title_cid, {}).get("title") == "L12_IMMEDIATE_TITLE_EDITED"
                    and sm.get(title_cid, {}).get("sql_preview") == "L12_IMMEDIATE_TITLE_EDITED"
                    and pm.get(title_cid, {}).get("title") == "L12_IMMEDIATE_TITLE_EDITED"
                ),
            )
            result["gc_events"] += bytes(owner.capture).count(b"gc ")
            owner.proc.kill()
            owner.close()
            owner = None
            owner, port, csrf = m.launch(case, gc_stress)
            wait_immediate(
                owner, summary, pb,
                lambda sm, pm, _: (
                    sm.get(arch_cid, {}).get("archived") is True
                    and pm.get(arch_cid, {}).get("archived") is True
                    and sm.get(pin_cid, {}).get("pinned") is True
                    and sm.get(pin_cid, {}).get("starred") is True
                    and pm.get(pin_cid, {}).get("pinned") is True
                    and pm.get(pin_cid, {}).get("starred") is True
                    and sm.get(title_cid, {}).get("title") == "L12_IMMEDIATE_TITLE_EDITED"
                    and pm.get(title_cid, {}).get("title") == "L12_IMMEDIATE_TITLE_EDITED"
                ),
            )
            result["checks"]["l12_pinned_starred_title_immediate_flush_and_hardkill_survival"] = "producer-checked"
            print("CHECK l12_pinned_starred_title_immediate_flush_and_hardkill_survival", flush=True)

            m.native.rpc(port, csrf, "JetboxDeleteSummary", {"cascadeId": del_cid})
            wait_immediate(
                owner, summary, pb,
                lambda sm, pm, _: del_cid not in sm and del_cid not in pm,
            )
            result["gc_events"] += bytes(owner.capture).count(b"gc ")
            owner.proc.kill()
            owner.close()
            owner = None
            owner, port, csrf = m.launch(case, gc_stress)
            wait_immediate(
                owner, summary, pb,
                lambda sm, pm, _: (
                    del_cid not in sm
                    and del_cid not in pm
                    and sm.get(arch_cid, {}).get("archived") is True
                    and sm.get(pin_cid, {}).get("pinned") is True
                    and sm.get(title_cid, {}).get("title") == "L12_IMMEDIATE_TITLE_EDITED"
                ),
            )
            result["checks"]["l12_delete_immediate_flush_and_hardkill_survival"] = "producer-checked"
            print("CHECK l12_delete_immediate_flush_and_hardkill_survival", flush=True)

            owner.close()
            owner = None
            pruned_cid = str(uuid.uuid4())
            pruned_db = case / "gemini/antigravity/conversations" / (pruned_cid + ".db")
            seed_pruned_trajectory_db(session_dbs[0], pruned_db, pruned_cid)
            owner, port, csrf = m.launch(case, gc_stress)
            traj_resp = m.native.rpc(port, csrf, "GetCascadeTrajectory", {"cascadeId": pruned_cid})
            assert len(traj_resp["trajectory"].get("steps", [])) == 2, traj_resp
            gm_resp = m.native.rpc(port, csrf, "GetCascadeTrajectoryGeneratorMetadata", {"cascadeId": pruned_cid})
            assert isinstance(gm_resp, dict), gm_resp
            m.native.rpc(port, csrf, "SendUserCascadeMessage", {"cascadeId": pruned_cid, "items": [{"text": "L13_PRUNED_GENMETA_COMPAT"}]})
            time.sleep(0.3)
            m.alive(owner)
            result["checks"]["l13_pruned_gen_metadata_and_steps_rpc_compatible"] = "producer-checked"
            print("CHECK l13_pruned_gen_metadata_and_steps_rpc_compatible", flush=True)

            m.alive(owner)
            result["gc_events"] += bytes(owner.capture).count(b"gc ")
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
            if lock is not None:
                lock.rollback()
                lock.close()
            if owner is not None:
                result["cleanup_exit_code"] = owner.close()
                if "error_type" in result:
                    result["process_output_tail"] = bytes(owner.capture).decode("utf-8", "replace")[-12000:]
            result["owned_processes_released"] = True
            result["elapsed_seconds"] = time.monotonic() - started
            m.IMAGE.with_name("full-native-" + ("gc" if gc_stress else "regular") + ".json").write_text(json.dumps(result, indent=2), encoding="utf-8")
            print(json.dumps(result, indent=2), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--gc-stress", action="store_true")
    run(parser.parse_args().gc_stress)
