from contextlib import closing
import importlib.util
import json
from pathlib import Path
import sqlite3
import struct
import tempfile
import time
import uuid

ROOT = Path(r"C:\antigravity-patch-port\antigravity-log-append-patch")
TMP_BASE = Path(r"C:\antigravity-patch-port\.tmp")
BUILD = ROOT / "build-2.41.1"
REPORT_PATH = BUILD / "opt2-sandbox-verify.json"

ORIG_IMAGE = BUILD / "language_server.original.exe"
ORIG_SHA = "2785daf651946782e1831d1ca6e4ad27ade7ce709c6a31a6cdfd430d3259f9e8"
OPT2_IMAGE = BUILD / "language_server.candidate-l15.exe"
OPT2_SHA = "8867ed9b422e971823c68266b33b11e2783d9f5cdb5ac6f20e2715c38ff48f12"
SIZE = 239346328

spec = importlib.util.spec_from_file_location("native_support", ROOT / "verify-2.21.1-summary-native.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def set_target(image: Path, sha: str):
    m.IMAGE = image
    m.SHA = sha
    m.SIZE = SIZE
    m.VERSION = "2.41.1"
    m.image_check()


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


def drive_wal_frames(port: int, csrf: str, cid: str, wal_path: Path, max_msgs: int, start_idx: int, base_chk: int | None = None, stop_valid: int | None = None, stop_on_chk: bool = False):
    max_valid_seen = 0
    chk_seqs_seen = []
    idx = start_idx
    for _ in range(max_msgs):
        text = f"OPT2_WAL_MARKER_{idx:04d}_" + ("X" * 60000)
        m.native.rpc(port, csrf, "SendUserCascadeMessage", {"cascadeId": cid, "items": [{"text": text}]})
        time.sleep(0.05)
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


def run_test_a_wal(label: str, image: Path, sha: str):
    set_target(image, sha)
    res = {"label": label, "sha256": sha}
    with tempfile.TemporaryDirectory(prefix=f"opt2-ab-{label}-", dir=TMP_BASE) as td:
        case = Path(td)
        m.native.private_directory(case)
        (case / "gemini").mkdir()
        ws = case / "workspace"
        ws.mkdir()
        owner, port, csrf = m.launch(case, False)
        try:
            cid = m.native.rpc(port, csrf, "StartCascade", {
                "source": "CORTEX_TRAJECTORY_SOURCE_INTERACTIVE_CASCADE",
                "workspaceUris": [ws.as_uri()],
            })["cascadeId"]
            dbp = case / "gemini/antigravity/conversations" / f"{cid}.db"
            walp = dbp.with_name(dbp.name + "-wal")
            with closing(sqlite3.connect(dbp.as_uri() + "?mode=ro", uri=True)) as con:
                res["page_size"] = con.execute("PRAGMA page_size").fetchone()[0]
                assert res["page_size"] == 4096

            sent, max_v0, seqs0, st0 = drive_wal_frames(port, csrf, cid, walp, 2, 0)
            res["initial_baseline"] = {"sent": sent, "wal": st0}
            base_chk = st0["chk_seq"]

            sent, max_v1, seqs1, st1 = drive_wal_frames(port, csrf, cid, walp, 60, sent, base_chk=base_chk, stop_valid=1300, stop_on_chk=True)
            time.sleep(0.5)
            st1 = wal_stats(walp)
            res["checkpoint_1_past_1000"] = {
                "sent": sent,
                "max_valid_seen": max(max_v0, max_v1),
                "chk_seqs_seen": seqs0 + [s for s in seqs1 if s not in seqs0],
                "end_wal": st1,
                "checkpointed_after_base": st1["chk_seq"] > base_chk,
            }

            sent, max_v2, seqs2, st2 = drive_wal_frames(port, csrf, cid, walp, 500, sent, base_chk=base_chk, stop_on_chk=True)
            time.sleep(0.5)
            st2 = wal_stats(walp)
            res["checkpoint_2_past_3800"] = {
                "sent": sent,
                "max_valid_seen": max(max_v0, max_v1, max_v2),
                "chk_seqs_seen": seqs0 + [s for s in seqs1 + seqs2 if s not in seqs0],
                "end_wal": st2,
                "checkpointed_after_base": st2["chk_seq"] > base_chk,
            }

            sr = m.native.rpc(port, csrf, "SearchConversations", {"query": "OPT2_WAL_MARKER_0005", "limit": 10})
            res["search_rpc_hits"] = len(sr.get("results", []))
            res["search_first_id"] = sr["results"][0].get("cascadeId") if sr.get("results") else None
            m.alive(owner)
        finally:
            res["cleanup_exit_code"] = owner.close()

        with closing(sqlite3.connect(dbp.as_uri() + "?mode=ro", uri=True)) as con:
            res["integrity_check"] = con.execute("PRAGMA integrity_check").fetchone()[0]
            res["steps_count"] = con.execute("SELECT count(*) FROM steps").fetchone()[0]
            assert res["integrity_check"] == "ok"
    return res


def run_orig_pagesize_check():
    set_target(ORIG_IMAGE, ORIG_SHA)
    res = {"label": "orig_check", "sha256": ORIG_SHA}
    with tempfile.TemporaryDirectory(prefix="opt2-orig-", dir=TMP_BASE) as td:
        case = Path(td)
        m.native.private_directory(case)
        (case / "gemini").mkdir()
        ws = case / "workspace"
        ws.mkdir()
        owner, port, csrf = m.launch(case, False)
        try:
            cid = m.native.rpc(port, csrf, "StartCascade", {
                "source": "CORTEX_TRAJECTORY_SOURCE_INTERACTIVE_CASCADE",
                "workspaceUris": [ws.as_uri()],
            })["cascadeId"]
            dbp = case / "gemini/antigravity/conversations" / f"{cid}.db"
            with closing(sqlite3.connect(dbp.as_uri() + "?mode=ro", uri=True)) as con:
                res["page_size"] = con.execute("PRAGMA page_size").fetchone()[0]
            m.alive(owner)
        finally:
            res["cleanup_exit_code"] = owner.close()
    return res


def run_test_b_fts(label: str, image: Path, sha: str, preseed_fts: bool):
    set_target(image, sha)
    res = {"label": label, "preseed_fts": preseed_fts, "sha256": sha}
    with tempfile.TemporaryDirectory(prefix=f"opt2-fts-{label}-", dir=TMP_BASE) as td:
        case = Path(td)
        m.native.private_directory(case)
        ant_dir = case / "gemini/antigravity"
        ant_dir.mkdir(parents=True)
        ws = case / "workspace"
        ws.mkdir()
        csdb = ant_dir / "conversation_summaries.db"

        if preseed_fts:
            with closing(sqlite3.connect(csdb)) as con:
                con.execute("PRAGMA page_size = 4096")
                con.execute("PRAGMA journal_mode = WAL")
                con.execute(
                    "CREATE VIRTUAL TABLE IF NOT EXISTS conversations_fts USING fts5("
                    "conversation_id UNINDEXED, chunk_index UNINDEXED, chunk_first_step UNINDEXED, "
                    "chunk_last_step UNINDEXED, last_modified_time UNINDEXED, step_count UNINDEXED, "
                    "last_step_created_at UNINDEXED, archived UNINDEXED, user_step_byte_offsets UNINDEXED, "
                    "agent_step_byte_offsets UNINDEXED, title, workspace, project, user_body, agent_body)"
                )
                con.execute("INSERT INTO conversations_fts(conversation_id, title, user_body) VALUES ('preseed-id', 'PRESEED_TITLE', 'PRESEED_BODY')")
                con.commit()

        owner, port, csrf = m.launch(case, False)
        try:
            cid = m.native.rpc(port, csrf, "StartCascade", {
                "source": "CORTEX_TRAJECTORY_SOURCE_INTERACTIVE_CASCADE",
                "workspaceUris": [ws.as_uri()],
            })["cascadeId"]
            for i in range(3):
                m.native.rpc(port, csrf, "SendUserCascadeMessage", {
                    "cascadeId": cid,
                    "items": [{"text": f"FTS5_TEST_BODY_{i}_" + ("Y" * 512)}],
                })
                time.sleep(0.05)
            sid = str(uuid.uuid4())
            m.write(port, csrf, {"cascadeId": sid, "summary": {"summary": "FTS5_TEST_SUMMARY", "stepCount": 3}})
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if csdb.exists():
                    with closing(sqlite3.connect(csdb.as_uri() + "?mode=ro", uri=True)) as con:
                        tbls = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                        if "conversation_summaries" in tbls:
                            cnt = con.execute("SELECT count(*) FROM conversation_summaries WHERE conversation_id=?", (sid,)).fetchone()[0]
                            if cnt == 1:
                                break
                m.alive(owner)
                time.sleep(0.5)
            time.sleep(3)
            m.alive(owner)
            sr = m.native.rpc(port, csrf, "SearchConversations", {"query": "FTS5_TEST_BODY_0", "limit": 10})
            res["search_resp_count"] = len(sr.get("results", []))
            res["search_resp_first_id"] = sr["results"][0].get("cascadeId") if sr.get("results") else None
            log_text = bytes(owner.capture).decode("utf-8", "replace")
            res["log_mentions_conversation_search"] = "conversationsearch" in log_text.lower() or "conversation_search" in log_text.lower()
        finally:
            res["cleanup_exit_code"] = owner.close()

        with closing(sqlite3.connect(csdb.as_uri() + "?mode=ro", uri=True)) as con:
            tbls = sorted(r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'"))
            res["tables"] = tbls
            res["has_conversations_fts"] = "conversations_fts" in tbls
            res["summary_rows"] = con.execute("SELECT conversation_id, step_count FROM conversation_summaries").fetchall()
            if "conversations_fts" in tbls:
                res["fts_conversation_ids"] = sorted(
                    r[0] for r in con.execute("SELECT DISTINCT conversation_id FROM conversations_fts").fetchall()
                )
    return res


def main():
    TMP_BASE.mkdir(parents=True, exist_ok=True)
    report = {}
    print("=== Test A (2.41.1 15-layer candidate) ===", flush=True)
    a_opt2 = run_test_a_wal("2411", OPT2_IMAGE, OPT2_SHA)
    print(json.dumps(a_opt2, indent=2), flush=True)
    report["test_a_opt2"] = a_opt2

    assert not a_opt2["checkpoint_1_past_1000"]["checkpointed_after_base"], a_opt2
    assert a_opt2["checkpoint_1_past_1000"]["end_wal"]["valid"] > 1050, a_opt2
    assert a_opt2["checkpoint_2_past_3800"]["max_valid_seen"] >= 3500, a_opt2
    assert a_opt2["checkpoint_2_past_3800"]["checkpointed_after_base"], a_opt2
    assert a_opt2["checkpoint_2_past_3800"]["end_wal"]["valid"] < 3800, a_opt2
    assert a_opt2["search_rpc_hits"] >= 1, a_opt2

    print("\n=== Original 2.41.1 PageSize Check ===", flush=True)
    b_orig = run_orig_pagesize_check()
    print(json.dumps(b_orig, indent=2), flush=True)
    report["test_b_orig_check"] = b_orig
    assert b_orig["page_size"] == 32768, b_orig

    print("\n=== Test B (fresh summaries DB) ===", flush=True)
    b_opt2_fresh = run_test_b_fts("2411_fresh", OPT2_IMAGE, OPT2_SHA, preseed_fts=False)
    print(json.dumps(b_opt2_fresh, indent=2), flush=True)
    report["test_b_opt2_fresh"] = b_opt2_fresh

    print("\n=== Test B (preseeded FTS5 DB) ===", flush=True)
    b_opt2_seed = run_test_b_fts("2411_preseed", OPT2_IMAGE, OPT2_SHA, preseed_fts=True)
    print(json.dumps(b_opt2_seed, indent=2), flush=True)
    report["test_b_opt2_preseed"] = b_opt2_seed

    assert not b_opt2_fresh["has_conversations_fts"], b_opt2_fresh
    assert not b_opt2_fresh["log_mentions_conversation_search"], b_opt2_fresh
    assert b_opt2_seed["fts_conversation_ids"] == ["preseed-id"], b_opt2_seed
    assert not b_opt2_seed["log_mentions_conversation_search"], b_opt2_seed
    assert b_opt2_fresh["search_resp_count"] >= 1, b_opt2_fresh
    assert b_opt2_seed["search_resp_count"] >= 1, b_opt2_seed

    report["leftover_tmp_dirs"] = [p.name for p in TMP_BASE.glob("opt2-*") if p.is_dir()]
    assert report["leftover_tmp_dirs"] == []
    REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("\nALL SANDBOX A/B ASSERTIONS PASSED ->", REPORT_PATH, flush=True)


if __name__ == "__main__":
    main()
