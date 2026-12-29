"""Tests for event_store + persistence (DS-04, DS-01 5.7 tree-hash-1)."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from agentburner.fullstack import event_store as es
from agentburner.fullstack import persistence as ps
from agentburner.fullstack.redactor import SecretRedactor

FIXED_CLOCK = lambda: datetime(2026, 12, 29, 8, 0, 0, 123000, tzinfo=timezone.utc)

# Minimal appendix-B-valid payloads (P0-02 write-time validation
# rejects the empty/partial payloads these tests originally used).
RUN_STARTED = {"manifest_ref": "manifest.json", "config_hash": "abc123"}
RUN_FINISHED = {
    "execution_status": "finished",
    "terminal_reason": "planned_episodes_completed",
    "terminal_reasons": ["planned_episodes_completed"],
}
EPISODE_SUBMITTED = {
    "episode_def_id": "d1",
    "episode_sequence": 1,
    "task_input_ref": "task.txt",
}
EPISODE_COMMITTED = {
    "exit_code": 0,
    "workspace_after_ref": "workspace_after.json",
    "artifact_refs": [],
    "evaluation_state_id": None,
    "evaluation_state_hash": None,
}
ACTION_OBSERVED = {
    "action_type": "other",
    "origin": "runner",
    "result_status": "unknown",
}


class TempDirTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)


class EventStoreTest(TempDirTest):
    def test_sequence_event_id_and_envelope(self) -> None:
        with es.EventStore(self.dir, "run-1", redactor=SecretRedactor([]), clock=FIXED_CLOCK) as store:
            first_result = store.append("run.started", dict(RUN_STARTED))
            second_result = store.append(
                "episode.submitted",
                dict(EPISODE_SUBMITTED),
                episode_id="ep-0001",
                session_id="ses-0001",
            )
        # AppendResult (amendment 9.7): success is error is None.
        self.assertIsNone(first_result.error)
        self.assertIsNone(second_result.error)
        first, second = first_result.envelope, second_result.envelope
        self.assertEqual((first["sequence"], first["event_id"]), (1, "evt-000001"))
        self.assertEqual((second["sequence"], second["event_id"]), (2, "evt-000002"))
        self.assertEqual(first["schema_version"], "2.0")
        self.assertEqual(first["timestamp_utc"], "2026-12-29T08:00:00.123Z")
        self.assertEqual(first["event_type"], "run.started")
        self.assertEqual(first["type"], "run.started")
        self.assertIsNone(first["episode_id"])
        self.assertEqual(second["episode_id"], "ep-0001")
        records = es.read_events(self.dir)
        self.assertEqual([r["sequence"] for r in records], [1, 2])

    def test_concurrent_appends_are_unique_and_ordered(self) -> None:
        store = es.EventStore(self.dir, "run-1", redactor=SecretRedactor([]), clock=FIXED_CLOCK)
        self.addCleanup(store.close)

        errors = []

        def worker(n: int) -> None:
            for i in range(25):
                result = store.append(
                    "action.observed", {**ACTION_OBSERVED, "n": n, "i": i})
                if result.error is not None:
                    errors.append(result.error)

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        records = store.read_all()
        self.assertEqual([r["sequence"] for r in records], list(range(1, 101)))
        self.assertEqual(len({r["event_id"] for r in records}), 100)

    def test_reopen_continues_sequence(self) -> None:
        with es.EventStore(self.dir, "run-1", redactor=SecretRedactor([]), clock=FIXED_CLOCK) as store:
            store.append("run.started", dict(RUN_STARTED))
        with es.EventStore(self.dir, "run-1", redactor=SecretRedactor([]), clock=FIXED_CLOCK) as store:
            result = store.append("run.finished", dict(RUN_FINISHED))
        self.assertIsNone(result.error)
        self.assertEqual(result.envelope["sequence"], 2)

    def test_important_event_and_explicit_fsync(self) -> None:
        with mock.patch.object(es.os, "fsync") as fsync_mock:
            with es.EventStore(self.dir, "run-1", redactor=SecretRedactor([]), clock=FIXED_CLOCK) as store:
                store.append("action.observed", dict(ACTION_OBSERVED))  # not important, <1s
                self.assertEqual(fsync_mock.call_count, 0)
                store.append("episode.committed", dict(EPISODE_COMMITTED), episode_id="ep-0001")
                self.assertEqual(fsync_mock.call_count, 1)
                store.append("action.observed", dict(ACTION_OBSERVED), fsync=True)
                self.assertEqual(fsync_mock.call_count, 2)

    def test_invalid_source_and_evidence_rejected(self) -> None:
        # Validation rejection is a result, not an exception (9.7), and
        # consumes no sequence number.
        with es.EventStore(self.dir, "run-1", redactor=SecretRedactor([]), clock=FIXED_CLOCK) as store:
            for kwargs in ({"source": "bogus"}, {"evidence_kind": "bogus"}):
                result = store.append(
                    "run.started", dict(RUN_STARTED), **kwargs)
                self.assertIsNone(result.envelope)
                self.assertEqual(result.error.classification, "validation")
                self.assertIn("bogus", result.error.message)
            self.assertEqual(store.last_sequence, 0)
            self.assertEqual(es.read_events(self.dir), [])

    def test_secrets_redacted_from_payload(self) -> None:
        with es.EventStore(
            self.dir, "run-1", clock=FIXED_CLOCK,
            redactor=SecretRedactor(["s3cr3t-value"]),
        ) as store:
            result = store.append(
                "action.observed", {**ACTION_OBSERVED, "command": "curl -H s3cr3t-value", "detail": "saw s3cr3t-value", "nested": ["structured-1"]}
            )
        self.assertIsNone(result.error)
        env = result.envelope
        # Free-text fields (command/detail) are redacted; structured
        # fields are never redacted, so a short secret cannot destroy
        # identifiers (amendment 11.3, DS-04 appendix B).
        self.assertNotIn("s3cr3t-value", json.dumps(env))
        self.assertIn("[REDACTED]", env["payload"]["command"])
        self.assertEqual(env["payload"]["nested"], ["structured-1"])
        self.assertEqual(env["redaction_count"], 2)
        self.assertEqual(env["redaction_locations"], ["event"])
        self.assertNotIn("s3cr3t-value",
                         (self.dir / "events.jsonl").read_text())


class QuarantineTest(TempDirTest):
    def test_incomplete_tail_quarantined(self) -> None:
        with es.EventStore(self.dir, "run-1", redactor=SecretRedactor([]), clock=FIXED_CLOCK) as store:
            store.append("run.started", dict(RUN_STARTED))
            store.append("episode.submitted", dict(EPISODE_SUBMITTED), episode_id="ep-0001")
        # Simulate a crash mid-write of the third record.
        with open(self.dir / "events.jsonl", "ab") as fh:
            fh.write(b'{"sequence": 3, "event_type": "episode.commi')
        records, quarantine = es.read_events_quarantined(self.dir)
        self.assertEqual([r["sequence"] for r in records], [1, 2])
        self.assertEqual(len(quarantine), 1)
        self.assertEqual(quarantine[0]["reason"], "incomplete_tail")
        self.assertTrue(quarantine[0]["is_tail"])
        self.assertEqual(quarantine[0]["line_number"], 3)
        self.assertGreater(quarantine[0]["byte_length"], 0)

    def test_store_quarantine_accessor_and_append_after_torn_tail(self) -> None:
        path = self.dir / "events.jsonl"
        path.write_bytes(b'{"sequence": 1, "event_type": "run.started"}\n{"sequence": 2, "ev')
        with es.EventStore(self.dir, "run-1", redactor=SecretRedactor([]), clock=FIXED_CLOCK) as store:
            self.assertEqual(len(store.quarantine()), 1)
            result = store.append("run.finished", dict(RUN_FINISHED))
            self.assertIsNone(result.error)
            self.assertEqual(result.envelope["sequence"], 2)
            records, quarantine = store.read_all_with_quarantine()
        self.assertEqual([r["sequence"] for r in records], [1, 2])
        self.assertEqual(len(quarantine), 1)

    def test_missing_file_reads_empty(self) -> None:
        self.assertEqual(es.read_events(self.dir), [])


class AtomicAndHelpersTest(TempDirTest):
    def test_write_json_atomic_replaces_and_leaves_no_temp(self) -> None:
        path = self.dir / "sub" / "checkpoint.json"
        es.write_json_atomic(path, {"a": 1})
        es.write_json_atomic(path, {"a": 2, "日本語": "値"})
        self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["a"], 2)
        self.assertEqual([p.name for p in path.parent.iterdir()], ["checkpoint.json"])

    def test_write_json_atomic_fsyncs_file_and_parent(self) -> None:
        with mock.patch.object(es.os, "fsync") as fsync_mock:
            es.write_json_atomic(self.dir / "x.json", {"a": 1})
        self.assertGreaterEqual(fsync_mock.call_count, 2)

    def test_append_jsonl_and_sha256(self) -> None:
        path = self.dir / "evaluations.jsonl"
        es.append_jsonl(path, {"evaluation_version": 1}, fsync=True)
        es.append_jsonl(path, {"evaluation_version": 2})
        records, quarantine = es.read_jsonl_quarantined(path)
        self.assertEqual([r["evaluation_version"] for r in records], [1, 2])
        self.assertEqual(quarantine, [])
        self.assertEqual(
            es.sha256_bytes(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        )

    def test_redact_text_multiple_secrets_longest_first(self) -> None:
        # The shared Redactor replaces the old free function (9.2):
        # longest secret wins, empty secrets are ignored, and the
        # result carries count/offsets only, never the values.
        text = "token=abcdef and abc and xyz"
        result = SecretRedactor(["abc", "abcdef", "", "xyz"]).redact_text(text)
        self.assertEqual(
            result.text,
            "token=[REDACTED] and [REDACTED] and [REDACTED]",
        )
        self.assertEqual(result.count, 3)
        empty = SecretRedactor([]).redact_text("unchanged")
        self.assertEqual((empty.text, empty.count), ("unchanged", 0))


class TreeHashTest(TempDirTest):
    def _fixture(self) -> Path:
        root = self.dir / "ws"
        root.mkdir()
        (root / "a.txt").write_bytes(b"hello\n")
        (root / "sub").mkdir()
        (root / "sub" / "b.sh").write_bytes(b"#!/bin/sh\n")
        os.chmod(root / "sub" / "b.sh", 0o755)
        os.symlink("a.txt", root / "link")
        return root

    def test_known_input_expected_hash(self) -> None:
        # tree-hash-1 fixed expectation (DS-01 5.7): changing the
        # encoding requires a version bump, not a test edit.
        self.assertEqual(
            ps.tree_hash(self._fixture()),
            "9f92bbd9bb621e2202f53d050a8592ac2eeb6efb631986e486cc52638d3a6088",
        )

    def test_empty_tree_is_sha256_of_empty(self) -> None:
        self.assertEqual(ps.tree_hash(self.dir), hashlib.sha256(b"").hexdigest())

    def test_path_kind_and_exec_bit_affect_hash(self) -> None:
        root = self._fixture()
        base = ps.tree_hash(root)
        os.chmod(root / "sub" / "b.sh", 0o644)
        self.assertNotEqual(ps.tree_hash(root), base)
        os.chmod(root / "sub" / "b.sh", 0o755)
        (root / "a.txt").rename(root / "renamed.txt")
        self.assertNotEqual(ps.tree_hash(root), base)

    def test_symlink_not_followed(self) -> None:
        root = self._fixture()
        before = ps.tree_hash(root)
        # Changing the link target's content changes a.txt itself, so
        # instead point the link elsewhere and confirm only the target
        # string matters: a dangling link still hashes.
        (root / "link").unlink()
        os.symlink("does-not-exist", root / "link")
        self.assertNotEqual(ps.tree_hash(root), before)
        detail = ps.tree_hash_detail(root)
        link = [f for f in detail["files"] if f["path"] == "link"][0]
        self.assertEqual(link["kind"], "symlink")
        self.assertEqual(
            link["content_hash"], hashlib.sha256(b"does-not-exist").hexdigest()
        )

    def test_git_and_glob_exclusions_only(self) -> None:
        root = self._fixture()
        base = ps.tree_hash(root)
        (root / ".git").mkdir()
        (root / ".git" / "config").write_text("[core]\n")
        (root / ".gitignore").write_text("ignored.txt\n")
        (root / "ignored.txt").write_text("still counted\n")
        # .git excluded, but .gitignore / ignored.txt are not.
        self.assertNotEqual(ps.tree_hash(root), base)
        self.assertEqual(
            ps.tree_hash(root, exclude_globs=["ignored.txt", ".gitignore"]), base
        )
        # Directory glob excludes the subtree.
        self.assertEqual(
            ps.tree_hash(root, exclude_globs=["sub", "ignored.txt", ".gitignore"]),
            ps.tree_hash(root, exclude_globs=["sub/**", "ignored.txt", ".gitignore"]),
        )

    def test_empty_directory_reported_not_hashed(self) -> None:
        root = self._fixture()
        base = ps.tree_hash(root)
        (root / "empty").mkdir()
        self.assertEqual(ps.tree_hash(root), base)
        detail = ps.tree_hash_detail(root)
        self.assertIn(
            {"path": "empty", "reason": "empty_directory"},
            detail["tree_hash_excluded"],
        )
        self.assertEqual(detail["tree_hash_version"], "tree-hash-1")
        self.assertEqual(detail["file_count"], 3)


class CopyTreeTest(TempDirTest):
    def test_copy_preserves_symlink_exec_and_empty_dirs(self) -> None:
        src = self.dir / "src"
        (src / "sub").mkdir(parents=True)
        (src / "empty").mkdir()
        (src / "a.txt").write_text("hello\n")
        (src / "run.sh").write_text("#!/bin/sh\n")
        os.chmod(src / "run.sh", 0o755)
        os.symlink("a.txt", src / "link")
        os.symlink("sub", src / "dirlink")
        dst = ps.copy_tree(src, self.dir / "dst")
        self.assertTrue((dst / "link").is_symlink())
        self.assertEqual(os.readlink(dst / "link"), "a.txt")
        self.assertTrue((dst / "dirlink").is_symlink())
        self.assertTrue(os.access(dst / "run.sh", os.X_OK))
        self.assertTrue((dst / "empty").is_dir())
        self.assertEqual(ps.tree_hash(src), ps.tree_hash(dst))
        with self.assertRaises(FileExistsError):
            ps.copy_tree(src, dst)


class CheckpointTest(TempDirTest):
    def test_write_read_roundtrip_and_missing(self) -> None:
        self.assertIsNone(ps.read_checkpoint(self.dir))
        ps.write_checkpoint(
            self.dir, {"run_id": "run-1", "last_sequence": 7, "committed": 2}
        )
        checkpoint = ps.read_checkpoint(self.dir)
        self.assertEqual(checkpoint["last_sequence"], 7)
        self.assertEqual(checkpoint["schema_version"], "2.0")
        self.assertIn("updated_at_utc", checkpoint)


def _write_run(run_dir: Path, events: list[dict], evaluations: list[dict]) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    for i, ev in enumerate(events, start=1):
        ev.setdefault("sequence", i)
        ev.setdefault("event_id", f"evt-{i:06d}")
        ev.setdefault("run_id", "run-1")
        ev.setdefault("payload", {})
        es.append_jsonl(run_dir / "events.jsonl", ev)
    for record in evaluations:
        es.append_jsonl(run_dir / "evaluations.jsonl", record)


class RecoverRunTest(TempDirTest):
    def test_crash_after_commit_distinguishes_indeterminate_and_not_evaluated(self) -> None:
        # ep-0001 committed+evaluated, ep-0002 committed only (crash
        # between commit and evaluation), ep-0003 submitted only.
        _write_run(
            self.dir,
            [
                {"event_type": "run.started"},
                {"event_type": "episode.submitted", "episode_id": "ep-0001"},
                {"event_type": "episode.committed", "episode_id": "ep-0001"},
                {"event_type": "episode.submitted", "episode_id": "ep-0002"},
                {"event_type": "episode.committed", "episode_id": "ep-0002"},
                {"event_type": "episode.submitted", "episode_id": "ep-0003"},
            ],
            [{"episode_id": "ep-0001", "evaluation_version": 1}],
        )
        ps.write_checkpoint(self.dir, {"run_id": "run-1", "last_sequence": 5})
        result = ps.recover_run(self.dir)
        self.assertIsNone(result.error)
        self.assertEqual(result.status, "recovered")
        recovery = result.record
        self.assertFalse(recovery["already_finished"])
        self.assertEqual(recovery["execution_status"], "crashed")
        self.assertEqual(recovery["terminal_reason"], "runner_crash")
        self.assertEqual(recovery["error_code"], "runner_crash")
        self.assertEqual(recovery["last_sequence"], 6)
        self.assertEqual(recovery["last_committed_episode_id"], "ep-0002")
        self.assertEqual(
            recovery["indeterminate_episodes"],
            [
                {
                    "episode_id": "ep-0003",
                    "evaluation_state": "indeterminate",
                    "task_evaluation": None,
                }
            ],
        )
        self.assertEqual(
            [e["episode_id"] for e in recovery["not_evaluated_episodes"]], ["ep-0002"]
        )
        self.assertEqual(
            recovery["not_evaluated_episodes"][0]["evaluation_state"], "not_evaluated"
        )
        self.assertTrue((self.dir / "recovery.json").exists())
        # Idempotent: second run returns the same record.
        again = ps.recover_run(self.dir)
        self.assertEqual(again.status, "recovered")
        self.assertEqual(again.record, recovery)

    def test_finished_run_reported_as_finished(self) -> None:
        _write_run(
            self.dir,
            [
                {"event_type": "run.started"},
                {"event_type": "episode.submitted", "episode_id": "ep-0001"},
                {"event_type": "episode.committed", "episode_id": "ep-0001"},
                {
                    "event_type": "run.finished",
                    "payload": {
                        "execution_status": "completed",
                        "terminal_reason": "workload_completed",
                        "terminal_reasons": ["workload_completed"],
                        "error_code": None,
                    },
                },
            ],
            [{"episode_id": "ep-0001", "evaluation_version": 1}],
        )
        result = ps.recover_run(self.dir)
        self.assertIsNone(result.error)
        self.assertEqual(result.status, "already_finished")
        recovery = result.record
        self.assertTrue(recovery["already_finished"])
        self.assertEqual(recovery["execution_status"], "completed")
        self.assertIsNone(recovery["error_code"])
        self.assertEqual(recovery["indeterminate_episodes"], [])

    def test_torn_tail_and_journal_error_code_preserved(self) -> None:
        _write_run(
            self.dir,
            [
                {"event_type": "run.started"},
                {
                    "event_type": "journal.error",
                    "payload": {"target": "events", "error_code": "journal_error"},
                },
            ],
            [],
        )
        # Amendment 12.3: events alone (one primary evidence, no
        # auxiliary) do not identify a Run; add a checkpoint as the
        # second agreeing primary evidence, as a real Run has.
        ps.write_checkpoint(self.dir, {"run_id": "run-1", "last_sequence": 2})
        with open(self.dir / "events.jsonl", "ab") as fh:
            fh.write(b'{"sequence": 3, "event_type": "run.fin')
        result = ps.recover_run(self.dir)
        self.assertEqual(result.status, "recovered")
        recovery = result.record
        self.assertEqual(recovery["execution_status"], "crashed")
        self.assertEqual(recovery["error_code"], "journal_error")
        self.assertEqual(len(recovery["unrecovered_ranges"]), 1)
        self.assertEqual(recovery["unrecovered_ranges"][0]["reason"], "incomplete_tail")
        # Original records untouched by recovery.
        self.assertEqual(len(es.read_events(self.dir)), 2)


if __name__ == "__main__":
    unittest.main()
