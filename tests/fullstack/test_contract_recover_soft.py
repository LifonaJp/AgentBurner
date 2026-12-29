"""Contract tests for P1-04 recover identification + Soft limits.

Spec: amendment ch.12/13, FS 6.1/6.2/10.4/12.2, DS-01 3.6/3.7,
DS-03 6.1/6.2, DS-04 10.5/10.8, DS-06 12.1, Tracking ch.12.

P1-04: ``recover_run`` identifies the target read-only *before*
creating any lock file / ``control/`` / recovery record.  Primary
evidence is manifest / events / checkpoint carrying ``run_id``;
auxiliary evidence is the effective config / evaluations / preflight
record.  Identification needs >=2 primary evidences agreeing on one
``run_id``, or 1 primary + >=1 auxiliary.  ``recovery.json`` alone is
never evidence.  Unidentifiable targets are ``invalid_input`` with no
writes at all; an existing recovery record for another run (or an
unreadable one) is ``invalid_input`` / ``recovery_record_mismatch``
and is never overwritten.

Soft limits: a Soft ``StopRequest`` stays in
``StopController.requests`` but is not in ``requested`` and does not
make ``stop_check()`` true; the Runner checks it after the current
Episode is finalised and then stops without submitting the next one.
Hard is immediate; Monitoring only registers no stop request at all.
"""
from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from agentburner.fullstack.cli import main as cli_main
from agentburner.fullstack.persistence import acquire_run_lock, recover_run
from agentburner.fullstack.safety import SafetyController, StopController
from agentburner.fullstack.types import StopRequest

RUN_ID = "run-1"


def _snapshot(root: Path) -> dict[str, str]:
    """relpath -> sha256 (files) / "<dir>" (directories), for no-write checks."""
    snap: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_dir() and not path.is_symlink():
            snap[rel] = "<dir>"
        elif path.is_file() and not path.is_symlink():
            snap[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return snap


def _write_json(run_dir: Path, name: str, data) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / name).write_text(json.dumps(data), encoding="utf-8")


def _write_events(run_dir: Path, events: list[dict], run_id: str = RUN_ID) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    lines = []
    for i, ev in enumerate(events, start=1):
        ev = dict(ev)
        ev.setdefault("sequence", i)
        ev.setdefault("event_id", f"evt-{i:06d}")
        ev.setdefault("run_id", run_id)
        ev.setdefault("payload", {})
        lines.append(json.dumps(ev))
    (run_dir / "events.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_manifest(run_dir: Path, run_id: str = RUN_ID) -> None:
    _write_json(run_dir, "manifest.json",
                {"schema_version": 1, "run_id": run_id, "planned_episodes": 2})


def _write_checkpoint(run_dir: Path, run_id: str = RUN_ID,
                      last_sequence: int = 4) -> None:
    _write_json(run_dir, "checkpoint.json",
                {"schema_version": 1, "run_id": run_id,
                 "last_sequence": last_sequence})


CRASHED_EVENTS = [
    {"event_type": "run.started"},
    {"event_type": "episode.submitted", "episode_id": "ep-0001"},
    {"event_type": "episode.committed", "episode_id": "ep-0001"},
    {"event_type": "episode.submitted", "episode_id": "ep-0002"},
]

FINISHED_EVENTS = CRASHED_EVENTS[:3] + [
    {"event_type": "run.finished",
     "payload": {"execution_status": "completed",
                 "terminal_reason": "planned_episodes_completed",
                 "terminal_reasons": ["planned_episodes_completed"],
                 "error_code": None}},
]


def _identifiable_crash_run(run_dir: Path, run_id: str = RUN_ID) -> None:
    _write_manifest(run_dir, run_id)
    _write_events(run_dir, CRASHED_EVENTS, run_id)
    _write_checkpoint(run_dir, run_id)


class TestRecoverIdentification(unittest.TestCase):
    def assert_invalid_no_writes(self, run_dir: Path, error_code: str) -> None:
        before = _snapshot(run_dir)
        result = recover_run(run_dir)
        self.assertEqual(result.status, "invalid_input")
        self.assertIsNone(result.record)
        assert result.error is not None
        self.assertEqual(result.error.classification, "invalid_input")
        self.assertEqual(result.error.error_code, error_code)
        # No lock file, no control/, no recovery record, no
        # summary/report, and no existing file overwritten.
        self.assertEqual(_snapshot(run_dir), before)
        self.assertFalse((run_dir / "control").exists())

    def test_empty_directory_is_invalid_and_creates_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "empty"
            run_dir.mkdir()
            self.assert_invalid_no_writes(run_dir, "run_not_identified")
            self.assertEqual(list(run_dir.iterdir()), [])

    def test_unrelated_recovery_json_only_is_not_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "unrelated"
            _write_json(run_dir, "recovery.json",
                        {"run_id": "someone-else", "execution_status": "crashed"})
            # Pre-existing derived files must not be regenerated either.
            _write_json(run_dir, "summary.json", {"run_id": "someone-else"})
            (run_dir / "report.md").write_text("keep me\n", encoding="utf-8")
            self.assert_invalid_no_writes(run_dir, "run_not_identified")

    def test_missing_directory_is_run_dir_not_found(self):
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "nope"
            result = recover_run(missing)
            self.assertEqual(result.status, "invalid_input")
            assert result.error is not None
            self.assertEqual(result.error.classification, "invalid_input")
            self.assertEqual(result.error.error_code, "run_dir_not_found")
            self.assertFalse(missing.exists())

    def test_file_instead_of_directory_is_invalid(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "a-file"
            target.write_text("not a run\n", encoding="utf-8")
            result = recover_run(target)
            self.assertEqual(result.status, "invalid_input")
            assert result.error is not None
            self.assertEqual(result.error.error_code, "run_not_identified")
            self.assertEqual(target.read_text(encoding="utf-8"), "not a run\n")

    def test_single_primary_without_auxiliary_is_not_identified(self):
        for writer in (
            lambda d: _write_events(d, CRASHED_EVENTS),
            lambda d: _write_manifest(d),
            lambda d: _write_checkpoint(d),
        ):
            with tempfile.TemporaryDirectory() as td:
                run_dir = Path(td) / "run"
                writer(run_dir)
                self.assert_invalid_no_writes(run_dir, "run_not_identified")

    def test_auxiliary_evidence_alone_is_not_identified(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "run"
            _write_json(run_dir, "preflight.json", {"ok": True})
            _write_json(run_dir, "config.effective.json", {"run": {"name": "x"}})
            (run_dir / "evaluations.jsonl").write_text(
                json.dumps({"episode_id": "ep-0001"}) + "\n", encoding="utf-8")
            self.assert_invalid_no_writes(run_dir, "run_not_identified")

    def test_disagreeing_primary_pair_without_agreement_is_invalid(self):
        # DS-04 10.5: mismatched primary evidence is identified by the
        # agreeing group; with no agreeing group (1 vs 1, auxiliary
        # evidence carries no run_id to corroborate either side) the
        # target is not identified and nothing is written.
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "run"
            _write_manifest(run_dir, "run-a")
            _write_events(run_dir, CRASHED_EVENTS, "run-b")
            _write_json(run_dir, "preflight.json", {"ok": True})
            self.assert_invalid_no_writes(run_dir, "run_not_identified")


class TestRecoverIdentifiedRuns(unittest.TestCase):
    def test_finished_run_already_finished(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "run"
            _write_manifest(run_dir)
            _write_events(run_dir, FINISHED_EVENTS)
            _write_checkpoint(run_dir)
            result = recover_run(run_dir)
            self.assertEqual(result.status, "already_finished")
            self.assertIsNone(result.error)
            assert result.record is not None
            self.assertEqual(result.record["run_id"], RUN_ID)
            self.assertTrue(result.record["already_finished"])
            evidence = result.record["identification"]["primary_evidence"]
            self.assertEqual(
                {e["name"] for e in evidence},
                {"manifest.json", "events.jsonl", "checkpoint.json"})

    def test_crashed_run_recovered_idempotently(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "run"
            _identifiable_crash_run(run_dir)
            events_before = (run_dir / "events.jsonl").read_bytes()
            result = recover_run(run_dir)
            self.assertEqual(result.status, "recovered")
            self.assertIsNone(result.error)
            assert result.record is not None
            self.assertEqual(result.record["run_id"], RUN_ID)
            self.assertEqual(result.record["execution_status"], "crashed")
            self.assertEqual(
                [e["episode_id"] for e in result.record["indeterminate_episodes"]],
                ["ep-0002"])
            self.assertTrue((run_dir / "recovery.json").exists())
            # Original records are not rewritten.
            self.assertEqual((run_dir / "events.jsonl").read_bytes(), events_before)
            again = recover_run(run_dir)
            self.assertEqual(again.status, "recovered")
            self.assertEqual(again.record, result.record)

    def test_corrupt_manifest_identified_by_events_and_checkpoint(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "run"
            _write_events(run_dir, CRASHED_EVENTS)
            _write_checkpoint(run_dir)
            (run_dir / "manifest.json").write_text("{not json", encoding="utf-8")
            result = recover_run(run_dir)
            self.assertEqual(result.status, "recovered")
            assert result.record is not None
            self.assertEqual(result.record["run_id"], RUN_ID)
            damaged = result.record["identification"]["damaged_evidence"]
            self.assertIn("manifest.json", [d["name"] for d in damaged])
            # The damaged evidence itself is not overwritten.
            self.assertEqual(
                (run_dir / "manifest.json").read_text(encoding="utf-8"), "{not json")

    def test_one_primary_plus_one_auxiliary_identifies(self):
        cases = []
        with tempfile.TemporaryDirectory() as td:
            # events (primary) + preflight (auxiliary)
            run_dir = Path(td) / "a"
            _write_events(run_dir, CRASHED_EVENTS)
            _write_json(run_dir, "preflight.json", {"ok": True})
            cases.append(recover_run(run_dir))
            # manifest (primary) + evaluations (auxiliary)
            run_dir = Path(td) / "b"
            _write_manifest(run_dir)
            (run_dir / "evaluations.jsonl").write_text(
                json.dumps({"episode_id": "ep-0001"}) + "\n", encoding="utf-8")
            cases.append(recover_run(run_dir))
            # checkpoint (primary) + effective config (auxiliary)
            run_dir = Path(td) / "c"
            _write_checkpoint(run_dir)
            _write_json(run_dir, "config.effective.json", {"run": {"name": "x"}})
            cases.append(recover_run(run_dir))
        for result in cases:
            self.assertEqual(result.status, "recovered")
            assert result.record is not None
            self.assertEqual(result.record["run_id"], RUN_ID)

    def test_mismatched_primary_evidence_kept_as_inconsistency(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "run"
            _write_manifest(run_dir, "run-a")          # disagrees
            _write_events(run_dir, CRASHED_EVENTS, "run-b")
            _write_checkpoint(run_dir, "run-b")        # agreeing pair
            manifest_before = (run_dir / "manifest.json").read_bytes()
            result = recover_run(run_dir)
            self.assertEqual(result.status, "recovered")
            assert result.record is not None
            self.assertEqual(result.record["run_id"], "run-b")
            mismatched = result.record["identification"]["mismatched_evidence"]
            self.assertEqual(
                [(m["name"], m["run_id"]) for m in mismatched],
                [("manifest.json", "run-a")])
            # The disagreeing evidence is not overwritten.
            self.assertEqual((run_dir / "manifest.json").read_bytes(),
                             manifest_before)

    def test_running_run_refused_without_changes(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "run"
            _identifiable_crash_run(run_dir)
            held = acquire_run_lock(run_dir)
            self.assertTrue(held.acquired)
            assert held.lock is not None
            before = _snapshot(run_dir)
            try:
                result = recover_run(run_dir)
            finally:
                held.lock.release()
            self.assertEqual(result.status, "running_refused")
            self.assertIsNone(result.record)
            self.assertEqual(_snapshot(run_dir), before)
            self.assertFalse((run_dir / "recovery.json").exists())


class TestRecoverExistingRecoveryRecord(unittest.TestCase):
    def test_other_runs_recovery_record_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "run"
            _identifiable_crash_run(run_dir)
            _write_json(run_dir, "recovery.json",
                        {"run_id": "another-run", "execution_status": "crashed"})
            recovery_before = (run_dir / "recovery.json").read_bytes()
            result = recover_run(run_dir)
            self.assertEqual(result.status, "invalid_input")
            self.assertIsNone(result.record)
            assert result.error is not None
            self.assertEqual(result.error.classification, "invalid_input")
            self.assertEqual(result.error.error_code, "recovery_record_mismatch")
            self.assertEqual((run_dir / "recovery.json").read_bytes(),
                             recovery_before)
            self.assertFalse((run_dir / "summary.json").exists())
            self.assertFalse((run_dir / "report.md").exists())

    def test_unreadable_recovery_record_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "run"
            _identifiable_crash_run(run_dir)
            (run_dir / "recovery.json").write_text("{broken", encoding="utf-8")
            result = recover_run(run_dir)
            self.assertEqual(result.status, "invalid_input")
            assert result.error is not None
            self.assertEqual(result.error.error_code, "recovery_record_mismatch")
            self.assertEqual(
                (run_dir / "recovery.json").read_text(encoding="utf-8"), "{broken")


class TestRecoverCliExitCodes(unittest.TestCase):
    def _cli_recover(self, run_dir: Path) -> tuple[int, dict]:
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli_main(["recover", str(run_dir)])
        return code, json.loads(out.getvalue())

    def test_exit_codes_follow_status(self):
        with tempfile.TemporaryDirectory() as td:
            empty = Path(td) / "empty"
            empty.mkdir()
            code, payload = self._cli_recover(empty)
            self.assertEqual(code, 1)
            self.assertEqual(payload["status"], "invalid_input")
            self.assertEqual(payload["error"]["error_code"], "run_not_identified")
            self.assertEqual(list(empty.iterdir()), [])

            code, payload = self._cli_recover(Path(td) / "missing")
            self.assertEqual(code, 1)
            self.assertEqual(payload["error"]["error_code"], "run_dir_not_found")

            crashed = Path(td) / "crashed"
            _identifiable_crash_run(crashed)
            code, payload = self._cli_recover(crashed)
            self.assertEqual(code, 0)
            self.assertEqual(payload["status"], "recovered")

            finished = Path(td) / "finished"
            _write_manifest(finished)
            _write_events(finished, FINISHED_EVENTS)
            _write_checkpoint(finished)
            code, payload = self._cli_recover(finished)
            self.assertEqual(code, 0)
            self.assertEqual(payload["status"], "already_finished")


def _stop(reason: str, classification: str | None, mono: float = 100.0) -> StopRequest:
    return StopRequest(
        reason=reason,
        detected_at_utc="2026-12-29T00:00:00.000Z",
        detected_monotonic=mono,
        classification=classification,
        source="test",
    )


class TestSoftLimitStopController(unittest.TestCase):
    def test_soft_request_is_scheduled_not_immediate(self):
        sc = StopController()
        soft = _stop("disk_limit", "soft")
        self.assertTrue(sc.request(soft))
        # The request remains visible for the boundary check and for
        # terminal_reasons, but it is not an immediate stop.
        self.assertEqual(sc.requests, (soft,))
        self.assertEqual(sc.soft_requests, (soft,))
        self.assertTrue(sc.soft_requested)
        self.assertEqual(sc.reasons, ("disk_limit",))
        self.assertEqual(sc.primary, "disk_limit")
        self.assertFalse(sc.requested)
        self.assertFalse(sc.stop_check())
        self.assertFalse(sc.wait(timeout=0))

    def test_hard_after_soft_stops_immediately_and_keeps_both(self):
        sc = StopController()
        self.assertTrue(sc.request(_stop("disk_limit", "soft")))
        self.assertFalse(sc.stop_check())
        self.assertTrue(sc.request(_stop("runtime_limit", "hard", mono=110.0)))
        self.assertTrue(sc.requested)
        self.assertTrue(sc.stop_check())
        self.assertTrue(sc.wait(timeout=0))
        # Reasons established before finalisation are all collected.
        self.assertEqual([r.reason for r in sc.seal()],
                         ["disk_limit", "runtime_limit"])

    def test_monitoring_only_registers_no_stop_request(self):
        sc = StopController()
        self.assertFalse(sc.request(_stop("tool_call_limit", "monitoring_only")))
        self.assertEqual(sc.requests, ())
        self.assertEqual(sc.soft_requests, ())
        self.assertFalse(sc.soft_requested)
        self.assertFalse(sc.requested)
        self.assertFalse(sc.stop_check())

    def test_unclassified_and_user_stop_are_immediate(self):
        for reason in ("user_stop", "journal_error"):
            sc = StopController()
            self.assertTrue(sc.request(_stop(reason, None)))
            self.assertTrue(sc.requested, reason)
            self.assertTrue(sc.stop_check(), reason)
            self.assertFalse(sc.soft_requested, reason)

    def test_soft_first_registration_wins_and_seal_blocks_new(self):
        sc = StopController()
        first = _stop("cost_limit", "soft")
        self.assertTrue(sc.request(first))
        self.assertFalse(sc.request(_stop("cost_limit", "soft", mono=200.0)))
        self.assertIs(sc.requests[0], first)
        sc.seal()
        self.assertFalse(sc.request(_stop("runtime_limit", "hard")))
        self.assertFalse(sc.requested)


class TestSoftLimitSafetyIntegration(unittest.TestCase):
    """Safety-side half of amendment 13.4 (Runner applies the boundary)."""

    def test_soft_disk_growth_hit_does_not_interrupt_episode(self):
        safety = SafetyController({"max_disk_growth": 1000})
        hits = safety.check_periodic(
            {"disk_baseline_bytes": 5000, "disk_current_bytes": 6500}, now=0.0)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit.classification, "soft")  # FS 6.2 default

        sc = StopController()
        self.assertTrue(sc.request(StopRequest(
            reason=hit.reason,
            detected_at_utc="2026-12-29T00:00:00.000Z",
            detected_monotonic=0.0,
            value=hit.value, limit_value=hit.limit_value,
            classification=hit.classification, source="monitor")))
        # Detected mid-Episode: the running Episode is not interrupted
        # (stop_check stays false) ...
        self.assertFalse(sc.stop_check())
        # ... and after the Episode is finalised the scheduled stop is
        # visible, so the Runner stops and submits no next Episode.
        self.assertTrue(sc.soft_requested)
        self.assertEqual([r.reason for r in sc.soft_requests], ["disk_limit"])

    def test_hard_runtime_hit_stops_immediately(self):
        safety = SafetyController({"max_runtime": 60})
        hits = safety.check_periodic({"runtime_sec": 61.0}, now=0.0)
        self.assertEqual(hits[0].classification, "hard")
        sc = StopController()
        sc.request(StopRequest(
            reason=hits[0].reason,
            detected_at_utc="2026-12-29T00:00:00.000Z",
            detected_monotonic=0.0,
            classification=hits[0].classification, source="monitor"))
        self.assertTrue(sc.stop_check())

    def test_monitoring_only_hit_is_warning_not_stop(self):
        safety = SafetyController(
            {"max_tool_calls": 1}, {"max_tool_calls": "Monitoring only"})
        hits = safety.check_boundary({"tool_calls": 10}, now=0.0)
        self.assertEqual(hits[0].classification, "monitoring_only")
        sc = StopController()
        # Even if a caller mistakenly offers it, no stop is scheduled;
        # the Runner records limit.warning instead (DS-03 6.1).
        self.assertFalse(sc.request(StopRequest(
            reason=hits[0].reason,
            detected_at_utc="2026-12-29T00:00:00.000Z",
            detected_monotonic=0.0,
            classification=hits[0].classification, source="boundary")))
        self.assertEqual(sc.requests, ())


if __name__ == "__main__":
    unittest.main()
