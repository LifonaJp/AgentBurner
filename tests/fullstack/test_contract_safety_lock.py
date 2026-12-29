"""Contract tests for the safety / lock boundary (amendment ch.3,4,7,9.3,9.4).

These pin the *external* shape fixed by the 2026-12-29 amendment:

* ``SafetyController`` is a pure judge over measured ``state``:
  ``check_periodic(state, *, now)`` / ``check_boundary(state, *, now)``
  return ``tuple[LimitHit, ...]`` and perform no file I/O.
* ``StopController`` registers ``StopRequest`` values; ``requests`` and
  ``seal()`` return tuples, the first request per reason wins.
* ``acquire_run_lock`` / ``recover_run`` return result types; expected
  failures (locked, invalid input) are ``ErrorInfo``, never exceptions.
  ``recover_run`` identifies the target read-only first (P1-04,
  amendment ch.12; see test_contract_recover_soft.py), then acquires
  the run lock before judging, refuses a running run without touching
  its records, and holds the lock until the recovery record is saved.
* Disk growth is a difference from a baseline (P1-02), never the
  absolute directory size.

Common types (``ErrorInfo`` / ``LimitHit`` / ``StopRequest`` /
``LockAcquisition`` / ``RecoverResult``) live in ``types.py`` (owner A);
this file only imports them.
"""
from __future__ import annotations

import hashlib
import inspect
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from agentburner.fullstack.persistence import (
    RunLock,
    acquire_run_lock,
    recover_run,
)
from agentburner.fullstack.safety import (
    SafetyController,
    StopController,
    disk_growth_bytes,
    disk_shrink_bytes,
)
from agentburner.fullstack.types import (
    ErrorInfo,
    LimitHit,
    LockAcquisition,
    RecoverResult,
    StopRequest,
)


def _stop(reason: str, *, mono: float = 100.0, **kw) -> StopRequest:
    return StopRequest(
        reason=reason,
        detected_at_utc="2026-12-29T00:00:00.000Z",
        detected_monotonic=mono,
        **kw,
    )


def _dir_snapshot(root: Path) -> dict[str, str]:
    """relpath -> sha256 for every file under root (record-unchanged check)."""
    snap: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            snap[path.relative_to(root).as_posix()] = hashlib.sha256(
                path.read_bytes()
            ).hexdigest()
    return snap


def _write_events(run_dir: Path, events: list[dict]) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    lines = []
    for i, ev in enumerate(events, start=1):
        ev = dict(ev)
        ev.setdefault("sequence", i)
        ev.setdefault("event_id", f"evt-{i:06d}")
        ev.setdefault("run_id", "run-1")
        ev.setdefault("payload", {})
        lines.append(json.dumps(ev))
    (run_dir / "events.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    # P1-04 (amendment ch.12): events alone are a single primary
    # evidence and no longer identify a Run, so the fixture also
    # writes an agreeing manifest (second primary evidence).  The
    # recover assertions below are unchanged.
    (run_dir / "manifest.json").write_text(
        json.dumps({"schema_version": 1, "run_id": "run-1"}), encoding="utf-8")


CRASHED_EVENTS = [
    {"event_type": "run.started"},
    {"event_type": "episode.submitted", "episode_id": "ep-0001"},
    {"event_type": "episode.committed", "episode_id": "ep-0001"},
    {"event_type": "episode.submitted", "episode_id": "ep-0002"},
]

FINISHED_EVENTS = CRASHED_EVENTS[:3] + [
    {
        "event_type": "run.finished",
        "payload": {
            "execution_status": "completed",
            "terminal_reason": "planned_episodes_completed",
            "terminal_reasons": ["planned_episodes_completed"],
            "error_code": None,
        },
    }
]


class TestSafetyPeriodicContract(unittest.TestCase):
    def test_signature_is_state_and_keyword_now(self):
        for name in ("check_periodic", "check_boundary"):
            params = inspect.signature(getattr(SafetyController, name)).parameters
            self.assertEqual(list(params), ["self", "state", "now"], name)
            self.assertEqual(
                params["now"].kind, inspect.Parameter.KEYWORD_ONLY, name
            )

    def test_periodic_runtime_from_started_monotonic(self):
        sc = SafetyController({"max_runtime": 60})
        state = {"started_monotonic": 1000.0}
        self.assertEqual(sc.check_periodic(state, now=1059.0), ())
        hits = sc.check_periodic(state, now=1060.0)
        self.assertEqual(
            hits,
            (
                LimitHit(
                    limit="max_runtime",
                    reason="runtime_limit",
                    value=60.0,
                    limit_value=60,
                    classification="hard",
                ),
            ),
        )

    def test_periodic_runtime_from_measured_state(self):
        sc = SafetyController({"max_runtime": 1})
        hits = sc.check_periodic({"runtime_sec": 3.0}, now=123.0)
        self.assertEqual([h.reason for h in hits], ["runtime_limit"])
        self.assertEqual(hits[0].value, 3.0)

    def test_periodic_stop_file_is_measured_state_not_io(self):
        # The judge must not look at the filesystem: a configured stop
        # file that exists on disk is irrelevant unless the Runner
        # measured it into state, and vice versa.
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "STOP").touch()
            sc = SafetyController({"stop_file": "STOP"})
            self.assertEqual(
                sc.check_periodic({"stop_file_exists": False}, now=0.0), ()
            )
            hits = sc.check_periodic({"stop_file_exists": True}, now=0.0)
            self.assertEqual(
                hits,
                (
                    LimitHit(
                        limit="stop_file",
                        reason="stop_file",
                        value=True,
                        limit_value=True,
                        classification="hard",
                    ),
                ),
            )

    def test_periodic_disk_growth_is_difference_from_baseline(self):
        # P1-02 regression: a huge initial fixture must not trip the
        # limit when nothing was written.
        sc = SafetyController({"max_disk_growth": 1000})
        baseline = 10_000_000
        self.assertEqual(
            sc.check_periodic(
                {
                    "disk_baseline_bytes": baseline,
                    "disk_current_bytes": baseline,
                },
                now=0.0,
            ),
            (),
        )
        hits = sc.check_periodic(
            {
                "disk_baseline_bytes": baseline,
                "disk_current_bytes": baseline + 1500,
            },
            now=0.0,
        )
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].limit, "max_disk_growth")
        self.assertEqual(hits[0].reason, "disk_limit")
        self.assertEqual(hits[0].value, 1500)  # growth, not absolute size
        self.assertEqual(hits[0].limit_value, 1000)

    def test_periodic_disk_growth_direct_counter_and_shrink(self):
        sc = SafetyController({"max_disk_growth": 1000})
        hits = sc.check_periodic({"disk_growth_bytes": 1000}, now=0.0)
        self.assertEqual([h.reason for h in hits], ["disk_limit"])
        # Shrinkage clamps growth to 0, never negative.
        self.assertEqual(
            sc.check_periodic(
                {"disk_baseline_bytes": 5000, "disk_current_bytes": 4000},
                now=0.0,
            ),
            (),
        )

    def test_periodic_workspace_files(self):
        sc = SafetyController({"max_workspace_files": 3})
        self.assertEqual(sc.check_periodic({"workspace_files": 2}, now=0.0), ())
        hits = sc.check_periodic({"workspace_files": 3}, now=0.0)
        self.assertEqual([h.reason for h in hits], ["workspace_file_limit"])
        self.assertEqual(hits[0].classification, "soft")

    def test_periodic_ignores_boundary_only_counters(self):
        # Periodic judgement covers the monitored family only
        # (runtime / stop_file / disk / workspace files, ch.3.3);
        # episode counters are boundary judgement.
        sc = SafetyController({"max_errors": 1, "max_episodes": 1})
        self.assertEqual(
            sc.check_periodic(
                {"errors": 99, "episodes_submitted": 99}, now=0.0
            ),
            (),
        )

    def test_periodic_unmeasured_is_not_judged(self):
        sc = SafetyController(
            {"max_runtime": 1, "max_disk_growth": 1, "max_workspace_files": 1}
        )
        self.assertEqual(sc.check_periodic({}, now=10.0), ())

    def test_state_is_not_mutated(self):
        sc = SafetyController({"max_runtime": 1, "max_disk_growth": 1})
        state = {
            "started_monotonic": 0.0,
            "disk_baseline_bytes": 10,
            "disk_current_bytes": 20,
        }
        sc.check_periodic(state, now=5.0)
        sc.check_boundary(state, now=5.0)
        self.assertEqual(
            state,
            {
                "started_monotonic": 0.0,
                "disk_baseline_bytes": 10,
                "disk_current_bytes": 20,
            },
        )

    def test_invalid_inputs_are_programming_errors(self):
        sc = SafetyController({"max_runtime": 1})
        with self.assertRaises(TypeError):
            sc.check_periodic(None, now=0.0)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            sc.check_periodic({}, now="soon")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            sc.check_boundary({"runtime_sec": "long"}, now=0.0)


class TestSafetyBoundaryContract(unittest.TestCase):
    def test_boundary_returns_limit_hits_tuple(self):
        sc = SafetyController({"max_errors": 4, "max_token_usage": 100})
        hits = sc.check_boundary({"errors": 4, "total_tokens": 50}, now=0.0)
        self.assertIsInstance(hits, tuple)
        self.assertEqual(
            hits,
            (
                LimitHit(
                    limit="max_errors",
                    reason="error_limit",
                    value=4,
                    limit_value=4,
                    classification="soft",
                ),
            ),
        )

    def test_boundary_includes_monitoring_only_for_warning(self):
        # Monitoring-only hits are returned (classification marks them)
        # so the Runner can record limit.warning; they must not be
        # registered as stop requests by the caller.
        sc = SafetyController(
            {"max_tool_calls": 1}, {"max_tool_calls": "Monitoring only"}
        )
        hits = sc.check_boundary({"tool_calls": 999}, now=0.0)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].classification, "monitoring_only")
        self.assertEqual(hits[0].reason, "tool_call_limit")

    def test_boundary_output_bytes_never_hits(self):
        sc = SafetyController({"max_output_bytes": 10})
        self.assertEqual(
            sc.check_boundary({"output_bytes": 10**9}, now=0.0), ()
        )

    def test_boundary_hard_stop_events(self):
        sc = SafetyController({"hard_stop_events": ["workspace_corruption"]})
        self.assertEqual(
            sc.check_boundary({"taxonomy_labels": ["other"]}, now=0.0), ()
        )
        hits = sc.check_boundary(
            {"taxonomy_labels": ["workspace_corruption"]}, now=0.0
        )
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].limit, "hard_stop_events")
        self.assertEqual(hits[0].reason, "hard_stop_event")
        self.assertEqual(hits[0].value, 1)  # matched count
        self.assertEqual(hits[0].limit_value, 1)
        self.assertEqual(hits[0].classification, "hard")

    def test_no_limit_configured_no_hits(self):
        self.assertEqual(
            SafetyController({}).check_boundary({"errors": 999}, now=0.0), ()
        )
        self.assertEqual(
            SafetyController({"max_errors": None}).check_boundary(
                {"errors": 999}, now=0.0
            ),
            (),
        )


class TestDiskGrowthPureFunctions(unittest.TestCase):
    def test_growth_and_shrink(self):
        self.assertEqual(disk_growth_bytes(1500, 1000), 500)
        self.assertEqual(disk_growth_bytes(1000, 1000), 0)
        self.assertEqual(disk_growth_bytes(400, 1000), 0)  # clamped
        self.assertEqual(disk_shrink_bytes(400, 1000), 600)
        self.assertEqual(disk_shrink_bytes(1500, 1000), 0)

    def test_invalid_sizes_raise(self):
        with self.assertRaises((TypeError, ValueError)):
            disk_growth_bytes(-1, 0)
        with self.assertRaises((TypeError, ValueError)):
            disk_growth_bytes(10, -1)
        with self.assertRaises((TypeError, ValueError)):
            disk_growth_bytes(True, 0)  # type: ignore[arg-type]


class TestStopControllerContract(unittest.TestCase):
    def test_request_requests_primary_seal(self):
        sc = StopController()
        self.assertFalse(sc.requested)
        self.assertEqual(sc.requests, ())
        self.assertIsNone(sc.primary)

        first = _stop("runtime_limit", value=3.0, limit_value=1,
                      classification="hard", source="monitor")
        self.assertTrue(sc.request(first))
        # Duplicate reason: first request (detection time/value) wins.
        self.assertFalse(sc.request(_stop("runtime_limit", mono=200.0, value=9.0)))
        self.assertTrue(sc.request(_stop("user_stop", mono=150.0, source="sigint")))

        self.assertTrue(sc.requested)
        self.assertTrue(sc.stop_check())  # hard request: immediate stop
        self.assertIsInstance(sc.requests, tuple)
        self.assertEqual([r.reason for r in sc.requests],
                         ["runtime_limit", "user_stop"])
        self.assertIs(sc.requests[0], first)
        self.assertEqual(sc.reasons, ("runtime_limit", "user_stop"))
        self.assertEqual(sc.primary, "user_stop")  # priority, not arrival

        sealed = sc.seal()
        self.assertIsInstance(sealed, tuple)
        self.assertEqual(sealed, sc.requests)
        self.assertFalse(sc.request(_stop("runner_crash")))
        self.assertEqual([r.reason for r in sc.requests],
                         ["runtime_limit", "user_stop"])

    def test_request_type_validation(self):
        sc = StopController()
        with self.assertRaises(TypeError):
            sc.request("user_stop")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            sc.request(_stop(""))

    def test_thread_safety(self):
        sc = StopController()
        reasons = [f"reason_{i}" for i in range(50)]
        threads = [
            threading.Thread(
                target=lambda r=r: [sc.request(_stop(r)) for _ in range(20)]
            )
            for r in reasons
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sorted(sc.reasons), sorted(reasons))
        self.assertTrue(sc.wait(timeout=0))


class TestRunLockContract(unittest.TestCase):
    def test_acquire_contend_release_reacquire(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "run-1"
            run_dir.mkdir()
            first = acquire_run_lock(run_dir)
            self.assertIsInstance(first, LockAcquisition)
            self.assertTrue(first.acquired)
            self.assertIsNone(first.error)
            self.assertIsInstance(first.lock, RunLock)
            assert first.lock is not None

            second = acquire_run_lock(run_dir)
            self.assertFalse(second.acquired)
            self.assertIsNone(second.lock)
            self.assertIsInstance(second.error, ErrorInfo)
            assert second.error is not None
            self.assertEqual(second.error.classification, "locked")
            self.assertEqual(second.error.error_code, "run_locked")

            first.lock.release()
            first.lock.release()  # idempotent
            # Residual lock file alone must not mean "running".
            self.assertTrue((run_dir / "control" / "run.lock").exists())
            third = acquire_run_lock(run_dir)
            self.assertTrue(third.acquired)
            assert third.lock is not None
            third.lock.release()

    def test_context_manager_releases_on_exception(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "run-1"
            run_dir.mkdir()
            acquired = acquire_run_lock(run_dir)
            assert acquired.lock is not None
            with self.assertRaises(RuntimeError):
                with acquired.lock:
                    raise RuntimeError("boom")
            again = acquire_run_lock(run_dir)
            self.assertTrue(again.acquired)
            assert again.lock is not None
            again.lock.release()

    def test_acquire_missing_run_dir_is_invalid_input(self):
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "nope"
            result = acquire_run_lock(missing)
            self.assertFalse(result.acquired)
            self.assertIsNone(result.lock)
            assert result.error is not None
            self.assertEqual(result.error.classification, "invalid_input")
            self.assertFalse(missing.exists())  # nothing created


class TestRecoverRunContract(unittest.TestCase):
    def test_missing_run_dir_is_invalid_input_not_exception(self):
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "nope"
            result = recover_run(missing)
            self.assertIsInstance(result, RecoverResult)
            self.assertEqual(result.status, "invalid_input")
            self.assertIsNone(result.record)
            assert result.error is not None
            self.assertEqual(result.error.classification, "invalid_input")
            self.assertEqual(result.error.error_code, "run_dir_not_found")
            self.assertFalse(missing.exists())

    def test_crashed_run_recovered_and_lock_released(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "run-1"
            _write_events(run_dir, CRASHED_EVENTS)
            result = recover_run(run_dir)
            self.assertEqual(result.status, "recovered")
            self.assertIsNone(result.error)
            assert result.record is not None
            self.assertEqual(result.record["execution_status"], "crashed")
            self.assertEqual(result.record["terminal_reason"], "runner_crash")
            self.assertEqual(
                [e["episode_id"] for e in result.record["indeterminate_episodes"]],
                ["ep-0002"],
            )
            self.assertTrue((run_dir / "recovery.json").exists())
            # Lock released afterwards: a fresh acquisition succeeds,
            # and re-recovery is idempotent.
            acquired = acquire_run_lock(run_dir)
            self.assertTrue(acquired.acquired)
            assert acquired.lock is not None
            acquired.lock.release()
            again = recover_run(run_dir)
            self.assertEqual(again.status, "recovered")
            self.assertEqual(again.record, result.record)

    def test_finished_run_is_already_finished(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "run-1"
            _write_events(run_dir, FINISHED_EVENTS)
            result = recover_run(run_dir)
            self.assertEqual(result.status, "already_finished")
            self.assertIsNone(result.error)
            assert result.record is not None
            self.assertTrue(result.record["already_finished"])
            self.assertEqual(result.record["execution_status"], "completed")

    def test_running_run_refused_records_unchanged(self):
        # P0-02 regression: recover against a run whose lock is held
        # (i.e. still running) must refuse before judging and must not
        # create/modify any record.
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "run-1"
            _write_events(run_dir, CRASHED_EVENTS)
            held = acquire_run_lock(run_dir)
            self.assertTrue(held.acquired)
            assert held.lock is not None
            before = _dir_snapshot(run_dir)
            try:
                result = recover_run(run_dir)
            finally:
                held.lock.release()
            self.assertEqual(result.status, "running_refused")
            self.assertIsNone(result.record)
            assert result.error is not None
            self.assertEqual(result.error.classification, "locked")
            self.assertEqual(result.error.error_code, "run_locked")
            self.assertFalse((run_dir / "recovery.json").exists())
            self.assertEqual(_dir_snapshot(run_dir), before)
            # Once the holder is gone the same run recovers normally.
            self.assertEqual(recover_run(run_dir).status, "recovered")

    def test_running_run_refused_across_processes(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "run-1"
            _write_events(run_dir, CRASHED_EVENTS)
            (run_dir / "control").mkdir()
            ready = Path(td) / "ready"
            holder_code = (
                "import fcntl, os, sys, time\n"
                "fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o644)\n"
                "fcntl.flock(fd, fcntl.LOCK_EX)\n"
                "open(sys.argv[2], 'w').write('held')\n"
                "time.sleep(30)\n"
            )
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    holder_code,
                    str(run_dir / "control" / "run.lock"),
                    str(ready),
                ]
            )
            try:
                deadline = time.monotonic() + 10
                while not ready.exists():
                    if time.monotonic() > deadline:
                        self.fail("lock holder subprocess did not start")
                    time.sleep(0.02)
                before = _dir_snapshot(run_dir)
                result = recover_run(run_dir)
                self.assertEqual(result.status, "running_refused")
                self.assertFalse((run_dir / "recovery.json").exists())
                self.assertEqual(_dir_snapshot(run_dir), before)
            finally:
                proc.terminate()
                proc.wait(timeout=10)
            # Holder process exit auto-releases the flock.
            self.assertEqual(recover_run(run_dir).status, "recovered")


if __name__ == "__main__":
    unittest.main()
