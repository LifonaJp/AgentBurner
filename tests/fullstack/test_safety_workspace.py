"""Safety + workspace tests (DS-03 ch.6, DS-01 ch.5, FS 2.5/3.6/6.2)."""
from __future__ import annotations

import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from agentburner.fullstack.safety import (
    NoProgressTracker,
    SafetyController,
    StopController,
    estimate_cost,
    evaluate_progress,
    exit_code_for,
    primary_reason,
    sum_usage_tokens,
    update_consecutive_failures,
    update_no_progress,
)
from agentburner.fullstack.types import StopRequest
from agentburner.fullstack.workspace import (
    WorkspaceManager,
    diff_snapshots,
    file_sha256,
    instruction_fingerprint,
    instruction_fingerprints,
    protected_changed,
    snapshot,
    tree_hash_local,
)


def stop_request(reason, source=None, classification=None):
    """StopRequest with fixed detection evidence (amendment 9.3)."""
    return StopRequest(
        reason=reason,
        detected_at_utc="2026-12-29T00:00:00.000Z",
        detected_monotonic=100.0,
        classification=classification,
        source=source)


def hit_reasons(hits):
    return [hit.reason for hit in hits]


def stopping_reasons(hits):
    """Reasons the caller registers: monitoring-only never stops (9.3)."""
    return [hit.reason for hit in hits
            if hit.classification != "monitoring_only"]


class TestPrimaryReasonAndExitCode(unittest.TestCase):
    def test_priority_order(self):
        # FS 2.5: crash > journal > cleanup > hard_stop > user/stop_file
        # > environment > harness/injection > limits > consecutive
        # > task_failure > planned.
        self.assertEqual(primary_reason(["planned_episodes_completed", "task_failure"]), "task_failure")
        self.assertEqual(primary_reason(["task_failure", "consecutive_failures"]), "consecutive_failures")
        self.assertEqual(primary_reason(["consecutive_failures", "cost_limit"]), "cost_limit")
        self.assertEqual(primary_reason(["cost_limit", "harness_error"]), "harness_error")
        self.assertEqual(primary_reason(["harness_error", "environment_failure"]), "environment_failure")
        self.assertEqual(primary_reason(["environment_failure", "user_stop"]), "user_stop")
        self.assertEqual(primary_reason(["stop_file", "hard_stop_event"]), "hard_stop_event")
        self.assertEqual(primary_reason(["hard_stop_event", "cleanup_error"]), "cleanup_error")
        self.assertEqual(primary_reason(["cleanup_error", "journal_error"]), "journal_error")
        self.assertEqual(primary_reason(["journal_error", "runner_crash"]), "runner_crash")

    def test_empty_and_unknown(self):
        self.assertIsNone(primary_reason([]))
        self.assertIsNone(primary_reason(None))
        self.assertEqual(primary_reason(["mystery", "task_failure"]), "task_failure")
        self.assertEqual(primary_reason(["mystery"]), "mystery")

    def test_exit_codes(self):
        for reason in ("planned_episodes_completed", "planned_duration_completed", "task_failure"):
            self.assertEqual(exit_code_for(reason), 0, reason)
        for reason in (
            "runtime_limit", "episode_limit", "session_limit", "invocation_limit",
            "error_limit", "consecutive_failures", "no_progress_limit",
            "tool_call_limit", "disk_limit", "output_limit", "cost_limit",
            "token_limit", "workspace_file_limit", "process_restart_limit",
            "hard_stop_event",
        ):
            self.assertEqual(exit_code_for(reason), 2, reason)
        self.assertEqual(exit_code_for("environment_failure"), 3)
        self.assertEqual(exit_code_for("user_stop"), 130)
        self.assertEqual(exit_code_for("stop_file"), 130)
        for reason in ("harness_error", "journal_error", "injection_error",
                       "cleanup_error", "runner_crash"):
            self.assertEqual(exit_code_for(reason), 1, reason)
        self.assertEqual(exit_code_for(None), 0)
        self.assertEqual(exit_code_for("mystery"), 1)


class TestStopController(unittest.TestCase):
    def test_register_dedupe_primary_seal(self):
        sc = StopController()
        self.assertFalse(sc.requested)
        # Amendment ch.13: cost_limit is Soft by default (FS 6.2), so
        # registering it schedules a boundary stop only -- requested /
        # stop_check stay false until an immediate stop arrives.  This
        # replaces the old expectation that any registered request
        # counted as requested; the remaining assertions are unchanged.
        self.assertTrue(sc.request(stop_request("cost_limit",
                                                source="safety",
                                                classification="soft")))
        self.assertFalse(sc.requested)
        self.assertFalse(sc.stop_check())
        self.assertTrue(sc.soft_requested)
        self.assertFalse(sc.request(stop_request("cost_limit",
                                                 classification="soft")))  # dup
        self.assertTrue(sc.request(stop_request("user_stop",
                                                source="sigint")))
        self.assertTrue(sc.requested)
        self.assertTrue(sc.stop_check())
        self.assertEqual(sc.reasons, ("cost_limit", "user_stop"))
        # First registration wins: its evidence is retained (3.3).
        self.assertEqual(sc.requests[0].source, "safety")
        self.assertEqual(sc.requests[0].detected_monotonic, 100.0)
        self.assertEqual(sc.primary, "user_stop")  # priority, not arrival
        sealed = sc.seal()
        self.assertEqual([r.reason for r in sealed],
                         ["cost_limit", "user_stop"])
        self.assertFalse(sc.request(stop_request("runner_crash")))
        self.assertEqual(sc.reasons, ("cost_limit", "user_stop"))

    def test_thread_safety(self):
        sc = StopController()
        reasons = [f"reason_{i}" for i in range(50)]
        threads = [
            threading.Thread(
                target=lambda r=r: [sc.request(stop_request(r))
                                    for _ in range(20)])
            for r in reasons
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sorted(sc.reasons), sorted(reasons))
        self.assertTrue(sc.wait(timeout=0))


class TestSafetyController(unittest.TestCase):
    def test_each_limit_reaches(self):
        cases = [
            ({"max_runtime": 100}, {"runtime_sec": 100}, "runtime_limit"),
            ({"max_episodes": 5}, {"episodes_submitted": 5}, "episode_limit"),
            ({"max_episodes": 5}, {"episodes_committed": 6}, "episode_limit"),
            ({"max_sessions": 3}, {"sessions": 3}, "session_limit"),
            ({"max_harness_invocations": 10}, {"invocations": 10}, "invocation_limit"),
            ({"max_process_restarts": 2}, {"process_restarts": 2}, "process_restart_limit"),
            ({"max_errors": 4}, {"errors": 4}, "error_limit"),
            ({"max_consecutive_failures": 5}, {"consecutive_failures": 5}, "consecutive_failures"),
            ({"max_no_progress_actions": 20}, {"no_progress_count": 20}, "no_progress_limit"),
            ({"max_tool_calls": 100}, {"tool_calls": 101}, "tool_call_limit"),
            ({"max_disk_growth_bytes": 1000},
             {"disk_current_bytes": 6000, "disk_baseline_bytes": 5000},
             "disk_limit"),
            ({"max_estimated_cost": 1.5}, {"estimated_cost": 1.5}, "cost_limit"),
            ({"max_token_usage": 1000}, {"total_tokens": 1000}, "token_limit"),
            ({"max_workspace_files": 10}, {"workspace_files": 10}, "workspace_file_limit"),
            ({"stop_file": "STOP"}, {"stop_file_exists": True}, "stop_file"),
            ({"hard_stop_events": ["workspace_corruption"]},
             {"taxonomy_labels": ["workspace_corruption"]}, "hard_stop_event"),
        ]
        for limits, state, expected in cases:
            with self.subTest(expected=expected):
                hits = SafetyController(limits).check_boundary(
                    state, now=1000.0)
                self.assertEqual(hit_reasons(hits), [expected])
                # LimitHit carries the evidence (9.3), not just a reason.
                self.assertIsNotNone(hits[0].limit)
                self.assertIsNotNone(hits[0].value)
                self.assertIsNotNone(hits[0].limit_value)

    def test_below_limit_and_missing_counter(self):
        sc = SafetyController({"max_errors": 4, "max_token_usage": 100})
        self.assertEqual(sc.check_boundary({"errors": 3}, now=0.0), ())
        # unmeasured: not judged, never guessed
        self.assertEqual(sc.check_boundary({}, now=0.0), ())
        self.assertEqual(
            SafetyController({}).check_boundary({"errors": 999}, now=0.0),
            ())
        self.assertEqual(
            SafetyController({"max_errors": None}).check_boundary(
                {"errors": 999}, now=0.0),
            (),
        )  # null = no limit

    def test_multiple_reasons_all_reported(self):
        sc = SafetyController({"max_errors": 1, "max_estimated_cost": 1.0,
                               "max_consecutive_failures": 2})
        reasons = hit_reasons(sc.check_boundary(
            {"errors": 2, "cost": 2.0, "consecutive_failures": 2},
            now=0.0))
        self.assertEqual(set(reasons),
                         {"error_limit", "cost_limit", "consecutive_failures"})
        self.assertEqual(primary_reason(reasons), "error_limit")

    def test_monitoring_only_never_stops(self):
        for spelling in ("monitoring_only", "Monitoring only", "monitoring"):
            sc = SafetyController({"max_tool_calls": 1},
                                  {"max_tool_calls": spelling})
            hits = sc.check_boundary({"tool_calls": 999}, now=0.0)
            # Returned as a hit for limit.warning, marked
            # monitoring_only; the caller must not stop on it (9.3).
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0].classification, "monitoring_only")
            self.assertEqual(hits[0].value, 999)
            self.assertEqual(stopping_reasons(hits), [])

    def test_output_bytes_never_stops(self):
        sc = SafetyController({"max_output_bytes": 10})
        self.assertEqual(
            sc.check_boundary({"output_bytes": 10**9}, now=0.0), ())

    def test_usage_dict_and_missing_usage(self):
        sc = SafetyController({"max_token_usage": 100})
        usage = {"input_tokens": 60, "output_tokens": 40,
                 "cache_input_tokens": None, "reasoning_tokens": None}
        self.assertEqual(
            hit_reasons(sc.check_boundary({"usage": usage}, now=0.0)),
            ["token_limit"])
        missing = {"input_tokens": None, "output_tokens": None}
        self.assertEqual(sc.check_boundary({"usage": missing}, now=0.0),
                         ())

    def test_periodic_runtime_and_stop_file(self):
        # Pure judgement over Runner-measured state (9.3): the caller
        # measures stop-file existence; SafetyController does no I/O.
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td)
            sc = SafetyController({"max_runtime": 60, "stop_file": "STOP"})

            def measured():
                return {"started_monotonic": 950.0,
                        "stop_file_exists":
                            sc.stop_file_path(run_dir).exists()}

            self.assertEqual(
                sc.check_periodic(measured(), now=1000.0), ())
            hits = sc.check_periodic(measured(), now=1010.0)
            self.assertEqual(hit_reasons(hits), ["runtime_limit"])
            self.assertEqual((hits[0].value, hits[0].limit_value),
                             (60.0, 60))
            (run_dir / "STOP").touch()
            hits = sc.check_periodic(measured(), now=960.0)
            self.assertEqual(hit_reasons(hits), ["stop_file"])
            self.assertEqual(sc.stop_file_path(run_dir), run_dir / "STOP")

    def test_periodic_state_dict_and_workspace_count(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td)
            ws = run_dir / "workspace"
            ws.mkdir()
            for i in range(3):
                (ws / f"f{i}.txt").write_text("x")
            sc = SafetyController({"max_workspace_files": 3,
                                   "max_disk_growth_mib": 1})
            # Caller measures; judgement is pure (9.3).
            measured_files = len(list(ws.iterdir()))
            hits = sc.check_periodic(
                {"workspace_files": measured_files}, now=0.0)
            self.assertEqual(hit_reasons(hits), ["workspace_file_limit"])
            # Growth is current minus baseline (P1-02): a large
            # absolute size at baseline does not hit, growth does.
            baseline = 64 * 1024 * 1024
            self.assertEqual(
                sc.check_periodic(
                    {"disk_current_bytes": baseline,
                     "disk_baseline_bytes": baseline}, now=0.0),
                ())
            hits = sc.check_periodic(
                {"disk_current_bytes": baseline + 2 * 1024 * 1024,
                 "disk_baseline_bytes": baseline}, now=0.0)
            self.assertEqual(hit_reasons(hits), ["disk_limit"])
            self.assertEqual(hits[0].value, 2 * 1024 * 1024)


class TestProgressHelpers(unittest.TestCase):
    def test_evaluate_progress(self):
        self.assertEqual(evaluate_progress(True), "progress")
        self.assertEqual(evaluate_progress(False, "success", "d1", set()), "progress")
        self.assertEqual(evaluate_progress(False, "success", "d1", {"d1"}), "no_progress")
        self.assertEqual(evaluate_progress(False, "failure", "d2", set()), "no_progress")
        self.assertEqual(evaluate_progress(False), "no_progress")
        self.assertEqual(evaluate_progress(None, "success", "d1", set()), "progress")
        self.assertEqual(evaluate_progress(None), "indeterminate")
        self.assertEqual(evaluate_progress(None, "failure", "d1", set()), "indeterminate")

    def test_update_no_progress(self):
        count, verdict, seen = update_no_progress(3, None)
        self.assertEqual((count, verdict), (3, "indeterminate"))  # not incremented
        count, verdict, seen = update_no_progress(count, False)
        self.assertEqual((count, verdict), (4, "no_progress"))
        count, verdict, seen = update_no_progress(count, False, "success", "d1", seen)
        self.assertEqual((count, verdict), (0, "progress"))
        count, verdict, seen = update_no_progress(2, False, "success", "d1", seen)
        self.assertEqual((count, verdict), (3, "no_progress"))  # digest already seen

    def test_tracker_episode_scope(self):
        tr = NoProgressTracker()
        self.assertEqual(tr.observe(False, "success", "d1"), "progress")
        self.assertEqual(tr.observe(False, "success", "d1"), "no_progress")
        tr.reset_episode()
        self.assertEqual(tr.observe(False, "success", "d1"), "progress")
        self.assertEqual(tr.observe(None), "indeterminate")
        self.assertEqual(tr.indeterminate_count, 1)
        self.assertEqual(tr.consecutive, 0)

    def test_consecutive_failures(self):
        self.assertEqual(update_consecutive_failures(2, "not_achieved"), 3)
        self.assertEqual(update_consecutive_failures(2, "achieved"), 0)
        self.assertEqual(update_consecutive_failures(2, "not_evaluable"), 2)
        self.assertEqual(update_consecutive_failures(2, "pending"), 2)


class TestUsageHelpers(unittest.TestCase):
    def test_sum_usage_tokens(self):
        self.assertIsNone(sum_usage_tokens(None))
        self.assertIsNone(sum_usage_tokens({"input_tokens": None}))
        self.assertEqual(
            sum_usage_tokens({"input_tokens": 10, "output_tokens": 5,
                              "cache_input_tokens": None, "reasoning_tokens": 2}),
            17)
        # combined: cache/reasoning already folded in, not double-counted
        self.assertEqual(
            sum_usage_tokens({"input_tokens": 10, "output_tokens": 5,
                              "cache_input_tokens": 3, "reasoning_tokens": 2,
                              "breakdown": "combined"}),
            15)

    def test_estimate_cost(self):
        pricing = {"input_per_1k": 1.0, "output_per_1k": 2.0,
                   "cache_input_per_1k": 0.1, "reasoning_per_1k": 2.0}
        usage = {"input_tokens": 1000, "output_tokens": 500,
                 "cache_input_tokens": 1000, "reasoning_tokens": None}
        self.assertAlmostEqual(estimate_cost(usage, pricing), 2.1)
        combined = dict(usage, breakdown="combined")
        self.assertAlmostEqual(estimate_cost(combined, pricing), 2.0)
        self.assertEqual(estimate_cost({"provider_cost": 3.5}, pricing), 3.5)
        self.assertIsNone(estimate_cost({"input_tokens": None}, pricing))
        self.assertIsNone(estimate_cost(usage, None))


def _make_fixture(root: Path) -> Path:
    fixture = root / "fixture"
    (fixture / "src").mkdir(parents=True)
    (fixture / "AGENTS.md").write_text("instructions\n")
    (fixture / "src" / "app.py").write_text("print('hi')\n")
    os.symlink("src/app.py", fixture / "link.py")
    return fixture


class TestWorkspace(unittest.TestCase):
    def test_prepare_copy_including_git_and_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fixture = _make_fixture(root)
            (fixture / ".git").mkdir()
            (fixture / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
            wm = WorkspaceManager(fixture, root / "run",
                                  {"protected_paths": ["AGENTS.md"]})
            ws = wm.prepare()
            self.assertEqual((ws / "src" / "app.py").read_text(), "print('hi')\n")
            self.assertTrue((ws / ".git" / "HEAD").exists())
            self.assertTrue((ws / "link.py").is_symlink())
            self.assertEqual(os.readlink(ws / "link.py"), "src/app.py")
            # fixture untouched by workspace edits
            (ws / "src" / "app.py").write_text("changed\n")
            self.assertEqual((fixture / "src" / "app.py").read_text(), "print('hi')\n")

    def test_reset_restores_baseline(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fixture = _make_fixture(root)
            wm = WorkspaceManager(fixture, root / "run")
            ws = wm.prepare()
            (ws / "src" / "app.py").write_text("dirty\n")
            (ws / "extra.txt").write_text("extra\n")
            ws = wm.reset()
            self.assertEqual((ws / "src" / "app.py").read_text(), "print('hi')\n")
            self.assertFalse((ws / "extra.txt").exists())

    def test_reset_keep_all_retains_old(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wm = WorkspaceManager(_make_fixture(root), root / "run",
                                  {"retain_old": "keep_all"})
            ws = wm.prepare()
            (ws / "extra.txt").write_text("extra\n")
            wm.reset()
            retained = root / "run" / "workspace_retained" / "retained-1"
            self.assertTrue((retained / "extra.txt").exists())
            self.assertFalse((wm.workspace_path / "extra.txt").exists())

    def test_snapshot_and_diff(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wm = WorkspaceManager(_make_fixture(root), root / "run",
                                  {"protected_paths": ["AGENTS.md"]})
            ws = wm.prepare()
            before = wm.snapshot()
            self.assertEqual(before["tree_hash_version"], "tree-hash-1")
            self.assertIn("AGENTS.md", before["files"])
            self.assertIn("link.py", before["symlinks"])
            self.assertEqual(before["file_count"], len(before["files"]))
            self.assertFalse(before["git_available"])  # no .git in fixture
            self.assertIsNone(before["git_status"])
            self.assertEqual(
                before["protected_hashes"]["AGENTS.md"],
                file_sha256(ws / "AGENTS.md"))

            (ws / "src" / "app.py").write_text("changed\n")
            (ws / "new.txt").write_text("new\n")
            (ws / "AGENTS.md").unlink()
            after = wm.snapshot()
            diff = diff_snapshots(before, after)
            self.assertEqual(diff["added"], ["new.txt"])
            self.assertEqual(diff["modified"], ["src/app.py"])
            self.assertEqual(diff["deleted"], ["AGENTS.md"])
            self.assertTrue(diff["workspace_changed"])
            self.assertEqual(diff["protected_changed"], ["AGENTS.md"])
            self.assertEqual(protected_changed(before, after), ["AGENTS.md"])
            self.assertNotEqual(before["tree_hash"], after["tree_hash"])

            same = diff_snapshots(after, wm.snapshot())
            self.assertFalse(same["workspace_changed"])

    def test_protected_modification_detected(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wm = WorkspaceManager(_make_fixture(root), root / "run",
                                  {"protected_paths": ["AGENTS.md"]})
            ws = wm.prepare()
            before = wm.snapshot()
            (ws / "AGENTS.md").write_text("tampered\n")
            after = wm.snapshot()
            self.assertEqual(protected_changed(before, after), ["AGENTS.md"])

    def test_tree_hash_deterministic_and_sensitive(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fixture = _make_fixture(root)
            h1 = tree_hash_local(fixture)
            self.assertEqual(h1, tree_hash_local(fixture))
            # .git contents do not affect the hash
            (fixture / ".git").mkdir()
            (fixture / ".git" / "HEAD").write_text("ref: x\n")
            self.assertEqual(h1, tree_hash_local(fixture))
            # content change does
            (fixture / "src" / "app.py").write_text("other\n")
            self.assertNotEqual(h1, tree_hash_local(fixture))
            # exclusion glob
            self.assertEqual(
                tree_hash_local(fixture, exclude_globs=("src/*",)),
                tree_hash_local(fixture, exclude_globs=("src/app.py",)))

    def test_git_status_when_available(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fixture = _make_fixture(root)
            env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t",
                       GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
            subprocess.run(["git", "-C", str(fixture), "init", "-q"], check=True, env=env)
            subprocess.run(["git", "-C", str(fixture), "add", "-A"], check=True, env=env)
            subprocess.run(["git", "-C", str(fixture), "commit", "-qm", "init"],
                           check=True, env=env)
            wm = WorkspaceManager(fixture, root / "run")
            ws = wm.prepare()
            snap = wm.snapshot()
            self.assertTrue(snap["git_available"])
            self.assertTrue(snap["git_status"]["clean"])
            (ws / "src" / "app.py").write_text("changed\n")
            (ws / "untracked.txt").write_text("u\n")
            snap = wm.snapshot()
            self.assertFalse(snap["git_status"]["clean"])
            self.assertIn("src/app.py", snap["git_status"]["modified"])
            self.assertIn("untracked.txt", snap["git_status"]["untracked"])

    def test_instruction_fingerprint(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wm = WorkspaceManager(_make_fixture(root), root / "run",
                                  {"protected_paths": ["AGENTS.md"]})
            ws = wm.prepare()
            fp1 = instruction_fingerprint(["AGENTS.md"], base=ws)
            self.assertEqual(fp1, wm.instruction_fingerprint())
            fps = instruction_fingerprints(["AGENTS.md", "missing.md"], base=ws)
            self.assertTrue(fps["AGENTS.md"]["exists"])
            self.assertFalse(fps["missing.md"]["exists"])
            self.assertIsNone(fps["missing.md"]["sha256"])
            (ws / "AGENTS.md").write_text("changed\n")
            self.assertNotEqual(fp1, instruction_fingerprint(["AGENTS.md"], base=ws))

    def test_snapshot_module_function(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fixture = _make_fixture(root)
            snap = snapshot(fixture, protected_paths=["AGENTS.md"])
            self.assertEqual(snap["protected_hashes"]["AGENTS.md"],
                             file_sha256(fixture / "AGENTS.md"))


if __name__ == "__main__":
    unittest.main()
