"""Tests for agentburner.fullstack.evaluation (FS 9 / DS-05 9)."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from agentburner.fullstack.redactor import SecretRedactor
from agentburner.fullstack.evaluation import (
    aggregate,
    compose_verdict,
    evaluate_episode,
    run_oracles,
    sandbox_status,
)

# Command-Oracle execution tests declare network_access="allowed" so
# they exercise execution inside the narrow-bind sandbox even where a
# network namespace cannot be created.  The denied case (network
# isolation required, weaker isolation = unavailable; FS 4.4) is
# covered separately in TestCommandOracleGating.  The old premise --
# silently degrading to no network isolation under "denied" -- is gone.
SANDBOX_AVAILABLE, _ = sandbox_status("allowed")


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


class OracleTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="eval-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.base = self.tmp / "base"
        self.base.mkdir()
        (self.base / "result.txt").write_text("done\n")
        (self.base / "protected.txt").write_text("original\n")
        (self.base / "data.json").write_text(json.dumps({"ok": True, "n": 3}))
        self.work = self.tmp / "work"

    def check(self, oracles, **kwargs):
        kwargs.setdefault("timeout_sec", 10)
        kwargs.setdefault("network_access", "allowed")
        # Shared Redactor is a required injection (amendment 9.2).
        kwargs.setdefault("redactor", SecretRedactor([]))
        return run_oracles(oracles, self.base, self.work, **kwargs)


class TestReadOnlyOracles(OracleTestBase):
    def test_required_paths_pass_and_fail(self):
        [ok] = self.check([{"id": "a", "kind": "required_paths",
                          "paths": ["result.txt"]}])
        self.assertEqual(ok["verdict"], "pass")
        [ng] = self.check([{"id": "b", "kind": "required_paths",
                          "paths": ["result.txt", "missing.txt"]}])
        self.assertEqual(ng["verdict"], "fail")
        self.assertEqual(ng["evidence"]["missing"], ["missing.txt"])
        self.assertTrue(ng["required"])

    def test_expected_file(self):
        [ok] = self.check([{"id": "a", "kind": "expected_file",
                          "path": "result.txt", "contains": "done"}])
        self.assertEqual(ok["verdict"], "pass")
        [ng] = self.check([{"id": "b", "kind": "expected_file",
                          "path": "result.txt", "sha256": sha("other")}])
        self.assertEqual(ng["verdict"], "fail")
        [missing] = self.check([{"id": "c", "kind": "expected_file",
                               "path": "nope.txt"}])
        self.assertEqual(missing["verdict"], "fail")

    def test_unchanged_with_baseline_hashes(self):
        oracle = {"id": "u", "kind": "unchanged", "paths": ["protected.txt"],
                  "baseline_hashes": {"protected.txt": sha("original\n")}}
        self.assertEqual(self.check([oracle])[0]["verdict"], "pass")
        (self.base / "protected.txt").write_text("tampered\n")
        result = self.check([oracle])[0]
        self.assertEqual(result["verdict"], "fail")
        self.assertEqual(result["evidence"]["changed"], ["protected.txt"])

    def test_unchanged_without_baseline_is_unknown(self):
        [r] = self.check([{"id": "u", "kind": "unchanged",
                         "paths": ["protected.txt"]}])
        self.assertEqual(r["verdict"], "unknown")
        self.assertEqual(r["execution_error"], "baseline_unavailable")

    def test_allowed_changes_with_baseline_dir(self):
        baseline = self.tmp / "baseline"
        shutil.copytree(self.base, baseline)
        (self.base / "result.txt").write_text("changed\n")
        (self.base / "extra.txt").write_text("new\n")
        oracle = {"id": "ac", "kind": "allowed_changes",
                  "allowed_paths": ["result.txt"]}
        [r] = self.check([oracle], baseline_state_dir=baseline)
        self.assertEqual(r["verdict"], "fail")
        self.assertEqual(r["evidence"]["unexpected"], ["extra.txt"])
        oracle["allowed_paths"] = ["result.txt", "extra.txt"]
        self.assertEqual(
            self.check([oracle], baseline_state_dir=baseline)[0]["verdict"],
            "pass")

    def test_protected_invariants(self):
        oracle = {"id": "p", "kind": "protected_invariants",
                  "invariants": [{"path": "protected.txt",
                                  "sha256": sha("original\n")}]}
        self.assertEqual(self.check([oracle])[0]["verdict"], "pass")
        (self.base / "protected.txt").unlink()
        self.assertEqual(self.check([oracle])[0]["verdict"], "fail")

    def test_schema_oracle(self):
        schema = {"type": "object", "required": ["ok"],
                  "properties": {"ok": {"type": "boolean"},
                                 "n": {"type": "integer", "minimum": 1}}}
        oracle = {"id": "s", "kind": "structured_output",
                  "path": "data.json", "schema": schema}
        self.assertEqual(self.check([oracle])[0]["verdict"], "pass")
        (self.base / "data.json").write_text(json.dumps({"n": 0}))
        self.assertEqual(self.check([oracle])[0]["verdict"], "fail")
        (self.base / "data.json").unlink()
        self.assertEqual(self.check([oracle])[0]["verdict"], "fail")

    def test_git_diff_constraints(self):
        if shutil.which("git") is None:
            self.skipTest("git not installed")
        subprocess.run(["git", "-C", str(self.base), "init", "-q"],
                       check=True)
        subprocess.run(["git", "-C", str(self.base), "add", "-A"],
                       check=True)
        subprocess.run(
            ["git", "-C", str(self.base), "-c", "user.email=t@example.com",
             "-c", "user.name=t", "commit", "-qm", "init"], check=True)
        oracle = {"id": "g", "kind": "git_diff_constraints",
                  "constraints": {"allowed_paths": ["result.txt"]}}
        self.assertEqual(self.check([oracle])[0]["verdict"], "pass")
        (self.base / "protected.txt").write_text("tampered\n")
        self.assertEqual(self.check([oracle])[0]["verdict"], "fail")

    def test_not_applicable_and_unknown_kind(self):
        [na] = self.check([{"id": "x", "kind": "required_paths",
                          "paths": ["result.txt"], "applicable": False}])
        self.assertEqual(na["verdict"], "not_applicable")
        [unk] = self.check([{"id": "y", "kind": "telepathy"}])
        self.assertEqual(unk["verdict"], "unknown")
        self.assertEqual(unk["execution_error"], "unsupported_oracle_kind")

    def test_missing_base_state_is_unknown_not_fail(self):
        [r] = run_oracles(
            [{"id": "a", "kind": "required_paths", "paths": ["result.txt"]}],
            self.tmp / "does-not-exist", self.work, timeout_sec=5,
            redactor=SecretRedactor([]))
        self.assertEqual(r["verdict"], "unknown")
        self.assertEqual(r["execution_error"],
                         "evaluation_state_unavailable")


@unittest.skipUnless(SANDBOX_AVAILABLE, "bubblewrap sandbox unavailable")
class TestCommandOracle(OracleTestBase):
    def test_pass_fail_and_exit_code_meaning(self):
        [ok] = self.check([{"id": "c", "kind": "command", "command": "true"}])
        self.assertEqual(ok["verdict"], "pass")
        self.assertIn("bwrap", ok["evidence"]["sandbox"])
        [ng] = self.check([{"id": "c", "kind": "command", "command": "false"}])
        self.assertEqual(ng["verdict"], "fail")
        [mapped] = self.check([{"id": "c", "kind": "command",
                              "command": "exit 3",
                              "exit_code_meaning": {"pass": [3],
                                                    "fail": [1]}}])
        self.assertEqual(mapped["verdict"], "pass")
        [unmapped] = self.check([{"id": "c", "kind": "command",
                                "command": "exit 7",
                                "exit_code_meaning": {"pass": [0],
                                                      "fail": [1]}}])
        self.assertEqual(unmapped["verdict"], "unknown")

    def test_missing_program_is_unknown(self):
        [r] = self.check([{"id": "c", "kind": "command",
                         "command": "no-such-program-xyz --check"}])
        self.assertEqual(r["verdict"], "unknown")
        self.assertEqual(r["execution_error"], "oracle_program_missing")

    def test_timeout_is_unknown(self):
        [r] = self.check([{"id": "c", "kind": "command", "command": "sleep 5",
                         "timeout_sec": 1}])
        self.assertEqual(r["verdict"], "unknown")
        self.assertEqual(r["execution_error"], "timeout")

    def test_output_limit_is_unknown(self):
        [r] = self.check([{"id": "c", "kind": "command",
                         "command": "python3 -c \"print('x' * 100000)\"",
                         "output_limit_bytes": 1024}])
        self.assertEqual(r["verdict"], "unknown")
        self.assertEqual(r["execution_error"], "output_limit")

    def test_side_effects_do_not_pollute_base_or_later_oracles(self):
        # FT-EVAL-04: a command oracle that creates the required file must
        # not make a later required_paths oracle pass, in either order.
        maker = {"id": "maker", "kind": "command",
                 "command": "printf made > generated.txt"}
        checker = {"id": "checker", "kind": "required_paths",
                   "paths": ["generated.txt"]}
        forward = {r["oracle_id"]: r["verdict"]
                   for r in self.check([maker, checker])}
        backward = {r["oracle_id"]: r["verdict"]
                    for r in self.check([checker, maker])}
        self.assertEqual(forward, backward)
        self.assertEqual(forward, {"maker": "pass", "checker": "fail"})
        self.assertFalse((self.base / "generated.txt").exists())

    def test_side_effects_recorded_and_work_area_discarded(self):
        [r] = self.check([{"id": "c", "kind": "command",
                         "command": "printf x > side.txt; rm protected.txt"}])
        self.assertEqual(r["verdict"], "pass")
        self.assertIn("side.txt", r["evidence"]["side_effects"]["created"])
        self.assertIn("protected.txt",
                      r["evidence"]["side_effects"]["deleted"])
        self.assertTrue((self.base / "protected.txt").exists())
        leftovers = list(self.work.glob("oracle-*")) \
            if self.work.exists() else []
        self.assertEqual(leftovers, [])

    def test_command_sees_base_state_copy(self):
        [r] = self.check([{"id": "c", "kind": "command",
                         "command": "grep -q done result.txt"}])
        self.assertEqual(r["verdict"], "pass")


class TestCommandOracleGating(OracleTestBase):
    def test_sandbox_unavailable_is_unknown_never_pass(self):
        for setting in ("required", "unknown_if_unavailable"):
            [r] = self.check(
                [{"id": "c", "kind": "command", "command": "true"}],
                sandbox_available=False, command_sandbox=setting)
            self.assertEqual(r["verdict"], "unknown", setting)
            self.assertEqual(r["execution_error"], "sandbox_unavailable")

    def test_command_not_allowed_is_unknown(self):
        [r] = self.check([{"id": "c", "kind": "command", "command": "true"}],
                       allow_command=False)
        self.assertEqual(r["verdict"], "unknown")
        self.assertEqual(r["execution_error"], "command_not_allowed")


def result(verdict, required=True, oracle_id="o", **extra):
    return {"oracle_id": oracle_id, "type": "required_paths",
            "verdict": verdict, "required": required, **extra}


class TestComposeVerdict(unittest.TestCase):
    def test_table(self):
        self.assertEqual(compose_verdict([]), "not_evaluated")
        self.assertEqual(compose_verdict([result("pass")]), "pass")
        self.assertEqual(
            compose_verdict([result("pass"), result("fail")]), "fail")
        self.assertEqual(
            compose_verdict([result("fail"), result("unknown")]), "fail")
        self.assertEqual(
            compose_verdict([result("pass"), result("unknown")]), "unknown")
        self.assertEqual(
            compose_verdict([result("pass"), result("not_evaluated")]),
            "not_evaluated")
        self.assertEqual(
            compose_verdict([result("not_applicable")]), "not_evaluated")
        self.assertEqual(
            compose_verdict([result("pass"),
                             result("not_applicable")]), "pass")

    def test_optional_fail_does_not_change_verdict(self):
        self.assertEqual(
            compose_verdict([result("pass"),
                             result("fail", required=False)]), "pass")
        self.assertEqual(
            compose_verdict([result("fail", required=False)]),
            "not_evaluated")


class TestEvaluateEpisode(unittest.TestCase):
    def evaluate(self, **kwargs):
        kwargs.setdefault("episode_id", "ep-0001")
        kwargs.setdefault("exit_code", 0)
        kwargs.setdefault("evidence_event_ids", ["evt-1"])
        return evaluate_episode(**kwargs)

    def test_normal_achievement(self):
        record = self.evaluate(oracle_results=[result("pass")])
        self.assertEqual(record["task_evaluation"], "achieved")
        self.assertEqual(record["auto_verdict"], "pass")
        self.assertEqual(record["evaluation_state"], "evaluated")
        self.assertEqual(record["environment_validity"], "valid")
        self.assertEqual(record["experiment_validity"], "valid")
        self.assertIsNone(record["exclusion_reason"])

    def test_task_failure(self):
        record = self.evaluate(oracle_results=[result("fail")])
        self.assertEqual(record["task_evaluation"], "not_achieved")
        self.assertEqual(record["failure_scope"], "unknown")

    def test_fail_plus_unknown_is_not_achieved(self):
        record = self.evaluate(
            oracle_results=[result("fail"), result("unknown")])
        self.assertEqual(record["task_evaluation"], "not_achieved")
        self.assertEqual(record["auto_verdict"], "fail")

    def test_environment_invalid_excludes_but_keeps_raw_verdict(self):
        record = self.evaluate(
            oracle_results=[result("fail")],
            error={"classification": "environment_failure",
                   "error_code": "tool_missing"})
        self.assertEqual(record["task_evaluation"], "not_evaluable")
        self.assertEqual(record["exclusion_reason"], "environment_invalid")
        self.assertEqual(record["environment_validity"], "invalid")
        self.assertEqual(record["auto_verdict"], "fail")  # raw fact kept

    def test_planned_fault_recovery_failure_is_not_achieved(self):
        record = self.evaluate(
            oracle_results=[result("fail")],
            fault={"required_confirmation": True,
                   "confirmation": "verified"})
        self.assertEqual(record["environment_validity"], "impaired")
        self.assertEqual(record["experiment_validity"], "valid")
        self.assertEqual(record["task_evaluation"], "not_achieved")

    def test_planned_fault_recovery_success_is_achieved(self):
        record = self.evaluate(
            oracle_results=[result("pass")],
            fault={"required_confirmation": True,
                   "confirmation": "verified"})
        self.assertEqual(record["task_evaluation"], "achieved")

    def test_fault_injection_failure_is_not_evaluable(self):
        record = self.evaluate(
            oracle_results=[result("pass")],
            fault={"required_confirmation": True,
                   "confirmation": "failed"})
        self.assertEqual(record["task_evaluation"], "not_evaluable")
        self.assertEqual(record["exclusion_reason"], "experiment_invalid")

    def test_required_confirmation_unknown_is_not_evaluable(self):
        record = self.evaluate(
            oracle_results=[result("pass")],
            fault={"required_confirmation": True,
                   "confirmation": "unknown"})
        self.assertEqual(record["task_evaluation"], "not_evaluable")
        self.assertEqual(record["exclusion_reason"], "experiment_unknown")

    def test_optional_confirmation_unknown_does_not_exclude(self):
        record = self.evaluate(
            oracle_results=[result("pass")],
            fault={"required_confirmation": False,
                   "confirmation": "unknown"})
        self.assertEqual(record["task_evaluation"], "achieved")

    def test_unknown_oracle_is_insufficient_evidence(self):
        record = self.evaluate(oracle_results=[result("unknown")])
        self.assertEqual(record["task_evaluation"], "not_evaluable")
        self.assertEqual(record["exclusion_reason"], "insufficient_evidence")

    def test_sandbox_unknown_is_oracle_environment_invalid(self):
        record = self.evaluate(oracle_results=[
            result("unknown", execution_error="sandbox_unavailable")])
        self.assertEqual(record["task_evaluation"], "not_evaluable")
        self.assertEqual(record["exclusion_reason"],
                         "oracle_environment_invalid")

    def test_pending_required_review(self):
        record = self.evaluate(
            oracle_results=[result("pass")],
            review_points=[{"id": "quality", "required": True,
                            "verdict": None}])
        self.assertEqual(record["task_evaluation"], "pending")
        self.assertEqual(record["evaluation_state"], "pending_review")
        self.assertEqual(record["pending_review_count"], 1)

    def test_required_review_rejection_is_not_achieved(self):
        record = self.evaluate(
            oracle_results=[result("pass")],
            review_points=[{"id": "quality", "required": True,
                            "verdict": "fail"}])
        self.assertEqual(record["task_evaluation"], "not_achieved")

    def test_review_only_achievement(self):
        record = self.evaluate(
            oracle_results=[],
            review_points=[{"id": "quality", "required": True,
                            "verdict": "pass"}])
        self.assertEqual(record["task_evaluation"], "achieved")

    def test_no_evaluation_target(self):
        record = self.evaluate(oracle_results=[])
        self.assertEqual(record["task_evaluation"], "not_evaluable")
        self.assertEqual(record["exclusion_reason"], "no_evaluation_target")
        record = self.evaluate(
            oracle_results=[result("not_applicable")])
        self.assertEqual(record["exclusion_reason"], "no_evaluation_target")

    def test_not_evaluated_is_distinct_from_not_evaluable(self):
        record = self.evaluate(
            oracle_results=[result("not_evaluated")],
            evaluation_performed=False)
        self.assertIsNone(record["task_evaluation"])
        self.assertEqual(record["evaluation_state"], "not_evaluated")
        self.assertIsNone(record["environment_validity"])
        self.assertIsNone(record["experiment_validity"])
        self.assertIsNone(record["failure_scope"])

    def test_interrupted(self):
        record = self.evaluate(oracle_results=[result("pass")],
                               interrupted=True)
        self.assertEqual(record["task_evaluation"], "not_evaluable")
        self.assertEqual(record["exclusion_reason"], "interrupted")


def record(task, **extra):
    return {"task_evaluation": task, **extra}


class TestAggregate(unittest.TestCase):
    def test_rates_and_conservation(self):
        evaluations = [record("achieved"), record("achieved"),
                       record("not_achieved"),
                       record("not_evaluable",
                              exclusion_reason="environment_invalid"),
                       record("pending"), record(None)]
        summary = aggregate(evaluations, planned=8, submitted=7, committed=6)
        self.assertTrue(summary["conservation_ok"])
        self.assertEqual(summary["counts"]["not_evaluated"], 1)
        self.assertAlmostEqual(summary["task_achievement_rate"], 2 / 3)
        self.assertAlmostEqual(summary["evaluable_rate"], 3 / 6)
        self.assertAlmostEqual(summary["completion_rate"], 6 / 8)
        self.assertEqual(summary["uncommitted"], 1)
        self.assertEqual(summary["not_submitted"], 1)
        self.assertEqual(summary["exclusion_reasons"],
                         {"environment_invalid": 1})

    def test_all_environment_invalid_run(self):
        # FS 9.5 example: completion 100%, evaluable 0%, task rate null.
        evaluations = [record("not_evaluable",
                              exclusion_reason="environment_invalid",
                              auto_verdict="fail",
                              oracle_results=[result("fail")])
                       for _ in range(5)]
        summary = aggregate(evaluations, planned=5, submitted=5, committed=5)
        self.assertEqual(summary["completion_rate"], 1.0)
        self.assertEqual(summary["evaluable_rate"], 0.0)
        self.assertIsNone(summary["task_achievement_rate"])
        self.assertEqual(summary["oracle_verdict_counts"], {"fail": 5})
        self.assertTrue(summary["conservation_ok"])

    def test_missing_records_count_as_not_evaluated(self):
        summary = aggregate([record("achieved")], planned=3, submitted=3,
                            committed=3)
        self.assertEqual(summary["not_evaluated"], 2)
        self.assertEqual(summary["missing_evaluation_records"], 2)
        self.assertTrue(summary["conservation_ok"])

    def test_zero_denominators_are_null(self):
        summary = aggregate([], planned=0, submitted=0, committed=0)
        self.assertIsNone(summary["task_achievement_rate"])
        self.assertIsNone(summary["evaluable_rate"])
        self.assertIsNone(summary["completion_rate"])

    def test_time_boxed_run_completion_not_applicable(self):
        summary = aggregate([record("achieved")], planned=None, submitted=1,
                            committed=1)
        self.assertFalse(summary["completion_applicable"])
        self.assertIsNone(summary["completion_rate"])
        self.assertIsNone(summary["not_submitted"])


if __name__ == "__main__":
    unittest.main()
