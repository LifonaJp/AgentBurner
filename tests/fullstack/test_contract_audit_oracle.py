"""Contract tests for amendment ch.5 (audit evidence loss), ch.8 (Oracle
output read limit), ch.2 evidence redaction, and the 9.2/9.5 interfaces.

These tests observe external results only: ``AuditResult`` checks,
evidence content, verdicts, and recorded sizes.  The audit fixtures are
synthetic Run directories shaped like Runner output; the two cases from
the Yua review (evaluation_state removed, evaluations.jsonl removed
from a normally finished Run) are regression tests here.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from agentburner.fullstack.evaluation import run_oracles, sandbox_status
from agentburner.fullstack.persistence import tree_hash
from agentburner.fullstack.redactor import SecretRedactor
from agentburner.fullstack.report import audit_run, build_summary
from agentburner.fullstack.types import AuditResult
from agentburner.fullstack.workspace import instruction_fingerprint

SECRET = "dummy-secret-value-12345"
SANDBOX_AVAILABLE, _ = sandbox_status("allowed")
AGENTS_TEXT = "do the task\n"


def _write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def _write_jsonl(path: Path, records) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")


def _read_jsonl(path: Path):
    return [json.loads(line) for line in
            path.read_text(encoding="utf-8").splitlines() if line.strip()]


class RunFixture:
    """A synthetic Run directory shaped like Runner output."""

    def __init__(self, root: Path, *, episodes: int = 2,
                 finished: bool = True, evaluated: int | None = None,
                 task_evaluation: str = "achieved",
                 terminal_reason: str = "planned_episodes_completed",
                 limit_reached: bool = False,
                 write_summary: bool = True):
        self.dir = root / "run-0001"
        self.episodes = episodes
        if evaluated is None:
            evaluated = episodes
        run_dir = self.dir
        (run_dir / "artifacts" / "instructions").mkdir(parents=True)
        (run_dir / "evaluation_state").mkdir(parents=True)
        snapshot = run_dir / "artifacts" / "instructions" / "AGENTS.md"
        snapshot.write_text(AGENTS_TEXT, encoding="utf-8")
        agents_sha = hashlib.sha256(AGENTS_TEXT.encode()).hexdigest()
        combined_fp = instruction_fingerprint(
            ["AGENTS.md"], base=run_dir / "artifacts" / "instructions")
        _write_json(run_dir / "manifest.json", {
            "schema_version": 1,
            "run_id": "run-0001",
            "created_at_utc": "2026-12-29T00:00:00Z",
            "config": {"run": {"name": "fixture"},
                       "harness": {"adapter": "generic", "model": None}},
            "config_hash": "cfg-hash",
            "warnings": [],
            "capabilities": {"usage_reporting": True, "tool_trace": True,
                             "observability_level": "L2"},
            "planned_episodes": episodes,
            "episode_plan": ["task-001"] * episodes,
            "known_limitations": [],
            "instruction_fingerprints": {
                "AGENTS.md": {"sha256": agents_sha,
                              "size": len(AGENTS_TEXT.encode()),
                              "exists": True}},
        })

        events: list[dict] = []

        def add(event_type, payload, episode_id=None, session_id=None,
                action_id=None, source="runner"):
            seq = len(events) + 1
            events.append({
                "schema_version": "2.0",
                "event_id": f"evt-{seq:06d}",
                "sequence": seq,
                "run_id": "run-0001",
                "session_id": session_id,
                "episode_id": episode_id,
                "action_id": action_id,
                "timestamp_utc": "2026-12-29T00:00:00Z",
                "event_type": event_type,
                "type": event_type,
                "source": source,
                "evidence_kind": "observed",
                "payload": payload,
            })
            return events[-1]["event_id"]

        add("run.started", {"manifest_ref": "manifest.json",
                            "config_hash": "cfg-hash", "warnings": [],
                            "planned_episodes": episodes,
                            "mode": "persistent", "adapter": "generic"})
        add("session.started", {"session_mode": "persistent",
                                "provider_session_id": None,
                                "continuity_evidence": "none",
                                "provider": {}},
            session_id="session-0001")

        evaluations = []
        verdict = "pass" if task_evaluation == "achieved" else "fail"
        for index in range(1, episodes + 1):
            ep = f"ep{index:03d}"
            stdout_text = f"hello {ep}\n"
            (run_dir / "artifacts" / f"{ep}.stdout").write_text(stdout_text)
            (run_dir / "artifacts" / f"{ep}.stderr").write_text("")
            (run_dir / "artifacts" / f"{ep}.task_input.txt").write_text(
                "create result.txt\n")
            state_dir = run_dir / "evaluation_state" / ep
            state_dir.mkdir(parents=True)
            (state_dir / "result.txt").write_text("done\n")
            (state_dir / "AGENTS.md").write_text(AGENTS_TEXT)
            baseline_dir = run_dir / "evaluation_state" / f"{ep}-baseline"
            baseline_dir.mkdir(parents=True)
            (baseline_dir / "AGENTS.md").write_text(AGENTS_TEXT)
            state_hash = tree_hash(state_dir)

            add("episode.submitted",
                {"episode_def_id": "task-001", "episode_sequence": index,
                 "sequence": index,
                 "task_input_ref": f"artifacts/{ep}.task_input.txt",
                 "feedback": None},
                episode_id=ep, session_id="session-0001")
            add("episode.started",
                {"workspace_before_ref": f"evaluation_state/{ep}-baseline",
                 "workspace_before_hash": "before-hash",
                 "instruction_fingerprint": combined_fp,
                 "sequence": index},
                episode_id=ep, session_id="session-0001")
            add("action.observed",
                {"action_type": "tool_call", "origin": "aut",
                 "result_status": "success"},
                episode_id=ep, session_id="session-0001",
                action_id=f"{ep}-act0001", source="adapter")
            add("process.finished",
                {"exit_code": 0, "finish_kind": "graceful", "signal": None,
                 "elapsed_sec": 0.1, "termination_kind": "graceful",
                 "stdout_ref": f"{ep}.stdout", "stderr_ref": f"{ep}.stderr",
                 "stdout_bytes": len(stdout_text.encode()),
                 "stderr_bytes": 0,
                 "stdout_dropped_bytes": 0, "stderr_dropped_bytes": 0,
                 "stdout_truncated": False, "stderr_truncated": False,
                 "output_observation_complete": True,
                 "command": ["stub"], "error": None},
                episode_id=ep, session_id="session-0001")
            commit_id = add("episode.committed",
                            {"episode_def_id": "task-001",
                             "sequence": index, "exit_code": 0,
                             "workspace_after_ref":
                                 f"evaluation_state/{ep}",
                             "artifact_refs": [
                                 f"artifacts/{ep}.stdout",
                                 f"artifacts/{ep}.stderr",
                                 f"artifacts/{ep}.task_input.txt"],
                             "elapsed_sec": 0.1,
                             "evaluation_state_id": ep,
                             "evaluation_state_hash": state_hash,
                             "workspace_before_hash": "before-hash",
                             "workspace_after_hash": state_hash,
                             "workspace_changed": True,
                             "diff": {"added": ["result.txt"],
                                      "modified": [], "deleted": []},
                             "usage": {"input_tokens": 10,
                                       "cache_input_tokens": None,
                                       "output_tokens": 5,
                                       "reasoning_tokens": None,
                                       "breakdown": "separated",
                                       "provider_cost": None,
                                       "currency": None}},
                            episode_id=ep, session_id="session-0001")
            oracle_id = add("oracle.executed",
                            {"oracle_id": "result-exists",
                             "type": "required_paths", "verdict": verdict,
                             "evaluation_state_id": ep,
                             "evaluation_state_hash": state_hash,
                             "observation_method": "core_copy",
                             "observation_scope": "workspace",
                             "execution_error": None, "artifact_ref": None,
                             "required": True, "detail": "ok",
                             "evidence": {}},
                            episode_id=ep, session_id="session-0001",
                            source="oracle")
            if index <= evaluated:
                evaluations.append({
                    "schema_version": "2.0",
                    "evaluation_id": f"evl-{index:06d}",
                    "evaluation_version": index,
                    "episode_id": ep,
                    "episode_def_id": "task-001",
                    "sequence": index,
                    "evaluated_at_utc": "2026-12-29T00:01:00Z",
                    "evaluator": {"kind": "rule", "id": "builtin",
                                  "version": "1.0"},
                    "supersedes": None,
                    "oracle_results": [{
                        "oracle_id": "result-exists",
                        "type": "required_paths", "kind": "required_paths",
                        "verdict": verdict, "required": True,
                        "applicable": True, "detail": "ok", "evidence": {},
                        "execution_error": None,
                        "evidence_event_ids": [oracle_id]}],
                    "auto_verdict": verdict,
                    "environment_validity": "valid",
                    "experiment_validity": "valid",
                    "evaluation_state": "evaluated",
                    "task_evaluation": task_evaluation,
                    "exclusion_reason": None,
                    "failure_scope": "unknown",
                    "attribution_candidates": [],
                    "observability": {"level": "L2",
                                      "missing_telemetry": []},
                    "evidence_event_ids": [commit_id, oracle_id],
                    "rule_version": "eval-rules-1.0",
                    "composition_rule_version": "compose-required-1.0",
                    "pending_review_count": 0,
                    "decision_priority": 6,
                    "detail": "ok",
                })

        if limit_reached:
            add("limit.reached",
                {"limit_name": "max_runtime", "current_value": 61.0,
                 "limit_value": 60.0, "classification": "hard"},
                source="safety")
        if finished:
            add("run.finished",
                {"execution_status": "finished",
                 "terminal_reason": terminal_reason,
                 "terminal_reasons": [terminal_reason],
                 "planned": episodes, "submitted": episodes,
                 "committed": episodes, "total_runtime_sec": 1.0,
                 "disk_growth_bytes": 0})
        _write_jsonl(run_dir / "events.jsonl", events)
        if evaluations:
            _write_jsonl(run_dir / "evaluations.jsonl", evaluations)
        _write_json(run_dir / "checkpoint.json", {
            "schema_version": 1, "run_id": "run-0001",
            "last_sequence": len(events),
            "submitted_episodes": episodes,
            "committed_episodes": episodes,
            "execution_status": "finished" if finished else "running",
            "updated_at_utc": "2026-12-29T00:02:00Z",
        })
        if write_summary and finished:
            summary = build_summary(run_dir)
            summary["audit_integrity"] = "ok"
            summary["run_completeness"] = "complete"
            _write_json(run_dir / "summary.json", summary)

    def check(self, result: AuditResult, name: str):
        for check in result.checks:
            if check.name == name:
                return check
        self.fail(f"no audit check named {name!r}: "
                  f"{[c.name for c in result.checks]}")


class AuditContractTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="audit-contract-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def make(self, **kw) -> RunFixture:
        return RunFixture(self.tmp, **kw)

    # -- healthy / task outcome independence ---------------------------

    def test_healthy_complete_run_passes_with_itemised_checks(self):
        fx = self.make()
        result = audit_run(fx.dir)
        self.assertIsInstance(result, AuditResult)
        self.assertTrue(result.ok, result.to_dict()["problems"])
        self.assertEqual(result.run_completeness, "complete")
        self.assertEqual((result.submitted, result.committed), (2, 2))
        self.assertEqual(result.evaluation_count, 2)
        names = {c.name for c in result.checks}
        self.assertTrue({
            "schema_sequence", "id_reference", "commit_evaluation",
            "duplicate_evaluation", "evaluation_state", "artifact",
            "summary", "terminal_reason", "instruction_usage",
        } <= names)
        for check in result.checks:
            self.assertIn(check.status, ("pass", "not_applicable"), check)
        as_dict = result.to_dict()
        self.assertEqual(as_dict["problems"], [])
        self.assertTrue(as_dict["ok"])

    def test_all_task_failure_still_passes_audit(self):
        fx = self.make(task_evaluation="not_achieved")
        result = audit_run(fx.dir)
        self.assertTrue(result.ok, result.to_dict()["problems"])

    # -- Yua reproduction cases ----------------------------------------

    def test_missing_evaluation_state_fails_audit(self):
        fx = self.make()
        shutil.rmtree(fx.dir / "evaluation_state" / "ep001")
        result = audit_run(fx.dir)
        self.assertFalse(result.ok)
        check = fx.check(result, "evaluation_state")
        self.assertEqual(check.status, "fail")
        self.assertTrue(any("ep001" in m for m in check.missing), check)

    def test_missing_evaluations_file_fails_audit(self):
        fx = self.make()
        (fx.dir / "evaluations.jsonl").unlink()
        result = audit_run(fx.dir)
        self.assertFalse(result.ok)
        check = fx.check(result, "commit_evaluation")
        self.assertEqual(check.status, "fail")
        self.assertTrue(any("ep001" in m for m in check.missing), check)
        self.assertTrue(any("ep002" in m for m in check.missing), check)

    def test_missing_artifact_fails_audit(self):
        fx = self.make()
        (fx.dir / "artifacts" / "ep001.stdout").unlink()
        result = audit_run(fx.dir)
        self.assertFalse(result.ok)
        check = fx.check(result, "artifact")
        self.assertEqual(check.status, "fail")
        self.assertTrue(any("ep001.stdout" in m for m in check.missing),
                        check)

    def test_tampered_summary_counts_fail_audit(self):
        fx = self.make()
        summary = json.loads((fx.dir / "summary.json").read_text())
        summary["achieved"] = 1
        summary["not_achieved"] = 1
        _write_json(fx.dir / "summary.json", summary)
        result = audit_run(fx.dir)
        self.assertFalse(result.ok)
        self.assertEqual(fx.check(result, "summary").status, "fail")

    def test_summary_conservation_violation_fails_audit(self):
        fx = self.make()
        summary = json.loads((fx.dir / "summary.json").read_text())
        summary["not_evaluated"] = 3  # committed != sum of categories
        _write_json(fx.dir / "summary.json", summary)
        result = audit_run(fx.dir)
        self.assertFalse(result.ok)
        self.assertEqual(fx.check(result, "summary").status, "fail")

    # -- crash / running distinction -----------------------------------

    def _crash_fixture(self, *, evaluated=1):
        fx = self.make(finished=False, evaluated=evaluated,
                       write_summary=False)
        events = _read_jsonl(fx.dir / "events.jsonl")
        evaluations = (_read_jsonl(fx.dir / "evaluations.jsonl")
                       if (fx.dir / "evaluations.jsonl").exists() else [])
        _write_json(fx.dir / "recovery.json", {
            "schema_version": "2.0", "run_id": "run-0001",
            "already_finished": False, "execution_status": "crashed",
            "terminal_reason": "runner_crash",
            "error_code": "runner_crash",
            "event_count": len(events),
            "evaluation_count": len(evaluations),
            "last_sequence": len(events),
            "submitted_episodes": ["ep001", "ep002"],
            "committed_episodes": ["ep001", "ep002"],
            "evaluated_episodes": ["ep001"] if evaluated else [],
            "indeterminate_episodes": [],
            "not_evaluated_episodes": [
                {"episode_id": "ep002",
                 "evaluation_state": "not_evaluated",
                 "task_evaluation": None}],
            "quarantined": {"events": [], "evaluations": []},
            "unrecovered_ranges": [],
            "envelope_problems": [],
            "checkpoint_last_sequence": len(events),
            "checkpoint_consistent": True,
            "checkpoint_error": None,
        })
        return fx

    def test_crash_after_commit_passes_with_not_evaluated_shown(self):
        fx = self._crash_fixture()
        result = audit_run(fx.dir)
        self.assertTrue(result.ok, result.to_dict()["problems"])
        self.assertEqual(result.run_completeness, "incomplete")
        check = fx.check(result, "commit_evaluation")
        self.assertEqual(check.status, "pass")
        # The not_evaluated episode is shown, not hidden.
        self.assertTrue(any("ep002" in m for m in check.missing), check)

    def test_crash_with_unexplained_evaluation_loss_fails(self):
        fx = self._crash_fixture()
        # ep001 was evaluated before the crash; losing its record is not
        # explained by the recovery record.
        (fx.dir / "evaluations.jsonl").unlink()
        result = audit_run(fx.dir)
        self.assertFalse(result.ok)
        self.assertEqual(fx.check(result, "commit_evaluation").status,
                         "fail")

    def test_running_run_is_incomplete_and_never_passes(self):
        fx = self.make(finished=False, evaluated=1, write_summary=False)
        result = audit_run(fx.dir)
        self.assertFalse(result.ok)
        self.assertEqual(result.run_completeness, "incomplete")
        problems = " ".join(result.to_dict()["problems"])
        self.assertTrue("in progress" in problems
                        or "recovery" in problems, problems)

    def test_quarantined_tail_allowed_only_with_recovery_explanation(self):
        fx = self._crash_fixture()
        events_path = fx.dir / "events.jsonl"
        raw = events_path.read_bytes()
        line_number = raw.count(b"\n") + 1
        with events_path.open("ab") as fh:
            fh.write(b'{"sequence": 99, "event_type": "episode.subm')
        recovery = json.loads((fx.dir / "recovery.json").read_text())
        entry = {"path": str(events_path), "line_number": line_number,
                 "byte_offset": len(raw), "byte_length": 40,
                 "is_tail": True, "reason": "incomplete_tail",
                 "raw_sha256": "x"}
        recovery["quarantined"]["events"] = [entry]
        recovery["unrecovered_ranges"] = [entry]
        _write_json(fx.dir / "recovery.json", recovery)
        result = audit_run(fx.dir)
        self.assertTrue(result.ok, result.to_dict()["problems"])

    def test_quarantined_tail_in_complete_run_fails(self):
        fx = self.make()
        with (fx.dir / "events.jsonl").open("ab") as fh:
            fh.write(b'{"sequence": 99, "event_type": "episode.subm')
        result = audit_run(fx.dir)
        self.assertFalse(result.ok)
        self.assertEqual(fx.check(result, "schema_sequence").status,
                         "fail")

    # -- recorded deletion / optional artifact --------------------------

    def test_recorded_evaluation_state_deletion_passes(self):
        fx = self.make()
        shutil.rmtree(fx.dir / "evaluation_state" / "ep001")
        manifest = json.loads((fx.dir / "manifest.json").read_text())
        manifest["evaluation_state_deletions"] = [{
            "episode_id": "ep001", "deleted": True,
            "retention_period": "until oracle and evaluation complete",
            "deleted_at_utc": "2026-12-29T01:00:00Z"}]
        _write_json(fx.dir / "manifest.json", manifest)
        result = audit_run(fx.dir)
        self.assertTrue(result.ok, result.to_dict()["problems"])

    def test_deletion_record_without_retention_fails(self):
        fx = self.make()
        shutil.rmtree(fx.dir / "evaluation_state" / "ep001")
        manifest = json.loads((fx.dir / "manifest.json").read_text())
        manifest["evaluation_state_deletions"] = [{
            "episode_id": "ep001", "deleted": True}]
        _write_json(fx.dir / "manifest.json", manifest)
        result = audit_run(fx.dir)
        self.assertFalse(result.ok)
        self.assertEqual(fx.check(result, "evaluation_state").status,
                         "fail")

    def test_checkpoint_deletion_record_passes(self):
        # Runner shape: evaluation copies are deleted after Oracle +
        # evaluation, with the record in checkpoint deletions and on
        # the evaluation record.
        fx = self.make()
        shutil.rmtree(fx.dir / "evaluation_state" / "ep001")
        record = {
            "episode_id": "ep001",
            "retention_period": "until oracle and evaluation complete",
            "deleted": True,
            "copies": [{"path": "evaluation_state/ep001",
                        "deleted": True,
                        "retention_period":
                            "until oracle and evaluation complete"}],
            "recorded_at_utc": "2026-12-29T01:00:00Z"}
        checkpoint = json.loads((fx.dir / "checkpoint.json").read_text())
        checkpoint["evaluation_state_deletions"] = [record]
        _write_json(fx.dir / "checkpoint.json", checkpoint)
        evaluations = _read_jsonl(fx.dir / "evaluations.jsonl")
        evaluations[0]["evaluation_state_retention"] = record
        _write_jsonl(fx.dir / "evaluations.jsonl", evaluations)
        result = audit_run(fx.dir)
        self.assertTrue(result.ok, result.to_dict()["problems"])
        check = fx.check(result, "evaluation_state")
        self.assertTrue(any("ep001" in m for m in check.missing), check)

    def test_artifact_hashes_map_tamper_fails(self):
        fx = self.make()
        events = _read_jsonl(fx.dir / "events.jsonl")
        for event in events:
            if event["event_type"] == "episode.committed" \
                    and event["episode_id"] == "ep001":
                event["payload"]["artifact_hashes"] = {
                    "artifacts/ep001.stdout": "0" * 64}
                event["payload"]["artifact_sizes"] = {
                    "artifacts/ep001.stdout": 999}
        _write_jsonl(fx.dir / "events.jsonl", events)
        result = audit_run(fx.dir)
        self.assertFalse(result.ok)
        self.assertEqual(fx.check(result, "artifact").status, "fail")

    def test_optional_artifact_recorded_not_saved_passes(self):
        fx = self.make()
        events = _read_jsonl(fx.dir / "events.jsonl")
        for event in events:
            if event["event_type"] == "episode.committed" \
                    and event["episode_id"] == "ep001":
                # artifact_refs is list[str] (appendix B); the not-saved
                # record for an optional artifact lives beside it.
                event["payload"]["artifact_refs"].append(
                    "artifacts/ep001.optional.log")
                event["payload"]["not_saved_artifacts"] = [{
                    "path": "artifacts/ep001.optional.log",
                    "optional": True, "saved": False}]
        _write_jsonl(fx.dir / "events.jsonl", events)
        result = audit_run(fx.dir)
        self.assertTrue(result.ok, result.to_dict()["problems"])

    def test_artifact_size_and_sha256_mismatch_fail(self):
        fx = self.make()
        events = _read_jsonl(fx.dir / "events.jsonl")
        for event in events:
            if event["event_type"] == "episode.committed" \
                    and event["episode_id"] == "ep001":
                # Recorded size/sha256 metadata beside artifact_refs.
                event["payload"]["artifacts"] = [
                    {"path": "artifacts/ep001.stdout",
                     "size": 999, "sha256": "0" * 64}]
        _write_jsonl(fx.dir / "events.jsonl", events)
        result = audit_run(fx.dir)
        self.assertFalse(result.ok)
        self.assertEqual(fx.check(result, "artifact").status, "fail")

    # -- duplicates / references / sequence -----------------------------

    def test_duplicate_evaluation_without_supersedes_fails(self):
        fx = self.make()
        evaluations = _read_jsonl(fx.dir / "evaluations.jsonl")
        dup = dict(evaluations[0])
        dup["evaluation_id"] = "evl-000003"
        dup["evaluation_version"] = 3
        evaluations.append(dup)
        _write_jsonl(fx.dir / "evaluations.jsonl", evaluations)
        result = audit_run(fx.dir)
        self.assertFalse(result.ok)
        self.assertEqual(fx.check(result, "duplicate_evaluation").status,
                         "fail")

    def test_supersedes_correction_chain_passes(self):
        fx = self.make()
        evaluations = _read_jsonl(fx.dir / "evaluations.jsonl")
        correction = dict(evaluations[0])
        correction["evaluation_id"] = "evl-000003"
        correction["evaluation_version"] = 3
        correction["supersedes"] = evaluations[0]["evaluation_id"]
        correction["task_evaluation"] = "not_achieved"
        correction["auto_verdict"] = "fail"
        evaluations.append(correction)
        _write_jsonl(fx.dir / "evaluations.jsonl", evaluations)
        # Summary regenerated from the chain end.
        summary = build_summary(fx.dir)
        summary["audit_integrity"] = "ok"
        summary["run_completeness"] = "complete"
        _write_json(fx.dir / "summary.json", summary)
        result = audit_run(fx.dir)
        self.assertTrue(result.ok, result.to_dict()["problems"])
        self.assertEqual(summary["not_achieved"], 1)

    def test_supersedes_cycle_fails(self):
        fx = self.make()
        evaluations = _read_jsonl(fx.dir / "evaluations.jsonl")
        evaluations[0]["supersedes"] = evaluations[1]["evaluation_id"]
        evaluations[1]["supersedes"] = evaluations[0]["evaluation_id"]
        # Same-episode rule also bites; either way it must fail.
        _write_jsonl(fx.dir / "evaluations.jsonl", evaluations)
        result = audit_run(fx.dir)
        self.assertFalse(result.ok)
        self.assertEqual(fx.check(result, "duplicate_evaluation").status,
                         "fail")

    def test_missing_evidence_event_reference_fails(self):
        fx = self.make()
        evaluations = _read_jsonl(fx.dir / "evaluations.jsonl")
        evaluations[0]["evidence_event_ids"].append("evt-999999")
        _write_jsonl(fx.dir / "evaluations.jsonl", evaluations)
        result = audit_run(fx.dir)
        self.assertFalse(result.ok)
        check = fx.check(result, "id_reference")
        self.assertEqual(check.status, "fail")
        self.assertTrue(any("evt-999999" in m for m in check.missing),
                        check)

    def test_sequence_gap_fails(self):
        fx = self.make()
        events = _read_jsonl(fx.dir / "events.jsonl")
        del events[3]  # leaves a sequence gap
        _write_jsonl(fx.dir / "events.jsonl", events)
        result = audit_run(fx.dir)
        self.assertFalse(result.ok)
        self.assertEqual(fx.check(result, "schema_sequence").status,
                         "fail")

    def test_checkpoint_beyond_events_fails(self):
        fx = self.make()
        checkpoint = json.loads((fx.dir / "checkpoint.json").read_text())
        checkpoint["last_sequence"] += 5
        _write_json(fx.dir / "checkpoint.json", checkpoint)
        result = audit_run(fx.dir)
        self.assertFalse(result.ok)
        self.assertEqual(fx.check(result, "schema_sequence").status,
                         "fail")

    # -- instruction / usage / terminal reason --------------------------

    def test_instruction_snapshot_tamper_fails(self):
        fx = self.make()
        (fx.dir / "artifacts" / "instructions" / "AGENTS.md").write_text(
            "tampered\n")
        result = audit_run(fx.dir)
        self.assertFalse(result.ok)
        self.assertEqual(fx.check(result, "instruction_usage").status,
                         "fail")

    def test_usage_total_mismatch_fails(self):
        fx = self.make()
        summary = json.loads((fx.dir / "summary.json").read_text())
        summary["usage"] = {"input_tokens": 999, "output_tokens": 10}
        _write_json(fx.dir / "summary.json", summary)
        result = audit_run(fx.dir)
        self.assertFalse(result.ok)
        self.assertEqual(fx.check(result, "instruction_usage").status,
                         "fail")

    def test_usage_total_match_passes(self):
        fx = self.make()
        summary = json.loads((fx.dir / "summary.json").read_text())
        summary["usage"] = {"input_tokens": 20, "output_tokens": 10}
        _write_json(fx.dir / "summary.json", summary)
        result = audit_run(fx.dir)
        self.assertTrue(result.ok, result.to_dict()["problems"])

    def test_limit_terminal_reason_without_limit_record_fails(self):
        fx = self.make(terminal_reason="runtime_limit")
        result = audit_run(fx.dir)
        self.assertFalse(result.ok)
        self.assertEqual(fx.check(result, "terminal_reason").status,
                         "fail")

    def test_limit_terminal_reason_with_limit_record_passes(self):
        fx = self.make(terminal_reason="runtime_limit",
                       limit_reached=True)
        result = audit_run(fx.dir)
        self.assertTrue(result.ok, result.to_dict()["problems"])


class OracleContractTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="oracle-contract-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.base = self.tmp / "base"
        self.base.mkdir()
        (self.base / "result.txt").write_text("done\n")
        self.work = self.tmp / "work"
        self.redactor = SecretRedactor([SECRET])

    def check(self, oracles, **kwargs):
        kwargs.setdefault("timeout_sec", 10)
        kwargs.setdefault("network_access", "allowed")
        kwargs.setdefault("redactor", self.redactor)
        return run_oracles(oracles, self.base, self.work, **kwargs)

    def test_redactor_is_mandatory_injection(self):
        oracle = {"id": "a", "kind": "required_paths",
                  "paths": ["result.txt"]}
        with self.assertRaises(TypeError):
            run_oracles([oracle], self.base, self.work)
        with self.assertRaises((TypeError, ValueError)):
            run_oracles([oracle], self.base, self.work, redactor=None)

    def test_expected_file_evidence_excerpt_is_redacted(self):
        (self.base / "note.txt").write_text(f"key is {SECRET} ok\n")
        [result] = self.check([{"id": "e", "kind": "expected_file",
                              "path": "note.txt", "contains": "key is"}])
        self.assertEqual(result["verdict"], "pass")
        self.assertNotIn(SECRET, json.dumps(result))
        self.assertIn("[REDACTED]", json.dumps(result["evidence"]))
        self.assertGreaterEqual(
            result["evidence"].get("redaction_count", 0), 1)
        self.assertIn("oracle_evidence",
                      result["evidence"].get("redaction_locations", []))

    def test_secret_straddling_excerpt_cap_does_not_leak_fragment(self):
        # Secret starts before the 4000-char excerpt cap and ends after
        # it: neither the value nor a fragment may appear in evidence.
        (self.base / "note.txt").write_text(
            "x" * 3990 + SECRET + "y" * 100)
        [result] = self.check([{"id": "e", "kind": "expected_file",
                                "path": "note.txt"}])
        self.assertEqual(result["verdict"], "pass")
        dumped = json.dumps(result)
        self.assertNotIn(SECRET, dumped)
        self.assertNotIn(SECRET[:10], dumped)

    def test_schema_problems_do_not_leak_secret(self):
        (self.base / "data.json").write_text(
            json.dumps({"mode": SECRET}))
        schema = {"type": "object",
                  "properties": {"mode": {"enum": ["safe"]}}}
        [result] = self.check([{"id": "s", "kind": "structured_output",
                              "path": "data.json", "schema": schema}])
        self.assertEqual(result["verdict"], "fail")
        self.assertNotIn(SECRET, json.dumps(result))

    def test_expected_file_over_output_limit_is_unknown_not_pass(self):
        (self.base / "big.txt").write_text("done " + "x" * 5000)
        [result] = self.check([{"id": "e", "kind": "expected_file",
                              "path": "big.txt", "contains": "done",
                              "output_limit_bytes": 1024}])
        self.assertEqual(result["verdict"], "unknown")
        self.assertEqual(result["execution_error"], "output_limit")
        self.assertEqual(result["evidence"]["bytes"], 5005)
        self.assertEqual(result["evidence"]["output_limit_bytes"], 1024)

    def test_schema_file_over_output_limit_is_unknown(self):
        (self.base / "data.json").write_text(
            json.dumps({"pad": "x" * 5000}))
        [result] = self.check([{"id": "s", "kind": "structured_output",
                              "path": "data.json",
                              "schema": {"type": "object"},
                              "output_limit_bytes": 1024}])
        self.assertEqual(result["verdict"], "unknown")
        self.assertEqual(result["execution_error"], "output_limit")
        self.assertGreater(result["evidence"]["bytes"], 1024)

    @unittest.skipUnless(SANDBOX_AVAILABLE, "bubblewrap sandbox unavailable")
    def test_command_oracle_secret_evidence_redacted_verdict_kept(self):
        command = (f"printf '%s\\n' '{SECRET}'; "
                   f"printf '%s\\n' '{SECRET}' >&2")
        [result] = self.check([{"id": "c", "kind": "command",
                              "command": command}])
        self.assertEqual(result["verdict"], "pass")
        self.assertNotIn(SECRET, json.dumps(result))
        self.assertIn("[REDACTED]", result["evidence"]["stdout"])
        self.assertIn("[REDACTED]", result["evidence"]["stderr"])
        self.assertGreaterEqual(
            result["evidence"].get("redaction_count", 0), 2)
        self.assertIn("oracle_evidence",
                      result["evidence"].get("redaction_locations", []))

    @unittest.skipUnless(SANDBOX_AVAILABLE, "bubblewrap sandbox unavailable")
    def test_command_output_over_limit_unknown_with_original_size(self):
        command = "python3 -c \"import sys; sys.stdout.write('x' * 5000)\""
        [result] = self.check([{"id": "c", "kind": "command",
                              "command": command,
                              "output_limit_bytes": 1024}])
        # Never truncate-and-pass.
        self.assertEqual(result["verdict"], "unknown")
        self.assertEqual(result["execution_error"], "output_limit")
        self.assertGreaterEqual(result["evidence"]["stdout_bytes"], 5000)
        self.assertEqual(result["evidence"]["output_limit_bytes"], 1024)
        # Evidence text stays bounded by the excerpt cap.
        self.assertLessEqual(len(result["evidence"]["stdout"]), 4000)

    @unittest.skipUnless(SANDBOX_AVAILABLE, "bubblewrap sandbox unavailable")
    def test_command_output_over_limit_does_not_leak_secret(self):
        command = (f"printf '%s' '{SECRET}'; "
                   "python3 -c \"import sys; sys.stdout.write('x' * 5000)\"")
        [result] = self.check([{"id": "c", "kind": "command",
                              "command": command,
                              "output_limit_bytes": 1024}])
        self.assertEqual(result["verdict"], "unknown")
        self.assertNotIn(SECRET, json.dumps(result))


if __name__ == "__main__":
    unittest.main()
