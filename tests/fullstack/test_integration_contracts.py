"""Integration-contract tests (Phase 1 full-stack integration fixes).

Covers: appendix B payloads written by the Runner, ObservedEvent kind
mapping, environment-failure marker/exit-code mapping (FS 4.5, DS-02
4.3/4.8), tree-hash-1 single implementation (DS-01 5.7), envelope
audit wiring (DS-04 2.3/7.7), and command-Oracle sandbox isolation
without silent downgrade (FS 4.4, DS-03 6.4, DS-05 9.1).
"""
from __future__ import annotations

import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agentburner.fullstack import evaluation as evaluation_module
from agentburner.fullstack.adapter.generic import (
    GenericProcessAdapter,
    _StreamStats,
)
from agentburner.fullstack.config import (
    config_warnings,
    load_config,
    validate_config_dict,
)
from agentburner.fullstack.evaluation import run_oracles, sandbox_status
from agentburner.fullstack.persistence import tree_hash
from agentburner.fullstack.redactor import SecretRedactor
from agentburner.fullstack.report import audit_run, build_summary
from agentburner.fullstack.runner import (
    ArtifactWriter,
    Runner,
    map_observed_event,
)
from agentburner.fullstack.types import (
    EpisodeRequest,
    EpisodeResult,
    ObservedEvent,
    SessionHandle,
    UsageDelta,
)
from agentburner.fullstack.workspace import tree_hash_local

MINIMAL = {
    "schema_version": 1,
    "harness": {"adapter": "generic", "command": ["./agent.sh"]},
    "workspace": {"fixture": "fixture", "isolation": "copy",
                  "network_access": "denied"},
    "workload": {"episode_defs": "episodes.yaml", "episodes": 5},
    "limits": {"downgrade_consent": True},
}
MARKER = "ENVIRONMENT_FAILURE"


def minimal() -> dict:
    return copy.deepcopy(MINIMAL)


class EnvironmentFailureConfigTest(unittest.TestCase):
    def errors(self, raw):
        return "\n".join(validate_config_dict(raw, Path("/tmp")))

    def test_exit_codes_type_zero_and_duplicates(self):
        for value, needle in [
            ("2", "must be a list"),
            ([2, "3"], "must be an integer"),
            ([True], "must be an integer"),
            ([0], "0 must not be specified"),
            ([2, 2], "duplicate exit code 2"),
        ]:
            raw = minimal()
            raw["harness"]["environment_failure_exit_codes"] = value
            self.assertIn(needle, self.errors(raw), value)
        raw = minimal()
        raw["harness"]["environment_failure_exit_codes"] = [2, 3]
        raw["harness"]["environment_failure_marker"] = MARKER
        self.assertEqual(validate_config_dict(raw, Path("/tmp")), [])

    def test_other_adapter_specification_is_error(self):
        raw = minimal()
        raw["harness"]["adapter"] = "codex"
        raw["harness"]["environment_failure_marker"] = MARKER
        raw["harness"]["environment_failure_exit_codes"] = [2]
        joined = self.errors(raw)
        self.assertIn("environment_failure_marker: only valid", joined)
        self.assertIn("environment_failure_exit_codes: only valid", joined)

    def test_generic_marker_warns_but_is_not_error(self):
        raw = minimal()
        raw["harness"]["environment_failure_marker"] = "error"
        self.assertEqual(validate_config_dict(raw, Path("/tmp")), [])
        warnings = config_warnings(raw)
        self.assertTrue(any("generic/short marker" in w for w in warnings))
        raw["harness"]["environment_failure_marker"] = MARKER
        self.assertEqual(config_warnings(raw), [])


class MarkerMappingTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.artifacts = self.root / "artifacts"
        self._seq = 0

    def run_code(self, code, harness_extra=None, timeout=10.0,
                 stop_check=lambda: False, grace_sec=1.0):
        self._seq += 1
        harness = {"adapter": "generic",
                   "command": [sys.executable, "-c", code],
                   "environment_failure_marker": MARKER,
                   **(harness_extra or {})}
        # Runner role (2.3/9.2): own the Redactor and artifact writer.
        redactor = SecretRedactor([])
        adapter = GenericProcessAdapter(
            {"harness": harness}, self.artifacts, grace_sec=grace_sec,
            redactor=redactor)
        request = EpisodeRequest(
            episode_id=f"ep-{self._seq:03d}", episode_def_id="def-1",
            sequence=1, prompt="task", workspace_path=self.workspace,
            timeout_sec=timeout)
        writer = ArtifactWriter(self.artifacts, request.episode_id,
                                redactor, None)
        result = adapter.run_episode(request, lambda ev: None,
                                     stop_check, output_writer=writer)
        writer.finish()
        return result

    def test_aut_generated_text_midline_does_not_misclassify(self):
        # The marker inside AUT-generated/quoted text, not at a line
        # head, must not classify even with a non-zero exit.
        result = self.run_code(
            "import sys; sys.stdin.read(); "
            f"print('the agent wrote {MARKER} in its answer', "
            "file=sys.stderr); raise SystemExit(2)")
        self.assertEqual(result.exit_code, 2)
        self.assertIsNone(result.error)
        mapping = result.provider["environment_failure_mapping"]
        self.assertFalse(mapping["marker_line_head_matched"])
        self.assertIsNone(mapping["basis"])

    def test_stdout_marker_does_not_classify(self):
        result = self.run_code(
            "import sys; sys.stdin.read(); "
            f"print('{MARKER}: on stdout'); raise SystemExit(2)")
        self.assertIsNone(result.error)

    def test_marker_with_zero_exit_does_not_classify(self):
        result = self.run_code(
            "import sys; sys.stdin.read(); "
            f"print('{MARKER}: substrate down', file=sys.stderr)")
        self.assertEqual(result.exit_code, 0)
        self.assertIsNone(result.error)
        mapping = result.provider["environment_failure_mapping"]
        self.assertTrue(mapping["marker_line_head_matched"])
        self.assertFalse(mapping["marker_matched"])  # composite condition

    def test_marker_line_head_with_nonzero_exit_classifies(self):
        result = self.run_code(
            "import sys; sys.stdin.read(); "
            "print('starting', file=sys.stderr); "
            f"print('{MARKER}: substrate down', file=sys.stderr); "
            "raise SystemExit(2)")
        self.assertEqual(result.error.classification, "environment_failure")
        self.assertEqual(result.error.error_code,
                         "environment_failure_marker")
        mapping = result.error.provider["environment_failure_mapping"]
        self.assertEqual(mapping["basis"], "marker")
        self.assertEqual(mapping["stream"], "stderr")
        self.assertTrue(mapping["marker_matched"])
        self.assertIn("harness.environment_failure_marker",
                      mapping["configured_settings"])

    def test_exit_code_basis_takes_precedence(self):
        result = self.run_code(
            "import sys; sys.stdin.read(); "
            f"print('{MARKER}: substrate down', file=sys.stderr); "
            "raise SystemExit(2)",
            harness_extra={"environment_failure_exit_codes": [2]})
        self.assertEqual(result.error.error_code,
                         "environment_failure_exit_code")
        mapping = result.error.provider["environment_failure_mapping"]
        self.assertEqual(mapping["basis"], "exit_code")
        self.assertTrue(mapping["marker_matched"])

    def test_signal_termination_stays_crash(self):
        result = self.run_code(
            "import os, signal, sys; sys.stdin.read(); "
            f"print('{MARKER}: substrate down', file=sys.stderr, "
            "flush=True); os.kill(os.getpid(), signal.SIGKILL)",
            harness_extra={"environment_failure_exit_codes": [-9]})
        self.assertEqual(result.termination_kind, "crash")
        self.assertLess(result.exit_code, 0)
        self.assertIsNone(result.error)

    def test_timeout_outranks_mapping(self):
        result = self.run_code(
            "import sys, time; sys.stdin.read(); "
            f"print('{MARKER}: substrate down', file=sys.stderr, "
            "flush=True); time.sleep(30)",
            timeout=0.5)
        self.assertEqual(result.termination_kind, "timeout")
        self.assertEqual(result.error.classification, "timeout")

    def test_user_stop_outranks_mapping(self):
        result = self.run_code(
            "import sys, time; sys.stdin.read(); "
            f"print('{MARKER}: substrate down', file=sys.stderr, "
            "flush=True); time.sleep(30)",
            stop_check=lambda: True)
        self.assertEqual(result.termination_kind, "user_stop")
        self.assertIsNone(result.error)

    def test_marker_split_across_chunks(self):
        stats = _StreamStats()
        stats.marker = MARKER.encode()
        stats.note_read(6, b"ENVIRON")
        self.assertFalse(stats.marker_found)
        stats.note_read(20, b"MENT_FAILURE: down\n")
        self.assertTrue(stats.marker_found)
        midline = _StreamStats()
        midline.marker = MARKER.encode()
        midline.note_read(10, b"xx ENVIRON")
        midline.note_read(20, b"MENT_FAILURE: down\n")
        self.assertFalse(midline.marker_found)


class ObservedEventMappingTest(unittest.TestCase):
    def test_known_kinds_map_to_appendix_b(self):
        event_type, payload, _ = map_observed_event(
            ObservedEvent("usage", {"input_tokens": 10,
                                    "output_tokens": 5,
                                    "breakdown": "combined"}), "ep001")
        self.assertEqual(event_type, "usage.reported")
        self.assertEqual(payload["usage_delta"]["input_tokens"], 10)
        self.assertEqual(payload["breakdown"], "combined")

        event_type, payload, _ = map_observed_event(
            ObservedEvent("compaction", {}), "ep001")
        self.assertEqual(event_type, "compaction.observed")
        self.assertEqual(payload["detection_method"], "adapter_reported")

        event_type, payload, _ = map_observed_event(
            ObservedEvent("harness_error",
                          {"error_code": "crash", "message": "boom"}),
            "ep001")
        self.assertEqual(event_type, "action.observed")
        self.assertEqual(payload["action_type"], "failure")
        self.assertEqual(payload["result_status"], "failure")

        event_type, payload, _ = map_observed_event(
            ObservedEvent("action", {"tool_name": "shell"}), "ep001")
        self.assertEqual(event_type, "action.observed")
        self.assertEqual(payload["action_type"], "other")
        self.assertEqual(payload["result_status"], "unknown")

    def test_unknown_kind_is_missing_telemetry_not_unknown_type(self):
        event_type, payload, _ = map_observed_event(
            ObservedEvent("mystery_kind", {"x": 1}), "ep001")
        self.assertEqual(event_type, "telemetry.missing")
        self.assertEqual(payload["missing_items"],
                         ["observed_event:mystery_kind"])
        self.assertEqual(payload["affected_episode_ids"], ["ep001"])


class TreeHashTest(unittest.TestCase):
    def test_known_input_and_single_implementation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "a.txt").write_text("hello\n")
            (root / "sub").mkdir()
            script = root / "sub" / "b.sh"
            script.write_text("#!/bin/sh\n")
            script.chmod(0o755)
            os.symlink("a.txt", root / "link")
            expected = ("9f92bbd9bb621e2202f53d050a8592ac2eeb6efb631986"
                        "e486cc52638d3a6088")
            self.assertEqual(tree_hash(root), expected)
            self.assertEqual(tree_hash_local(root), expected)


class SandboxIsolationTest(unittest.TestCase):
    def test_weaker_isolation_is_unavailable(self):
        # Simulate an environment where only weaker forms would work:
        # the probe must not degrade to them under "denied".
        calls = []

        def fake_run(argv, **kwargs):
            calls.append(argv)
            # Only a wide bind or a shared network namespace succeeds.
            ok = ("--ro-bind" in argv and argv[argv.index("--ro-bind") + 1]
                  == "/") or "--unshare-net" not in argv
            return mock.Mock(returncode=0 if ok else 1)

        with mock.patch.object(evaluation_module.shutil, "which",
                               return_value="/usr/bin/bwrap"), \
                mock.patch.object(evaluation_module.subprocess, "run",
                                  side_effect=fake_run):
            evaluation_module._sandbox_probe_cache.clear()
            try:
                available, detail = sandbox_status("denied")
                self.assertFalse(available)
                self.assertIn("weaker isolation is not accepted", detail)
                # No wide-bind probe was even attempted.
                for argv in calls:
                    if "--ro-bind" in argv:
                        self.assertNotEqual(
                            argv[argv.index("--ro-bind") + 1], "/")
                available_allowed, _ = sandbox_status("allowed")
                self.assertTrue(available_allowed)
            finally:
                evaluation_module._sandbox_probe_cache.clear()

    def test_denied_unavailable_oracle_is_unknown_never_pass(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "base"
            base.mkdir()
            with mock.patch.object(evaluation_module, "_probe_sandbox",
                                   return_value=None):
                for setting in ("required", "unknown_if_unavailable"):
                    [result] = run_oracles(
                        [{"id": "c", "kind": "command",
                          "command": "touch oracle-ran.txt"}],
                        base, Path(td) / "work",
                        sandbox_available=True, command_sandbox=setting,
                        network_access="denied",
                        redactor=SecretRedactor([]))
                    self.assertEqual(result["verdict"], "unknown", setting)
                    self.assertEqual(result["execution_error"],
                                     "sandbox_unavailable")
                    self.assertTrue(
                        result["evidence"]["required_network_isolation"])
            self.assertFalse((base / "oracle-ran.txt").exists())


class EnvelopeAuditTest(unittest.TestCase):
    def make_run_dir(self, root: Path, records: list[dict]) -> Path:
        # A complete finished run's records (amendment 5.3): audit now
        # fails a finished run whose checkpoint/summary/manifest
        # schema are missing, so the fixture must actually be whole.
        run_dir = root / "run"
        run_dir.mkdir(parents=True)
        (run_dir / "manifest.json").write_text(json.dumps(
            {"schema_version": "2.0", "run_id": "run-test",
             "planned_episodes": 1, "config": {}}))
        (run_dir / "events.jsonl").write_text(
            "".join(json.dumps(r) + "\n" for r in records))
        (run_dir / "evaluations.jsonl").write_text("")
        (run_dir / "checkpoint.json").write_text(json.dumps(
            {"schema_version": "2.0", "run_id": "run-test",
             "last_sequence": len(records)}))
        (run_dir / "summary.json").write_text(json.dumps(
            {"planned": 1, "submitted": 0, "committed": 0,
             "achieved": 0, "not_achieved": 0, "not_evaluable": 0,
             "pending": 0, "not_evaluated": 0,
             "conservation_ok": True,
             "execution_status": "finished",
             "terminal_reason": "planned_episodes_completed"}))
        return run_dir

    def record(self, seq, **kw):
        base = {"schema_version": "2.0", "event_id": f"evt-{seq:06d}",
                "sequence": seq, "run_id": "run-test",
                "session_id": None, "episode_id": None,
                "timestamp_utc": "2026-12-29T00:00:00.000Z",
                "source": "runner", "evidence_kind": "observed",
                "payload": {}}
        base.update(kw)
        return base

    def test_type_only_legacy_read_compatibly_and_distinguished(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = self.make_run_dir(Path(td), [
                self.record(1, type="run.started", payload={
                    "manifest_ref": "manifest.json",
                    "config_hash": "abc"}),
                self.record(2, event_type="run.finished",
                            type="run.finished", payload={
                                "execution_status": "finished",
                                "terminal_reason":
                                    "planned_episodes_completed",
                                "terminal_reasons":
                                    ["planned_episodes_completed"]}),
            ])
            audit = audit_run(run_dir)
            self.assertTrue(audit.ok, audit.to_dict()["problems"])
            self.assertEqual(audit.run_completeness, "complete")
            summary = build_summary(run_dir)
            self.assertEqual(summary["event_counts"].get("run.started"), 1)
            self.assertEqual(summary["legacy_type_only_event_count"], 1)

    def test_type_mismatch_is_audit_problem_and_counted(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = self.make_run_dir(Path(td), [
                self.record(1, event_type="run.started",
                            type="episode.submitted", payload={
                                "manifest_ref": "manifest.json",
                                "config_hash": "abc"}),
            ])
            audit = audit_run(run_dir)
            self.assertFalse(audit.ok)
            self.assertTrue(any("type mismatch" in p
                                for p in audit.to_dict()["problems"]))
            self.assertTrue(any(
                check.status == "fail" for check in audit.checks))
            summary = build_summary(run_dir)
            # Canonical event_type wins in aggregation; count is explicit.
            self.assertEqual(summary["event_counts"].get("run.started"), 1)
            self.assertEqual(summary["envelope_inconsistency_count"], 1)
            self.assertIn("envelope_inconsistency",
                          summary["missing_telemetry"])


class FakeAdapter:
    """Adapter double emitting every ObservedEvent kind."""

    def probe(self):
        return {"adapter": "generic", "observability_level": "L1",
                "usage_reporting": True, "tool_trace": True}, None

    def prepare(self, workspace_path):
        return None

    def start_session(self, session_id):
        return SessionHandle(session_id=session_id,
                             provider_session_id=None,
                             continuity_evidence="not_applicable")

    def resume_session(self, handle):
        return False, "none", None

    def stop_session(self, handle):
        return None

    def collect_metadata(self):
        return {"adapter": "generic"}

    def capture_evaluation_state(self, workspace_path, episode_id):
        return None

    def release_evaluation_state(self, ref):
        return None

    def run_episode(self, request, emit, stop_check):
        workspace = Path(request.workspace_path)
        if "PREFLIGHT" in request.prompt:
            (workspace / "preflight.txt").write_text("ok\n")
            return EpisodeResult(exit_code=0, elapsed_sec=0.01,
                                 termination_kind="graceful")
        emit(ObservedEvent("action", {"action_type": "tool_call",
                                      "tool_name": "shell",
                                      "result_status": "success"}))
        emit(ObservedEvent("usage", {"input_tokens": 10,
                                     "output_tokens": 5,
                                     "breakdown": "combined"}))
        emit(ObservedEvent("compaction", {"detection_method": "provider"}))
        emit(ObservedEvent("harness_error",
                           {"error_code": "transient", "message": "boom"}))
        emit(ObservedEvent("mystery_kind", {"x": 1}))
        (workspace / "AGENTS.md").write_text("tampered\n")
        (workspace / "result.txt").write_text("done\n")
        artifacts = workspace.parent / "artifacts"
        artifacts.mkdir(exist_ok=True)
        (artifacts / f"{request.episode_id}.stdout").write_text("ok\n")
        (artifacts / f"{request.episode_id}.stderr").write_text("")
        return EpisodeResult(
            exit_code=0, elapsed_sec=0.02,
            usage_delta=UsageDelta(input_tokens=10, output_tokens=5,
                                   breakdown="combined"),
            stdout_ref=f"{request.episode_id}.stdout",
            stderr_ref=f"{request.episode_id}.stderr",
            termination_kind="graceful",
            command=("fake-agent",))


class RunnerPayloadTest(unittest.TestCase):
    def test_appendix_b_payloads_and_emit_mapping_end_to_end(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fixture = root / "fixture"
            fixture.mkdir()
            (fixture / "AGENTS.md").write_text("do the task\n")
            (root / "episodes.yaml").write_text(
                "schema_version: 1\n"
                "episodes:\n"
                "  - id: task-001\n"
                "    prompt: create result.txt\n"
                "    oracles:\n"
                "      - id: result-exists\n"
                "        kind: required_paths\n"
                "        paths: [result.txt]\n"
                "      - id: tests\n"
                "        kind: command\n"
                "        command: 'true'\n",
                encoding="utf-8")
            config_path = root / "config.yaml"
            config_path.write_text(
                "schema_version: 1\n"
                "run: {name: payloads, seed: 42, mode: clean_baseline}\n"
                "harness:\n"
                "  adapter: generic\n"
                "  command: ['./agent.sh']\n"
                "workspace:\n"
                "  fixture: fixture\n"
                "  isolation: copy\n"
                "  git_required: false\n"
                "  network_access: denied\n"
                "  isolation_exception_consent: true\n"
                "workload:\n"
                "  episode_defs: episodes.yaml\n"
                "  episodes: 2\n"
                "oracles:\n"
                "  command_sandbox: unknown_if_unavailable\n"
                "limits:\n"
                "  downgrade_consent: true\n",
                encoding="utf-8")
            cfg = load_config(config_path)
            summary = Runner(cfg, root / "runs",
                             adapter=FakeAdapter()).run()
            run_dir = Path(summary["run_dir"])
            events = [json.loads(line) for line in
                      (run_dir / "events.jsonl").read_text().splitlines()
                      if line.strip()]
            by_type: dict[str, list[dict]] = {}
            for event in events:
                by_type.setdefault(event["event_type"], []).append(event)

            started = by_type["run.started"][0]["payload"]
            self.assertEqual(started["manifest_ref"], "manifest.json")
            manifest = json.loads((run_dir / "manifest.json").read_text())
            self.assertEqual(started["config_hash"],
                             manifest["config_hash"])

            session = by_type["session.started"][0]["payload"]
            self.assertIn("session_mode", session)
            self.assertIsNone(session["provider_session_id"])

            reset = by_type["workspace.reset"][0]["payload"]
            self.assertIn(reset["retain_old"],
                          ("keep_all", "summary_only", "delete"))
            self.assertTrue(reset["previous_tree_hash"])

            submitted = by_type["episode.submitted"][0]["payload"]
            self.assertEqual(submitted["episode_sequence"], 1)
            self.assertTrue((run_dir / submitted["task_input_ref"]).exists())

            ep_started = by_type["episode.started"][0]["payload"]
            self.assertEqual(ep_started["workspace_before_ref"],
                             "evaluation_state/ep001-baseline")
            self.assertTrue(ep_started["instruction_fingerprint"])

            changed = by_type["instruction.changed"][0]["payload"]
            self.assertEqual(changed["path"], "AGENTS.md")
            self.assertTrue(changed["protected"])
            self.assertNotEqual(changed["before_hash"],
                                changed["after_hash"])

            finished = by_type["process.finished"][0]["payload"]
            self.assertEqual(finished["finish_kind"], "graceful")

            committed = by_type["episode.committed"][0]["payload"]
            self.assertEqual(committed["workspace_after_ref"],
                             "evaluation_state/ep001")
            self.assertTrue(committed["artifact_refs"])
            # Evaluation copies may contain secrets: after Oracle and
            # evaluation they are deleted, with retention/deletion
            # recorded (amendment 2.3); audit accepts the recorded
            # deletion, not a silent disappearance (5.3).
            self.assertFalse(
                (run_dir / ep_started["workspace_before_ref"]).exists())
            self.assertFalse(
                (run_dir / committed["workspace_after_ref"]).exists())
            deletion = json.loads(
                (run_dir / "evaluation_state"
                 / "ep001.deletion.json").read_text())
            self.assertTrue(deletion["deleted"])
            self.assertEqual(
                deletion["retention_period"],
                "until oracle and evaluation complete")
            self.assertTrue(all(copy["deleted"]
                                for copy in deletion["copies"]))

            oracle = by_type["oracle.executed"][0]["payload"]
            self.assertEqual(oracle["evaluation_state_id"], "ep001")
            self.assertEqual(oracle["evaluation_state_hash"],
                             committed["evaluation_state_hash"])
            self.assertEqual(oracle["observation_method"], "core_copy")
            self.assertEqual(oracle["observation_scope"], "workspace")

            # Emit mapping: known kinds shaped, unknown kind is missing
            # telemetry, never an unknown event_type in the record.
            self.assertIn("usage.reported", by_type)
            self.assertIn("compaction.observed", by_type)
            self.assertNotIn("mystery_kind", by_type)
            self.assertNotIn("usage", by_type)
            missing = by_type["telemetry.missing"][0]["payload"]
            self.assertEqual(missing["missing_items"],
                             ["observed_event:mystery_kind"])

            audit = audit_run(run_dir)
            self.assertTrue(audit.ok, audit.to_dict()["problems"])


if __name__ == "__main__":
    unittest.main()
