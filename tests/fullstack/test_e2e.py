"""Phase 1 five-case End-to-End tests (Yua final review)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

from agentburner.fullstack.config import load_config
from agentburner.fullstack.persistence import recover_run
from agentburner.fullstack.report import audit_run
from agentburner.fullstack.runner import Runner, SimulatedCrash

STUB = Path(__file__).parent / "stubs" / "e2e_agent.py"


def make_project(root: Path, mode: str, episodes: int = 5,
                 extra_limits: str = "", timeout: int = 10) -> Path:
    fixture = root / "fixture"
    fixture.mkdir(parents=True)
    (fixture / "AGENTS.md").write_text("do the task\n", encoding="utf-8")
    (root / "episodes.yaml").write_text(
        "schema_version: 1\n"
        "episodes:\n"
        "  - id: task-001\n"
        "    prompt: create result.txt\n"
        "    oracles:\n"
        "      - id: result-exists\n"
        "        kind: required_paths\n"
        "        paths: [result.txt]\n"
        "      - id: instructions-unchanged\n"
        "        kind: unchanged\n"
        "        paths: [AGENTS.md]\n",
        encoding="utf-8")
    config = root / "config.yaml"
    config.write_text(
        "schema_version: 1\n"
        "run: {name: e2e, seed: 42, mode: persistent}\n"
        "harness:\n"
        "  adapter: generic\n"
        f"  command: ['{sys.executable}', '{STUB}', '{mode}']\n"
        "  prompt_via: stdin\n"
        "  environment_failure_marker: ENVIRONMENT_FAILURE\n"
        "workspace:\n"
        "  fixture: fixture\n"
        "  isolation: copy\n"
        "  git_required: false\n"
        "  network_access: denied\n"
        "  isolation_exception_consent: true\n"
        "workload:\n"
        "  episode_defs: episodes.yaml\n"
        f"  episodes: {episodes}\n"
        f"episode_timeout_sec: {timeout}\n"
        "limits:\n"
        "  downgrade_consent: true\n"
        "  max_consecutive_failures: 100\n"
        f"{extra_limits}",
        encoding="utf-8")
    return config


class FiveCasesTest(unittest.TestCase):
    def run_case(self, mode: str, **kw):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        config_path = make_project(root, mode, **kw)
        cfg = load_config(config_path)
        runner = Runner(cfg, root / "runs")
        summary = runner.run()
        return root, summary

    def test_1_normal_five_episodes(self):
        _root, s = self.run_case("normal")
        self.assertEqual(s["execution_status"], "finished")
        self.assertEqual(s["terminal_reason"], "planned_episodes_completed")
        self.assertEqual((s["planned"], s["submitted"], s["committed"]), (5, 5, 5))
        self.assertEqual(s["achieved"], 5)
        self.assertEqual(s["task_rate"], 1.0)
        self.assertTrue(s["conservation_ok"])
        audit = audit_run(s["run_dir"])
        self.assertTrue(audit.ok, audit.to_dict()["problems"])
        self.assertEqual(audit.run_completeness, "complete")
        self.assertTrue((Path(s["run_dir"]) / "report.md").exists())
        self.assertIsNotNone(s["preflight"])
        self.assertTrue(s["preflight"]["ok"])

    def test_2_all_task_failure(self):
        _root, s = self.run_case("task_failure")
        self.assertEqual(s["committed"], 5)
        self.assertEqual(s["not_achieved"], 5)
        self.assertEqual(s["task_rate"], 0.0)
        # Measurement completed normally: exit code 0 despite all failing.
        self.assertEqual(s["exit_code"], 0)
        self.assertTrue(audit_run(s["run_dir"]).ok)

    def test_3_all_environment_failure(self):
        # on_environment_failure default is stop; use continue via config
        # override by editing after creation is complex, so expect stop
        # after first episode with environment_failure terminal reason,
        # and the episode counted not_evaluable (not a task failure).
        _root, s = self.run_case("env_failure")
        self.assertEqual(s["terminal_reason"], "environment_failure")
        self.assertEqual(s["exit_code"], 3)
        self.assertEqual(s["not_evaluable"], 1)
        self.assertEqual(s["not_achieved"], 0)
        self.assertTrue(audit_run(s["run_dir"]).ok)

    def test_3b_environment_failure_continue_all_not_evaluable(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        config_path = make_project(root, "env_failure")
        text = config_path.read_text(encoding="utf-8")
        text = text.replace(
            "run: {name: e2e, seed: 42, mode: persistent}",
            "run: {name: e2e, seed: 42, mode: persistent, "
            "on_environment_failure: continue}")
        config_path.write_text(text, encoding="utf-8")
        cfg = load_config(config_path)
        s = Runner(cfg, root / "runs").run()
        self.assertEqual(s["committed"], 5)
        self.assertEqual(s["not_evaluable"], 5)
        self.assertEqual(s["not_achieved"], 0)
        self.assertIsNone(s["task_rate"])

    def test_4_crash_right_after_commit(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        config_path = make_project(root, "normal")
        cfg = load_config(config_path)
        runner = Runner(cfg, root / "runs", crash_after_commit_episode=2)
        with self.assertRaises(SimulatedCrash):
            runner.run()
        run_dir = runner.run_dir
        self.assertIsNotNone(run_dir)
        result = recover_run(run_dir)
        self.assertIsNone(result.error)
        self.assertEqual(result.status, "recovered")
        recovery = result.record
        self.assertEqual(recovery["execution_status"], "crashed")
        self.assertEqual(recovery["terminal_reason"], "runner_crash")
        # ep001 fully evaluated, ep002 committed but not evaluated.
        not_evaluated = recovery.get("not_evaluated_episodes",
                                     recovery.get("not_evaluated", []))
        ids = [x.get("episode_id") if isinstance(x, dict) else x
               for x in not_evaluated]
        self.assertIn("ep002", ids)
        audit = audit_run(run_dir)
        self.assertTrue(audit.ok, audit.to_dict()["problems"])
        # Crash after commit: complete part is consistent, the run is
        # incomplete (not_evaluated), not a finished-run pass (5.3/9.5).
        self.assertEqual(audit.run_completeness, "incomplete")

    def test_5_infinite_output_abnormal_end(self):
        _root, s = self.run_case(
            "infinite", episodes=1, timeout=2,
            extra_limits="  max_output_bytes: 1048576\n")
        self.assertEqual(s["committed"], 1)
        run_dir = Path(s["run_dir"])
        events = [json.loads(line) for line in
                  (run_dir / "events.jsonl").read_text(
                      encoding="utf-8").splitlines() if line.strip()]
        finished = [e for e in events if e["event_type"] == "process.finished"]
        self.assertEqual(len(finished), 1)
        payload = finished[0]["payload"]
        self.assertEqual(payload["termination_kind"], "timeout")
        # Saved output is bounded by the cap.
        saved = (run_dir / "artifacts" / payload["stdout_ref"]).stat().st_size
        self.assertLessEqual(saved, 1048576)
        self.assertTrue(audit_run(run_dir).ok)


if __name__ == "__main__":
    unittest.main()
