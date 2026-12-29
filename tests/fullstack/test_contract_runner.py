"""Contract tests for the Runner integration path (amendment ch.2-7, 9-10).

These judge external observations only: artifact/Event/summary contents,
elapsed time, recover refusal, and the exact bytes the AUT received.
"""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from agentburner.fullstack.adapter.generic import GenericProcessAdapter
from agentburner.fullstack.cli import main as cli_main
from agentburner.fullstack.config import load_config
from agentburner.fullstack.persistence import recover_run
from agentburner.fullstack.redactor import SecretRedactor
from agentburner.fullstack.runner import Runner, SimulatedCrash
from agentburner.fullstack.types import EpisodeRequest

STUB = '''\
import os, sys, time
mode = sys.argv[1]
prompt = sys.stdin.read()
if "PREFLIGHT" in prompt:
    open("preflight.txt", "w").write("ok")
    if mode == "secret":
        print(os.environ.get("TEST_API_KEY", ""))
        print(os.environ.get("TEST_API_KEY", ""), file=sys.stderr)
    print("preflight ok")
    raise SystemExit(0)
if mode == "secret":
    value = os.environ.get("TEST_API_KEY", "")
    half = len(value) // 2
    sys.stdout.write(value[:half]); sys.stdout.flush(); time.sleep(0.05)
    sys.stdout.write(value[half:] + "\\n"); sys.stdout.flush()
    print(value, file=sys.stderr)
elif mode == "sleep":
    time.sleep(3)
elif mode == "feedback":
    with open("received.log", "a", encoding="utf-8") as fh:
        fh.write(prompt + "\\n@@@\\n")
    sys.stdout.write(prompt)
open("result.txt", "a").write("done\\n")
print("done")
'''


def make_project(root: Path, mode: str, *, episodes: int = 2,
                 extra_limits: str = "", feedback: str | None = None,
                 env_names: tuple[str, ...] = (),
                 secret_env_names: tuple[str, ...] = (),
                 fixture_files: dict[str, bytes] | None = None) -> Path:
    fixture = root / "fixture"
    fixture.mkdir(parents=True)
    (fixture / "AGENTS.md").write_text("do the task\n", encoding="utf-8")
    for name, data in (fixture_files or {}).items():
        (fixture / name).write_bytes(data)
    (root / "stub.py").write_text(STUB, encoding="utf-8")
    (root / "episodes.yaml").write_text(
        "schema_version: 1\n"
        "episodes:\n"
        "  - id: task-001\n"
        "    prompt: create result.txt\n"
        "    oracles:\n"
        "      - id: result-exists\n"
        "        kind: required_paths\n"
        "        paths: [result.txt]\n",
        encoding="utf-8")
    env_yaml = ""
    if env_names:
        env_yaml = "  env: [" + ", ".join(env_names) + "]\n"
    if secret_env_names:
        # P0-05: env is pass-through permission; secret_env designates
        # the known secrets (subset of env).
        env_yaml += ("  secret_env: [" + ", ".join(secret_env_names)
                     + "]\n")
    feedback_yaml = f"feedback: {feedback}\n" if feedback else ""
    config = root / "config.yaml"
    config.write_text(
        "schema_version: 1\n"
        "run: {name: contract, seed: 42, mode: persistent}\n"
        "harness:\n"
        "  adapter: generic\n"
        f"  command: ['{sys.executable}', '{root / 'stub.py'}', '{mode}']\n"
        "  prompt_via: stdin\n"
        f"{env_yaml}"
        "workspace:\n"
        "  fixture: fixture\n"
        "  isolation: copy\n"
        "  git_required: false\n"
        "  network_access: denied\n"
        "  isolation_exception_consent: true\n"
        "workload:\n"
        "  episode_defs: episodes.yaml\n"
        f"  episodes: {episodes}\n"
        "episode_timeout_sec: 10\n"
        f"{feedback_yaml}"
        "limits:\n"
        "  downgrade_consent: true\n"
        "  max_consecutive_failures: 100\n"
        f"{extra_limits}",
        encoding="utf-8")
    return config


def read_events(run_dir: Path) -> list[dict]:
    return [json.loads(line) for line in
            (run_dir / "events.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()]


class RunnerContractTest(unittest.TestCase):
    def run_project(self, mode: str, **kwargs):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cfg = load_config(make_project(root, mode, **kwargs))
        runner = Runner(cfg, root / "runs")
        return root, runner

    def test_secret_never_saved_in_plaintext(self):
        secret = "dummy-secret-value-0123456789"
        with mock.patch.dict(os.environ, {"TEST_API_KEY": secret}):
            _root, runner = self.run_project(
                "secret", episodes=2, env_names=("TEST_API_KEY",),
                secret_env_names=("TEST_API_KEY",))
            summary = runner.run()
        run_dir = Path(summary["run_dir"])
        self.assertEqual(summary["committed"], 2)
        for path in run_dir.rglob("*"):
            if path.is_file() and not path.is_symlink():
                self.assertNotIn(
                    secret.encode(), path.read_bytes(),
                    f"secret leaked into {path.relative_to(run_dir)}")
        finished = [e["payload"] for e in read_events(run_dir)
                    if e["event_type"] == "process.finished"]
        self.assertEqual(len(finished), 2)
        for payload in finished:
            self.assertGreaterEqual(payload["redaction_count"], 2)
            self.assertIn("stdout", payload["redaction_locations"])
            self.assertIn("stderr", payload["redaction_locations"])
        preflight = json.loads(
            (run_dir / "preflight.json").read_text(encoding="utf-8"))
        self.assertNotIn(secret, json.dumps(preflight))

    def test_max_runtime_stops_sleeping_aut(self):
        _root, runner = self.run_project(
            "sleep", episodes=1, extra_limits="  max_runtime: 1\n")
        started = time.monotonic()
        summary = runner.run()
        elapsed = time.monotonic() - started
        # 3 s sleep must not run to completion (1 s limit + detection /
        # stop grace); preflight is quick.
        self.assertLess(elapsed, 2.8)
        self.assertEqual(summary["terminal_reason"], "runtime_limit")
        run_dir = Path(summary["run_dir"])
        reached = [e["payload"] for e in read_events(run_dir)
                   if e["event_type"] == "limit.reached"]
        self.assertTrue(reached, "limit.reached not recorded")
        self.assertEqual(reached[0]["limit_name"], "max_runtime")
        self.assertIn("detected_at_utc", reached[0])

    def test_recover_refused_while_running(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cfg = load_config(make_project(root, "normal", episodes=2))
        seen: dict = {}
        runner = Runner(cfg, root / "runs")

        def on_committed(index: int) -> None:
            if index == 1 and runner.run_dir is not None:
                seen["result"] = recover_run(runner.run_dir)
                seen["recovery_exists"] = (
                    runner.run_dir / "recovery.json").exists()

        runner.on_episode_committed = on_committed
        summary = runner.run()
        self.assertEqual(summary["committed"], 2)
        result = seen["result"]
        self.assertEqual(result.status, "running_refused")
        self.assertIsNotNone(result.error)
        self.assertEqual(result.error.classification, "locked")
        self.assertFalse(seen["recovery_exists"])

    def test_feedback_saved_input_equals_sent_input_once(self):
        _root, runner = self.run_project(
            "feedback", episodes=2, feedback="notify_and_continue")
        summary = runner.run()
        run_dir = Path(summary["run_dir"])
        self.assertEqual(summary["committed"], 2)
        received = (run_dir / "workspace" / "received.log").read_text(
            encoding="utf-8").split("\n@@@\n")
        received = [chunk for chunk in received if chunk]
        self.assertEqual(len(received), 2)
        for index, chunk in enumerate(received, start=1):
            saved = (run_dir / "artifacts"
                     / f"ep{index:03d}.task_input.txt").read_text(
                         encoding="utf-8")
            self.assertEqual(chunk, saved)
        self.assertNotIn("[AgentBurner] Previous episode", received[0])
        self.assertEqual(
            received[1].count("[AgentBurner] Previous episode"), 1)
        submitted = [e["payload"] for e in read_events(run_dir)
                     if e["event_type"] == "episode.submitted"]
        self.assertTrue(submitted[1]["feedback"])

    def test_disk_growth_is_difference_from_baseline(self):
        _root, runner = self.run_project(
            "normal", episodes=2,
            extra_limits="  max_disk_growth: 1\n",
            fixture_files={"big.bin": b"x" * (3 * 1024 * 1024)})
        summary = runner.run()
        run_dir = Path(summary["run_dir"])
        self.assertEqual(summary["committed"], 2)
        self.assertEqual(
            summary["terminal_reason"], "planned_episodes_completed")
        manifest = json.loads(
            (run_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(
            manifest["disk_baseline_bytes"], 3 * 1024 * 1024)
        checkpoint = json.loads(
            (run_dir / "checkpoint.json").read_text(encoding="utf-8"))
        self.assertEqual(checkpoint["disk_baseline_bytes"],
                         manifest["disk_baseline_bytes"])
        finished = [e["payload"] for e in read_events(run_dir)
                    if e["event_type"] == "run.finished"]
        self.assertLess(finished[0]["disk_growth_bytes"], 1024 * 1024)

    def test_cli_audit_and_recover_use_result_types(self):
        _root, runner = self.run_project("normal", episodes=1)
        summary = runner.run()
        run_dir = summary["run_dir"]
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli_main(["audit", run_dir])
        self.assertEqual(code, 0, out.getvalue())
        self.assertTrue(json.loads(out.getvalue())["ok"])
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli_main(["recover", run_dir])
        self.assertEqual(code, 0, out.getvalue())
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["status"], "already_finished")

    def test_crash_releases_lock_and_retains_owner_only_copy(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cfg = load_config(make_project(root, "normal", episodes=2))
        runner = Runner(cfg, root / "runs", crash_after_commit_episode=1)
        with self.assertRaises(SimulatedCrash):
            runner.run()
        run_dir = runner.run_dir
        self.assertIsNotNone(run_dir)
        state_dir = run_dir / "evaluation_state" / "ep001"
        self.assertTrue(state_dir.is_dir())
        self.assertEqual(state_dir.stat().st_mode & 0o777, 0o700)
        result = recover_run(run_dir)
        self.assertEqual(result.status, "recovered")

    def test_standalone_preflight_cli_redacts_secret(self):
        secret = "standalone-preflight-secret-98765"
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        config = make_project(
            root, "secret", episodes=1, env_names=("TEST_API_KEY",),
            secret_env_names=("TEST_API_KEY",))
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"TEST_API_KEY": secret}):
            with redirect_stdout(out):
                code = cli_main(["preflight", str(config)])
        self.assertEqual(code, 0, out.getvalue())
        self.assertNotIn(secret, out.getvalue())
        payload = json.loads(out.getvalue())
        self.assertGreaterEqual(payload["redaction_count"], 2)


class GenericAdapterContractTest(unittest.TestCase):
    def test_redactor_required_and_feedback_not_appended(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            workspace = root / "ws"
            workspace.mkdir()
            artifacts = root / "artifacts"
            artifacts.mkdir()
            config = {"harness": {
                "command": [sys.executable, "-c",
                            "import sys; sys.stdout.write(sys.stdin.read())"],
                "prompt_via": "stdin", "env": []}}
            with self.assertRaises(TypeError):
                GenericProcessAdapter(config, artifacts)  # type: ignore[call-arg]
            adapter = GenericProcessAdapter(
                config, artifacts, redactor=SecretRedactor([]))
            chunks: dict[str, list[bytes]] = {"stdout": [], "stderr": []}

            class CollectingWriter:
                def write(self, stream: str, chunk: bytes) -> None:
                    chunks[stream].append(chunk)

                def finish(self) -> dict:
                    return {
                        stream: {
                            "ref": f"ep001.{stream}",
                            "saved_bytes": sum(map(len, chunks[stream])),
                            "truncated_bytes": 0,
                            "redaction_count": 0,
                        } for stream in chunks}

            request = EpisodeRequest(
                episode_id="ep001", episode_def_id="task", sequence=1,
                prompt="PROMPT", workspace_path=workspace, timeout_sec=10,
                feedback="FEEDBACK-TEXT")
            result = adapter.run_episode(
                request, lambda ev: None, lambda: False,
                output_writer=CollectingWriter())
            self.assertIsNone(result.error)
            self.assertEqual(b"".join(chunks["stdout"]), b"PROMPT")
            # Adapter must not save stdout/stderr itself.
            self.assertFalse((artifacts / "ep001.stdout").exists())
            self.assertFalse((artifacts / "ep001.stderr").exists())


if __name__ == "__main__":
    unittest.main()
