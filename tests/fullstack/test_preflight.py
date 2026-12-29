"""P0-01: preflight known-task success conditions (FS 4.4, DS-01 3.9).

A process that merely completes must not pass preflight: the harness has
to perform the known minimal task (create ``preflight.txt`` containing
``ok`` and pass the Runner-executed confirmation test) in a workspace
isolated from production Episodes.  Also covers the command-Oracle
sandbox branch: ``required`` rejects at pre-validation when the sandbox
is unavailable, ``unknown_if_unavailable`` proceeds with verdict
``unknown`` (never executed unsandboxed, never pass).
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agentburner.fullstack import runner as runner_module
from agentburner.fullstack.config import ConfigError, load_config
from agentburner.fullstack.evaluation import run_oracles
from agentburner.fullstack.redactor import SecretRedactor
from agentburner.fullstack.runner import Runner, static_checks

DO_NOTHING = (
    "import sys\n"
    "sys.stdin.read()\n"
    "print('done')\n"
)
NORMAL = (
    "import sys\n"
    "prompt = sys.stdin.read()\n"
    "if 'PREFLIGHT' in prompt:\n"
    "    open('preflight.txt', 'w').write('ok\\n')\n"
    "else:\n"
    "    open('result.txt', 'a').write('done\\n')\n"
    "print('ok')\n"
)

DEFAULT_EPISODES = (
    "schema_version: 1\n"
    "episodes:\n"
    "  - id: task-001\n"
    "    prompt: create result.txt\n"
    "    oracles:\n"
    "      - id: result-exists\n"
    "        kind: required_paths\n"
    "        paths: [result.txt]\n"
)


def make_project(root: Path, agent_code: str, *, episodes_yaml: str = DEFAULT_EPISODES,
                 extra_config: str = "", fixture_files: dict | None = None,
                 episodes: int = 1) -> Path:
    fixture = root / "fixture"
    fixture.mkdir(parents=True)
    (fixture / "AGENTS.md").write_text("do the task\n", encoding="utf-8")
    for name, content in (fixture_files or {}).items():
        (fixture / name).write_text(content, encoding="utf-8")
    (root / "episodes.yaml").write_text(episodes_yaml, encoding="utf-8")
    agent = root / "agent.py"
    agent.write_text(agent_code, encoding="utf-8")
    config = root / "config.yaml"
    config.write_text(
        "schema_version: 1\n"
        "run: {name: preflight-test, seed: 42, mode: persistent}\n"
        "harness:\n"
        "  adapter: generic\n"
        f"  command: ['{sys.executable}', '{agent}']\n"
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
        "episode_timeout_sec: 10\n"
        f"{extra_config}"
        "limits:\n"
        "  downgrade_consent: true\n"
        "  max_consecutive_failures: 100\n",
        encoding="utf-8")
    return config


class PreflightTestBase(unittest.TestCase):
    def make_runner(self, agent_code: str, **kw) -> tuple[Path, Runner]:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cfg = load_config(make_project(root, agent_code, **kw))
        return root, Runner(cfg, root / "runs")

    def run_preflight(self, runner: Runner, **kw) -> dict:
        adapter = runner._make_adapter(Path(tempfile.gettempdir()))
        return runner.preflight(adapter, **kw)


class KnownTaskTest(PreflightTestBase):
    def test_do_nothing_process_does_not_pass(self):
        _root, runner = self.make_runner(DO_NOTHING)
        result = self.run_preflight(runner)
        self.assertFalse(result["ok"], result)
        self.assertEqual(result["result"], "fail")
        # The process itself completed cleanly -- that alone is not enough.
        self.assertTrue(result["checks"]["exit_code"]["ok"])
        self.assertTrue(
            result["checks"]["no_environment_failure_or_timeout"]["ok"])
        self.assertFalse(result["checks"]["file_created"]["ok"])
        self.assertFalse(result["checks"]["file_content"]["ok"])
        self.assertFalse(result["checks"]["confirmation_test"]["ok"])
        self.assertEqual(result["error_code"], "preflight_file_missing")

    def test_do_nothing_process_blocks_run_without_run_dir(self):
        root, runner = self.make_runner(DO_NOTHING)
        with self.assertRaises(ConfigError):
            runner.run()
        self.assertFalse((root / "runs").exists()
                         and list((root / "runs").glob("run-*")))

    def test_normal_process_passes_all_checks(self):
        _root, runner = self.make_runner(NORMAL)
        result = self.run_preflight(runner)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["result"], "pass")
        self.assertIsNone(result["error_code"])
        for name, check in result["checks"].items():
            self.assertTrue(check["ok"], f"{name}: {check}")
        self.assertEqual(result["checks"]["confirmation_test"]["exit_code"], 0)
        # Existing decisions kept: own timeout, excluded from totals.
        self.assertEqual(result["timeout_sec"], 120)
        self.assertFalse(result["counted_in_totals"])
        self.assertTrue(result["workspace_isolated"])

    def test_preexisting_fixture_file_does_not_pass_do_nothing(self):
        _root, runner = self.make_runner(
            DO_NOTHING, fixture_files={"preflight.txt": "ok\n"})
        result = self.run_preflight(runner)
        self.assertFalse(result["ok"], result)
        self.assertTrue(
            result["checks"]["file_created"]["preexisting_removed"])
        self.assertFalse(result["checks"]["file_created"]["ok"])

    def test_wrong_content_fails(self):
        agent = NORMAL.replace("write('ok\\n')", "write('nope\\n')")
        _root, runner = self.make_runner(agent)
        result = self.run_preflight(runner)
        self.assertFalse(result["ok"], result)
        self.assertTrue(result["checks"]["file_created"]["ok"])
        self.assertFalse(result["checks"]["file_content"]["ok"])
        self.assertEqual(result["checks"]["file_content"]["actual"], "nope")
        self.assertFalse(result["checks"]["confirmation_test"]["ok"])
        self.assertEqual(result["error_code"],
                         "preflight_file_content_mismatch")

    def test_nonzero_exit_fails_even_with_correct_file(self):
        agent = NORMAL + "raise SystemExit(3)\n"
        _root, runner = self.make_runner(agent)
        result = self.run_preflight(runner)
        self.assertFalse(result["ok"], result)
        self.assertFalse(result["checks"]["exit_code"]["ok"])
        self.assertEqual(result["checks"]["exit_code"]["actual"], 3)
        self.assertTrue(result["checks"]["file_content"]["ok"])
        self.assertEqual(result["error_code"],
                         "preflight_exit_code_mismatch")

    def test_environment_failure_classification_fails(self):
        agent = (
            "import sys\n"
            "sys.stdin.read()\n"
            "open('preflight.txt', 'w').write('ok\\n')\n"
            "print('ENVIRONMENT_FAILURE: substrate down', file=sys.stderr)\n"
            # FS 4.5 / DS-02 4.8: the marker maps only together with a
            # non-zero exit (the old substring-only premise classified
            # even a zero exit); exit 2 is the composite condition.
            "raise SystemExit(2)\n"
        )
        _root, runner = self.make_runner(agent)
        result = self.run_preflight(runner)
        self.assertFalse(result["ok"], result)
        self.assertEqual(result["classification"], "environment_failure")
        self.assertFalse(
            result["checks"]["no_environment_failure_or_timeout"]["ok"])

    def test_timeout_fails(self):
        agent = (
            "import sys, time\n"
            "sys.stdin.read()\n"
            "time.sleep(30)\n"
        )
        _root, runner = self.make_runner(agent)
        result = self.run_preflight(runner, timeout_sec=1)
        self.assertFalse(result["ok"], result)
        self.assertEqual(result["classification"], "timeout")
        self.assertEqual(result["timeout_sec"], 1)

    def test_output_over_cap_fails(self):
        agent = NORMAL + "print('x' * 100000)\n"
        _root, runner = self.make_runner(
            agent, extra_config="")
        # Shrink the preflight output cap via limits after load: the
        # effective config is a plain dict the Runner reads directly.
        runner.data["limits"]["max_output_bytes"] = 1024
        result = self.run_preflight(runner)
        self.assertFalse(result["ok"], result)
        self.assertFalse(result["checks"]["output_within_limit"]["ok"])
        self.assertEqual(result["max_output_bytes"], 1024)

    def test_preflight_workspace_is_isolated_from_production(self):
        from agentburner.fullstack.workspace import WorkspaceManager

        root, runner = self.make_runner(NORMAL)
        result = self.run_preflight(runner)
        self.assertTrue(result["ok"], result)
        # A production workspace prepared afterwards from the same fixture
        # contains no trace of the preflight task, and neither does the
        # fixture itself: preflight ran in its own throwaway copy.
        manager = WorkspaceManager(
            root / "fixture", root / "run",
            policy={"policy": "persistent",
                    "retain_old": "summary_only",
                    "protected_paths": []})
        workspace = manager.prepare()
        self.assertFalse((workspace / "preflight.txt").exists())
        self.assertFalse((root / "fixture" / "preflight.txt").exists())
        self.assertFalse((root / "fixture" / "result.txt").exists())


class CommandOracleSandboxBranchTest(PreflightTestBase):
    UNAVAILABLE = (False, "bubblewrap (bwrap) is not installed")

    def test_required_unavailable_rejected_at_prevalidation(self):
        _root, runner = self.make_runner(
            NORMAL,
            extra_config=("oracles:\n"
                          "  test_command: 'python3 -m pytest -q'\n"
                          "  command_sandbox: required\n"))
        with mock.patch.object(runner_module, "sandbox_status",
                               return_value=self.UNAVAILABLE):
            errors = static_checks(runner.cfg)
        self.assertTrue(any("sandbox unavailable" in e for e in errors),
                        errors)

    def test_required_unavailable_from_episode_command_oracle(self):
        episodes = (
            "schema_version: 1\n"
            "episodes:\n"
            "  - id: task-001\n"
            "    prompt: create result.txt\n"
            "    oracles:\n"
            "      - id: tests\n"
            "        kind: command\n"
            "        command: ['python3', '-m', 'pytest', '-q']\n")
        _root, runner = self.make_runner(NORMAL, episodes_yaml=episodes)
        with mock.patch.object(runner_module, "sandbox_status",
                               return_value=self.UNAVAILABLE):
            errors = static_checks(runner.cfg)
        self.assertTrue(any("sandbox unavailable" in e for e in errors),
                        errors)

    def test_required_unavailable_preflight_fails_without_launching(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        launched = root / "launched.txt"
        agent = (
            "import sys\n"
            "sys.stdin.read()\n"
            f"open({str(launched)!r}, 'w').write('launched')\n"
            "open('preflight.txt', 'w').write('ok\\n')\n")
        cfg = load_config(make_project(
            root, agent,
            extra_config=("oracles:\n"
                          "  test_command: 'python3 -m pytest -q'\n"
                          "  command_sandbox: required\n")))
        runner = Runner(cfg, root / "runs")
        with mock.patch.object(runner_module, "sandbox_status",
                               return_value=self.UNAVAILABLE):
            result = self.run_preflight(runner)
        self.assertFalse(result["ok"], result)
        self.assertEqual(result["error_code"], "sandbox_unavailable")
        self.assertEqual(result["classification"], "environment_failure")
        self.assertFalse(launched.exists(),
                         "harness must not launch when sandbox is required "
                         "but unavailable")

    def test_unknown_if_unavailable_proceeds_and_verdict_is_unknown(self):
        _root, runner = self.make_runner(
            NORMAL,
            extra_config=("oracles:\n"
                          "  test_command: 'python3 -m pytest -q'\n"
                          "  command_sandbox: unknown_if_unavailable\n"))
        with mock.patch.object(runner_module, "sandbox_status",
                               return_value=self.UNAVAILABLE):
            self.assertEqual(static_checks(runner.cfg), [])
            result = self.run_preflight(runner)
        self.assertTrue(result["ok"], result)
        self.assertFalse(result["sandbox"]["sandbox_available"])
        self.assertEqual(result["sandbox"]["command_sandbox"],
                         "unknown_if_unavailable")

        # The Oracle itself is not executed unsandboxed and never passes:
        # its verdict is recorded unknown under this setting (and, as
        # defence in depth, under required too -- required is rejected
        # earlier, at pre-validation, per the tests above).
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "base"
            base.mkdir()
            for setting in ("unknown_if_unavailable", "required"):
                [oracle_result] = run_oracles(
                    [{"id": "tests", "kind": "command",
                      "command": "touch oracle-ran.txt", "required": True}],
                    base, Path(tmp) / "work",
                    sandbox_available=False, command_sandbox=setting,
                    redactor=SecretRedactor([]))
                self.assertEqual(oracle_result["verdict"], "unknown")
                self.assertEqual(oracle_result["execution_error"],
                                 "sandbox_unavailable")
            self.assertFalse((base / "oracle-ran.txt").exists())


if __name__ == "__main__":
    unittest.main()
