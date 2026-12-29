"""Tests for the Generic Process Adapter (DS-02 4.3-4.5, 4.8)."""
from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from agentburner.fullstack.adapter.generic import GenericProcessAdapter
from agentburner.fullstack.redactor import SecretRedactor
from agentburner.fullstack.runner import ArtifactWriter
from agentburner.fullstack.types import EpisodeRequest, SessionHandle

STUBS = Path(__file__).parent / "stubs"


def stub_cmd(name: str, *args: str) -> list[str]:
    return [sys.executable, str(STUBS / name), *args]


class GenericAdapterTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.artifacts = self.root / "artifacts"

    def make_adapter(self, harness: dict, **kwargs) -> GenericProcessAdapter:
        config = {"harness": {"adapter": "generic", **harness}}
        # This harness plays the Runner (amendment 2.3/9.2): it owns
        # the shared Redactor and the artifact writer; the Adapter
        # itself never writes stdout/stderr artifacts.
        self._redactor = kwargs.pop("redactor", SecretRedactor([]))
        self._max_output = kwargs.get(
            "max_output_bytes", harness.get("max_output_bytes"))
        return GenericProcessAdapter(
            config, self.artifacts, redactor=self._redactor, **kwargs)

    def request(self, prompt: str = "do the task", timeout: float = 10.0,
                episode_id: str = "ep-001", **kwargs) -> EpisodeRequest:
        return EpisodeRequest(
            episode_id=episode_id, episode_def_id="def-1", sequence=1,
            prompt=prompt, workspace_path=self.workspace,
            timeout_sec=timeout, **kwargs)

    def run_episode(self, adapter, request=None, stop_check=lambda: False):
        request = request or self.request()
        writer = ArtifactWriter(self.artifacts, request.episode_id,
                                self._redactor, self._max_output)
        result = adapter.run_episode(request, lambda event: None,
                                     stop_check, output_writer=writer)
        writer.finish()
        return result

    # -- probe / session surface ------------------------------------------

    def test_probe_capabilities(self) -> None:
        adapter = self.make_adapter({"command": stub_cmd("normal.py")})
        caps, error = adapter.probe()
        self.assertIsNone(error)
        self.assertEqual(caps["observability_level"], "L1")
        self.assertTrue(caps["streaming_events"])
        self.assertFalse(caps["session_resume"])
        self.assertFalse(caps["usage_reporting"])
        self.assertFalse(caps["retry_observable"])
        self.assertEqual(caps["stop_check_max_interval_sec"], 0.5)

    def test_probe_missing_executable(self) -> None:
        adapter = self.make_adapter({"command": ["/nonexistent/agent-xyz"]})
        _, error = adapter.probe()
        self.assertIsNotNone(error)
        self.assertEqual(error.classification, "environment_failure")

    def test_resume_not_supported_stop_idempotent_capture_none(self) -> None:
        adapter = self.make_adapter({"command": stub_cmd("normal.py")})
        handle = adapter.start_session("sess-1")
        self.assertIsInstance(handle, SessionHandle)
        ok, evidence, error = adapter.resume_session(handle)
        self.assertFalse(ok)
        self.assertEqual(evidence, "none")
        self.assertEqual(error.classification, "not_supported")
        self.assertIsNone(adapter.stop_session(handle))
        self.assertIsNone(adapter.stop_session(handle))  # idempotent
        self.assertIsNone(adapter.capture_evaluation_state(self.workspace, "ep-001"))

    # -- normal execution / prompt delivery --------------------------------

    def test_normal_stdin_prompt_and_artifacts(self) -> None:
        adapter = self.make_adapter({"command": stub_cmd("normal.py"),
                                     "prompt_via": "stdin"})
        result = self.run_episode(adapter, self.request(prompt="hello task"))
        self.assertIsNone(result.error)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.termination_kind, "graceful")
        self.assertEqual((self.workspace / "result.txt").read_text(), "hello task")
        self.assertEqual(result.stdout_ref, "ep-001.stdout")
        self.assertEqual(result.stderr_ref, "ep-001.stderr")
        stdout = (self.artifacts / result.stdout_ref).read_bytes()
        self.assertIn(b"done: hello task", stdout)
        self.assertEqual(result.stdout_bytes, len(stdout))
        self.assertEqual(result.stdout_saved_bytes, len(stdout))
        self.assertEqual(result.stdout_dropped_bytes, 0)
        self.assertFalse(result.stdout_truncated)
        self.assertIsNotNone(result.pid)

    def test_prompt_via_argv_redacted_in_command(self) -> None:
        adapter = self.make_adapter(
            {"command": stub_cmd("normal.py", "--via", "argv"),
             "prompt_via": "argv"})
        result = self.run_episode(adapter, self.request(prompt="secret prompt"))
        self.assertEqual(result.exit_code, 0)
        self.assertEqual((self.workspace / "result.txt").read_text(), "secret prompt")
        self.assertNotIn("secret prompt", " ".join(result.command))

    def test_prompt_via_file(self) -> None:
        adapter = self.make_adapter(
            {"command": stub_cmd("normal.py", "--via", "file"),
             "prompt_via": "file"})
        result = self.run_episode(adapter, self.request(prompt="file prompt"))
        self.assertEqual(result.exit_code, 0)
        self.assertEqual((self.workspace / "result.txt").read_text(), "file prompt")

    def test_env_declared_only(self) -> None:
        adapter = self.make_adapter({"command": stub_cmd("normal.py"),
                                     "env": ["STUB_DECLARED"]})
        with mock.patch.dict(os.environ, {"STUB_DECLARED": "yes",
                                          "STUB_UNDECLARED": "leak"}):
            result = self.run_episode(adapter)
        stderr = (self.artifacts / result.stderr_ref).read_text()
        self.assertIn("STUB_DECLARED=yes", stderr)
        self.assertIn("STUB_UNDECLARED=<unset>", stderr)
        self.assertIn("PATH=<unset>", stderr)  # nothing inherited implicitly
        self.assertEqual(result.provider["env_names"], ["STUB_DECLARED"])

    def test_cwd_outside_workspace_rejected(self) -> None:
        adapter = self.make_adapter({"command": stub_cmd("normal.py"),
                                     "cwd": "../outside"})
        result = self.run_episode(adapter)
        self.assertEqual(result.error.classification, "invalid_input")
        self.assertIsNone(result.exit_code)

    # -- failure classification ---------------------------------------------

    def test_nonzero_exit_is_not_adapter_error(self) -> None:
        adapter = self.make_adapter({"command": stub_cmd("task_failure.py")})
        result = self.run_episode(adapter)
        self.assertEqual(result.exit_code, 3)
        self.assertIsNone(result.error)

    def test_environment_failure_marker_mapping(self) -> None:
        harness = {"command": stub_cmd("environment_failure.py")}
        unmapped = self.run_episode(self.make_adapter(harness))
        self.assertEqual(unmapped.exit_code, 2)
        self.assertIsNone(unmapped.error)  # Runner-side judgement by default

        mapped = self.run_episode(self.make_adapter(
            {**harness, "environment_failure_marker": "ENVIRONMENT_FAILURE"},
        ), self.request(episode_id="ep-002"))
        self.assertEqual(mapped.error.classification, "environment_failure")

    def test_launch_failure_is_environment_failure(self) -> None:
        adapter = self.make_adapter({"command": ["/nonexistent/agent-xyz"]})
        result = self.run_episode(adapter)
        self.assertIsNone(result.exit_code)
        self.assertEqual(result.error.classification, "environment_failure")
        self.assertEqual(result.error.error_code, "executable_not_found")
        self.assertTrue((self.artifacts / result.stdout_ref).exists())

    # -- timeout / stop ------------------------------------------------------

    def test_timeout_terminates(self) -> None:
        adapter = self.make_adapter(
            {"command": stub_cmd("long_running.py", "--seconds", "60")},
            grace_sec=1.0)
        started = time.monotonic()
        result = self.run_episode(adapter, self.request(timeout=0.5))
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(result.termination_kind, "timeout")
        self.assertEqual(result.error.classification, "timeout")
        self.assertIsNotNone(result.exit_code)

    def test_stop_check_terminates_and_is_polled(self) -> None:
        adapter = self.make_adapter(
            {"command": stub_cmd("long_running.py", "--seconds", "60")},
            grace_sec=1.0)
        calls: list[float] = []
        started = time.monotonic()

        def stop_check() -> bool:
            calls.append(time.monotonic() - started)
            return time.monotonic() - started > 0.4

        result = self.run_episode(adapter, self.request(timeout=60),
                                  stop_check=stop_check)
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(result.termination_kind, "user_stop")
        self.assertIsNone(result.error)
        self.assertGreater(len(calls), 2)
        gaps = [b - a for a, b in zip(calls, calls[1:])]
        self.assertLess(max(gaps), 0.5)  # DS-02 4.1 polling interval

    def test_forced_kill_after_grace_and_group_kill(self) -> None:
        adapter = self.make_adapter(
            {"command": stub_cmd("long_running.py", "--ignore-term",
                                 "--spawn-child", "--seconds", "60")},
            grace_sec=0.5)
        started = time.monotonic()
        result = self.run_episode(adapter, self.request(timeout=0.5))
        self.assertLess(time.monotonic() - started, 15)
        self.assertEqual(result.termination_kind, "timeout")
        self.assertTrue(result.provider["forced_kill"])
        child_pid = int((self.workspace / "child.pid").read_text())
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
        else:
            self.fail("child process survived process-group kill")

    # -- output bounds --------------------------------------------------------

    def test_infinite_output_bounded_and_stoppable(self) -> None:
        # Tiny queue: saturation must drop+count instead of buffering, and
        # stop must work without waiting for queue drainage (FT-SAFE-03).
        adapter = self.make_adapter(
            {"command": stub_cmd("infinite_output.py")},
            queue_limit_bytes=1024, max_output_bytes=64 * 1024, grace_sec=1.0)
        started = time.monotonic()
        result = self.run_episode(
            adapter, self.request(timeout=60),
            stop_check=lambda: time.monotonic() - started > 0.8)
        self.assertLess(time.monotonic() - started, 15)
        self.assertEqual(result.termination_kind, "user_stop")
        self.assertGreater(result.stdout_dropped_bytes, 0)
        self.assertLessEqual(
            result.stdout_saved_bytes + result.stderr_saved_bytes, 64 * 1024)
        saved_on_disk = ((self.artifacts / result.stdout_ref).stat().st_size
                         + (self.artifacts / result.stderr_ref).stat().st_size)
        self.assertLessEqual(saved_on_disk, 64 * 1024)
        self.assertGreater(result.stdout_bytes, result.stdout_saved_bytes)
        self.assertEqual(
            result.stdout_bytes,
            result.stdout_saved_bytes
            + result.provider["stdout_truncated_bytes"]
            + result.stdout_dropped_bytes)

    def test_truncate_distinguished_from_drop(self) -> None:
        # Finite known output, roomy queue, small save cap: everything is
        # observed, excess is truncated, nothing is dropped.
        adapter = self.make_adapter(
            {"command": stub_cmd("finite_output.py", "100000", "0")},
            queue_limit_bytes=8 * 1024 * 1024, max_output_bytes=10000)
        result = self.run_episode(adapter)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.stdout_bytes, 100000)
        self.assertEqual(result.stdout_saved_bytes, 10000)
        self.assertEqual(result.stdout_dropped_bytes, 0)
        self.assertTrue(result.stdout_truncated)
        self.assertEqual(result.provider["stdout_truncated_bytes"], 90000)
        self.assertEqual((self.artifacts / result.stdout_ref).stat().st_size, 10000)

    def test_save_cap_is_stdout_plus_stderr(self) -> None:
        adapter = self.make_adapter(
            {"command": stub_cmd("finite_output.py", "8000", "8000")},
            max_output_bytes=10000)
        result = self.run_episode(adapter)
        self.assertEqual(result.stdout_bytes + result.stderr_bytes, 16000)
        self.assertEqual(
            result.stdout_saved_bytes + result.stderr_saved_bytes, 10000)
        self.assertTrue(result.stdout_truncated or result.stderr_truncated)
        self.assertEqual(result.stdout_dropped_bytes + result.stderr_dropped_bytes, 0)


if __name__ == "__main__":
    unittest.main()
