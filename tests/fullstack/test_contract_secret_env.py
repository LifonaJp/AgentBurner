"""Contract tests for P0-05: harness.env / harness.secret_env separation.

Spec: amendment ch.11, FS 3.7/10.5, DS-00 2.8, DS-04 2.5/10.6/appendix B,
DS-05 9.1/11.3.  External observations only: config validation results,
saved artifacts/Events/manifest/summary/report, and audit outcomes.

- ``harness.env`` is pass-through permission, not a secret designation.
- ``harness.secret_env`` (subset of ``env``) alone defines known secrets.
- Redaction applies to free text / raw output only; identifiers, enums,
  hashes, sequences, reference paths and JSON keys are never redacted.
- Declared env values (secret or not) are never recorded in manifest /
  effective config / summary / report / Event / checkpoint / preflight,
  in plaintext or as a hash; non-secret values in AUT output are saved.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agentburner.fullstack import event_store as es
from agentburner.fullstack.config import (
    ConfigError,
    config_warnings,
    load_config,
    validate_config_dict,
)
from agentburner.fullstack.evaluation import run_oracles
from agentburner.fullstack.redactor import SecretRedactor
from agentburner.fullstack.report import audit_run
from agentburner.fullstack.runner import Runner

STUB = '''\
import os, sys
prompt = sys.stdin.read()
names = sys.argv[1].split(",") if len(sys.argv) > 1 and sys.argv[1] else []
for name in names:
    print(f"{name}={os.environ.get(name, '<unset>')}")
    print(f"{name}={os.environ.get(name, '<unset>')}", file=sys.stderr)
if "PREFLIGHT" in prompt:
    open("preflight.txt", "w").write("ok")
    print("preflight ok")
    raise SystemExit(0)
open("result.txt", "a").write("done\\n")
print("done")
'''


def make_project(root: Path, *, episodes: int = 2,
                 env_names: tuple[str, ...] = (),
                 secret_env_names: tuple[str, ...] | None = None,
                 print_names: tuple[str, ...] = (),
                 extra_harness: str = "") -> Path:
    fixture = root / "fixture"
    fixture.mkdir(parents=True)
    (fixture / "AGENTS.md").write_text("do the task\n", encoding="utf-8")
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
        env_yaml += "  env: [" + ", ".join(env_names) + "]\n"
    if secret_env_names is not None:
        env_yaml += ("  secret_env: [" + ", ".join(secret_env_names)
                     + "]\n")
    config = root / "config.yaml"
    config.write_text(
        "schema_version: 1\n"
        "run: {name: secret-env, seed: 42, mode: persistent}\n"
        "harness:\n"
        "  adapter: generic\n"
        f"  command: ['{sys.executable}', '{root / 'stub.py'}', "
        f"'{','.join(print_names) or '-'}']\n"
        "  prompt_via: stdin\n"
        f"{env_yaml}"
        f"{extra_harness}"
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
        "limits:\n"
        "  downgrade_consent: true\n"
        "  max_consecutive_failures: 100\n",
        encoding="utf-8")
    return config


def read_events(run_dir: Path) -> list[dict]:
    return [json.loads(line) for line in
            (run_dir / "events.jsonl").read_text(
                encoding="utf-8").splitlines() if line.strip()]


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


RECORD_FILES = ("manifest.json", "summary.json", "report.md",
                "events.jsonl", "evaluations.jsonl", "checkpoint.json",
                "preflight.json")


def record_text(run_dir: Path) -> str:
    return "\n".join(
        (run_dir / name).read_text(encoding="utf-8")
        for name in RECORD_FILES if (run_dir / name).exists())


class ConfigValidationTest(unittest.TestCase):
    def base_raw(self) -> dict:
        return {
            "schema_version": 1,
            "run": {"name": "x", "mode": "persistent"},
            "harness": {"adapter": "generic",
                        "command": [sys.executable, "-c", "pass"]},
            "workspace": {"fixture": "fixture", "isolation": "copy",
                          "git_required": False,
                          "isolation_exception_consent": True},
            "workload": {"episode_defs": "episodes.yaml", "episodes": 1},
            "limits": {"downgrade_consent": True},
        }

    def errors_for(self, env, secret_env="absent") -> list[str]:
        raw = self.base_raw()
        if env != "absent":
            raw["harness"]["env"] = env
        if secret_env != "absent":
            raw["harness"]["secret_env"] = secret_env
        return validate_config_dict(raw)

    def test_secret_env_subset_is_valid(self) -> None:
        self.assertEqual(
            self.errors_for(["CI", "TEST_TOKEN"], ["TEST_TOKEN"]), [])
        self.assertEqual(self.errors_for(["CI"], []), [])
        self.assertEqual(self.errors_for(["CI"]), [])  # legacy config

    def test_secret_env_not_subset_is_validation_error(self) -> None:
        errors = self.errors_for(["CI"], ["TEST_TOKEN"])
        self.assertTrue(any("secret_env" in e for e in errors), errors)
        errors = self.errors_for("absent", ["TEST_TOKEN"])
        self.assertTrue(any("secret_env" in e for e in errors), errors)

    def test_duplicate_and_invalid_names_are_validation_errors(self) -> None:
        for env, secret_env in (
                (["CI", "CI"], "absent"),
                (["CI", "TEST_TOKEN"], ["TEST_TOKEN", "TEST_TOKEN"]),
                (["1CI"], "absent"),
                (["CI"], ["BAD-NAME"]),
                ([""], "absent"),
                (["CI", "TEST_TOKEN"], [""]),
                ("CI", "absent"),
                (["CI"], "TEST_TOKEN"),
        ):
            errors = self.errors_for(env, secret_env)
            self.assertTrue(errors, (env, secret_env))

    def test_secret_like_env_only_warns_not_errors(self) -> None:
        raw = self.base_raw()
        raw["harness"]["env"] = ["TEST_API_KEY"]
        self.assertEqual(validate_config_dict(raw), [])
        warnings = config_warnings(raw)
        self.assertTrue(
            any("TEST_API_KEY" in w and "secret_env" in w
                for w in warnings), warnings)
        raw["harness"]["secret_env"] = ["TEST_API_KEY"]
        self.assertFalse(
            any("TEST_API_KEY" in w for w in config_warnings(raw)))

    def test_unspecified_secret_env_defaults_to_empty(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = load_config(make_project(
                root, episodes=1, env_names=("CI",)))
            self.assertEqual(cfg.data["harness"]["env"], ["CI"])
            self.assertEqual(cfg.data["harness"]["secret_env"], [])

    def test_invalid_config_does_not_start_run(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            config = make_project(
                root, episodes=1, env_names=("CI",),
                secret_env_names=("TEST_TOKEN",))
            with self.assertRaises(ConfigError):
                load_config(config)


class RunContractTest(unittest.TestCase):
    def run_project(self, environ: dict, **kwargs):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cfg = load_config(make_project(root, **kwargs))
        with mock.patch.dict(os.environ, environ):
            summary = Runner(cfg, root / "runs").run()
        return root, summary, Path(summary["run_dir"])

    def test_ci_env_only_two_episodes_identifiers_intact_audit_ok(
            self) -> None:
        # Required regression: CI=1 declared in env only (no secret_env)
        # must not redact "1" anywhere; identifiers stay intact.
        _root, summary, run_dir = self.run_project(
            {"CI": "1"}, episodes=2, env_names=("CI",),
            print_names=("CI",))
        self.assertEqual(summary["committed"], 2)
        self.assertEqual(summary["terminal_reason"],
                         "planned_episodes_completed")
        events = read_events(run_dir)
        episode_ids = [e["episode_id"] for e in events if e["episode_id"]]
        self.assertIn("ep001", episode_ids)
        self.assertIn("ep002", episode_ids)
        self.assertNotIn("[REDACTED]", record_text(run_dir))
        for name in ("ep001.stdout", "ep002.stdout"):
            text = (run_dir / "artifacts" / name).read_text(
                encoding="utf-8")
            self.assertIn("CI=1", text)
        manifest = load_json(run_dir / "manifest.json")
        declarations = manifest["environment"]["env_declarations"]
        self.assertEqual(declarations, [{
            "name": "CI", "secret": False, "configured": True,
            "component_count": None}])
        audit = audit_run(run_dir)
        self.assertTrue(audit.ok, audit.to_dict()["problems"])

    def test_short_secret_env_value_redacted_in_free_text_only(
            self) -> None:
        # Required regression: a 1-character secret_env value is redacted
        # in free text / raw output, identifiers and enums survive, and
        # a non-secret env value in AUT output is saved as-is.
        _root, summary, run_dir = self.run_project(
            {"TEST_TOKEN": "1", "VISIBLE_VALUE": "visible-value-xyz"},
            episodes=2,
            env_names=("TEST_TOKEN", "VISIBLE_VALUE"),
            secret_env_names=("TEST_TOKEN",),
            print_names=("TEST_TOKEN", "VISIBLE_VALUE"),
            extra_harness="  extra_args: ['token=1']\n")
        self.assertEqual(summary["committed"], 2)
        stdout = (run_dir / "artifacts" / "ep001.stdout").read_text(
            encoding="utf-8")
        self.assertIn("TEST_TOKEN=[REDACTED]", stdout)
        self.assertIn("VISIBLE_VALUE=visible-value-xyz", stdout)
        events = read_events(run_dir)
        self.assertIn("ep001", [e["episode_id"] for e in events])
        self.assertIn("ep002", [e["episode_id"] for e in events])
        finished = [e["payload"] for e in events
                    if e["event_type"] == "process.finished"]
        self.assertEqual(finished[0]["stdout_ref"], "ep001.stdout")
        self.assertIn("token=[REDACTED]", finished[0]["command"])
        self.assertRegex(finished[0]["stdout_sha256"], r"^[0-9a-f]{64}$")
        oracle = [e["payload"] for e in events
                  if e["event_type"] == "oracle.executed"]
        self.assertEqual(oracle[0]["oracle_id"], "result-exists")
        self.assertEqual(oracle[0]["verdict"], "pass")
        # Declared values are not recorded in the record files; the
        # non-secret value appears only in raw AUT output artifacts.
        records = record_text(run_dir)
        self.assertNotIn("visible-value-xyz", records)
        manifest = load_json(run_dir / "manifest.json")
        declarations = {
            d["name"]: d
            for d in manifest["environment"]["env_declarations"]}
        self.assertEqual(declarations["TEST_TOKEN"], {
            "name": "TEST_TOKEN", "secret": True, "configured": True,
            "component_count": None})
        self.assertEqual(declarations["VISIBLE_VALUE"]["secret"], False)
        audit = audit_run(run_dir)
        self.assertTrue(audit.ok, audit.to_dict()["problems"])

    def test_path_value_not_recorded_but_declaration_is(self) -> None:
        # Required regression: PATH value leaves no plaintext or hash in
        # manifest etc.; component count / command resolution / versions
        # are recorded instead.  AUT output containing PATH is saved.
        path_value = "/opt/aa-bin:/opt/bb-bin:/opt/cc-bin"
        _root, summary, run_dir = self.run_project(
            {"PATH": path_value}, episodes=1, env_names=("PATH",),
            print_names=("PATH",))
        self.assertEqual(summary["committed"], 1)
        records = record_text(run_dir)
        self.assertNotIn(path_value, records)
        self.assertNotIn("/opt/aa-bin", records)
        self.assertNotIn(
            hashlib.sha256(path_value.encode()).hexdigest(), records)
        stdout = (run_dir / "artifacts" / "ep001.stdout").read_text(
            encoding="utf-8")
        self.assertIn(f"PATH={path_value}", stdout)
        manifest = load_json(run_dir / "manifest.json")
        environment = manifest["environment"]
        self.assertEqual(environment["env_declarations"], [{
            "name": "PATH", "secret": False, "configured": True,
            "component_count": 3}])
        resolution = environment["command_resolution"]
        self.assertTrue(resolution["resolved"])
        self.assertEqual(resolution["resolved_path"],
                         os.path.realpath(sys.executable))
        self.assertIn("version", resolution)
        self.assertIn("harness_version", manifest["agent"])
        self.assertTrue(environment["tool_versions"])
        audit = audit_run(run_dir)
        self.assertTrue(audit.ok, audit.to_dict()["problems"])

    def test_secret_like_env_only_warns_and_is_not_redacted(self) -> None:
        value = "dummy-api-key-value-0123456789"
        _root, summary, run_dir = self.run_project(
            {"TEST_API_KEY": value}, episodes=1,
            env_names=("TEST_API_KEY",), print_names=("TEST_API_KEY",))
        self.assertEqual(summary["committed"], 1)
        stdout = (run_dir / "artifacts" / "ep001.stdout").read_text(
            encoding="utf-8")
        self.assertIn(value, stdout)  # not auto-treated as secret
        manifest = load_json(run_dir / "manifest.json")
        self.assertTrue(any(
            "TEST_API_KEY" in w and "secret_env" in w
            for w in manifest["warnings"]), manifest["warnings"])
        # Even a non-secret declared value is not recorded by us.
        self.assertNotIn(value, record_text(run_dir))

    def test_unset_secret_env_var_warns_and_is_not_in_set(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cfg = load_config(make_project(
            root, episodes=1, env_names=("MISSING_TOKEN_XYZ",),
            secret_env_names=("MISSING_TOKEN_XYZ",),
            print_names=("MISSING_TOKEN_XYZ",)))
        with mock.patch.dict(os.environ):
            os.environ.pop("MISSING_TOKEN_XYZ", None)
            summary = Runner(cfg, root / "runs").run()
        run_dir = Path(summary["run_dir"])
        self.assertEqual(summary["committed"], 1)
        manifest = load_json(run_dir / "manifest.json")
        self.assertEqual(
            manifest["environment"]["env_declarations"], [{
                "name": "MISSING_TOKEN_XYZ", "secret": True,
                "configured": False, "component_count": None}])
        self.assertTrue(any("MISSING_TOKEN_XYZ" in w
                            for w in manifest["warnings"]),
                        manifest["warnings"])
        self.assertTrue(audit_run(run_dir).ok)

    def test_empty_secret_value_is_excluded(self) -> None:
        _root, summary, run_dir = self.run_project(
            {"EMPTY_TOKEN": ""}, episodes=1,
            env_names=("EMPTY_TOKEN",),
            secret_env_names=("EMPTY_TOKEN",),
            print_names=("EMPTY_TOKEN",))
        self.assertEqual(summary["committed"], 1)
        stdout = (run_dir / "artifacts" / "ep001.stdout").read_text(
            encoding="utf-8")
        self.assertIn("EMPTY_TOKEN=\n", stdout)
        self.assertNotIn("[REDACTED]", record_text(run_dir))
        manifest = load_json(run_dir / "manifest.json")
        self.assertEqual(
            manifest["environment"]["env_declarations"][0]["configured"],
            True)


class EventFreeTextTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def test_short_secret_redacts_free_fields_not_structured(self) -> None:
        redactor = SecretRedactor(["1"])
        with es.EventStore(self.dir, "run-1", redactor=redactor) as store:
            result = store.append(
                "action.observed",
                {"action_type": "other", "origin": "aut",
                 "result_status": "unknown", "tool_name": "tool1",
                 "command": "run --token 1",
                 "arguments": {"argv": ["tool1", "1"],
                               "nested": {"k1": "v1"}},
                 "error": "failed with 1",
                 "local_action_ref": "artifacts/ep001.stdout"},
                episode_id="ep001", action_id="ep001-act0001")
        self.assertIsNone(result.error)
        payload = result.envelope["payload"]
        self.assertEqual(result.envelope["episode_id"], "ep001")
        self.assertEqual(result.envelope["action_id"], "ep001-act0001")
        self.assertEqual(payload["tool_name"], "tool1")
        self.assertEqual(payload["command"], "run --token [REDACTED]")
        self.assertEqual(payload["arguments"]["argv"],
                         ["tool[REDACTED]", "[REDACTED]"])
        self.assertEqual(payload["error"], "failed with [REDACTED]")
        self.assertEqual(payload["local_action_ref"],
                         "artifacts/ep001.stdout")
        # JSON keys outside arguments/provider are never redacted.
        self.assertIn("tool_name", payload)

    def test_provider_contents_redacted_except_session_id(self) -> None:
        redactor = SecretRedactor(["1"])
        with es.EventStore(self.dir, "run-1", redactor=redactor) as store:
            result = store.append(
                "session.started",
                {"session_mode": "persistent",
                 "provider_session_id": "sess1",
                 "continuity_evidence": "provider_id",
                 "provider": {"provider_session_id": "sess1",
                              "note": "saw 1", "count1": 1}},
                session_id="session-0001")
        payload = result.envelope["payload"]
        self.assertEqual(payload["provider_session_id"], "sess1")
        self.assertEqual(payload["provider"]["provider_session_id"],
                         "sess1")
        self.assertEqual(payload["provider"]["note"], "saw [REDACTED]")

    def test_unknown_event_type_redacts_known_free_keys_only(self) -> None:
        redactor = SecretRedactor(["1"])
        with es.EventStore(self.dir, "run-1", redactor=redactor) as store:
            result = store.append(
                "future.event",
                {"episode_ref": "ep001", "oracle_id": "oracle1",
                 "detail": "saw 1", "message": "m1",
                 "warnings": ["w1"], "nested": {"detail": "n1",
                                                "ref": "ep001"}},
                episode_id="ep001")
        self.assertIsNone(result.error)
        payload = result.envelope["payload"]
        self.assertEqual(payload["episode_ref"], "ep001")
        self.assertEqual(payload["oracle_id"], "oracle1")
        self.assertEqual(payload["detail"], "saw [REDACTED]")
        self.assertEqual(payload["message"], "m[REDACTED]")
        self.assertEqual(payload["warnings"], ["w[REDACTED]"])
        self.assertEqual(payload["nested"]["detail"], "n[REDACTED]")
        self.assertEqual(payload["nested"]["ref"], "ep001")


class OracleEvidenceTest(unittest.TestCase):
    def test_short_secret_in_evidence_verdict_and_id_intact(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state = root / "state"
            state.mkdir()
            (state / "out.txt").write_text("value=1\n", encoding="utf-8")
            results = run_oracles(
                [{"id": "oracle1", "kind": "expected_file",
                  "path": "out.txt", "contains": "absent-text",
                  "required": True}],
                state, root / "work",
                redactor=SecretRedactor(["1"]))
        self.assertEqual(results[0]["oracle_id"], "oracle1")
        self.assertEqual(results[0]["verdict"], "fail")
        self.assertIn("[REDACTED]", results[0]["evidence"]["excerpt"])
        self.assertNotIn("value=1", json.dumps(results[0]))


class AuditStructuredRedactionTest(unittest.TestCase):
    def test_audit_detects_redacted_marker_in_structured_fields(
            self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cfg = load_config(make_project(root, episodes=1))
        summary = Runner(cfg, root / "runs").run()
        run_dir = Path(summary["run_dir"])
        self.assertTrue(audit_run(run_dir).ok)
        manifest = load_json(run_dir / "manifest.json")
        manifest["config_hash"] = "abc[REDACTED]def"
        (run_dir / "manifest.json").write_text(
            json.dumps(manifest), encoding="utf-8")
        audit = audit_run(run_dir)
        self.assertFalse(audit.ok)
        self.assertTrue(any("[REDACTED]" in p
                            for p in audit.to_dict()["problems"]),
                        audit.to_dict()["problems"])


if __name__ == "__main__":
    unittest.main()
