"""Tests for agentburner.fullstack.config (FS v0.3 ch.3, 4.5, 6.1-6.2,
Appendix A; DS-00 2.7-2.9; DS-03 ch.6).

Run: python3 -m unittest tests.fullstack.test_config -v
"""
from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

from agentburner.fullstack.config import (
    ConfigError,
    EffectiveConfig,
    load_config,
    load_episode_defs,
    validate_config_dict,
)

REPO_ROOT = Path(__file__).resolve().parents[2]

# FS 4.5 minimal generic config, as a dict.
MINIMAL = {
    "schema_version": 1,
    "harness": {
        "adapter": "generic",
        "command": ["./agent.sh"],
        "prompt_via": "stdin",
    },
    "workspace": {
        "fixture": "fixtures/basic",
        "isolation": "copy",
        "network_access": "denied",
    },
    "workload": {
        "episode_defs": "episodes.yaml",
        "episodes": 5,
    },
    "limits": {"downgrade_consent": True},
}

MINIMAL_YAML = """\
schema_version: 1
harness:
  adapter: generic
  command: ["./agent.sh"]
  prompt_via: stdin
workspace:
  fixture: fixtures/basic
  isolation: copy
  network_access: denied
workload:
  episode_defs: episodes.yaml
  episodes: 5
limits:
  downgrade_consent: true
"""


def minimal() -> dict:
    return copy.deepcopy(MINIMAL)


class ValidateConfigDictTest(unittest.TestCase):
    def assertValid(self, raw):
        errors = validate_config_dict(raw, Path("/tmp"))
        self.assertEqual(errors, [])

    def assertInvalid(self, raw, *needles):
        errors = validate_config_dict(raw, Path("/tmp"))
        self.assertTrue(errors, "expected validation errors")
        joined = "\n".join(errors)
        for needle in needles:
            self.assertIn(needle, joined)
        return errors

    def test_minimal_generic_config_is_valid(self):
        # FS 4.5 example.
        self.assertValid(minimal())

    def test_non_mapping_is_error_not_exception(self):
        self.assertTrue(validate_config_dict([1, 2], Path("/tmp")))
        self.assertTrue(validate_config_dict(None, Path("/tmp")))

    def test_unknown_top_level_item(self):
        raw = minimal()
        raw["bogus"] = 1
        self.assertInvalid(raw, "bogus: unknown item")

    def test_unknown_nested_item(self):
        raw = minimal()
        raw["harness"]["bogus"] = 1
        self.assertInvalid(raw, "harness.bogus: unknown item")

    def test_schema_version_missing(self):
        raw = minimal()
        del raw["schema_version"]
        self.assertInvalid(raw, "schema_version: required")

    def test_schema_version_wrong(self):
        raw = minimal()
        raw["schema_version"] = 2
        self.assertInvalid(raw, "schema_version: must be 1")

    def test_required_adapter_and_fixture(self):
        raw = minimal()
        del raw["harness"]["adapter"]
        del raw["workspace"]["fixture"]
        self.assertInvalid(raw, "harness.adapter: required",
                           "workspace.fixture: required")

    def test_type_mismatch_and_bool_is_not_int(self):
        raw = minimal()
        raw["run"] = {"seed": True}
        raw["workload"]["episodes"] = "5"
        self.assertInvalid(raw, "run.seed", "workload.episodes")

    def test_value_out_of_range(self):
        raw = minimal()
        raw["workload"]["episodes"] = 0
        raw["episode_timeout_sec"] = -1
        raw["run"] = {"mode": "sideways"}
        self.assertInvalid(raw, "workload.episodes", "episode_timeout_sec",
                           "run.mode")

    def test_pack_and_episode_defs_are_exclusive(self):
        raw = minimal()
        raw["workload"]["pack"] = "I"
        self.assertInvalid(raw, "mutually exclusive")

    def test_pack_alone_is_valid_and_neither_is_invalid(self):
        raw = minimal()
        raw["workload"] = {"pack": "A", "episodes": 50}
        self.assertValid(raw)
        raw = minimal()
        raw["workload"] = {"episodes": 5}
        self.assertInvalid(raw, "workload.pack or workload.episode_defs")

    def test_generic_requires_command(self):
        raw = minimal()
        del raw["harness"]["command"]
        self.assertInvalid(raw, "harness.command: required for the generic")

    def test_mode_policy_contradictions(self):
        raw = minimal()
        raw["run"] = {"mode": "clean_baseline"}
        raw["workspace"]["policy"] = "persistent"
        self.assertInvalid(raw, "workspace.policy", "contradicts")

        raw = minimal()
        raw["harness"]["session_mode"] = "restart_per_episode"
        self.assertInvalid(raw, "harness.session_mode", "contradicts")

        raw = minimal()
        raw["run"] = {"mode": "clean_baseline"}
        raw["harness"]["session_mode"] = "restart_per_episode"
        raw["workspace"]["policy"] = "reset_each_episode"
        self.assertValid(raw)

    def test_cloud_requires_cost_limit_and_pricing(self):
        raw = minimal()
        raw["harness"]["billing"] = "cloud"
        self.assertInvalid(raw, "limits.max_estimated_cost: required")

        raw["limits"]["max_estimated_cost"] = 50
        self.assertInvalid(raw, "limits.pricing: required")

        raw["limits"]["pricing"] = "pricing.yaml"
        self.assertValid(raw)

    def test_faults_enabled_requires_profile(self):
        raw = minimal()
        raw["faults"] = {"enabled": True}
        self.assertInvalid(raw, "faults.profile: required")
        raw["faults"] = {"enabled": True, "profile": "faults/default.yaml"}
        self.assertValid(raw)

    def test_planned_episodes_must_not_exceed_max_episodes(self):
        raw = minimal()
        raw["workload"]["episodes"] = 101  # default max_episodes is 100
        self.assertInvalid(raw, "exceeds limits.max_episodes")
        raw["limits"]["max_episodes"] = 200
        self.assertValid(raw)

    def test_unknown_limit_and_hard_stop_terminal_failure(self):
        raw = minimal()
        raw["limits"]["max_bogus"] = 1
        raw["limits"]["hard_stop_events"] = ["terminal_failure", "nope"]
        self.assertInvalid(raw, "limits.max_bogus: unknown item",
                           "terminal_failure", "unknown event label")

    def test_cost_limit_cannot_be_hard(self):
        raw = minimal()
        raw["limits"]["classification"] = {"max_estimated_cost": "Hard"}
        self.assertInvalid(raw, "cannot be Hard")


class DowngradeConsentTest(unittest.TestCase):
    def test_generic_without_consent_is_rejected(self):
        raw = minimal()
        raw["limits"] = {}
        errors = validate_config_dict(raw, Path("/tmp"))
        self.assertTrue(any("downgrade_consent" in e for e in errors), errors)
        joined = "\n".join(errors)
        self.assertIn("max_tool_calls", joined)
        self.assertIn("max_no_progress_actions", joined)

    def test_generic_monitoring_only_opt_out_needs_no_consent(self):
        raw = minimal()
        raw["limits"] = {"classification": {
            "max_tool_calls": "Monitoring only",
            "max_no_progress_actions": "Monitoring only",
        }}
        self.assertEqual(validate_config_dict(raw, Path("/tmp")), [])

    def test_generic_null_opt_out_needs_no_consent(self):
        raw = minimal()
        raw["limits"] = {"max_tool_calls": None,
                         "max_no_progress_actions": None}
        self.assertEqual(validate_config_dict(raw, Path("/tmp")), [])

    def test_generic_partial_opt_out_still_needs_consent(self):
        raw = minimal()
        raw["limits"] = {"max_tool_calls": None}
        errors = validate_config_dict(raw, Path("/tmp"))
        self.assertTrue(any("max_no_progress_actions" in e for e in errors),
                        errors)

    def test_classification_downgrade_needs_consent(self):
        raw = minimal()
        raw["limits"]["classification"] = {"max_runtime": "Soft"}
        raw["limits"]["downgrade_consent"] = False
        errors = validate_config_dict(raw, Path("/tmp"))
        self.assertTrue(any("limits.classification.max_runtime" in e
                            for e in errors), errors)
        raw["limits"]["downgrade_consent"] = True
        self.assertEqual(validate_config_dict(raw, Path("/tmp")), [])

    def test_non_generic_adapter_needs_no_consent(self):
        raw = minimal()
        raw["harness"] = {"adapter": "codex", "executable": "codex"}
        raw["limits"] = {}
        self.assertEqual(validate_config_dict(raw, Path("/tmp")), [])


class LoadConfigTest(unittest.TestCase):
    def write(self, directory: Path, text: str, name="config.yaml") -> Path:
        path = directory / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_load_minimal_fills_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(Path(tmp), MINIMAL_YAML)
            config = load_config(path)
        self.assertIsInstance(config, EffectiveConfig)
        self.assertEqual(config.source_path, path.resolve())
        self.assertEqual(config.base_dir, path.resolve().parent)
        data = config.data
        self.assertEqual(data["schema_version"], 1)
        # FS 3.7 defaults
        self.assertEqual(data["run"]["seed"], 42)
        self.assertEqual(data["run"]["mode"], "persistent")
        self.assertEqual(data["run"]["test_kind"], "burn")
        self.assertEqual(data["run"]["profile"], "medium")
        self.assertIsInstance(data["run"]["name"], str)
        self.assertEqual(data["harness"]["session_mode"], "persistent")
        self.assertEqual(data["harness"]["billing"], "unknown")
        self.assertEqual(data["harness"]["io_mode"], "pipe")
        self.assertEqual(data["harness"]["env"], [])
        self.assertEqual(data["workspace"]["policy"], "persistent")
        self.assertEqual(data["workspace"]["git_required"], True)
        self.assertEqual(data["instructions"]["files"], ["AGENTS.md"])
        # protected_paths defaults to instructions.files
        self.assertEqual(data["instructions"]["protected_paths"], ["AGENTS.md"])
        self.assertEqual(data["workload"]["generator"], "sequence")
        self.assertEqual(data["workload"]["episodes"], 5)
        self.assertIsNone(data["workload"]["runtime_sec"])
        self.assertEqual(data["faults"]["enabled"], False)
        self.assertEqual(data["faults"]["seed"], 42)  # defaults to run.seed
        self.assertEqual(data["feedback"], "none")
        self.assertEqual(data["episode_timeout_sec"], 600)
        self.assertEqual(data["oracle_timeout_sec"], 30)
        self.assertEqual(data["session"]["restart_every_episodes"], 10)
        self.assertEqual(data["logging"]["raw_stdout"], True)
        # FS 6.2 limit defaults are part of the effective values
        limits = data["limits"]
        self.assertEqual(limits["max_runtime"], 28800)
        self.assertEqual(limits["max_episodes"], 100)
        self.assertEqual(limits["max_tool_calls"], 10000)
        self.assertEqual(limits["max_output_bytes"], 16777216)
        self.assertIsNone(limits["max_estimated_cost"])
        self.assertEqual(limits["stop_file"], "STOP")
        self.assertEqual(limits["hard_stop_events"], [])
        self.assertEqual(limits["classification"]["max_runtime"], "Hard")
        self.assertEqual(limits["classification"]["max_tool_calls"], "Soft")
        self.assertEqual(limits["downgrade_consent"], True)
        # resolve_path: relative to the config directory
        self.assertEqual(config.resolve_path("episodes.yaml"),
                         config.base_dir / "episodes.yaml")
        self.assertEqual(config.resolve_path("/abs/path"), Path("/abs/path"))
        self.assertIsNone(config.resolve_path(None))

    def test_profile_scale_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = MINIMAL_YAML.replace(
                "  episodes: 5\n", "").replace(
                "schema_version: 1\n",
                "schema_version: 1\nrun:\n  profile: smoke\n")
            config = load_config(self.write(Path(tmp), text))
            self.assertEqual(config.data["workload"]["episodes"], 5)

            text = MINIMAL_YAML.replace(
                "  episodes: 5\n", "").replace(
                "schema_version: 1\n",
                "schema_version: 1\nrun:\n  profile: long\n")
            config = load_config(self.write(Path(tmp), text, "long.yaml"))
            self.assertIsNone(config.data["workload"]["episodes"])
            self.assertEqual(config.data["workload"]["runtime_sec"], 28800)

    def test_duplicate_key_is_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(Path(tmp), MINIMAL_YAML + "schema_version: 1\n")
            with self.assertRaises(ConfigError) as caught:
                load_config(path)
        self.assertTrue(any("duplicate key" in e
                            for e in caught.exception.errors),
                        caught.exception.errors)

    def test_duplicate_nested_key_is_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = MINIMAL_YAML.replace(
                "  adapter: generic\n",
                "  adapter: generic\n  adapter: generic\n")
            path = self.write(Path(tmp), text)
            with self.assertRaises(ConfigError):
                load_config(path)

    def test_custom_tag_is_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = MINIMAL_YAML.replace(
                "adapter: generic", "adapter: !custom generic")
            path = self.write(Path(tmp), text)
            with self.assertRaises(ConfigError):
                load_config(path)

    def test_multiple_documents_is_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(Path(tmp), MINIMAL_YAML + "---\nschema_version: 1\n")
            with self.assertRaises(ConfigError) as caught:
                load_config(path)
        self.assertTrue(any("documents" in e
                            for e in caught.exception.errors),
                        caught.exception.errors)

    def test_missing_file_and_invalid_yaml(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ConfigError):
                load_config(Path(tmp) / "nope.yaml")
            path = self.write(Path(tmp), "schema_version: [1,\n")
            with self.assertRaises(ConfigError):
                load_config(path)
            path = self.write(Path(tmp), "- just\n- a\n- list\n", "list.yaml")
            with self.assertRaises(ConfigError):
                load_config(path)

    def test_example_files_load(self):
        example_dir = REPO_ROOT / "examples" / "fullstack"
        config = load_config(example_dir / "config.yaml")
        self.assertEqual(config.data["harness"]["adapter"], "generic")
        defs = load_episode_defs(
            config.resolve_path(config.data["workload"]["episode_defs"]))
        self.assertEqual([d["id"] for d in defs], ["task-001", "task-002"])
        fixture = config.resolve_path(config.data["workspace"]["fixture"])
        self.assertTrue((fixture / "AGENTS.md").is_file())


EPISODES_YAML = """\
schema_version: 1
episodes:
  - id: task-001
    prompt: "task-001.md を作成せよ"
    initial_files:
      - path: inputs/required.txt
        content: "hello"
      - path: inputs/stale.txt
        delete: true
    oracles:
      - id: task-file
        kind: required_paths
        paths: [task-001.md]
        required: true
      - id: tests
        type: command
        command: pytest -q
    review_points:
      - id: quality
        viewpoint: "内容が要求を満たすか"
        required: false
    feedback: inherit
  - id: task-002
    prompt: "もう一度確認せよ"
"""


class LoadEpisodeDefsTest(unittest.TestCase):
    def write(self, directory: Path, text: str) -> Path:
        path = directory / "episodes.yaml"
        path.write_text(text, encoding="utf-8")
        return path

    def load(self, text: str):
        with tempfile.TemporaryDirectory() as tmp:
            return load_episode_defs(self.write(Path(tmp), text))

    def assertDefsInvalid(self, text, *needles):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(Path(tmp), text)
            with self.assertRaises(ConfigError) as caught:
                load_episode_defs(path)
        joined = "\n".join(caught.exception.errors)
        for needle in needles:
            self.assertIn(needle, joined)

    def test_load_episode_defs(self):
        defs = self.load(EPISODES_YAML)
        self.assertEqual(len(defs), 2)
        first, second = defs
        self.assertEqual(first["id"], "task-001")
        self.assertEqual(first["feedback"], "inherit")
        self.assertEqual(first["initial_files"], [
            {"path": "inputs/required.txt", "content": "hello"},
            {"path": "inputs/stale.txt", "delete": True},
        ])
        oracle = first["oracles"][0]
        self.assertEqual(oracle["kind"], "required_paths")
        self.assertEqual(oracle["type"], "required_paths")  # alias filled
        self.assertEqual(oracle["paths"], ["task-001.md"])
        # "type" is accepted as an alias of "kind" (Appendix A.2).
        command_oracle = first["oracles"][1]
        self.assertEqual(command_oracle["kind"], "command")
        self.assertEqual(command_oracle["required"], True)  # default
        self.assertEqual(first["review_points"], [{
            "id": "quality",
            "viewpoint": "内容が要求を満たすか",
            "required": False,
        }])
        # Defaults for the sparse second definition.
        self.assertEqual(second["oracles"], [])
        self.assertEqual(second["review_points"], [])
        self.assertEqual(second["initial_files"], [])
        self.assertEqual(second["feedback"], "inherit")
        self.assertIsNone(second["applicability"])
        self.assertEqual(second["allowed_protected_changes"], [])

    def test_schema_version_required(self):
        self.assertDefsInvalid("episodes:\n  - id: a\n    prompt: p\n",
                               "schema_version: required")

    def test_id_and_prompt_required_and_unique(self):
        self.assertDefsInvalid(
            "schema_version: 1\nepisodes:\n  - prompt: p\n",
            "episodes[0].id: required")
        self.assertDefsInvalid(
            "schema_version: 1\nepisodes:\n  - id: a\n",
            "episodes[0].prompt: required")
        self.assertDefsInvalid(
            "schema_version: 1\nepisodes:\n"
            "  - id: a\n    prompt: p\n  - id: a\n    prompt: q\n",
            "duplicate episode definition id")

    def test_oracle_validation(self):
        base = ("schema_version: 1\nepisodes:\n  - id: a\n    prompt: p\n"
                "    oracles:\n")
        self.assertDefsInvalid(base + "      - kind: command\n"
                                      "        command: pytest -q\n",
                               ".id: required")
        self.assertDefsInvalid(base + "      - id: o1\n"
                                      "        kind: bogus\n",
                               ".kind:")
        self.assertDefsInvalid(base + "      - id: o1\n"
                                      "        kind: required_paths\n",
                               ".paths: required")
        self.assertDefsInvalid(base + "      - id: o1\n"
                                      "        kind: unchanged\n"
                                      "        paths: []\n",
                               ".paths: must not be empty")

    def test_unknown_items_and_bad_feedback(self):
        self.assertDefsInvalid(
            "schema_version: 1\nepisodes:\n  - id: a\n    prompt: p\n"
            "    bogus: 1\n",
            "episodes[0].bogus: unknown item")
        self.assertDefsInvalid(
            "schema_version: 1\nepisodes:\n  - id: a\n    prompt: p\n"
            "    feedback: shout\n",
            "episodes[0].feedback")

    def test_initial_files_conflict_and_escape(self):
        self.assertDefsInvalid(
            "schema_version: 1\nepisodes:\n  - id: a\n    prompt: p\n"
            "    initial_files:\n      - path: x.txt\n"
            "        content: hi\n        delete: true\n",
            "exactly one of content")
        self.assertDefsInvalid(
            "schema_version: 1\nepisodes:\n  - id: a\n    prompt: p\n"
            "    initial_files:\n      - path: ../escape.txt\n"
            "        content: hi\n",
            "inside the workspace")

    def test_duplicate_key_is_error(self):
        self.assertDefsInvalid(EPISODES_YAML + "schema_version: 1\n",
                               "duplicate key")


if __name__ == "__main__":
    unittest.main()
