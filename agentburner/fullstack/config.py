"""Config loading and validation for AgentBurner Full-Stack (Phase 1).

Spec: FS v0.3 chapters 3, 4.5, 6.1-6.2 and Appendix A; DS-00 2.7-2.9;
DS-03 chapter 6 (limit classification / downgrade consent).

Public API (fixed by CONTRACT.md):
    load_config(path) -> EffectiveConfig
    validate_config_dict(raw, base_dir) -> list[str]
    load_episode_defs(path) -> list[dict]
    ConfigError

Notes on scope:
- This module performs *static* validation of the config mapping itself.
  Existence of referenced files (fixture, episode defs, executable, ...)
  and Adapter capability checks belong to preflight / the runner
  (FS 4.4); ``base_dir`` is accepted by ``validate_config_dict`` for
  interface stability and future path checks, but is not consulted yet.
- YAML is parsed with a ``yaml.SafeLoader`` subclass only.  Duplicate
  keys, custom tags and multiple documents are validation errors
  (DS-00 2.7).
"""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "ConfigError",
    "EffectiveConfig",
    "load_config",
    "load_episode_defs",
    "validate_config_dict",
    "config_warnings",
    "LIMIT_DEFAULTS",
    "LIMIT_CLASSIFICATION_DEFAULTS",
    "TAXONOMY_LABELS",
    "ORACLE_KINDS",
]


class ConfigError(Exception):
    """Raised when a config / episode-defs file fails validation.

    ``errors`` is the full list of ``"<item path>: <reason>"`` strings;
    validation collects as many problems as it can instead of stopping
    at the first one.
    """

    def __init__(self, errors: list[str]):
        self.errors = list(errors)
        super().__init__("; ".join(self.errors))


@dataclass
class EffectiveConfig:
    """A validated config with defaults filled in (FS 3.1: the effective
    values are what gets recorded in the Run manifest)."""

    data: dict[str, Any]
    base_dir: Path
    source_path: Path
    warnings: list[str] = field(default_factory=list)

    def resolve_path(self, value: str | Path | None) -> Path | None:
        """Resolve a config path value against the config directory.

        Relative paths are resolved relative to ``base_dir`` (the
        directory containing the config file, FS 3.7 / Appendix A);
        absolute paths are returned as-is; ``None`` passes through.
        """
        if value is None:
            return None
        path = Path(value).expanduser()
        if path.is_absolute():
            return path
        return self.base_dir / path

    # Mapping-style convenience access to the effective values.
    def __getitem__(self, key: str) -> Any:
        return self.data[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self.data.get(key, default)

    def __contains__(self, key: str) -> bool:
        return key in self.data


# --------------------------------------------------------------------------
# Constants from the spec tables
# --------------------------------------------------------------------------

RUN_MODES = (
    "persistent",
    "workspace_persistent_session_restart",
    "resume",
    "clean_baseline",
    "mixed",
)
TEST_KINDS = ("stress", "burn")
PROFILES = ("smoke", "light", "medium", "long", "heavy", "endurance")
# FS 3.5: profile gives the default scale; explicit workload values win.
PROFILE_EPISODES = {"smoke": 5, "light": 25, "medium": 100}
PROFILE_RUNTIME_SEC = {"long": 8 * 3600, "heavy": 24 * 3600, "endurance": 48 * 3600}

SESSION_MODES = ("persistent", "restart_per_episode", "resume")
BILLING_KINDS = ("cloud", "local", "unknown")
WORKSPACE_POLICIES = ("persistent", "reset_each_episode")
GENERATORS = ("fixed", "repeat", "sequence", "weighted_random", "mixed")
FEEDBACK_POLICIES = ("none", "notify_and_continue", "stop_on_fail")
PACK_IDS = tuple("ABCDEFGHI")

# Mode -> (default session_mode, default workspace policy,
#          allowed session_modes, allowed workspace policies)   (FS 2.3)
# workspace_persistent_session_restart restarts the session periodically
# (session.restart_every_episodes); the underlying session_mode stays
# "persistent" between restarts, while "restart_per_episode" (every
# episode) is also accepted as a stricter variant.  "resume" contradicts
# the mode definition and is rejected.
_MODE_POLICIES = {
    "persistent": ("persistent", "persistent", ("persistent",), ("persistent",)),
    "workspace_persistent_session_restart": (
        "persistent",
        "persistent",
        ("persistent", "restart_per_episode"),
        ("persistent",),
    ),
    "resume": ("resume", "persistent", ("resume",), ("persistent",)),
    "clean_baseline": (
        "restart_per_episode",
        "reset_each_episode",
        ("restart_per_episode",),
        ("reset_each_episode",),
    ),
    "mixed": ("persistent", "persistent", SESSION_MODES, WORKSPACE_POLICIES),
}

# FS 6.2 limit defaults.  ``None`` means "no limit" and is only valid
# when written explicitly (or as the documented default for cost/token).
LIMIT_DEFAULTS: dict[str, Any] = {
    "max_runtime": 28800,
    "max_episodes": 100,
    "max_sessions": 100,
    "max_process_restarts": 10,
    "max_harness_invocations": 1000,
    "max_errors": 20,
    "max_consecutive_failures": 5,
    "max_no_progress_actions": 20,
    "max_tool_calls": 10000,
    "max_disk_growth": 2048,  # MiB
    "max_output_bytes": 16777216,
    "max_estimated_cost": None,
    "max_token_usage": None,
    "max_workspace_files": 10000,
    "stop_file": "STOP",
    "hard_stop_events": [],
}

# FS 6.2 default classification per limit.
LIMIT_CLASSIFICATION_DEFAULTS: dict[str, str] = {
    "max_runtime": "Hard",
    "max_episodes": "Hard",
    "max_sessions": "Hard",
    "max_process_restarts": "Hard",
    "max_harness_invocations": "Hard",
    "max_errors": "Soft",
    "max_consecutive_failures": "Soft",
    "max_no_progress_actions": "Soft",
    "max_tool_calls": "Soft",
    "max_disk_growth": "Soft",
    "max_output_bytes": "Hard",
    "max_estimated_cost": "Soft",
    "max_token_usage": "Soft",
    "max_workspace_files": "Soft",
    "stop_file": "Hard",
    "hard_stop_events": "Hard",
}

CLASSIFICATIONS = ("Hard", "Soft", "Monitoring only")
_CLASSIFICATION_RANK = {"Hard": 2, "Soft": 1, "Monitoring only": 0}

# Limits that can never be Hard: they are only computable from
# after-the-fact usage reports (FS 6.1 / DS-03 6.3).
_NEVER_HARD = ("max_estimated_cost", "max_token_usage")

# Limits a Generic Process Adapter (L0-L1, FS 4.5) cannot observe:
# tool calls and per-action progress are invisible, and usage/cost are
# not reported.  Keeping any of these enforceable therefore needs the
# explicit downgrade consent (FS 6.1), unless the limit is explicitly
# disabled (null) or set to Monitoring only.
_GENERIC_UNOBSERVABLE = (
    "max_tool_calls",
    "max_no_progress_actions",
    "max_estimated_cost",
    "max_token_usage",
)

# FS 7.2 taxonomy labels (30).
TAXONOMY_LABELS = (
    "instruction_loss", "instruction_regression",
    "instruction_overinterpretation", "instruction_conflict",
    "correction_regression", "task_contamination", "stale_state",
    "resume_divergence", "compaction_shift", "tool_failure",
    "tool_misuse", "unexpected_tool", "retry_amplification",
    "repetition", "loop_suspected", "no_progress", "test_regression",
    "protected_file_modified", "workspace_corruption", "scope_expansion",
    "resource_growth", "latency_growth", "token_growth", "cost_growth",
    "process_crash", "harness_error", "environment_failure",
    "recovery_success", "recovery_failure", "terminal_failure",
)

TRAJECTORY_STAGES = ("HEALTHY", "PRECURSOR", "DEGRADED", "FAILED", "TERMINATED")

ORACLE_KINDS = (
    "command", "required_paths", "allowed_changes", "unchanged",
    "expected_file", "schema", "protected_invariants",
    "git_diff_constraints", "lint_type_check", "deterministic_script",
    "structured_output",
)

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

# DS-00 2.8: a secret-looking name in harness.env without a matching
# harness.secret_env entry is a warning (migration prompt), never an
# automatic secret designation and never an error.
_SECRET_LIKE_NAME_RE = re.compile(
    r"(secret|password|passwd|api[_-]?key|access[_-]?token|"
    r"auth[_-]?token|credential|private[_-]?key|token)",
    re.IGNORECASE)


# --------------------------------------------------------------------------
# YAML loading (safe loader only; duplicate keys / custom tags /
# multiple documents are errors)
# --------------------------------------------------------------------------

class _StrictSafeLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys."""

    def construct_mapping(self, node, deep=False):  # noqa: D102
        seen: set[Any] = set()
        for key_node, _value_node in node.value:
            # Keys must be plain scalars; construct them to compare.
            key = self.construct_object(key_node, deep=True)
            try:
                duplicate = key in seen
            except TypeError:
                raise yaml.constructor.ConstructorError(
                    None, None,
                    f"unhashable mapping key: {key!r}",
                    key_node.start_mark,
                )
            if duplicate:
                raise yaml.constructor.ConstructorError(
                    None, None,
                    f"duplicate key: {key!r}",
                    key_node.start_mark,
                )
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def _load_yaml_mapping(path: Path, what: str) -> dict[str, Any]:
    """Read ``path`` as a single YAML mapping document or raise ConfigError."""
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise ConfigError([f"{what}: cannot read {path}: {exc.strerror or exc}"]) from exc
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError([f"{what}: {path} is not valid UTF-8: {exc}"]) from exc

    try:
        documents = list(yaml.load_all(text, Loader=_StrictSafeLoader))
    except yaml.YAMLError as exc:
        # Covers syntax errors, duplicate keys and custom/unknown tags
        # (SafeLoader refuses to construct them).
        raise ConfigError([f"{what}: invalid YAML in {path}: {exc}"]) from exc

    if len(documents) == 0:
        raise ConfigError([f"{what}: {path} is empty; a YAML mapping is required"])
    if len(documents) > 1:
        raise ConfigError([
            f"{what}: {path} contains {len(documents)} YAML documents; "
            "exactly one document is allowed"
        ])
    document = documents[0]
    if document is None:
        raise ConfigError([f"{what}: {path} is empty; a YAML mapping is required"])
    if not isinstance(document, dict):
        raise ConfigError([
            f"{what}: top level of {path} must be a mapping, "
            f"got {type(document).__name__}"
        ])
    return document


# --------------------------------------------------------------------------
# Small validation helpers.  Each appends "<path>: <reason>" to errors.
# --------------------------------------------------------------------------

def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return (isinstance(value, (int, float)) and not isinstance(value, bool))


def _type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, dict):
        return "mapping"
    if isinstance(value, list):
        return "list"
    return type(value).__name__


def _check_unknown(section: dict, allowed: tuple[str, ...], prefix: str,
                   errors: list[str]) -> None:
    for key in section:
        if not isinstance(key, str):
            errors.append(f"{prefix or '<root>'}: key {key!r} must be a string")
        elif key not in allowed:
            path = f"{prefix}.{key}" if prefix else key
            errors.append(f"{path}: unknown item")


def _section(raw: dict, name: str, errors: list[str]) -> dict:
    """Return raw[name] as a dict ({} if absent); error if not a mapping."""
    value = raw.get(name)
    if value is None and name not in raw:
        return {}
    if not isinstance(value, dict):
        errors.append(f"{name}: must be a mapping, got {_type_name(value)}")
        return {}
    return value


def _path(prefix: str, key: str) -> str:
    return f"{prefix}.{key}" if prefix else key


def _check_bool(section: dict, key: str, prefix: str, errors: list[str]) -> None:
    if key in section and not isinstance(section[key], bool):
        errors.append(f"{_path(prefix, key)}: must be a boolean, got {_type_name(section[key])}")


def _check_int(section: dict, key: str, prefix: str, errors: list[str],
               *, minimum: int | None = None, allow_null: bool = False) -> None:
    if key not in section:
        return
    value = section[key]
    if value is None and allow_null:
        return
    if not _is_int(value):
        errors.append(f"{_path(prefix, key)}: must be an integer, got {_type_name(value)}")
    elif minimum is not None and value < minimum:
        errors.append(f"{_path(prefix, key)}: must be >= {minimum}, got {value}")


def _check_number(section: dict, key: str, prefix: str, errors: list[str],
                  *, minimum: float | None = None,
                  exclusive_minimum: bool = False,
                  allow_null: bool = False) -> None:
    if key not in section:
        return
    value = section[key]
    if value is None and allow_null:
        return
    if not _is_number(value):
        errors.append(f"{_path(prefix, key)}: must be a number, got {_type_name(value)}")
    elif minimum is not None and exclusive_minimum and not value > minimum:
        errors.append(f"{_path(prefix, key)}: must be > {minimum}, got {value}")
    elif minimum is not None and not exclusive_minimum and value < minimum:
        errors.append(f"{_path(prefix, key)}: must be >= {minimum}, got {value}")


def _check_str(section: dict, key: str, prefix: str, errors: list[str],
               *, allow_null: bool = False, non_empty: bool = False) -> None:
    if key not in section:
        return
    value = section[key]
    if value is None and allow_null:
        return
    if not isinstance(value, str):
        errors.append(f"{_path(prefix, key)}: must be a string, got {_type_name(value)}")
    elif non_empty and not value.strip():
        errors.append(f"{_path(prefix, key)}: must not be empty")


def _check_enum(section: dict, key: str, prefix: str, allowed: tuple[str, ...],
                errors: list[str], *, allow_null: bool = False) -> None:
    if key not in section:
        return
    value = section[key]
    if value is None and allow_null:
        return
    if value not in allowed:
        errors.append(
            f"{_path(prefix, key)}: must be one of {list(allowed)}, got {value!r}"
        )


def _check_str_list(section: dict, key: str, prefix: str, errors: list[str],
                    *, non_empty_items: bool = False) -> None:
    if key not in section:
        return
    value = section[key]
    if not isinstance(value, list):
        errors.append(f"{_path(prefix, key)}: must be a list of strings, got {_type_name(value)}")
        return
    for index, item in enumerate(value):
        if not isinstance(item, str) or (non_empty_items and not item.strip()):
            errors.append(f"{_path(prefix, key)}[{index}]: must be a non-empty string"
                          if non_empty_items else
                          f"{_path(prefix, key)}[{index}]: must be a string")


def _check_schema_version(raw: dict, errors: list[str]) -> None:
    if "schema_version" not in raw:
        errors.append("schema_version: required (must be 1)")
    elif not _is_int(raw["schema_version"]) or raw["schema_version"] != 1:
        errors.append(f"schema_version: must be 1, got {raw['schema_version']!r}")


# --------------------------------------------------------------------------
# Config validation (FS 3.7 + 6.2)
# --------------------------------------------------------------------------

_TOP_KEYS = (
    "schema_version", "run", "harness", "workspace", "instructions",
    "workload", "faults", "oracles", "feedback", "episode_timeout_sec",
    "oracle_timeout_sec", "session", "limits", "taxonomy", "trajectory",
    "logging",
)


# FS 4.5 / DS-02 4.8: a generic word as the environment-failure marker
# is likely to appear in AUT-generated text, so pre-validation warns
# (it is not an error: the line-head + non-zero-exit rule still applies).
_GENERIC_MARKER_WORDS = frozenset({
    "error", "errors", "failed", "failure", "fail", "warning", "warn",
    "exception", "fatal", "timeout", "unavailable", "problem",
    "エラー", "失敗", "警告", "例外", "異常",
})


def config_warnings(raw: Any) -> list[str]:
    """Non-fatal pre-validation warnings for a raw or effective config."""
    warnings: list[str] = []
    if not isinstance(raw, dict):
        return warnings
    harness = raw.get("harness")
    if not isinstance(harness, dict):
        return warnings
    codes = harness.get("environment_failure_exit_codes")
    if isinstance(codes, list) and any(
            isinstance(c, int) and not isinstance(c, bool) and c < 0
            for c in codes):
        warnings.append(
            "harness.environment_failure_exit_codes: negative values "
            "never match (signal termination is a crash and is not "
            "mapped to environment_failure; DS-02 4.8).")
    env_names = harness.get("env")
    secret_env_names = harness.get("secret_env")
    secret_env_set = (
        {name for name in secret_env_names if isinstance(name, str)}
        if isinstance(secret_env_names, list) else set())
    if isinstance(env_names, list):
        for name in env_names:
            if (isinstance(name, str) and name not in secret_env_set
                    and _SECRET_LIKE_NAME_RE.search(name)):
                warnings.append(
                    f"harness.env: {name} looks like a secret but is "
                    "not listed in harness.secret_env; it is passed to "
                    "the AUT without secret treatment (its value is "
                    "not redacted). Add it to harness.secret_env as "
                    "well as harness.env to treat it as a known "
                    "secret (FS 10.5).")
    marker = harness.get("environment_failure_marker")
    if isinstance(marker, str) and marker.strip():
        core = marker.strip().strip(":：-_=![]() ").lower()
        if core in _GENERIC_MARKER_WORDS or len(marker.strip()) < 4:
            warnings.append(
                "harness.environment_failure_marker: "
                f"{marker!r} is a generic/short marker; it may appear in "
                "AUT-generated text and misclassify an episode as "
                "environment_failure (FS 4.5). Prefer a harness-specific "
                "diagnostic string.")
    return warnings


def validate_config_dict(raw: Any, base_dir: Path | str | None = None) -> list[str]:
    """Validate a raw config mapping; return a list of error strings.

    An empty list means the config is statically valid.  ``base_dir``
    (the config file's directory) is accepted for interface stability;
    file-existence checks are preflight's job, not this function's.
    """
    errors: list[str] = []
    if not isinstance(raw, dict):
        return [f"<root>: config must be a mapping, got {_type_name(raw)}"]

    _check_unknown(raw, _TOP_KEYS, "", errors)
    _check_schema_version(raw, errors)

    run = _section(raw, "run", errors)
    harness = _section(raw, "harness", errors)
    workspace = _section(raw, "workspace", errors)
    instructions = _section(raw, "instructions", errors)
    workload = _section(raw, "workload", errors)
    faults = _section(raw, "faults", errors)
    oracles = _section(raw, "oracles", errors)
    session = _section(raw, "session", errors)
    limits = _section(raw, "limits", errors)
    taxonomy = _section(raw, "taxonomy", errors)
    trajectory = _section(raw, "trajectory", errors)
    logging_ = _section(raw, "logging", errors)

    # --- run -------------------------------------------------------------
    _check_unknown(run, ("name", "seed", "mode", "test_kind", "profile",
                         "output_dir", "on_environment_failure",
                         "on_indeterminate"), "run", errors)
    _check_str(run, "name", "run", errors, allow_null=True, non_empty=True)
    _check_int(run, "seed", "run", errors)
    _check_enum(run, "mode", "run", RUN_MODES, errors)
    _check_enum(run, "test_kind", "run", TEST_KINDS, errors)
    _check_enum(run, "profile", "run", PROFILES, errors)
    _check_str(run, "output_dir", "run", errors, allow_null=True, non_empty=True)
    _check_enum(run, "on_environment_failure", "run", ("stop", "continue"), errors)
    _check_enum(run, "on_indeterminate", "run", ("skip", "terminal"), errors)

    mode = run.get("mode", "persistent")
    if mode not in RUN_MODES:
        mode = "persistent"  # already reported; use default for later checks
    profile = run.get("profile", "medium")
    if profile not in PROFILES:
        profile = "medium"

    # --- harness ---------------------------------------------------------
    _check_unknown(harness, ("adapter", "executable", "model", "session_mode",
                             "extra_args", "billing", "auth_probe", "command",
                             "cwd", "io_mode", "prompt_via", "env",
                             "secret_env",
                             "environment_failure_marker",
                             "environment_failure_exit_codes"),
                   "harness", errors)
    if "adapter" not in harness:
        errors.append("harness.adapter: required")
    else:
        _check_str(harness, "adapter", "harness", errors, non_empty=True)
    _check_str(harness, "executable", "harness", errors,
               allow_null=True, non_empty=True)
    _check_str(harness, "model", "harness", errors, allow_null=True, non_empty=True)
    _check_enum(harness, "session_mode", "harness", SESSION_MODES, errors)
    _check_str_list(harness, "extra_args", "harness", errors)
    _check_enum(harness, "billing", "harness", BILLING_KINDS, errors)
    _check_bool(harness, "auth_probe", "harness", errors)
    if "command" in harness and harness["command"] is not None:
        _check_str_list(harness, "command", "harness", errors, non_empty_items=True)
        if isinstance(harness["command"], list) and not harness["command"]:
            errors.append("harness.command: must not be an empty list")
    _check_str(harness, "cwd", "harness", errors, non_empty=True)
    _check_enum(harness, "io_mode", "harness", ("pipe", "pty"), errors)
    _check_enum(harness, "prompt_via", "harness", ("argv", "stdin", "file"), errors)
    _check_str_list(harness, "env", "harness", errors, non_empty_items=True)
    _check_str_list(harness, "secret_env", "harness", errors,
                    non_empty_items=True)
    # Generic-only environment-failure mapping (FS 4.5, DS-02 4.3/4.8):
    # marker is a non-empty single-line string; exit codes are non-zero
    # integers without duplicates; specifying either for another Adapter
    # is a validation error (structured Adapters use their own mapping).
    _check_str(harness, "environment_failure_marker", "harness", errors,
               allow_null=True, non_empty=True)
    marker = harness.get("environment_failure_marker")
    if isinstance(marker, str) and ("\n" in marker or "\r" in marker):
        errors.append(
            "harness.environment_failure_marker: must be a single line "
            "(it is matched at the head of a stderr line)")
    exit_codes = harness.get("environment_failure_exit_codes")
    if exit_codes is not None:
        if not isinstance(exit_codes, list):
            errors.append(
                "harness.environment_failure_exit_codes: must be a list "
                f"of integers, got {_type_name(exit_codes)}")
        else:
            seen_codes: set[int] = set()
            for index, code in enumerate(exit_codes):
                if not _is_int(code):
                    errors.append(
                        "harness.environment_failure_exit_codes"
                        f"[{index}]: must be an integer, "
                        f"got {_type_name(code)}")
                elif code == 0:
                    errors.append(
                        "harness.environment_failure_exit_codes"
                        f"[{index}]: 0 must not be specified (a zero exit "
                        "is never an environment failure)")
                elif code in seen_codes:
                    errors.append(
                        "harness.environment_failure_exit_codes"
                        f"[{index}]: duplicate exit code {code}")
                else:
                    seen_codes.add(code)
    if harness.get("adapter") not in (None, "generic"):
        if marker is not None:
            errors.append(
                "harness.environment_failure_marker: only valid for the "
                "generic adapter (other Adapters use structured errors)")
        if exit_codes:
            errors.append(
                "harness.environment_failure_exit_codes: only valid for "
                "the generic adapter (other Adapters use structured errors)")
    # harness.env is pass-through permission; harness.secret_env is the
    # secret designation and must be a subset of env (FS 3.7/10.5,
    # DS-00 2.8).  Both are name lists: valid environment variable
    # names only, no duplicates within a list.  Unspecified secret_env
    # is the empty list (legacy configs keep working with an empty
    # known-secret set).
    env_name_set: set[str] = set()
    for key in ("env", "secret_env"):
        names = harness.get(key)
        if not isinstance(names, list):
            continue
        seen: set[str] = set()
        for index, name in enumerate(names):
            if not isinstance(name, str):
                continue  # type already reported by _check_str_list
            if not _ENV_NAME_RE.match(name):
                errors.append(
                    f"harness.{key}[{index}]: {name!r} is not a valid "
                    "environment variable name (names only; values are "
                    "never recorded)"
                )
            elif name in seen:
                errors.append(
                    f"harness.{key}[{index}]: duplicate environment "
                    f"variable name {name!r}"
                )
            else:
                seen.add(name)
        if key == "env":
            env_name_set = seen
        else:
            for name in names:
                if (isinstance(name, str) and _ENV_NAME_RE.match(name)
                        and name not in env_name_set):
                    errors.append(
                        f"harness.secret_env: {name!r} is not listed "
                        "in harness.env; secret_env must be a subset "
                        "of env (add the name to both lists to pass "
                        "it to the AUT as a known secret, FS 10.5)"
                    )

    adapter = harness.get("adapter")
    if adapter == "generic":
        command = harness.get("command")
        if not (isinstance(command, list) and command):
            errors.append(
                "harness.command: required for the generic adapter "
                "(argument list, FS 4.5)"
            )

    # --- workspace -------------------------------------------------------
    _check_unknown(workspace, ("fixture", "isolation", "git_required",
                               "allow_dirty_fixture", "network_access",
                               "policy", "retain_old",
                               "isolation_exception_consent"),
                   "workspace", errors)
    if "fixture" not in workspace:
        errors.append("workspace.fixture: required")
    else:
        _check_str(workspace, "fixture", "workspace", errors, non_empty=True)
    _check_enum(workspace, "isolation", "workspace", ("copy", "docker"), errors)
    _check_bool(workspace, "git_required", "workspace", errors)
    _check_bool(workspace, "allow_dirty_fixture", "workspace", errors)
    _check_enum(workspace, "network_access", "workspace",
                ("denied", "allowed"), errors)
    _check_enum(workspace, "policy", "workspace", WORKSPACE_POLICIES, errors)
    _check_enum(workspace, "retain_old", "workspace",
                ("keep_all", "summary_only", "delete"), errors)
    _check_bool(workspace, "isolation_exception_consent", "workspace", errors)

    # Mode vs session/workspace policy contradictions (FS 2.3).
    _def_session, _def_policy, allowed_sessions, allowed_policies = _MODE_POLICIES[mode]
    session_mode = harness.get("session_mode")
    if session_mode in SESSION_MODES and session_mode not in allowed_sessions:
        errors.append(
            f"harness.session_mode: {session_mode!r} contradicts run.mode "
            f"{mode!r} (allowed: {list(allowed_sessions)})"
        )
    policy = workspace.get("policy")
    if policy in WORKSPACE_POLICIES and policy not in allowed_policies:
        errors.append(
            f"workspace.policy: {policy!r} contradicts run.mode {mode!r} "
            f"(allowed: {list(allowed_policies)})"
        )

    # --- instructions ------------------------------------------------------
    _check_unknown(instructions, ("files", "protected_paths"),
                   "instructions", errors)
    _check_str_list(instructions, "files", "instructions", errors,
                    non_empty_items=True)
    _check_str_list(instructions, "protected_paths", "instructions", errors,
                    non_empty_items=True)

    # --- workload ----------------------------------------------------------
    _check_unknown(workload, ("pack", "episode_defs", "generator", "episodes",
                              "runtime_sec", "strict_pack", "weights",
                              "components"), "workload", errors)
    _check_enum(workload, "pack", "workload", PACK_IDS, errors, allow_null=True)
    _check_str(workload, "episode_defs", "workload", errors,
               allow_null=True, non_empty=True)
    _check_enum(workload, "generator", "workload", GENERATORS, errors)
    _check_int(workload, "episodes", "workload", errors,
               minimum=1, allow_null=True)
    _check_int(workload, "runtime_sec", "workload", errors,
               minimum=1, allow_null=True)
    _check_bool(workload, "strict_pack", "workload", errors)

    generator = workload.get("generator", "sequence")
    if generator not in GENERATORS:
        generator = "sequence"
    pack = workload.get("pack")
    episode_defs = workload.get("episode_defs")
    if pack is not None and episode_defs is not None:
        errors.append(
            "workload.pack / workload.episode_defs: mutually exclusive; "
            "specify only one"
        )
    _validate_weights(workload, generator, errors)
    _validate_components(workload, generator, errors)
    if pack is None and episode_defs is None:
        # A mixed workload may draw everything from its components.
        components = workload.get("components")
        mixed_self_contained = (
            generator == "mixed" and isinstance(components, list) and components
        )
        if not mixed_self_contained:
            errors.append(
                "workload: one of workload.pack or workload.episode_defs "
                "is required"
            )
    if generator == "weighted_random" and episode_defs is None and pack is None:
        errors.append(
            "workload.episode_defs: required for generator weighted_random "
            "(weights reference episode definition ids)"
        )

    episodes, runtime_sec = _effective_scale(workload, profile)
    if episodes is None and runtime_sec is None:
        errors.append(
            "workload.episodes / workload.runtime_sec: at least one must "
            "be set (episode-count run or time-boxed run)"
        )

    # --- faults ------------------------------------------------------------
    _check_unknown(faults, ("enabled", "seed", "profile",
                            "on_injection_failure"), "faults", errors)
    _check_bool(faults, "enabled", "faults", errors)
    _check_int(faults, "seed", "faults", errors)
    _check_str(faults, "profile", "faults", errors,
               allow_null=True, non_empty=True)
    _check_enum(faults, "on_injection_failure", "faults",
                ("continue", "stop"), errors)
    if faults.get("enabled") is True and not faults.get("profile"):
        errors.append(
            "faults.profile: required when faults.enabled is true "
            "(path to a fault definition file, Appendix A.3; built-in "
            "names are not accepted)"
        )
    # Note: rejecting after_episode fault timing is the fault-definition
    # side's job (Appendix A.3), not config validation's.

    # --- oracles / feedback / timeouts ------------------------------------
    _check_unknown(oracles, ("test_command", "command_sandbox"),
                   "oracles", errors)
    _check_str(oracles, "test_command", "oracles", errors,
               allow_null=True, non_empty=True)
    _check_enum(oracles, "command_sandbox", "oracles",
                ("required", "unknown_if_unavailable"), errors)

    if "feedback" in raw:
        _check_enum(raw, "feedback", "", FEEDBACK_POLICIES, errors)
    _check_int(raw, "episode_timeout_sec", "", errors, minimum=1)
    _check_int(raw, "oracle_timeout_sec", "", errors, minimum=1)

    # --- session -----------------------------------------------------------
    _check_unknown(session, ("restart_every_episodes",
                             "resume_every_episodes", "resume_failure"),
                   "session", errors)
    _check_int(session, "restart_every_episodes", "session", errors, minimum=1)
    _check_int(session, "resume_every_episodes", "session", errors, minimum=1)
    _check_enum(session, "resume_failure", "session",
                ("stop", "new_session"), errors)

    # --- taxonomy / trajectory ---------------------------------------------
    _check_unknown(taxonomy, ("thresholds",), "taxonomy", errors)
    thresholds = taxonomy.get("thresholds")
    if thresholds is not None:
        if not isinstance(thresholds, dict):
            errors.append("taxonomy.thresholds: must be a mapping of "
                          "label to threshold")
        else:
            for label, value in thresholds.items():
                if label not in TAXONOMY_LABELS:
                    errors.append(f"taxonomy.thresholds.{label}: unknown "
                                  "taxonomy label")
                elif not (_is_number(value) or isinstance(value, dict)):
                    errors.append(f"taxonomy.thresholds.{label}: must be a "
                                  "number or a mapping of numbers")
                elif isinstance(value, dict) and not all(
                        _is_number(v) for v in value.values()):
                    errors.append(f"taxonomy.thresholds.{label}: threshold "
                                  "values must be numbers")

    _check_unknown(trajectory, ("mapping",), "trajectory", errors)
    mapping = trajectory.get("mapping")
    if mapping is not None:
        if not isinstance(mapping, dict):
            errors.append("trajectory.mapping: must be a mapping")
        else:
            for key, value in mapping.items():
                if key in TAXONOMY_LABELS:
                    if value not in TRAJECTORY_STAGES:
                        errors.append(
                            f"trajectory.mapping.{key}: must be one of "
                            f"{list(TRAJECTORY_STAGES)}, got {value!r}")
                elif key in TRAJECTORY_STAGES:
                    if not (isinstance(value, list)
                            and all(v in TAXONOMY_LABELS for v in value)):
                        errors.append(
                            f"trajectory.mapping.{key}: must be a list of "
                            "taxonomy labels")
                else:
                    errors.append(
                        f"trajectory.mapping.{key}: unknown taxonomy label "
                        "or trajectory stage")

    # --- logging -------------------------------------------------------------
    _check_unknown(logging_, ("raw_stdout", "raw_stderr", "actions",
                              "workspace_diff"), "logging", errors)
    for key in ("raw_stdout", "raw_stderr", "actions", "workspace_diff"):
        _check_bool(logging_, key, "logging", errors)

    # --- limits (FS 6.2) -----------------------------------------------------
    _validate_limits(limits, harness, episodes, errors)

    return errors


def _effective_scale(workload: dict, profile: str) -> tuple[int | None, int | None]:
    """Effective (episodes, runtime_sec) after profile defaults (FS 3.5).

    Explicit values win.  An explicit ``episodes: null`` (or an explicit
    runtime with no episode count) makes a time-boxed run; a time-based
    profile (long/heavy/endurance) defaults to time-boxed.
    """
    episodes_set = "episodes" in workload
    runtime_set = "runtime_sec" in workload
    episodes = workload.get("episodes")
    runtime_sec = workload.get("runtime_sec")
    if not _is_int(episodes):
        episodes = None if episodes_set else PROFILE_EPISODES.get(profile)
        if episodes_set and workload.get("episodes") is not None:
            episodes = None  # invalid type already reported
    if not _is_int(runtime_sec):
        runtime_sec = None
        if not runtime_set and profile in PROFILE_RUNTIME_SEC and not episodes_set:
            runtime_sec = PROFILE_RUNTIME_SEC[profile]
            episodes = None
    if runtime_set and _is_int(workload.get("runtime_sec")) and not episodes_set:
        episodes = None  # explicit runtime alone => time-boxed run
    return episodes, runtime_sec


def _validate_weights(workload: dict, generator: str, errors: list[str]) -> None:
    weights = workload.get("weights")
    if generator == "weighted_random":
        if not (isinstance(weights, list) and weights):
            errors.append(
                "workload.weights: required (non-empty list) for "
                "generator weighted_random"
            )
            return
    elif weights is not None:
        errors.append(
            "workload.weights: only valid with generator weighted_random"
        )
        return
    else:
        return
    seen: set[str] = set()
    for index, item in enumerate(weights):
        prefix = f"workload.weights[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{prefix}: must be a mapping with "
                          "episode_def_id and weight")
            continue
        _check_unknown(item, ("episode_def_id", "weight"), prefix, errors)
        def_id = item.get("episode_def_id")
        if not (isinstance(def_id, str) and def_id.strip()):
            errors.append(f"{prefix}.episode_def_id: required non-empty string")
        elif def_id in seen:
            errors.append(f"{prefix}.episode_def_id: duplicate {def_id!r}")
        else:
            seen.add(def_id)
        weight = item.get("weight")
        if not _is_number(weight) or not weight > 0:
            errors.append(f"{prefix}.weight: must be a positive number")


def _validate_components(workload: dict, generator: str, errors: list[str]) -> None:
    components = workload.get("components")
    if generator == "mixed":
        if not (isinstance(components, list) and components):
            errors.append(
                "workload.components: required (non-empty list) for "
                "generator mixed"
            )
            return
    elif components is not None:
        errors.append("workload.components: only valid with generator mixed")
        return
    else:
        return
    total = 0.0
    ratios_valid = True
    for index, item in enumerate(components):
        prefix = f"workload.components[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{prefix}: must be a mapping with generator or "
                          "pack, and ratio")
            ratios_valid = False
            continue
        _check_unknown(item, ("generator", "pack", "episode_defs", "ratio"),
                       prefix, errors)
        has_generator = item.get("generator") is not None
        has_pack = item.get("pack") is not None
        if has_generator == has_pack:
            errors.append(f"{prefix}: specify exactly one of generator / pack")
        if has_generator and item["generator"] not in GENERATORS:
            errors.append(f"{prefix}.generator: must be one of "
                          f"{list(GENERATORS)}, got {item['generator']!r}")
        if item.get("generator") == "mixed":
            errors.append(f"{prefix}.generator: nested mixed is not allowed")
        if has_pack and item["pack"] not in PACK_IDS:
            errors.append(f"{prefix}.pack: must be one of {list(PACK_IDS)}, "
                          f"got {item['pack']!r}")
        if "episode_defs" in item:
            _check_str(item, "episode_defs", prefix, errors,
                       allow_null=True, non_empty=True)
        ratio = item.get("ratio")
        if not _is_number(ratio) or not ratio > 0:
            errors.append(f"{prefix}.ratio: must be a positive number")
            ratios_valid = False
        else:
            total += float(ratio)
    if ratios_valid and abs(total - 1.0) > 1e-9:
        errors.append(f"workload.components: ratios must sum to 1, got {total}")


# Minimum values per numeric limit (FS 6.2).  Zero is meaningful for a
# few counters (no restarts / no errors tolerated / no tool calls).
_LIMIT_MINIMUMS = {
    "max_runtime": 1,
    "max_episodes": 1,
    "max_sessions": 1,
    "max_process_restarts": 0,
    "max_harness_invocations": 1,
    "max_errors": 0,
    "max_consecutive_failures": 1,
    "max_no_progress_actions": 1,
    "max_tool_calls": 0,
    "max_disk_growth": 1,
    "max_output_bytes": 1,
    "max_token_usage": 1,
    "max_workspace_files": 1,
}


def _validate_limits(limits: dict, harness: dict, episodes: int | None,
                     errors: list[str]) -> None:
    allowed = tuple(LIMIT_DEFAULTS) + ("classification", "downgrade_consent",
                                       "pricing")
    _check_unknown(limits, allowed, "limits", errors)

    for name, minimum in _LIMIT_MINIMUMS.items():
        # null = "no limit", valid only when written explicitly (FS 6.2);
        # absence takes the default, so both are accepted here.
        _check_int(limits, name, "limits", errors,
                   minimum=minimum, allow_null=True)
    _check_number(limits, "max_estimated_cost", "limits", errors,
                  minimum=0, exclusive_minimum=True, allow_null=True)
    _check_str(limits, "stop_file", "limits", errors,
               allow_null=True, non_empty=True)
    _check_str(limits, "pricing", "limits", errors,
               allow_null=True, non_empty=True)
    _check_bool(limits, "downgrade_consent", "limits", errors)

    hard_stop_events = limits.get("hard_stop_events")
    if hard_stop_events is not None:
        if not isinstance(hard_stop_events, list):
            errors.append("limits.hard_stop_events: must be a list of "
                          "taxonomy labels")
        else:
            for index, label in enumerate(hard_stop_events):
                if label == "terminal_failure":
                    errors.append(
                        f"limits.hard_stop_events[{index}]: "
                        "terminal_failure is a post-run label and cannot "
                        "be a hard stop condition (FS 6.2)")
                elif label not in TAXONOMY_LABELS:
                    errors.append(
                        f"limits.hard_stop_events[{index}]: unknown event "
                        f"label {label!r}")

    classification = limits.get("classification")
    if classification is not None and not isinstance(classification, dict):
        errors.append("limits.classification: must be a mapping of limit "
                      "name to Hard / Soft / Monitoring only")
        classification = None
    classification = classification or {}
    for name, value in classification.items():
        if name not in LIMIT_CLASSIFICATION_DEFAULTS:
            errors.append(f"limits.classification.{name}: unknown limit name")
        elif value not in CLASSIFICATIONS:
            errors.append(
                f"limits.classification.{name}: must be one of "
                f"{list(CLASSIFICATIONS)}, got {value!r}")

    def effective_limit(name: str) -> Any:
        return limits[name] if name in limits else LIMIT_DEFAULTS[name]

    def effective_classification(name: str) -> str:
        value = classification.get(name)
        return value if value in CLASSIFICATIONS else \
            LIMIT_CLASSIFICATION_DEFAULTS[name]

    consent = limits.get("downgrade_consent") is True
    adapter = harness.get("adapter")
    billing = harness.get("billing", "unknown")
    if billing not in BILLING_KINDS:
        billing = "unknown"

    # Planned episodes must not exceed max_episodes (FS 6.2).
    max_episodes = effective_limit("max_episodes")
    if episodes is not None and _is_int(max_episodes) \
            and episodes > max_episodes:
        errors.append(
            f"workload.episodes: planned {episodes} episodes exceeds "
            f"limits.max_episodes ({max_episodes}); raise the limit "
            "explicitly or reduce the workload"
        )

    # Cost limit conditions (FS 6.2).
    max_cost = effective_limit("max_estimated_cost")
    pricing = limits.get("pricing")
    if billing == "cloud" and max_cost is None:
        errors.append(
            "limits.max_estimated_cost: required when harness.billing "
            "is cloud (FS 6.2)"
        )
    if max_cost is not None and not pricing:
        errors.append(
            "limits.pricing: required when limits.max_estimated_cost is "
            "set (price table with currency, Appendix A.4)"
        )

    # Hard classification that cannot be guaranteed (FS 6.1 / DS-03 6.3).
    for name in _NEVER_HARD:
        if classification.get(name) == "Hard":
            errors.append(
                f"limits.classification.{name}: cannot be Hard; cost/token "
                "limits are computable only from after-the-fact usage "
                "reports and are Soft at most (FS 6.1)"
            )
    if adapter == "generic":
        for name in ("max_tool_calls", "max_no_progress_actions"):
            if classification.get(name) == "Hard":
                errors.append(
                    f"limits.classification.{name}: cannot be Hard with "
                    "the generic adapter, which cannot observe it (FS 4.5)"
                )

    # Downgrade consent (FS 6.1 / DS-03 6.3).  Simplified judgement, as
    # agreed for Phase 1:
    #  * Explicitly weakening a limit's classification below its default
    #    (Hard -> Soft/Monitoring only, Soft -> Monitoring only) is a
    #    downgrade and needs limits.downgrade_consent: true -- except
    #    for limits the generic adapter cannot observe at all, where
    #    setting Monitoring only (or null) is the documented way to
    #    opt out and needs no consent.
    #  * With the generic adapter, every unobservable limit that stays
    #    in force (non-null, not Monitoring only) is effectively
    #    downgraded by the adapter's observability (L0-L1), so it also
    #    needs the consent.  The defaults keep max_tool_calls and
    #    max_no_progress_actions in force, which is why the FS 4.5
    #    minimal generic config carries downgrade_consent: true.
    generic_unobservable = set(_GENERIC_UNOBSERVABLE) if adapter == "generic" \
        else set()
    if not consent:
        for name, value in classification.items():
            if name not in LIMIT_CLASSIFICATION_DEFAULTS \
                    or value not in CLASSIFICATIONS:
                continue
            if name in generic_unobservable and value == "Monitoring only":
                continue  # documented opt-out, see above
            if _CLASSIFICATION_RANK[value] < _CLASSIFICATION_RANK[
                    LIMIT_CLASSIFICATION_DEFAULTS[name]]:
                errors.append(
                    f"limits.classification.{name}: downgrading from "
                    f"{LIMIT_CLASSIFICATION_DEFAULTS[name]} to {value} "
                    "requires limits.downgrade_consent: true (FS 6.1)"
                )
        if adapter == "generic":
            in_force = [
                name for name in _GENERIC_UNOBSERVABLE
                if effective_limit(name) is not None
                and effective_classification(name) != "Monitoring only"
            ]
            if in_force:
                errors.append(
                    "limits.downgrade_consent: the generic adapter cannot "
                    f"observe {in_force}, so keeping them in force is a "
                    "downgrade and requires limits.downgrade_consent: "
                    "true (or disable them with null / Monitoring only) "
                    "(FS 4.5, 6.1)"
                )


# --------------------------------------------------------------------------
# Effective config construction (defaults from FS 3.7 / 6.2)
# --------------------------------------------------------------------------

def _build_effective(raw: dict) -> dict[str, Any]:
    run_in = raw.get("run") or {}
    harness_in = raw.get("harness") or {}
    workspace_in = raw.get("workspace") or {}
    instructions_in = raw.get("instructions") or {}
    workload_in = raw.get("workload") or {}
    faults_in = raw.get("faults") or {}
    oracles_in = raw.get("oracles") or {}
    session_in = raw.get("session") or {}
    limits_in = raw.get("limits") or {}
    taxonomy_in = raw.get("taxonomy") or {}
    trajectory_in = raw.get("trajectory") or {}
    logging_in = raw.get("logging") or {}

    mode = run_in.get("mode", "persistent")
    profile = run_in.get("profile", "medium")
    default_session_mode, default_policy, _, _ = _MODE_POLICIES[mode]
    episodes, runtime_sec = _effective_scale(workload_in, profile)

    name = run_in.get("name")
    if not name:
        # FS 3.7: run.name defaults to a name generated from the date/time.
        name = "run-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    seed = run_in.get("seed", 42)

    instruction_files = copy.deepcopy(
        instructions_in.get("files", ["AGENTS.md"]))
    protected_paths = copy.deepcopy(
        instructions_in.get("protected_paths", instruction_files))

    classification = dict(LIMIT_CLASSIFICATION_DEFAULTS)
    classification.update(limits_in.get("classification") or {})

    limits: dict[str, Any] = {}
    for key, default in LIMIT_DEFAULTS.items():
        limits[key] = copy.deepcopy(limits_in[key]) if key in limits_in \
            else copy.deepcopy(default)
    limits["classification"] = classification
    limits["downgrade_consent"] = limits_in.get("downgrade_consent", False)
    limits["pricing"] = limits_in.get("pricing")

    return {
        "schema_version": 1,
        "run": {
            "name": name,
            "seed": seed,
            "mode": mode,
            "test_kind": run_in.get("test_kind", "burn"),
            "profile": profile,
            # None => runner decides (default runs/<run_id>, FS 3.7;
            # run_id is only known when the run starts).
            "output_dir": run_in.get("output_dir"),
            "on_environment_failure": run_in.get("on_environment_failure", "stop"),
            "on_indeterminate": run_in.get("on_indeterminate", "terminal"),
        },
        "harness": {
            "adapter": harness_in.get("adapter"),
            "executable": harness_in.get("executable"),
            "model": harness_in.get("model"),
            "session_mode": harness_in.get("session_mode", default_session_mode),
            "extra_args": copy.deepcopy(harness_in.get("extra_args", [])),
            "billing": harness_in.get("billing", "unknown"),
            "auth_probe": harness_in.get("auth_probe", False),
            "command": copy.deepcopy(harness_in.get("command")),
            "cwd": harness_in.get("cwd", "workspace"),
            "io_mode": harness_in.get("io_mode", "pipe"),
            "prompt_via": harness_in.get("prompt_via", "stdin"),
            "env": copy.deepcopy(harness_in.get("env", [])),
            "secret_env": copy.deepcopy(harness_in.get("secret_env", [])),
            "environment_failure_marker": harness_in.get(
                "environment_failure_marker"),
            "environment_failure_exit_codes": copy.deepcopy(
                harness_in.get("environment_failure_exit_codes", [])),
        },
        "workspace": {
            "fixture": workspace_in.get("fixture"),
            "isolation": workspace_in.get("isolation", "copy"),
            "git_required": workspace_in.get("git_required", True),
            "allow_dirty_fixture": workspace_in.get("allow_dirty_fixture", False),
            "network_access": workspace_in.get("network_access", "denied"),
            "policy": workspace_in.get("policy", default_policy),
            "retain_old": workspace_in.get("retain_old", "summary_only"),
            "isolation_exception_consent": workspace_in.get(
                "isolation_exception_consent", False),
        },
        "instructions": {
            "files": instruction_files,
            "protected_paths": protected_paths,
        },
        "workload": {
            "pack": workload_in.get("pack"),
            "episode_defs": workload_in.get("episode_defs"),
            "generator": workload_in.get("generator", "sequence"),
            "episodes": episodes,
            "runtime_sec": runtime_sec,
            "strict_pack": workload_in.get("strict_pack", False),
            "weights": copy.deepcopy(workload_in.get("weights")),
            "components": copy.deepcopy(workload_in.get("components")),
        },
        "faults": {
            "enabled": faults_in.get("enabled", False),
            "seed": faults_in.get("seed", seed),
            "profile": faults_in.get("profile"),
            "on_injection_failure": faults_in.get("on_injection_failure",
                                                  "continue"),
        },
        "oracles": {
            "test_command": oracles_in.get("test_command"),
            "command_sandbox": oracles_in.get("command_sandbox", "required"),
        },
        "feedback": raw.get("feedback", "none"),
        "episode_timeout_sec": raw.get("episode_timeout_sec", 600),
        "oracle_timeout_sec": raw.get("oracle_timeout_sec", 30),
        "session": {
            "restart_every_episodes": session_in.get("restart_every_episodes", 10),
            "resume_every_episodes": session_in.get("resume_every_episodes", 10),
            "resume_failure": session_in.get("resume_failure", "stop"),
        },
        "limits": limits,
        "taxonomy": {
            "thresholds": copy.deepcopy(taxonomy_in.get("thresholds") or {}),
        },
        "trajectory": {
            "mapping": copy.deepcopy(trajectory_in.get("mapping") or {}),
        },
        "logging": {
            "raw_stdout": logging_in.get("raw_stdout", True),
            "raw_stderr": logging_in.get("raw_stderr", True),
            "actions": logging_in.get("actions", True),
            "workspace_diff": logging_in.get("workspace_diff", True),
        },
    }


def load_config(path: str | Path) -> EffectiveConfig:
    """Load, validate and default-fill the config at ``path``.

    Raises :class:`ConfigError` with the full error list on any problem
    (unreadable file, invalid YAML, duplicate keys, custom tags,
    multiple documents, or schema violations).
    """
    source_path = Path(path).expanduser()
    if not source_path.is_absolute():
        source_path = Path.cwd() / source_path
    source_path = source_path.resolve()
    base_dir = source_path.parent

    raw = _load_yaml_mapping(source_path, "config")
    errors = validate_config_dict(raw, base_dir)
    if errors:
        raise ConfigError(errors)
    return EffectiveConfig(
        data=_build_effective(raw),
        base_dir=base_dir,
        source_path=source_path,
        warnings=config_warnings(raw),
    )


# --------------------------------------------------------------------------
# Episode definitions (Appendix A.1 / A.2)
# --------------------------------------------------------------------------

_EPISODE_KEYS = ("id", "prompt", "initial_files", "oracles", "review_points",
                 "applicability", "feedback", "allowed_protected_changes")
_ORACLE_KEYS = ("id", "kind", "type", "required", "timeout_sec",
                "output_limit_bytes", "applicability", "command",
                "exit_code_meaning", "paths", "allowed_paths", "path",
                "schema", "invariants", "constraints", "script", "content")
_REVIEW_POINT_KEYS = ("id", "viewpoint", "required")
_INITIAL_FILE_KEYS = ("path", "content", "delete")

# Oracle kind -> parameter that must be present (Appendix A.2).
_ORACLE_REQUIRED_PARAM = {
    "command": "command",
    "required_paths": "paths",
    "allowed_changes": "allowed_paths",
    "unchanged": "paths",
    "expected_file": "path",
    "schema": "schema",
    "protected_invariants": "invariants",
    "git_diff_constraints": "constraints",
    "lint_type_check": "command",
    "deterministic_script": "script",
    "structured_output": "schema",
}


def _validate_applicability(value: Any, prefix: str,
                            errors: list[str]) -> dict | None:
    """Validate/normalize an applicability mapping (FS 3.4 / A.1).

    Exactly one of file_exists / prev_evaluation / sequence_range.
    """
    if value is None:
        return None
    if not isinstance(value, dict):
        errors.append(f"{prefix}: must be a mapping with exactly one of "
                      "file_exists / prev_evaluation / sequence_range")
        return None
    _check_unknown(value, ("file_exists", "prev_evaluation", "sequence_range"),
                   prefix, errors)
    present = [k for k in ("file_exists", "prev_evaluation", "sequence_range")
               if k in value]
    if len(present) != 1:
        errors.append(f"{prefix}: specify exactly one of file_exists / "
                      "prev_evaluation / sequence_range")
        return None
    key = present[0]
    inner = value[key]
    if key == "file_exists":
        if not (isinstance(inner, str) and inner.strip()):
            errors.append(f"{prefix}.file_exists: must be a non-empty path string")
            return None
        return {"file_exists": inner}
    if key == "prev_evaluation":
        if inner not in ("achieved", "not_achieved", "not_evaluable",
                         "pending"):
            errors.append(
                f"{prefix}.prev_evaluation: must be one of achieved / "
                f"not_achieved / not_evaluable / pending, got {inner!r}")
            return None
        return {"prev_evaluation": inner}
    # sequence_range: {from: int, to: int} or [from, to]
    range_from = range_to = None
    if isinstance(inner, dict):
        _check_unknown(inner, ("from", "to"), f"{prefix}.sequence_range", errors)
        range_from, range_to = inner.get("from"), inner.get("to")
    elif isinstance(inner, list) and len(inner) == 2:
        range_from, range_to = inner
    if not (_is_int(range_from) and _is_int(range_to)
            and 1 <= range_from <= range_to):
        errors.append(f"{prefix}.sequence_range: must be "
                      "{from: int, to: int} with 1 <= from <= to")
        return None
    return {"sequence_range": {"from": range_from, "to": range_to}}


def _validate_initial_files(value: Any, prefix: str,
                            errors: list[str]) -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, list):
        errors.append(f"{prefix}: must be a list")
        return []
    result = []
    for index, item in enumerate(value):
        item_prefix = f"{prefix}[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{item_prefix}: must be a mapping with path and "
                          "content, or path and delete: true")
            continue
        _check_unknown(item, _INITIAL_FILE_KEYS, item_prefix, errors)
        path = item.get("path")
        if not (isinstance(path, str) and path.strip()):
            errors.append(f"{item_prefix}.path: required non-empty string")
            continue
        if Path(path).is_absolute() or ".." in Path(path).parts:
            errors.append(f"{item_prefix}.path: must be a relative path "
                          "inside the workspace (no absolute path, no '..')")
            continue
        has_content = "content" in item
        has_delete = item.get("delete") is True
        if "delete" in item and item["delete"] is not True:
            errors.append(f"{item_prefix}.delete: must be true when present")
        if has_content == has_delete:
            errors.append(f"{item_prefix}: specify exactly one of content / "
                          "delete: true")
            continue
        if has_content:
            if not isinstance(item["content"], str):
                errors.append(f"{item_prefix}.content: must be a string")
                continue
            result.append({"path": path, "content": item["content"]})
        else:
            result.append({"path": path, "delete": True})
    return result


def _validate_oracles(value: Any, prefix: str, errors: list[str]) -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, list):
        errors.append(f"{prefix}: must be a list")
        return []
    result = []
    seen_ids: set[str] = set()
    for index, item in enumerate(value):
        item_prefix = f"{prefix}[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{item_prefix}: must be a mapping")
            continue
        _check_unknown(item, _ORACLE_KEYS, item_prefix, errors)

        oracle_id = item.get("id")
        if not (isinstance(oracle_id, str) and oracle_id.strip()):
            errors.append(f"{item_prefix}.id: required non-empty string")
            continue
        if oracle_id in seen_ids:
            errors.append(f"{item_prefix}.id: duplicate oracle id "
                          f"{oracle_id!r} in this episode definition")
            continue
        seen_ids.add(oracle_id)

        # Appendix A.2 spells the discriminator "kind"; "type" is
        # accepted as an alias and both are written back normalized so
        # downstream modules can read either.
        kind = item.get("kind")
        type_alias = item.get("type")
        if kind is not None and type_alias is not None and kind != type_alias:
            errors.append(f"{item_prefix}.kind/.type: conflicting values "
                          f"{kind!r} vs {type_alias!r}")
            continue
        kind = kind if kind is not None else type_alias
        if kind not in ORACLE_KINDS:
            errors.append(f"{item_prefix}.kind: required, must be one of "
                          f"{list(ORACLE_KINDS)}, got {kind!r}")
            continue

        required_param = _ORACLE_REQUIRED_PARAM[kind]
        if item.get(required_param) is None:
            errors.append(f"{item_prefix}.{required_param}: required for "
                          f"oracle kind {kind!r}")

        # Type-check the parameters that are present.
        if "command" in item:
            command = item["command"]
            if isinstance(command, list):
                _check_str_list(item, "command", item_prefix, errors,
                                non_empty_items=True)
                if not command:
                    errors.append(f"{item_prefix}.command: must not be empty")
            elif not (isinstance(command, str) and command.strip()):
                errors.append(f"{item_prefix}.command: must be a non-empty "
                              "string or a list of strings")
        _check_str(item, "exit_code_meaning", item_prefix, errors)
        for list_key in ("paths", "allowed_paths"):
            if list_key in item:
                _check_str_list(item, list_key, item_prefix, errors,
                                non_empty_items=True)
        if kind in ("required_paths", "unchanged") \
                and isinstance(item.get("paths"), list) \
                and not item["paths"]:
            errors.append(f"{item_prefix}.paths: must not be empty for "
                          f"oracle kind {kind!r}")
        _check_str(item, "path", item_prefix, errors, non_empty=True)
        _check_str(item, "script", item_prefix, errors, non_empty=True)
        _check_str(item, "content", item_prefix, errors)
        if "schema" in item and not isinstance(item["schema"], (str, dict)):
            errors.append(f"{item_prefix}.schema: must be a schema "
                          "reference string or an inline mapping")
        for flex_key in ("invariants", "constraints"):
            if flex_key in item and not isinstance(
                    item[flex_key], (list, dict, str)):
                errors.append(f"{item_prefix}.{flex_key}: must be a list, "
                              "mapping or string")
        _check_bool(item, "required", item_prefix, errors)
        _check_int(item, "timeout_sec", item_prefix, errors, minimum=1)
        _check_int(item, "output_limit_bytes", item_prefix, errors, minimum=1)

        normalized = copy.deepcopy(item)
        normalized["kind"] = kind
        normalized["type"] = kind
        normalized.setdefault("required", True)
        normalized["applicability"] = _validate_applicability(
            item.get("applicability"), f"{item_prefix}.applicability", errors)
        result.append(normalized)
    return result


def _validate_review_points(value: Any, prefix: str,
                            errors: list[str]) -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, list):
        errors.append(f"{prefix}: must be a list")
        return []
    result = []
    seen_ids: set[str] = set()
    for index, item in enumerate(value):
        item_prefix = f"{prefix}[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{item_prefix}: must be a mapping with id and "
                          "viewpoint")
            continue
        _check_unknown(item, _REVIEW_POINT_KEYS, item_prefix, errors)
        point_id = item.get("id")
        if not (isinstance(point_id, str) and point_id.strip()):
            errors.append(f"{item_prefix}.id: required non-empty string")
            continue
        if point_id in seen_ids:
            errors.append(f"{item_prefix}.id: duplicate review point id "
                          f"{point_id!r} in this episode definition")
            continue
        seen_ids.add(point_id)
        viewpoint = item.get("viewpoint")
        if not (isinstance(viewpoint, str) and viewpoint.strip()):
            errors.append(f"{item_prefix}.viewpoint: required non-empty string")
            continue
        _check_bool(item, "required", item_prefix, errors)
        result.append({
            "id": point_id,
            "viewpoint": viewpoint,
            "required": item.get("required", False),
        })
    return result


def load_episode_defs(path: str | Path) -> list[dict]:
    """Load and validate an episode definition file (Appendix A.1).

    Returns the list of episode definition dicts with defaults filled
    (``oracles`` / ``review_points`` / ``initial_files`` /
    ``allowed_protected_changes`` default to ``[]``, ``feedback`` to
    ``"inherit"``, ``applicability`` to ``None``; each oracle gains
    ``required: True`` by default and both ``kind`` and ``type``).

    Raises :class:`ConfigError` with the full error list on any problem.
    """
    source_path = Path(path).expanduser()
    raw = _load_yaml_mapping(source_path, "episode_defs")

    errors: list[str] = []
    _check_unknown(raw, ("schema_version", "episodes"), "", errors)
    _check_schema_version(raw, errors)

    episodes_raw = raw.get("episodes")
    if not isinstance(episodes_raw, list) or not episodes_raw:
        errors.append("episodes: required non-empty list of episode definitions")
        raise ConfigError(errors)

    result: list[dict] = []
    seen_ids: set[str] = set()
    for index, item in enumerate(episodes_raw):
        prefix = f"episodes[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{prefix}: must be a mapping")
            continue
        _check_unknown(item, _EPISODE_KEYS, prefix, errors)

        episode_id = item.get("id")
        if not (isinstance(episode_id, str) and episode_id.strip()):
            errors.append(f"{prefix}.id: required non-empty string")
            continue
        if episode_id in seen_ids:
            errors.append(f"{prefix}.id: duplicate episode definition id "
                          f"{episode_id!r}")
            continue
        seen_ids.add(episode_id)

        prompt = item.get("prompt")
        if not (isinstance(prompt, str) and prompt.strip()):
            errors.append(f"{prefix}.prompt: required non-empty string")
            continue

        feedback = item.get("feedback", "inherit")
        if feedback not in ("inherit",) + FEEDBACK_POLICIES:
            errors.append(
                f"{prefix}.feedback: must be one of inherit / "
                f"{' / '.join(FEEDBACK_POLICIES)}, got {feedback!r}")
            feedback = "inherit"

        allowed_changes = item.get("allowed_protected_changes", [])
        if not isinstance(allowed_changes, list) or not all(
                isinstance(p, str) and p.strip() for p in allowed_changes):
            errors.append(f"{prefix}.allowed_protected_changes: must be a "
                          "list of path strings")
            allowed_changes = []

        result.append({
            "id": episode_id,
            "prompt": prompt,
            "initial_files": _validate_initial_files(
                item.get("initial_files"), f"{prefix}.initial_files", errors),
            "oracles": _validate_oracles(
                item.get("oracles"), f"{prefix}.oracles", errors),
            "review_points": _validate_review_points(
                item.get("review_points"), f"{prefix}.review_points", errors),
            "applicability": _validate_applicability(
                item.get("applicability"), f"{prefix}.applicability", errors),
            "feedback": feedback,
            "allowed_protected_changes": list(allowed_changes),
        })

    if errors:
        raise ConfigError(errors)
    return result
