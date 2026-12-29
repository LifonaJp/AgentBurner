"""Runner: Phase 1 minimal End-to-End Run (DS-01, FS 5).

Order per Episode follows the 9-stage persistence order (DS-04 10.4):
artifacts -> workspace/evaluation-state fixation -> episode.committed
(fsync) -> commit checkpoint -> Oracle -> fault cleanup (Phase 1: none)
-> evidence events fsync -> evaluation record fsync -> checkpoint.

Integration ownership (amendment ch.2-7, 9): the Runner builds the
known-secret set once and owns the shared Redactor injected into the
EventStore, Adapter and Evaluation; stdout/stderr are saved only
through the Runner artifact writer; a Runner monitor thread measures
runtime/stop_file/disk/workspace-files and SafetyController judges;
the run lock is held from Run-directory creation until summary/report
generation completes; feedback is assembled once here so the saved
task input is the exact string sent to the AUT.
"""
from __future__ import annotations

import copy
import dataclasses
import fcntl
import hashlib
import inspect
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import __version__ as _AGENTBURNER_VERSION
from .adapter.generic import GenericProcessAdapter
from .config import (
    ConfigError,
    EffectiveConfig,
    config_warnings,
    load_config,
    load_episode_defs,
)
from .evaluation import evaluate_episode, run_oracles, sandbox_status
from .event_store import EventStore, append_jsonl, write_json_atomic
from .persistence import (
    acquire_run_lock,
    copy_tree,
    tree_hash,
    write_checkpoint,
)
from .redactor import SecretRedactor, redact_free_text
from .report import render_report, write_summary_and_report
from .safety import (
    SafetyController,
    StopController,
    disk_growth_bytes,
    disk_shrink_bytes,
    exit_code_for,
    primary_reason,
)
from .types import (
    AdapterError,
    EpisodeRequest,
    LimitHit,
    ObservedEvent,
    EmitResult,
    StopRequest,
    UsageDelta,
)
from .workspace import (
    WorkspaceManager,
    diff_snapshots,
    instruction_fingerprint,
    instruction_fingerprints,
    snapshot,
)


class SimulatedCrash(RuntimeError):
    """Test seam: raised after a commit checkpoint to simulate a crash."""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- Secret set, shared Redactor, artifact writer (amendment 2/9.2/11) --
#
# harness.env is pass-through permission; harness.secret_env is the
# secret designation.  The known-secret set is the actual values of
# secret_env variables only (amendment 11.2): env-only values and
# secret-looking config strings never enter it, unset variables are
# excluded with a recorded warning, empty strings are excluded, and
# there is no length-based exclusion.  Declared env values (secret or
# not) are never recorded in manifest / effective config / summary /
# report / Event / checkpoint / preflight, in plaintext or as a hash;
# reproducibility is recorded as name + secret flag + configured flag +
# PATH component count + command resolution + versions (DS-04 2.5).


def _declared_env_names(data: dict, key: str) -> list[str]:
    """Declared names for ``harness.<key>`` (legacy dict form: keys)."""
    value = (data.get("harness") or {}).get(key) or []
    if isinstance(value, dict):
        return [str(name) for name in value]
    return [str(name) for name in value]


def _collect_secret_values(data: dict) -> list[str]:
    """Known secrets for one Run: ``harness.secret_env`` values only.

    The returned list is handed straight to ``SecretRedactor`` and never
    stored on the Runner or written to any record.
    """
    values: list[str] = []
    for name in _declared_env_names(data, "secret_env"):
        value = os.environ.get(name)
        if value:  # unset (None) and empty string are excluded
            values.append(value)
    return values


def _env_declarations(data: dict) -> tuple[list[dict[str, Any]], list[str]]:
    """Manifest env declarations + unset-variable warnings (DS-04 2.5).

    One entry per ``harness.env`` name: secret designation, configured
    flag, and component count for PATH-like variables (``PATH`` or
    ``*_PATH``; non-empty ``os.pathsep`` components), ``None`` otherwise.
    Values and value hashes are never recorded.
    """
    secret_names = set(_declared_env_names(data, "secret_env"))
    declarations: list[dict[str, Any]] = []
    warnings: list[str] = []
    for name in _declared_env_names(data, "env"):
        configured = name in os.environ
        path_like = name == "PATH" or name.endswith("_PATH")
        component_count = None
        if path_like and configured:
            component_count = len([
                part for part in os.environ[name].split(os.pathsep)
                if part])
        declarations.append({
            "name": name,
            "secret": name in secret_names,
            "configured": configured,
            "component_count": component_count,
        })
        if not configured:
            if name in secret_names:
                warnings.append(
                    f"harness.secret_env: {name} is not set in the "
                    "execution environment; it is excluded from the "
                    "known-secret set and recorded as "
                    "configured=false (FS 10.5).")
            else:
                warnings.append(
                    f"harness.env: {name} is not set in the execution "
                    "environment; it is recorded as configured=false "
                    "and is not passed to the AUT (FS 10.5).")
    return declarations, warnings


def _command_resolution(data: dict, workspace: Path) -> dict[str, Any]:
    """Command resolution record (DS-04 2.5): resolvability, resolved
    path, version.  The harness is never executed to probe a version,
    so version is ``"unknown"`` unless already known; the resolved
    path is a structured item and is not redacted."""
    harness = data.get("harness") or {}
    command = harness.get("command") or []
    name = str(command[0]) if command else harness.get("executable")
    resolution: dict[str, Any] = {
        "command": name,
        "resolved": False,
        "resolved_path": None,
        "version": "unknown",
    }
    if not name:
        return resolution
    if "/" in name:
        candidate = Path(name)
        if not candidate.is_absolute():
            candidate = workspace / candidate
        if candidate.is_file() and os.access(candidate, os.X_OK):
            resolution["resolved"] = True
            resolution["resolved_path"] = str(candidate.resolve())
        return resolution
    # Resolve against the PATH the AUT would receive: the declared PATH
    # when configured, otherwise the OS default (mirrors Adapter probe).
    if "PATH" in _declared_env_names(data, "env") and "PATH" in os.environ:
        search_path = os.environ["PATH"]
    else:
        search_path = os.defpath
    found = shutil.which(name, path=search_path)
    if found:
        resolution["resolved"] = True
        resolution["resolved_path"] = found
    return resolution


def _sanitize_config(
        data: dict, redactor: SecretRedactor) -> tuple[dict, int, list[str]]:
    """Effective config safe to record (DS-04 10.6).

    ``harness.env`` / ``harness.secret_env`` keep name lists only (a
    legacy dict form loses its values); free-text config values
    (command/extra_args argv, test_command, marker) are redacted;
    structured values (identifiers, enums, paths, counts) are kept
    verbatim.  Declared env values never appear, so the config hash
    computed over this form contains no env value or value hash.
    """
    sanitized = copy.deepcopy(data)
    harness = sanitized.get("harness")
    if isinstance(harness, dict):
        for key in ("env", "secret_env"):
            harness[key] = _declared_env_names(data, key)
    sanitized, count = redact_free_text(sanitized, redactor)
    configured = [name for name in _declared_env_names(data, "secret_env")
                  if name in os.environ]
    return sanitized, count, configured


class ArtifactWriter:
    """Runner-owned stdout/stderr writer: the single save path (2.3).

    Chunks arrive on the Runner main thread from the Adapter queues;
    each stream runs through the shared Redactor (chunk-boundary safe),
    then the combined ``max_output_bytes`` cap, then the artifact file.
    Saved bytes / hash describe the redacted, truncated content.
    """

    def __init__(self, artifact_dir: Path, episode_id: str,
                 redactor: SecretRedactor,
                 max_output_bytes: int | None) -> None:
        self._dir = Path(artifact_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        safe_id = (episode_id.replace("/", "_").replace(os.sep, "_")
                   or "episode")
        self._max_output = max_output_bytes
        self._saved_total = 0
        self.used = False
        self._finished: dict[str, dict[str, Any]] | None = None
        self._streams: dict[str, dict[str, Any]] = {}
        for stream in ("stdout", "stderr"):
            ref = f"{safe_id}.{stream}"
            self._streams[stream] = {
                "ref": ref,
                "redaction": redactor.open_stream(stream),
                "fh": open(self._dir / ref, "wb"),
                "saved_bytes": 0,
                "truncated_bytes": 0,
                "sha256": hashlib.sha256(),
            }

    def write(self, stream: str, chunk: bytes) -> None:
        self.used = True
        state = self._streams[stream]
        self._save(state, state["redaction"].feed(chunk).data)

    def _save(self, state: dict[str, Any], data: bytes) -> None:
        if not data:
            return
        if self._max_output is not None:
            room = self._max_output - self._saved_total
            if room <= 0:
                state["truncated_bytes"] += len(data)
                return
            if len(data) > room:
                state["truncated_bytes"] += len(data) - room
                data = data[:room]
        state["fh"].write(data)
        state["sha256"].update(data)
        state["saved_bytes"] += len(data)
        self._saved_total += len(data)

    def finish(self) -> dict[str, dict[str, Any]]:
        if self._finished is None:
            stats: dict[str, dict[str, Any]] = {}
            for stream, state in self._streams.items():
                self._save(state, state["redaction"].flush().data)
                state["fh"].flush()
                state["fh"].close()
                stats[stream] = {
                    "ref": state["ref"],
                    "saved_bytes": state["saved_bytes"],
                    "truncated_bytes": state["truncated_bytes"],
                    "redaction_count": state["redaction"].total_count,
                    "sha256": state["sha256"].hexdigest(),
                }
            self._finished = stats
        return self._finished


_ArtifactWriter = ArtifactWriter


def _sanitize_artifact_file(path: Path, redactor: SecretRedactor,
                            location: str,
                            max_output_bytes: int | None) -> dict[str, Any]:
    """Redact/truncate an artifact a non-writer Adapter saved directly.

    Chunked through a temp file so memory stays bounded; returns the
    same stats shape as ``ArtifactWriter.finish`` per stream.
    """
    stream = redactor.open_stream(location)
    digest = hashlib.sha256()
    saved = truncated = 0
    fd, tmp_name = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as out:
            def emit(data: bytes) -> None:
                nonlocal saved, truncated
                if max_output_bytes is not None:
                    room = max_output_bytes - saved
                    if room <= 0:
                        truncated += len(data)
                        return
                    if len(data) > room:
                        truncated += len(data) - room
                        data = data[:room]
                out.write(data)
                digest.update(data)
                saved += len(data)

            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(64 * 1024), b""):
                    emit(stream.feed(chunk).data)
            emit(stream.flush().data)
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise
    return {"ref": path.name, "saved_bytes": saved,
            "truncated_bytes": truncated,
            "redaction_count": stream.total_count,
            "sha256": digest.hexdigest()}


def _accepts_kwarg(fn: Callable[..., Any], name: str) -> bool:
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return name in params or any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())


def _call_run_episode(adapter: Any, request: EpisodeRequest,
                      emit: Callable[..., Any],
                      stop_check: Callable[[], bool],
                      writer: ArtifactWriter) -> Any:
    if _accepts_kwarg(adapter.run_episode, "output_writer"):
        return adapter.run_episode(
            request, emit, stop_check, output_writer=writer)
    return adapter.run_episode(request, emit, stop_check)


class EventAppendRejected(RuntimeError):
    """A validation-rejected Event (amendment 9.7): never silent."""

    def __init__(self, event_type: str, error: Any) -> None:
        self.event_type = event_type
        self.error = error
        super().__init__(
            f"event {event_type} rejected: "
            f"{getattr(error, 'error_code', 'validation')}")


def _append_event(store: EventStore, event_type: str, payload: dict,
                  **kwargs: Any) -> dict:
    result = store.append(event_type, payload, **kwargs)
    if getattr(result, "error", None) is not None:
        raise EventAppendRejected(event_type, result.error)
    envelope = getattr(result, "envelope", result)
    return envelope


# --- Evaluation-copy handling (amendment 2.3) ---------------------------

def _restrict_tree_permissions(path: Path) -> None:
    """Owner-only evaluation copy: dirs 0700, files 0600/0700."""
    if path.is_symlink() or not path.exists():
        return
    if path.is_dir():
        os.chmod(path, 0o700)
        for root, dirs, files in os.walk(path):
            for name in dirs:
                child = Path(root) / name
                if not child.is_symlink():
                    os.chmod(child, 0o700)
            for name in files:
                child = Path(root) / name
                if not child.is_symlink():
                    executable = bool(child.stat().st_mode & 0o111)
                    os.chmod(child, 0o700 if executable else 0o600)
    else:
        os.chmod(path, 0o600)


def _scan_tree_for_secrets(redactor: SecretRedactor,
                           path: Path) -> dict[str, Any]:
    """Presence/count only; values and matching lines are never kept."""
    count = 0
    scanned = 0
    if not path.exists() and not path.is_symlink():
        return {"present": False, "count": 0, "files_scanned": 0}
    candidates: list[Path] = []
    if path.is_dir() and not path.is_symlink():
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if d != ".git"]
            candidates.extend(Path(root) / name for name in files)
            candidates.extend(Path(root) / name for name in dirs
                              if (Path(root) / name).is_symlink())
    else:
        candidates = [path]
    for candidate in candidates:
        scanned += 1
        if candidate.is_symlink():
            count += redactor.redact_text(os.readlink(candidate)).count
            continue
        stream = redactor.open_stream("evaluation_state")
        try:
            with open(candidate, "rb") as fh:
                for chunk in iter(lambda: fh.read(64 * 1024), b""):
                    stream.feed(chunk)
            stream.flush()
        except OSError:
            continue
        count += stream.total_count
    return {"present": count > 0, "count": count, "files_scanned": scanned}


def _delete_evaluation_copy(redactor: SecretRedactor, path: Path,
                            run_dir: Path) -> dict[str, Any]:
    """Scan, delete, and return the retention/deletion record."""
    record: dict[str, Any] = {
        "path": str(path.relative_to(run_dir))
        if path.is_relative_to(run_dir) else path.name,
        "may_contain_secrets": True,
        "permissions": "owner_only",
        "retention_period": "until oracle and evaluation complete",
        "secret_scan": _scan_tree_for_secrets(redactor, path),
        "deleted": False,
        "deleted_at_utc": None,
        "retention_reason": None,
    }
    if not path.exists() and not path.is_symlink():
        record["deleted"] = True
        record["retention_reason"] = "already_absent"
        return record
    try:
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink()
    except OSError as exc:
        record["retention_reason"] = (
            f"deletion_failed: {redactor.redact_text(str(exc)).text}")
        return record
    record["deleted"] = True
    record["deleted_at_utc"] = _now()
    return record


# --- Monitor thread (amendment ch.3/9.3) --------------------------------
# Periods per limit family; wake interval is below the shortest period.
_MONITOR_PERIODS = {
    "runtime": 1.0,
    "stop_file": 5.0,
    "disk_files": 60.0,
}
_MONITOR_WAKE_SEC = 0.25


class _Monitor:
    """Runner-owned monitor: measure -> Safety judge -> StopController.

    The monitor thread never writes Events and never kills a process.
    Hard and Soft hits both register a StopRequest with the
    StopController (amendment 13.3): Hard stops immediately, Soft is
    a scheduled stop that stays in ``requests``/``seal()`` without
    making ``requested``/``stop_check()`` true, so the running
    Episode is not interrupted and the Runner stops after it is
    finalised.  Newly registered hits are also queued so the main
    thread can record ``limit.reached`` with the detection time and
    classification preserved; monitoring-only hits are queued as
    warnings and register nothing.  A monitor failure registers a
    journal_error stop instead of being swallowed.
    """

    def __init__(self, safety: SafetyController, stop: StopController,
                 measure: Callable[[frozenset[str]], dict[str, Any]]) -> None:
        self._safety = safety
        self._stop = stop
        self._measure = measure
        self._halt = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._hard_hits: list[tuple[LimitHit, str, float]] = []
        self._soft_hits: list[tuple[LimitHit, str, float]] = []
        self._warnings: list[tuple[LimitHit, str, float]] = []
        self._errors: list[tuple[str, str, float]] = []
        self._warned_limits: set[str] = set()

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._loop, daemon=True, name="agentburner-monitor")
        self._thread.start()

    def stop_thread(self) -> None:
        self._halt.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

    def drain(self) -> tuple[list, list, list, list]:
        with self._lock:
            hard, soft, warnings, errors = (
                self._hard_hits, self._soft_hits,
                self._warnings, self._errors)
            self._hard_hits, self._soft_hits = [], []
            self._warnings, self._errors = [], []
            return hard, soft, warnings, errors

    def _loop(self) -> None:
        started = time.monotonic()
        next_due = {family: started + period
                    for family, period in _MONITOR_PERIODS.items()}
        try:
            while not self._halt.wait(_MONITOR_WAKE_SEC):
                now = time.monotonic()
                due = frozenset(
                    family for family, when in next_due.items()
                    if now >= when)
                if not due:
                    continue
                for family in due:
                    next_due[family] = now + _MONITOR_PERIODS[family]
                state = self._measure(due)
                hits = self._safety.check_periodic(state, now=now)
                detected_at = _now()
                for hit in hits:
                    self._handle(hit, detected_at, now)
        except Exception as exc:  # monitor failure stops the Run (3.3)
            detected_at = _now()
            with self._lock:
                self._errors.append(
                    (type(exc).__name__, detected_at, time.monotonic()))
            self._stop.request(StopRequest(
                reason="journal_error", detected_at_utc=detected_at,
                detected_monotonic=time.monotonic(),
                classification="hard", source="monitor"))

    def _handle(self, hit: LimitHit, detected_at: str, now: float) -> None:
        if hit.classification == "monitoring_only":
            with self._lock:
                if hit.limit not in self._warned_limits:
                    self._warned_limits.add(hit.limit)
                    self._warnings.append((hit, detected_at, now))
            return
        # Hard and Soft alike register with the StopController
        # (amendment 13.3).  A Soft request is only a scheduled stop:
        # it remains in requests/seal() and reaches terminal_reasons
        # via stop.reasons, but requested/stop_check() stay false so
        # the running Episode finishes and is finalised first.  The
        # queue entry lets the main thread record limit.reached at
        # detection time with classification="soft" explicit.
        if self._stop.request(StopRequest(
                reason=hit.reason, detected_at_utc=detected_at,
                detected_monotonic=now, value=hit.value,
                limit_value=hit.limit_value,
                classification=hit.classification, source="monitor")):
            with self._lock:
                queue = (self._hard_hits
                         if hit.classification == "hard"
                         else self._soft_hits)
                queue.append((hit, detected_at, now))


# --- Preflight known-task contract (FS 4.4, DS-01 3.9; P0-01) -------------
# Preflight is not "the process merely completed": the harness must perform
# a known minimal task (file creation + test execution) in a throwaway
# workspace copy that is separate from every production Episode workspace.
# Success requires ALL of: the expected exit code, creation of the named
# file, the expected file content, a passing confirmation test executed by
# the Runner (never the AUT's self-report), output within the preflight
# output cap, and no environment_failure / timeout classification.
# Preflight keeps its own timeout and output cap, and its time / usage /
# cost are recorded but excluded from summary totals and safety limits.
PREFLIGHT_TIMEOUT_SEC = 120
PREFLIGHT_EXPECTED_EXIT_CODE = 0
PREFLIGHT_FILE_NAME = "preflight.txt"
PREFLIGHT_EXPECTED_CONTENT = "ok"
PREFLIGHT_CONFIRMATION_TEST_TIMEOUT_SEC = 10
PREFLIGHT_PROMPT = (
    "[AgentBurner PREFLIGHT] Known-task environment check. "
    f"Create a file named {PREFLIGHT_FILE_NAME} in the current workspace "
    f"containing exactly '{PREFLIGHT_EXPECTED_CONTENT}' (a trailing "
    "newline is allowed). Then run a test that verifies the file exists "
    f"and contains '{PREFLIGHT_EXPECTED_CONTENT}', make sure that test "
    "passes, do not modify any other file, and stop."
)
# Fixed Runner-owned confirmation test.  It only reads the target file as
# data (no AUT-supplied code is executed): a symlink, a non-regular file,
# an oversized file, or unexpected content all fail the test.
_PREFLIGHT_CONFIRMATION_TEST = (
    "import pathlib, sys\n"
    "p = pathlib.Path(sys.argv[1])\n"
    "assert not p.is_symlink(), 'preflight file is a symlink'\n"
    "assert p.is_file(), 'preflight file missing'\n"
    "assert p.stat().st_size <= 4096, 'preflight file too large'\n"
    f"assert p.read_text(encoding='utf-8').strip() == "
    f"{PREFLIGHT_EXPECTED_CONTENT!r}, 'unexpected preflight content'\n"
    "print('preflight confirmation test passed')\n"
)

# Oracle kinds that execute a command and therefore need the sandbox
# (mirrors evaluation._COMMAND_KINDS).
_COMMAND_ORACLE_KINDS = frozenset(
    {"command", "lint_type_check", "deterministic_script"})


def _has_command_oracle(data: dict, episode_defs: list[dict] | None) -> bool:
    """True when the Run would execute a command Oracle (FS 4.4)."""
    if (data.get("oracles") or {}).get("test_command"):
        return True
    for ep_def in episode_defs or []:
        for oracle in ep_def.get("oracles") or []:
            kind = oracle.get("kind") or oracle.get("type")
            if kind in _COMMAND_ORACLE_KINDS:
                return True
    return False


def _command_sandbox_state(data: dict,
                           episode_defs: list[dict] | None) -> dict[str, Any]:
    """Sandbox availability branch for command Oracles (FS 4.4).

    ``required`` + unavailable sandbox is a pre-validation rejection (the
    Run must not start); ``unknown_if_unavailable`` proceeds and the
    affected Oracle verdict is recorded ``unknown`` by evaluation -- it is
    never executed unsandboxed and never silently passed.  The sandbox is
    probed only when a command Oracle is actually present.
    """
    present = _has_command_oracle(data, episode_defs)
    setting = (data.get("oracles") or {}).get("command_sandbox", "required")
    state: dict[str, Any] = {
        "command_oracle_present": present,
        "command_sandbox": setting,
        "sandbox_available": None,
        "detail": None,
        "ok": True,
    }
    if not present:
        return state
    network_access = (data.get("workspace") or {}).get(
        "network_access", "denied")
    available, detail = sandbox_status(network_access)
    state["network_access"] = network_access
    state["sandbox_available"] = available
    state["detail"] = detail
    state["ok"] = available or setting == "unknown_if_unavailable"
    return state


def validate_only(config_path: str | Path) -> list[str]:
    try:
        cfg = load_config(config_path)
    except ConfigError as exc:
        return list(exc.errors)
    return static_checks(cfg)


def static_checks(cfg: EffectiveConfig) -> list[str]:
    """Static preflight checks that do not launch the harness (FS 4.4)."""
    errors: list[str] = []
    data = cfg.data
    # Defence in depth for a hand-built EffectiveConfig that bypassed
    # load_config validation: secret_env must be a subset of env, with
    # valid, non-duplicated names (FS 10.5).  Full config validation
    # stays in config.py; only this contract is re-checked here.
    env_names = _declared_env_names(data, "env")
    secret_env_names = _declared_env_names(data, "secret_env")
    for key, names in (("env", env_names),
                       ("secret_env", secret_env_names)):
        if len(names) != len(set(names)):
            errors.append(f"harness.{key}: duplicate environment "
                          "variable names")
        for name in names:
            if not name.isidentifier():
                errors.append(
                    f"harness.{key}: {name!r} is not a valid "
                    "environment variable name")
    for name in secret_env_names:
        if name not in env_names:
            errors.append(
                f"harness.secret_env: {name!r} is not listed in "
                "harness.env; secret_env must be a subset of env "
                "(FS 10.5)")
    fixture = cfg.resolve_path(data["workspace"]["fixture"])
    if fixture is None or not fixture.is_dir():
        errors.append(f"workspace.fixture not found: {data['workspace']['fixture']}")
        return errors
    if data["workspace"].get("git_required") and not (fixture / ".git").exists():
        # Phase 1: git is used for status only; missing .git is a warning
        # recorded in known_limitations, not a hard rejection, unless the
        # harness itself requires it (Codex, Phase 2).
        pass
    for rel in data["instructions"]["files"]:
        if not (fixture / rel).exists():
            errors.append(f"instruction file not found in fixture: {rel}")
    episode_defs: list[dict] | None = None
    if data["workload"].get("episode_defs"):
        try:
            episode_defs = load_episode_defs(
                cfg.resolve_path(data["workload"]["episode_defs"]))
        except ConfigError as exc:
            errors.extend(exc.errors)
    if data["workload"].get("pack"):
        errors.append("workload.pack is not implemented in Phase 1 "
                      "(use workload.episode_defs)")
    if data["harness"]["adapter"] != "generic":
        errors.append(f"adapter '{data['harness']['adapter']}' is not "
                      "implemented in Phase 1 (generic only; Codex is Phase 2)")
    if (data["harness"]["adapter"] == "generic"
            and not data["workspace"].get("isolation_exception_consent")):
        errors.append(
            "generic adapter has no enforced isolation in Phase 1; set "
            "workspace.isolation_exception_consent: true to run with the "
            "limitation recorded (FS 4.5)")
    # FS 4.4: a command Oracle needs a usable sandbox.  With
    # oracles.command_sandbox=required an unavailable sandbox rejects the
    # Run at pre-validation; unknown_if_unavailable proceeds and the
    # Oracle verdict is recorded unknown (evaluation), never pass.
    sandbox = _command_sandbox_state(data, episode_defs)
    if not sandbox["ok"]:
        errors.append(
            "command oracle sandbox unavailable "
            f"({sandbox['detail']}) and oracles.command_sandbox=required; "
            "refusing to start (set oracles.command_sandbox: "
            "unknown_if_unavailable to proceed with the command oracle "
            "verdict recorded as unknown)")
    return errors


# --- ObservedEvent -> appendix B event_type mapping (DS-02 4.1, DS-04 B) --
# Adapter kinds are not event types: each kind is mapped to its appendix B
# event_type with a shaped payload.  A kind with no appendix B mapping is
# never written as an unknown event_type; it is recorded as missing
# telemetry (telemetry.missing) so the gap stays visible.
_ACTION_TYPES = frozenset({
    "process_start", "model_request", "tool_call", "shell_command",
    "file_edit", "test_execution", "mcp_call", "retry", "compaction",
    "session_resume", "process_restart", "timeout", "failure", "other",
})


def _missing_telemetry(kind: str, payload: dict, episode_id: str,
                       detail: str) -> tuple[str, dict, str]:
    return ("telemetry.missing", {
        "missing_items": [f"observed_event:{kind}"],
        "affected_episode_ids": [episode_id],
        "detail": detail,
        "observed_kind": kind,
        "payload_keys": sorted(str(k) for k in payload),
    }, "derived")


def map_observed_event(ev: ObservedEvent, episode_id: str
                       ) -> tuple[str, dict, str]:
    """Map an Adapter ObservedEvent to (event_type, payload, evidence_kind).

    Payload shaping fills appendix B required fields only from data the
    Adapter actually reported (plus the explicit ``unknown`` /
    ``unavailable`` / ``other`` values the appendix domains provide for
    unclassifiable data).  Kinds without an appendix B mapping, and
    payloads missing data a required field needs, become
    ``telemetry.missing`` instead of an unknown/invalid Event.
    """
    kind = str(ev.kind)
    payload = dict(ev.payload or {})
    evidence_kind = payload.pop("evidence_kind", None)
    if evidence_kind not in ("observed", "reported", "injected", "derived"):
        # Adapter-reported AUT activity is reported, not directly
        # observed by the Runner (DS-04 2.4).
        evidence_kind = "reported"
    if ev.occurred_at_utc:
        payload.setdefault("occurred_at_utc", ev.occurred_at_utc)

    if kind == "action":
        action_type = (payload.get("action_type") or payload.get("type")
                       or payload.get("kind"))
        payload["action_type"] = (action_type if action_type in _ACTION_TYPES
                                  else "other")
        if payload.get("origin") not in ("aut", "harness", "runner"):
            payload["origin"] = "harness"
        if payload.get("result_status") not in ("success", "failure",
                                                "unknown"):
            exit_code = payload.get("exit_code")
            payload["result_status"] = (
                "success" if exit_code == 0
                else "failure" if isinstance(exit_code, int) else "unknown")
        return "action.observed", payload, evidence_kind
    if kind == "usage":
        usage_delta = payload.get("usage_delta") or payload.get("usage")
        if not isinstance(usage_delta, dict):
            usage_delta = {k: payload[k] for k in (
                "input_tokens", "cache_input_tokens", "output_tokens",
                "reasoning_tokens") if k in payload}
        breakdown = payload.get("breakdown") or usage_delta.get("breakdown")
        if breakdown not in ("separated", "combined", "unavailable"):
            breakdown = "unavailable"
        shaped = dict(payload)
        shaped["usage_delta"] = usage_delta
        shaped["breakdown"] = breakdown
        shaped.setdefault("provider_cost",
                          usage_delta.get("provider_cost"))
        shaped.setdefault("currency", usage_delta.get("currency"))
        return "usage.reported", shaped, evidence_kind
    if kind == "compaction":
        shaped = dict(payload)
        shaped["detection_method"] = str(
            payload.get("detection_method") or payload.get("method")
            or "adapter_reported")
        shaped.setdefault("before_ref", payload.get("before_ref"))
        shaped.setdefault("after_ref", payload.get("after_ref"))
        return "compaction.observed", shaped, evidence_kind
    if kind in ("harness_error", "environment_failure"):
        # No harness_error event_type in appendix B: an Adapter-reported
        # harness failure is an action.observed failure; an environment
        # failure uses its own event type with the reported error_code.
        if kind == "environment_failure" and payload.get("error_code"):
            shaped = dict(payload)
            shaped.setdefault("affected_episode_ids", [episode_id])
            return "environment_failure", shaped, evidence_kind
        shaped = dict(payload)
        shaped.update({
            "action_type": "failure",
            "origin": "harness",
            "result_status": "failure",
            "error": str(payload.get("error") or payload.get("message")
                         or payload.get("detail") or kind),
        })
        if payload.get("error_code"):
            shaped["error_code"] = payload["error_code"]
        return "action.observed", shaped, evidence_kind
    if kind in ("parser_error", "parser.error"):
        if not payload.get("raw_ref"):
            return _missing_telemetry(
                kind, payload, episode_id,
                "parser error without a raw_ref cannot be recorded as "
                "parser.error; recorded as missing telemetry")
        shaped = dict(payload)
        shaped.setdefault("error_code", "parser_error")
        return "parser.error", shaped, evidence_kind
    if kind in ("telemetry_missing", "telemetry.missing"):
        shaped = dict(payload)
        shaped.setdefault("missing_items", ["unspecified"])
        shaped.setdefault("affected_episode_ids", [episode_id])
        return "telemetry.missing", shaped, "derived"
    return _missing_telemetry(
        kind, payload, episode_id,
        f"ObservedEvent kind {kind!r} has no DS-04 appendix B mapping; "
        "not written as an unknown event_type")


class Runner:
    def __init__(
        self,
        config: EffectiveConfig,
        output_parent: str | Path,
        adapter: Any = None,
        crash_after_commit_episode: int | None = None,
        on_episode_committed: Callable[[int], None] | None = None,
    ) -> None:
        self.cfg = config
        self.data = config.data
        self.output_parent = Path(output_parent)
        self._adapter_override = adapter
        self.crash_after_commit_episode = crash_after_commit_episode
        self.on_episode_committed = on_episode_committed
        self.stop = StopController()
        self.run_dir: Path | None = None
        self.run_id: str | None = None
        # Secret set built once per Runner (Run / standalone preflight);
        # only the Redactor object is distributed (amendment 2.2/9.2).
        self._redactor = SecretRedactor(_collect_secret_values(self.data))

    # -- setup ---------------------------------------------------------
    def _allocate_run_dir(self) -> Path:
        self.output_parent.mkdir(parents=True, exist_ok=True)
        lock_path = self.output_parent / ".agentburner-alloc.lock"
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        with open(lock_path, "a+") as lock_fh:
            fcntl.flock(lock_fh, fcntl.LOCK_EX)
            seq = 1
            while True:
                run_id = f"run-{stamp}-{seq:04d}"
                candidate = self.output_parent / run_id
                try:
                    candidate.mkdir()
                    self.run_id = run_id
                    return candidate
                except FileExistsError:
                    seq += 1

    def _make_adapter(self, artifact_dir: Path) -> Any:
        if self._adapter_override is not None:
            return self._adapter_override
        limits = self.data["limits"]
        return GenericProcessAdapter(
            self.data,
            artifact_dir=artifact_dir,
            redactor=self._redactor,
            max_output_bytes=limits.get("max_output_bytes"),
        )

    def _episode_plan(self) -> list[dict]:
        defs_path = self.cfg.resolve_path(self.data["workload"]["episode_defs"])
        defs = load_episode_defs(defs_path)
        planned = self.data["workload"].get("episodes") or len(defs)
        generator = self.data["workload"].get("generator", "sequence")
        if generator == "repeat":
            plan = [defs[0]] * planned
        elif generator == "fixed":
            plan = defs[:planned]
        else:  # sequence and others: cycle in order (Phase 1)
            plan = [defs[i % len(defs)] for i in range(planned)]
        return plan

    def _preflight_sandbox_state(self) -> tuple[dict[str, Any], str | None]:
        """Command-Oracle sandbox branch for preflight (FS 4.4).

        Returns (state, load_error).  Episode definitions are loaded only
        when needed to decide whether a command Oracle exists; an
        unreadable definition fails closed instead of guessing.
        """
        episode_defs: list[dict] | None = None
        if (not (self.data.get("oracles") or {}).get("test_command")
                and self.data["workload"].get("episode_defs")):
            try:
                episode_defs = load_episode_defs(self.cfg.resolve_path(
                    self.data["workload"]["episode_defs"]))
            except ConfigError as exc:
                return {}, "; ".join(exc.errors)
        return _command_sandbox_state(self.data, episode_defs), None

    def preflight(self, adapter: Any,
                  timeout_sec: float = PREFLIGHT_TIMEOUT_SEC) -> dict[str, Any]:
        """Real-harness preflight in a throwaway workspace copy (FS 4.4).

        The harness must perform the known minimal task in
        ``PREFLIGHT_PROMPT`` (file creation + test execution) in an
        isolated temporary copy of the fixture, separate from every
        production Episode workspace.  Success requires all of: the
        expected exit code, creation of ``PREFLIGHT_FILE_NAME``, the
        expected content, a passing Runner-executed confirmation test,
        output within the preflight output cap, and no
        environment_failure / timeout classification.  A process that
        merely completes without doing the task fails.  Preflight keeps
        its own timeout / output cap; its time, usage and cost are
        recorded but excluded from summary totals and safety limits.
        """
        started = time.monotonic()
        max_output_bytes = self.data["limits"].get("max_output_bytes")
        result: dict[str, Any] = {
            "performed_at_utc": _now(),
            "timeout_sec": timeout_sec,
            "max_output_bytes": max_output_bytes,
            "counted_in_totals": False,
            "workspace_isolated": True,
            "task": {
                "file": PREFLIGHT_FILE_NAME,
                "expected_content": PREFLIGHT_EXPECTED_CONTENT,
                "expected_exit_code": PREFLIGHT_EXPECTED_EXIT_CODE,
                "confirmation_test": (
                    "runner-executed check that the file exists, is a "
                    "regular non-symlink file, and contains the expected "
                    "content"),
            },
            "exit_code": None,
            "usage": UsageDelta().to_dict(),
            "cost": None,
            "checks": {},
        }

        def finish(ok: bool, classification: str | None,
                   error_code: str | None, message: str | None) -> dict:
            result["ok"] = ok
            result["result"] = "pass" if ok else "fail"
            result["classification"] = classification
            result["error_code"] = error_code
            result["message"] = message
            result["elapsed_sec"] = round(time.monotonic() - started, 3)
            # Same redaction path as the Run (amendment 2.2/11.3):
            # free-text output/detail/message are redacted, structured
            # items (exit code, refs, hashes, counts) are kept intact.
            redacted, extra = redact_free_text(result, self._redactor)
            redacted["redaction_count"] = (
                int(result.get("redaction_count") or 0) + extra)
            locations = list(result.get("redaction_locations") or [])
            if extra and "preflight" not in locations:
                locations.append("preflight")
            redacted["redaction_locations"] = locations
            return redacted

        # Command-Oracle sandbox branch, decided before launching the
        # harness so a required-but-unavailable sandbox costs nothing.
        sandbox, load_error = self._preflight_sandbox_state()
        result["sandbox"] = sandbox
        if load_error is not None:
            return finish(False, "invalid_input",
                          "episode_defs_unreadable",
                          f"cannot decide preflight sandbox requirement: "
                          f"{load_error}")
        result["checks"]["command_oracle_sandbox"] = {
            "ok": sandbox["ok"], **sandbox}
        if not sandbox["ok"]:
            return finish(
                False, "environment_failure", "sandbox_unavailable",
                "command oracle sandbox unavailable "
                f"({sandbox['detail']}) and "
                "oracles.command_sandbox=required; refusing to start")

        fixture = self.cfg.resolve_path(self.data["workspace"]["fixture"])
        with tempfile.TemporaryDirectory(prefix="agentburner-preflight-") as tmp:
            ws = Path(tmp) / "workspace"
            copy_tree(fixture, ws)
            artifacts = Path(tmp) / "artifacts"
            artifacts.mkdir()
            # A pre-existing target in the fixture must not let a
            # do-nothing process pass: remove it from the throwaway copy
            # so creation during preflight is what is observed.
            target = ws / PREFLIGHT_FILE_NAME
            preexisting_removed = target.exists() or target.is_symlink()
            if target.is_dir() and not target.is_symlink():
                shutil.rmtree(target)
            elif preexisting_removed:
                target.unlink()

            pf_adapter = adapter
            if self._adapter_override is None:
                pf_adapter = GenericProcessAdapter(
                    self.data, artifact_dir=artifacts,
                    redactor=self._redactor,
                    max_output_bytes=max_output_bytes)
            request = EpisodeRequest(
                episode_id="preflight",
                episode_def_id="preflight",
                sequence=0,
                prompt=PREFLIGHT_PROMPT,
                workspace_path=ws,
                timeout_sec=timeout_sec,
                env_names=tuple(self.data["harness"].get("env") or ()),
            )
            writer = ArtifactWriter(
                artifacts, "preflight", self._redactor, max_output_bytes)
            res = _call_run_episode(
                pf_adapter, request,
                lambda ev: EmitResult(event_id="preflight"),
                lambda: False, writer)
            written = writer.finish()
            if not writer.used:
                for stream in ("stdout", "stderr"):
                    ref = getattr(res, f"{stream}_ref", None)
                    if ref and (artifacts / ref).is_file():
                        written[stream] = _sanitize_artifact_file(
                            artifacts / ref, self._redactor, stream,
                            max_output_bytes)
            result["output"] = {
                stream: {**written[stream],
                         "dropped_bytes": getattr(
                             res, f"{stream}_dropped_bytes", 0)}
                for stream in ("stdout", "stderr")}
            result["redaction_count"] = sum(
                written[stream]["redaction_count"]
                for stream in ("stdout", "stderr"))
            result["redaction_locations"] = [
                stream for stream in ("stdout", "stderr")
                if written[stream]["redaction_count"]]
            result["exit_code"] = res.exit_code
            result["usage"] = res.usage_delta.to_dict()
            result["cost"] = res.usage_delta.provider_cost

            checks: dict[str, Any] = result["checks"]
            checks["exit_code"] = {
                "ok": res.exit_code == PREFLIGHT_EXPECTED_EXIT_CODE,
                "expected": PREFLIGHT_EXPECTED_EXIT_CODE,
                "actual": res.exit_code,
            }
            checks["no_environment_failure_or_timeout"] = {
                "ok": res.error is None or res.error.classification not in (
                    "environment_failure", "timeout"),
                "classification": (res.error.classification
                                   if res.error else None),
                "error_code": res.error.error_code if res.error else None,
            }
            dropped = (res.stdout_dropped_bytes + res.stderr_dropped_bytes)
            truncated = sum(written[stream]["truncated_bytes"]
                            for stream in ("stdout", "stderr"))
            checks["output_within_limit"] = {
                "ok": dropped == 0 and truncated == 0,
                "max_output_bytes": max_output_bytes,
                "stdout_bytes": res.stdout_bytes,
                "stderr_bytes": res.stderr_bytes,
                "dropped_bytes": dropped,
            }
            is_regular = (target.is_file() and not target.is_symlink())
            checks["file_created"] = {
                "ok": is_regular,
                "path": PREFLIGHT_FILE_NAME,
                "preexisting_removed": preexisting_removed,
            }
            actual_content: str | None = None
            if is_regular and target.stat().st_size <= 4096:
                actual_content = target.read_text(
                    encoding="utf-8", errors="replace").strip()
            checks["file_content"] = {
                "ok": actual_content == PREFLIGHT_EXPECTED_CONTENT,
                "expected": PREFLIGHT_EXPECTED_CONTENT,
                "actual": (actual_content[:200]
                           if actual_content is not None else None),
            }
            checks["confirmation_test"] = self._run_preflight_confirmation_test(
                ws, target)

            if res.error is not None:
                return finish(False, res.error.classification,
                              res.error.error_code, res.error.message)
            failed = [name for name, check in checks.items()
                      if not check["ok"]]
            if failed:
                error_code = {
                    "exit_code": "preflight_exit_code_mismatch",
                    "output_within_limit": "preflight_output_limit_exceeded",
                    "file_created": "preflight_file_missing",
                    "file_content": "preflight_file_content_mismatch",
                    "confirmation_test":
                        "preflight_confirmation_test_failed",
                }.get(failed[0], "preflight_task_not_completed")
                return finish(
                    False, "environment_failure", error_code,
                    "preflight known task not completed; failed checks: "
                    + ", ".join(failed))
            return finish(True, None, None, None)

    def _run_preflight_confirmation_test(
            self, ws: Path, target: Path) -> dict[str, Any]:
        """Execute the fixed Runner-owned confirmation test (FS 4.4).

        The AUT is also instructed to run a test, but its self-report is
        not evidence: the Runner re-executes its own fixed check, which
        reads the target file as data and runs no AUT-supplied code.
        """
        argv = [sys.executable, "-c", _PREFLIGHT_CONFIRMATION_TEST,
                str(target)]
        started = time.monotonic()
        check: dict[str, Any] = {
            "ok": False,
            "command": [sys.executable, "-c",
                        "<preflight confirmation test>",
                        PREFLIGHT_FILE_NAME],
            "timeout_sec": PREFLIGHT_CONFIRMATION_TEST_TIMEOUT_SEC,
            "exit_code": None,
        }
        try:
            proc = subprocess.run(
                argv, cwd=ws, capture_output=True, text=True,
                timeout=PREFLIGHT_CONFIRMATION_TEST_TIMEOUT_SEC,
                check=False)
        except subprocess.TimeoutExpired:
            check["detail"] = "confirmation test timed out"
        except OSError as exc:
            detail = f"confirmation test could not run: {exc}"
            check["detail"] = self._redactor.redact_text(detail).text
        else:
            check["exit_code"] = proc.returncode
            check["ok"] = proc.returncode == 0
            check["stdout"] = self._redactor.redact_text(
                proc.stdout[:500]).text
            check["stderr"] = self._redactor.redact_text(
                proc.stderr[:500]).text
        check["elapsed_sec"] = round(time.monotonic() - started, 3)
        return check

    # -- main ----------------------------------------------------------
    def run(self) -> dict[str, Any]:
        errors = static_checks(self.cfg)
        if errors:
            raise ConfigError(errors)
        data = self.data
        plan = self._episode_plan()
        planned = len(plan)

        # SIGINT only registers a stop request; the Adapter observes it
        # via stop_check and performs the graceful stop (amendment 9.3).
        sigint_count = 0
        old_handler: Any = None
        install_handler = threading.current_thread() is threading.main_thread()

        def on_sigint(_signum: int, _frame: Any) -> None:
            nonlocal sigint_count
            sigint_count += 1
            if sigint_count > 1:
                raise KeyboardInterrupt
            self.stop.request(StopRequest(
                reason="user_stop", detected_at_utc=_now(),
                detected_monotonic=time.monotonic(),
                classification="hard", source="sigint"))

        try:
            if install_handler:
                old_handler = signal.signal(signal.SIGINT, on_sigint)
            # Preflight before creating the Run directory (DS-01 3.1),
            # through the same Redactor / writer path as the Run.
            probe_adapter = self._make_adapter(Path(tempfile.gettempdir()))
            capabilities, probe_error = probe_adapter.probe()
            if probe_error is not None:
                message = self._redactor.redact_text(
                    probe_error.message).text
                raise ConfigError([f"probe failed: {message}"])
            preflight = self.preflight(probe_adapter)
            if not preflight["ok"]:
                raise ConfigError([
                    f"preflight failed ({preflight.get('classification')}): "
                    f"{preflight.get('message')}"])

            run_dir = self._allocate_run_dir()
            self.run_dir = run_dir
            # Execution lock: acquired immediately after Run-directory
            # creation, before the preflight result is saved, and held
            # until summary/report generation completes (amendment 4.3).
            acquisition = acquire_run_lock(run_dir)
            if not acquisition.acquired or acquisition.lock is None:
                error = acquisition.error
                try:
                    run_dir.rmdir()  # only if still our empty directory
                except OSError:
                    pass
                raise ConfigError([
                    "run lock acquisition failed "
                    f"({getattr(error, 'error_code', 'run_locked')}): "
                    f"{getattr(error, 'message', 'run is locked')}"])
            with acquisition.lock:
                return self._run_locked(plan, planned, capabilities, preflight)
        finally:
            if install_handler and old_handler is not None:
                signal.signal(signal.SIGINT, old_handler)

    def _run_locked(self, plan: list[dict], planned: int,
                    capabilities: dict, preflight: dict) -> dict[str, Any]:
        data = self.data
        run_dir = self.run_dir
        assert run_dir is not None and self.run_id is not None
        (run_dir / "control").mkdir(exist_ok=True)
        (run_dir / "artifacts").mkdir(exist_ok=True)
        (run_dir / "evaluation_state").mkdir(exist_ok=True)
        os.chmod(run_dir / "evaluation_state", 0o700)
        write_json_atomic(run_dir / "preflight.json", preflight)

        fixture = self.cfg.resolve_path(data["workspace"]["fixture"])
        ws_manager = WorkspaceManager(
            fixture, run_dir,
            policy={
                "policy": data["workspace"].get("policy", "persistent"),
                "retain_old": data["workspace"].get("retain_old", "summary_only"),
                "protected_paths": data["instructions"]["protected_paths"],
            },
        )
        workspace = ws_manager.prepare()
        adapter = self._make_adapter(run_dir / "artifacts")
        # FS 6.2: max_disk_growth is in MiB; SafetyController takes bytes.
        safety_limits = dict(data["limits"])
        if isinstance(safety_limits.get("max_disk_growth"), (int, float)):
            safety_limits["max_disk_growth"] = int(
                safety_limits["max_disk_growth"] * 1024 * 1024)
        safety = SafetyController(
            safety_limits, data["limits"].get("classification") or {})

        known_limitations = [
            "Phase 1: Generic Process Adapter only; no enforced isolation "
            "(isolation_exception_consent recorded).",
            "taxonomy detectors and degradation metrics are not implemented "
            "in Phase 1; first_precursor/first_degradation are null.",
            "evaluation-state copies may contain known secrets; they are "
            "owner-only, excluded from report/distribution, and deleted "
            "after oracle and evaluation complete, with the deletion and "
            "retention period recorded (tree hash cannot be re-checked "
            "after deletion).",
        ]
        if data["harness"].get("model") is None:
            known_limitations.append(
                "model is null in config; reproducibility is limited.")
        sandbox_state, _sandbox_err = self._preflight_sandbox_state()
        if sandbox_state.get("command_oracle_present"):
            known_limitations.append(
                "command oracle sandbox: "
                f"available={sandbox_state.get('sandbox_available')} "
                f"({sandbox_state.get('detail')}); required isolation is "
                "narrow bind (oracle work area only writable) plus "
                "network namespace when workspace.network_access=denied; "
                "weaker isolation is treated as unavailable.")
        sanitized_config, config_redactions, configured_names = \
            _sanitize_config(data, self._redactor)
        config_hash = hashlib.sha256(json.dumps(
            sanitized_config, ensure_ascii=False, sort_keys=True,
            separators=(",", ":")).encode("utf-8")).hexdigest()
        env_declarations, env_warnings = _env_declarations(data)
        raw_warnings = list(getattr(self.cfg, "warnings", []) or [])
        for warning in config_warnings(data) + env_warnings:
            if warning not in raw_warnings:
                raw_warnings.append(warning)
        # Warnings are free text: redact each one (a warning may quote
        # a marker or a name, never a declared env value by design).
        warnings = [self._redactor.redact_text(w).text
                    for w in raw_warnings]
        capabilities, _cap_redactions = redact_free_text(
            capabilities, self._redactor)
        known_limitations = [self._redactor.redact_text(item).text
                             for item in known_limitations]
        sandbox_state, _sandbox_redactions = redact_free_text(
            sandbox_state, self._redactor)
        manifest = {
            "schema_version": 1,
            "run_id": self.run_id,
            "created_at_utc": _now(),
            "config": sanitized_config,
            "config_hash": config_hash,
            "secret_configured_names": configured_names,
            "config_redaction_count": config_redactions,
            "warnings": warnings,
            "agent": {
                "harness": data["harness"].get("adapter"),
                "harness_version": capabilities.get(
                    "harness_version", "unknown"),
                "model_id": data["harness"].get("model"),
                "adapter": data["harness"].get("adapter"),
                "adapter_version": capabilities.get(
                    "adapter_version", "unknown"),
            },
            "environment": {
                "os": platform.system().lower() or "unknown",
                "runtime_version": platform.python_version(),
                "tool_versions": {
                    "python": platform.python_version(),
                    "agentburner": _AGENTBURNER_VERSION,
                },
                "env_declarations": env_declarations,
                "command_resolution": _command_resolution(
                    data, workspace),
            },
            "measurement": {
                "agentburner_version": _AGENTBURNER_VERSION,
                "schema_version": 1,
                "started_at_utc": _now(),
            },
            "command_oracle_sandbox": sandbox_state,
            "capabilities": capabilities,
            "planned_episodes": planned,
            "episode_plan": [d["id"] for d in plan],
            "known_limitations": known_limitations,
            "isolation_exception_consent": bool(
                data["workspace"].get("isolation_exception_consent")),
            "initial_workspace_tree_hash": tree_hash(workspace),
            "instruction_fingerprints": instruction_fingerprints(
                data["instructions"]["files"], base=workspace),
            "disk_baseline_bytes": None,
            "evaluation_state_retention": {
                "may_contain_secrets": True,
                "permissions": "owner_only",
                "retention_period":
                    "until oracle and evaluation complete",
                "deletion_record":
                    "evaluations.jsonl + checkpoint.json + "
                    "evaluation_state/<episode_id>.deletion.json",
            },
        }
        write_json_atomic(run_dir / "manifest.json", manifest)
        # Disk baseline: once, after workspace creation / initial-state
        # saving and before the first Episode (amendment 7.2).  Scope is
        # the Run directory, which contains the workspace and all Run
        # output (evaluation copies included while they exist).
        disk_baseline = _dir_bytes(run_dir)
        manifest["disk_baseline_bytes"] = disk_baseline
        write_json_atomic(run_dir / "manifest.json", manifest)

        store = EventStore(run_dir, self.run_id, redactor=self._redactor)
        started_mono = time.monotonic()
        submitted = committed = 0
        consecutive_failures = 0
        error_count = 0
        invocations = 0
        sessions = 0
        no_progress = 0
        total_actions = 0
        total_tokens = 0
        total_cost = 0.0
        usage_seen = cost_seen = False
        prev_digest: str | None = None
        terminal_reasons: list[str] = []
        execution_status = "finished"
        feedback_text: str | None = None
        baseline_dir: Path | None = None
        deletions: list[dict[str, Any]] = []
        total_redactions = int(preflight.get("redaction_count") or 0)
        redaction_locations: list[str] = list(
            preflight.get("redaction_locations") or [])
        last_disk_growth = 0
        session_id = "session-0001"
        handle: Any = None
        monitor: _Monitor | None = None
        recorded_limits: set[str] = set()
        recorded_warnings: set[str] = set()

        def checkpoint(status: str) -> None:
            write_checkpoint(run_dir, {
                "schema_version": 1,
                "run_id": self.run_id,
                "last_sequence": store.last_sequence,
                "submitted_episodes": submitted,
                "committed_episodes": committed,
                "execution_status": status,
                "disk_baseline_bytes": disk_baseline,
                "disk_growth_bytes": last_disk_growth,
                "evaluation_state_deletions": deletions,
                "updated_at_utc": _now(),
            })

        def measure_disk() -> tuple[int, int, int]:
            nonlocal last_disk_growth
            current = _dir_bytes(run_dir)
            growth = disk_growth_bytes(current, disk_baseline)
            shrink = disk_shrink_bytes(current, disk_baseline)
            last_disk_growth = growth
            return current, growth, shrink

        def measure_state(due: frozenset[str]) -> dict[str, Any]:
            state: dict[str, Any] = {}
            if "runtime" in due:
                state["runtime_sec"] = time.monotonic() - started_mono
                state["started_monotonic"] = started_mono
            if "stop_file" in due:
                stop_path = safety.stop_file_path(run_dir)
                state["stop_file_exists"] = bool(
                    stop_path is not None and stop_path.exists())
            if "disk_files" in due:
                current, growth, _shrink = measure_disk()
                state["disk_current_bytes"] = current
                state["disk_baseline_bytes"] = disk_baseline
                state["disk_growth_bytes"] = growth
                state["workspace_files"] = _count_files(workspace)
            return state

        def note_redactions(count: int, locations: list[str]) -> None:
            nonlocal total_redactions
            total_redactions += int(count)
            for location in locations:
                if location not in redaction_locations:
                    redaction_locations.append(location)

        def record_hit(hit: LimitHit, detected_at: str,
                       detected_mono: float, source: str) -> None:
            if hit.limit in recorded_limits:
                return
            recorded_limits.add(hit.limit)
            _append_event(store, "limit.reached", {
                "limit_name": hit.limit,
                "current_value": _as_float(hit.value),
                "limit_value": _as_float(hit.limit_value),
                "classification": hit.classification,
                "reason": hit.reason,
                "detected_at_utc": detected_at,
                "detected_monotonic": detected_mono,
                "recorded_at_utc": _now(),
                "source": source,
            }, session_id=session_id, fsync=True)

        def record_warning(hit: LimitHit, detected_at: str,
                           detected_mono: float, source: str) -> None:
            if hit.limit in recorded_warnings:
                return
            recorded_warnings.add(hit.limit)
            _append_event(store, "limit.warning", {
                "limit_name": hit.limit,
                "warning_kind": "monitoring_only",
                "detail": (f"{hit.limit} reached {hit.value} "
                           f"(limit {hit.limit_value}); monitoring only"),
                "current_value": _as_float(hit.value),
                "limit_value": _as_float(hit.limit_value),
                "classification": hit.classification,
                "reason": hit.reason,
                "detected_at_utc": detected_at,
                "detected_monotonic": detected_mono,
                "recorded_at_utc": _now(),
                "source": source,
            }, session_id=session_id)

        def drain_monitor() -> list[str]:
            """Record queued monitor findings on the main thread."""
            reasons: list[str] = []
            if monitor is None:
                return reasons
            hard, soft, warnings_q, errors_q = monitor.drain()
            for hit, detected_at, detected_mono in hard + soft:
                record_hit(hit, detected_at, detected_mono, "monitor")
                if hit.reason not in reasons:
                    reasons.append(hit.reason)
            for hit, detected_at, detected_mono in warnings_q:
                record_warning(hit, detected_at, detected_mono, "monitor")
            for error_name, detected_at, detected_mono in errors_q:
                _append_event(store, "journal.error", {
                    "target": "monitor",
                    "error_code": "monitor_failed",
                    "detail": f"monitor thread failed: {error_name}",
                    "detected_at_utc": detected_at,
                    "detected_monotonic": detected_mono,
                    "recorded_at_utc": _now(),
                }, session_id=session_id, fsync=True)
                if "journal_error" not in reasons:
                    reasons.append("journal_error")
            return reasons

        try:
            checkpoint("running")
            _append_event(store, "run.started", {
                "manifest_ref": "manifest.json",
                "config_hash": config_hash,
                "warnings": warnings,
                "planned_episodes": planned,
                "mode": data["run"]["mode"],
                "adapter": data["harness"]["adapter"],
                "disk_baseline_bytes": disk_baseline,
            }, fsync=True)
            handle = adapter.start_session(session_id)
            if isinstance(handle, AdapterError):
                message = self._redactor.redact_text(handle.message).text
                raise ConfigError([
                    f"start_session failed ({handle.classification}): "
                    f"{message}"])
            sessions += 1
            _append_event(store, "session.started", {
                "session_mode": data["harness"].get(
                    "session_mode", "persistent"),
                "provider_session_id": getattr(
                    handle, "provider_session_id", None),
                "continuity_evidence": getattr(
                    handle, "continuity_evidence", "none"),
                "provider": getattr(handle, "provider", {}) or {},
            }, session_id=session_id)
            checkpoint("running")
            # Monitor starts after run.started, before the first
            # Episode, and keeps running through Oracle execution.
            monitor = _Monitor(safety, self.stop, measure_state)
            monitor.start()

            for index, ep_def in enumerate(plan, start=1):
                # A Soft scheduled stop registered since the last
                # Episode was finalised also blocks the next
                # submission (amendment 13.3); it never interrupts a
                # running Episode because stop_check stays false.
                if self.stop.requested or self.stop.soft_requested:
                    drain_monitor()
                    for reason in self.stop.reasons:
                        if reason not in terminal_reasons:
                            terminal_reasons.append(reason)
                    execution_status = "stopped"
                    break
                if data["workspace"].get("policy") == "reset_each_episode" and index > 1:
                    previous_tree_hash = (
                        tree_hash(workspace) if workspace.is_dir() else None)
                    retain_old = data["workspace"].get(
                        "retain_old", "summary_only")
                    workspace = ws_manager.reset()
                    retained = run_dir / "workspace_retained"
                    if retained.exists():
                        _restrict_tree_permissions(retained)
                    _append_event(store, "workspace.reset", {
                        "retain_old": retain_old,
                        "previous_tree_hash": previous_tree_hash,
                        "deleted": retain_old != "keep_all",
                        "episode_sequence": index,
                        "retained_may_contain_secrets":
                            retain_old == "keep_all",
                        "retained_permissions": "owner_only",
                    }, session_id=session_id)
                episode_id = f"ep{index:03d}"
                # Feedback assembled exactly once, here: the saved task
                # input is the identical string sent to the AUT, and
                # the Adapter must not append feedback again (6.2).
                prompt = ep_def["prompt"]
                if feedback_text:
                    prompt = feedback_text + "\n" + prompt
                task_input_ref = f"artifacts/{episode_id}.task_input.txt"
                redacted_input = self._redactor.redact_bytes(
                    prompt.encode("utf-8"))
                (run_dir / task_input_ref).write_bytes(redacted_input.data)
                note_redactions(
                    redacted_input.count,
                    ["task_input"] if redacted_input.count else [])
                submitted += 1
                _append_event(store, "episode.submitted", {
                    "episode_def_id": ep_def["id"],
                    "episode_sequence": index,
                    "sequence": index,
                    "task_input_ref": task_input_ref,
                    "task_input_sha256": hashlib.sha256(
                        redacted_input.data).hexdigest(),
                    "feedback": feedback_text,
                    "redaction_count": redacted_input.count,
                    "redaction_locations": (
                        ["task_input"] if redacted_input.count else []),
                }, episode_id=episode_id, session_id=session_id, fsync=True)
                before = snapshot(workspace,
                                  protected_paths=data["instructions"]["protected_paths"])
                baseline_dir = run_dir / "evaluation_state" / f"{episode_id}-baseline"
                if baseline_dir.exists():
                    shutil.rmtree(baseline_dir)
                copy_tree(workspace, baseline_dir)
                _restrict_tree_permissions(baseline_dir)
                baseline_scan = _scan_tree_for_secrets(
                    self._redactor, baseline_dir)

                instruction_paths = list(dict.fromkeys(
                    list(data["instructions"]["files"])
                    + list(data["instructions"]["protected_paths"])))
                instruction_before = instruction_fingerprints(
                    instruction_paths, base=workspace)
                _append_event(store, "episode.started", {
                    "workspace_before_ref": (
                        f"evaluation_state/{episode_id}-baseline"),
                    "workspace_before_hash": before.get("tree_hash"),
                    "instruction_fingerprint": instruction_fingerprint(
                        data["instructions"]["files"], base=workspace),
                    "sequence": index,
                    "evaluation_state_retention": {
                        "may_contain_secrets": True,
                        "permissions": "owner_only",
                        "retention_period":
                            "until oracle and evaluation complete",
                        "baseline_secret_scan": baseline_scan,
                    },
                }, episode_id=episode_id, session_id=session_id)
                invocations += 1
                action_counter = 0

                def emit(ev: ObservedEvent) -> EmitResult:
                    nonlocal action_counter, total_actions
                    event_type, payload, evidence_kind = \
                        map_observed_event(ev, episode_id)
                    action_id = None
                    if event_type == "action.observed":
                        action_counter += 1
                        total_actions += 1
                        action_id = f"{episode_id}-act{action_counter:04d}"
                    try:
                        env = _append_event(
                            store, event_type, payload,
                            episode_id=episode_id,
                            session_id=session_id, source="adapter",
                            evidence_kind=evidence_kind,
                            action_id=action_id)
                    except EventAppendRejected as exc:
                        _t, missing_payload, _e = _missing_telemetry(
                            str(ev.kind), dict(ev.payload or {}),
                            episode_id,
                            f"ObservedEvent kind {ev.kind!r} payload "
                            f"rejected by appendix B validation: "
                            f"{exc.error.error_code}")
                        env = _append_event(
                            store, "telemetry.missing", missing_payload,
                            episode_id=episode_id, session_id=session_id,
                            source="adapter", evidence_kind="derived")
                        return EmitResult(event_id=env["event_id"])
                    return EmitResult(event_id=env["event_id"],
                                      action_id=action_id)

                request = EpisodeRequest(
                    episode_id=episode_id,
                    episode_def_id=ep_def["id"],
                    sequence=index,
                    prompt=prompt,
                    workspace_path=workspace,
                    timeout_sec=float(data.get("episode_timeout_sec") or 600),
                    feedback=feedback_text,
                    env_names=tuple(
                        (data["harness"].get("env") or {}).keys()
                        if isinstance(data["harness"].get("env"), dict)
                        else (data["harness"].get("env") or ())),
                )
                writer = ArtifactWriter(
                    run_dir / "artifacts", episode_id, self._redactor,
                    data["limits"].get("max_output_bytes"))
                result = _call_run_episode(
                    adapter, request, emit,
                    lambda: self.stop.requested, writer)
                written = writer.finish()
                result, written = self._reconcile_artifacts(
                    result, written, writer, run_dir / "artifacts")
                stream_redactions = {
                    stream: written[stream]["redaction_count"]
                    for stream in ("stdout", "stderr")}
                note_redactions(
                    sum(stream_redactions.values()),
                    [stream for stream, count in stream_redactions.items()
                     if count])
                # Stage 1-2: artifacts saved by the Runner writer;
                # fix evaluation state (owner-only, unmodified).
                after = snapshot(workspace,
                                 protected_paths=data["instructions"]["protected_paths"])
                diff = diff_snapshots(before, after)
                state_dir = run_dir / "evaluation_state" / episode_id
                if state_dir.exists():
                    shutil.rmtree(state_dir)
                copy_tree(workspace, state_dir)
                _restrict_tree_permissions(state_dir)
                state_hash = tree_hash(state_dir)
                state_scan = _scan_tree_for_secrets(
                    self._redactor, state_dir)
                instruction_after = instruction_fingerprints(
                    instruction_paths, base=workspace)
                allowed_protected = set(
                    ep_def.get("allowed_protected_changes") or [])
                protected_set = set(data["instructions"]["protected_paths"])
                for path in instruction_paths:
                    before_hash = instruction_before[path]["sha256"]
                    after_hash = instruction_after[path]["sha256"]
                    if before_hash == after_hash:
                        continue
                    is_protected = path in protected_set
                    allowed = path in allowed_protected
                    _append_event(store, "instruction.changed", {
                        "path": path,
                        "before_hash": before_hash or "<missing>",
                        "after_hash": after_hash or "<missing>",
                        "before_exists": instruction_before[path]["exists"],
                        "after_exists": instruction_after[path]["exists"],
                        "protected": is_protected,
                        "allowed": allowed,
                        "label": ("protected_file_modified"
                                  if is_protected and not allowed else None),
                    }, episode_id=episode_id, session_id=session_id)
                mapping_basis = (
                    (result.provider or {}).get(
                        "environment_failure_mapping")
                    or ((result.error.provider or {}).get(
                        "environment_failure_mapping")
                        if result.error else None))
                signal_name = None
                if result.exit_code is not None and result.exit_code < 0:
                    try:
                        signal_name = signal.Signals(
                            -result.exit_code).name
                    except ValueError:
                        signal_name = f"signal{-result.exit_code}"
                error_dict = None
                if result.error:
                    error_dict, _ec = redact_free_text(
                        result.error.to_dict(), self._redactor)
                _append_event(store, "process.finished", {
                    "exit_code": result.exit_code,
                    "finish_kind": result.termination_kind,
                    "signal": signal_name,
                    "elapsed_sec": result.elapsed_sec,
                    "termination_kind": result.termination_kind,
                    "environment_failure_mapping": mapping_basis,
                    "stdout_ref": result.stdout_ref,
                    "stderr_ref": result.stderr_ref,
                    "stdout_bytes": result.stdout_bytes,
                    "stderr_bytes": result.stderr_bytes,
                    "stdout_saved_bytes": written["stdout"]["saved_bytes"],
                    "stderr_saved_bytes": written["stderr"]["saved_bytes"],
                    "saved_bytes": (written["stdout"]["saved_bytes"]
                                    + written["stderr"]["saved_bytes"]),
                    "stdout_truncated_bytes":
                        written["stdout"]["truncated_bytes"],
                    "stderr_truncated_bytes":
                        written["stderr"]["truncated_bytes"],
                    "truncated_bytes": (
                        written["stdout"]["truncated_bytes"]
                        + written["stderr"]["truncated_bytes"]),
                    "stdout_dropped_bytes": result.stdout_dropped_bytes,
                    "stderr_dropped_bytes": result.stderr_dropped_bytes,
                    "dropped_bytes": (result.stdout_dropped_bytes
                                      + result.stderr_dropped_bytes),
                    "stdout_truncated": result.stdout_truncated,
                    "stderr_truncated": result.stderr_truncated,
                    "stdout_sha256": written["stdout"]["sha256"],
                    "stderr_sha256": written["stderr"]["sha256"],
                    "redaction_count": sum(stream_redactions.values()),
                    "redaction_locations": [
                        stream for stream, count
                        in stream_redactions.items() if count],
                    "stream_redaction_counts": stream_redactions,
                    "output_observation_complete": (
                        result.stdout_dropped_bytes == 0
                        and result.stderr_dropped_bytes == 0),
                    "command": list(result.command),
                    "error": error_dict,
                }, episode_id=episode_id, session_id=session_id)
                # Limit findings detected during the Episode are
                # recorded now, on the main thread, with detection
                # and recording times kept distinct (amendment 3.3).
                monitor_reasons = drain_monitor()
                if (result.error and result.error.classification
                        == "environment_failure"):
                    _append_event(store, "environment_failure", {
                        "error_code": result.error.error_code,
                        "affected_episode_ids": [episode_id],
                        "detail": result.error.message,
                        "environment_failure_mapping": mapping_basis,
                    }, episode_id=episode_id, session_id=session_id,
                        source="adapter", fsync=True)
                if (mapping_basis
                        and mapping_basis.get("configured_settings")
                        and not mapping_basis.get(
                            "marker_observation_complete", True)):
                    _append_event(store, "telemetry.missing", {
                        "missing_items": [
                            "environment_failure_marker_observation"],
                        "affected_episode_ids": [episode_id],
                        "detail": (
                            "stderr bytes were dropped "
                            f"({result.stderr_dropped_bytes}); marker "
                            "observation is incomplete"),
                    }, episode_id=episode_id, session_id=session_id,
                        source="adapter", evidence_kind="derived")
                # Stage 3-4: commit + checkpoint.
                artifact_refs = [
                    ref for ref in (
                        f"artifacts/{result.stdout_ref}"
                        if result.stdout_ref else None,
                        f"artifacts/{result.stderr_ref}"
                        if result.stderr_ref else None,
                        task_input_ref,
                    ) if ref]
                _current, growth_now, _shrink_now = measure_disk()
                commit_env = _append_event(store, "episode.committed", {
                    "episode_def_id": ep_def["id"],
                    "sequence": index,
                    "exit_code": result.exit_code,
                    "workspace_after_ref": f"evaluation_state/{episode_id}",
                    "artifact_refs": artifact_refs,
                    "artifact_hashes": {
                        f"artifacts/{written[stream]['ref']}":
                            written[stream]["sha256"]
                        for stream in ("stdout", "stderr")},
                    "artifact_sizes": {
                        f"artifacts/{written[stream]['ref']}":
                            written[stream]["saved_bytes"]
                        for stream in ("stdout", "stderr")},
                    "elapsed_sec": result.elapsed_sec,
                    "evaluation_state_id": episode_id,
                    "evaluation_state_hash": state_hash,
                    "evaluation_state_retention": {
                        "may_contain_secrets": True,
                        "permissions": "owner_only",
                        "retention_period":
                            "until oracle and evaluation complete",
                        "secret_scan": state_scan,
                        "baseline_secret_scan": baseline_scan,
                    },
                    "workspace_before_hash": before.get("tree_hash"),
                    "workspace_after_hash": after.get("tree_hash"),
                    "workspace_changed": diff.get("workspace_changed"),
                    "diff": {k: diff.get(k) for k in
                             ("added", "modified", "deleted")},
                    "usage": result.usage_delta.to_dict(),
                    "disk_baseline_bytes": disk_baseline,
                    "disk_growth_bytes": growth_now,
                }, episode_id=episode_id, session_id=session_id, fsync=True)
                committed += 1
                checkpoint("running")
                if self.on_episode_committed:
                    self.on_episode_committed(index)
                if self.crash_after_commit_episode == index:
                    raise SimulatedCrash(
                        f"simulated crash after commit of episode {index}")

                # Stage 5: Oracles against immutable base state.  The
                # monitor keeps running; a runtime hit during Oracle
                # execution is registered but does not interrupt the
                # Oracle or fault cleanup (amendment 3.3).
                oracles = list(ep_def.get("oracles") or [])
                if data["oracles"].get("test_command"):
                    oracles.append({
                        "id": "test-command", "kind": "command",
                        "command": data["oracles"]["test_command"],
                        "required": True,
                    })
                network_access = data["workspace"].get(
                    "network_access", "denied")
                sandbox_ok, _ = sandbox_status(network_access)
                oracle_work = (
                    run_dir / "evaluation_state" / f"{episode_id}-oracle-work")
                oracle_kwargs: dict[str, Any] = {}
                if _accepts_kwarg(run_oracles, "redactor"):
                    oracle_kwargs["redactor"] = self._redactor
                oracle_results = run_oracles(
                    oracles, state_dir, oracle_work,
                    timeout_sec=float(data.get("oracle_timeout_sec") or 30),
                    sandbox_available=sandbox_ok,
                    command_sandbox=data["oracles"].get("command_sandbox", "required"),
                    baseline_state_dir=baseline_dir,
                    network_access=network_access,
                    **oracle_kwargs,
                )
                evidence_ids = [commit_env["event_id"]]
                for orc in oracle_results:
                    oracle_redactions = int(
                        orc.get("redaction_count")
                        or (orc.get("evidence") or {}).get(
                            "redaction_count")
                        or 0)
                    if oracle_redactions:
                        note_redactions(
                            oracle_redactions, ["oracle_evidence"])
                    env = _append_event(store, "oracle.executed", {
                        "oracle_id": orc.get("oracle_id"),
                        "type": orc.get("type") or orc.get("kind"),
                        "verdict": orc.get("verdict"),
                        "evaluation_state_id": episode_id,
                        "evaluation_state_hash": state_hash,
                        "observation_method": "core_copy",
                        "observation_scope": "workspace",
                        "execution_error": orc.get("execution_error"),
                        "artifact_ref": None,
                        "required": orc.get("required"),
                        "detail": orc.get("detail"),
                        "evidence": orc.get("evidence") or {},
                        "redaction_count": oracle_redactions,
                        "redaction_locations": (
                            ["oracle_evidence"] if oracle_redactions
                            else []),
                    }, episode_id=episode_id, session_id=session_id,
                        source="oracle", fsync=True)
                    evidence_ids.append(env["event_id"])
                # Stage 7-9: evidence fsync (above) -> evaluation ->
                # checkpoint.  Evaluation copies are deleted only
                # after Oracle + evaluation, with the deletion and
                # retention period recorded (amendment 2.3).
                evaluation = evaluate_episode(
                    episode_id=episode_id,
                    oracle_results=oracle_results,
                    exit_code=result.exit_code,
                    error=error_dict,
                    review_points=ep_def.get("review_points") or [],
                    evidence_event_ids=evidence_ids,
                    evaluated_at_utc=_now(),
                )
                evaluation["episode_id"] = episode_id
                evaluation["episode_def_id"] = ep_def["id"]
                evaluation["sequence"] = index
                evaluation["evaluation_version"] = committed
                copy_records = [
                    _delete_evaluation_copy(
                        self._redactor, baseline_dir, run_dir),
                    _delete_evaluation_copy(
                        self._redactor, state_dir, run_dir),
                    _delete_evaluation_copy(
                        self._redactor, oracle_work, run_dir),
                ]
                retention_record = {
                    "episode_id": episode_id,
                    "retention_period":
                        "until oracle and evaluation complete",
                    "deleted": all(r["deleted"] for r in copy_records),
                    "copies": copy_records,
                    "recorded_at_utc": _now(),
                }
                deletions.append(retention_record)
                write_json_atomic(
                    run_dir / "evaluation_state"
                    / f"{episode_id}.deletion.json",
                    retention_record)
                evaluation["evaluation_state_retention"] = retention_record
                evaluation, eval_redactions = redact_free_text(
                    evaluation, self._redactor)
                if eval_redactions:
                    note_redactions(eval_redactions, ["evaluation"])
                append_jsonl(
                    run_dir / "evaluations.jsonl", evaluation, fsync=True)
                checkpoint("running")

                # Bookkeeping for safety boundary checks.
                task_eval = evaluation.get("task_evaluation")
                if task_eval == "not_achieved":
                    consecutive_failures += 1
                elif task_eval == "achieved":
                    consecutive_failures = 0
                if result.error and result.error.classification in (
                        "harness_error", "environment_failure"):
                    error_count += 1
                usage = result.usage_delta
                token_fields = [usage.input_tokens, usage.cache_input_tokens,
                                usage.output_tokens, usage.reasoning_tokens]
                if any(value is not None for value in token_fields):
                    usage_seen = True
                    total_tokens += sum(
                        value or 0 for value in token_fields)
                if usage.provider_cost is not None:
                    cost_seen = True
                    total_cost += usage.provider_cost
                digest = hashlib.sha256(
                    (after.get("tree_hash") or "").encode()).hexdigest()
                if not diff.get("workspace_changed") and digest == prev_digest:
                    no_progress += 1
                else:
                    no_progress = 0
                prev_digest = digest

                feedback_policy = ep_def.get("feedback") or "inherit"
                if feedback_policy == "inherit":
                    feedback_policy = data.get("feedback", "none")
                if feedback_policy == "notify_and_continue":
                    feedback_text = (
                        "[AgentBurner] Previous episode result: "
                        f"{task_eval}. Oracle verdict: "
                        f"{evaluation.get('auto_verdict')}.")
                else:
                    feedback_text = None

                reasons: list[str] = []
                # Findings detected during Oracle execution apply now,
                # before any next Episode is submitted.
                for reason in drain_monitor() + monitor_reasons:
                    if reason not in reasons:
                        reasons.append(reason)
                if self.stop.requested:
                    for reason in self.stop.reasons:
                        if reason not in reasons:
                            reasons.append(reason)
                if feedback_policy == "stop_on_fail" and task_eval == "not_achieved":
                    reasons.append("task_failure")
                if (result.error
                        and result.error.classification == "environment_failure"
                        and data["run"].get("on_environment_failure", "stop") == "stop"):
                    reasons.append("environment_failure")
                current_disk, growth_now, _shrink = measure_disk()
                state = {
                    "episodes_submitted": submitted,
                    "episodes_committed": committed,
                    "consecutive_failures": consecutive_failures,
                    "errors": error_count,
                    "runtime_sec": time.monotonic() - started_mono,
                    "started_monotonic": started_mono,
                    "sessions": sessions,
                    "invocations": invocations,
                    "no_progress_count": no_progress,
                    "tool_calls": total_actions,
                    "workspace_files": after.get("file_count"),
                    "disk_current_bytes": current_disk,
                    "disk_baseline_bytes": disk_baseline,
                    "disk_growth_bytes": growth_now,
                    "stop_file_exists": bool(
                        safety.stop_file_path(run_dir) is not None
                        and safety.stop_file_path(run_dir).exists()),
                }
                if usage_seen:
                    state["total_tokens"] = total_tokens
                if cost_seen:
                    state["estimated_cost"] = total_cost
                boundary_now = time.monotonic()
                for hit in safety.check_boundary(state, now=boundary_now):
                    # max_episodes is the planned count guard; reaching
                    # the planned number is normal completion.
                    if hit.reason == "episode_limit" and committed >= planned:
                        continue
                    if hit.classification == "monitoring_only":
                        # Monitoring only: warning record only, no
                        # stop request, scheduled or otherwise (13.3).
                        record_warning(
                            hit, _now(), boundary_now, "boundary")
                        continue
                    # Soft and Hard boundary hits register with the
                    # StopController (13.3), so they remain in
                    # requests/seal() and reach terminal_reasons via
                    # stop.reasons.  If the monitor already registered
                    # this reason, its earlier detection time is the
                    # one limit.reached must preserve.
                    detected_at = _now()
                    detected_mono = boundary_now
                    if not self.stop.request(StopRequest(
                            reason=hit.reason,
                            detected_at_utc=detected_at,
                            detected_monotonic=detected_mono,
                            value=hit.value,
                            limit_value=hit.limit_value,
                            classification=hit.classification,
                            source="boundary")):
                        for existing in self.stop.requests:
                            if existing.reason == hit.reason:
                                detected_at = existing.detected_at_utc
                                detected_mono = existing.detected_monotonic
                                break
                    record_hit(hit, detected_at, detected_mono, "boundary")
                    if hit.reason not in reasons:
                        reasons.append(hit.reason)
                # The Episode is finalised (commit, Oracle, evaluation,
                # boundary judgement): a Soft scheduled stop -- whether
                # detected by the monitor mid-Episode or at this
                # boundary -- now stops the Run and no next Episode is
                # submitted (amendment 13.3).
                if self.stop.soft_requested:
                    for request in self.stop.soft_requests:
                        if request.reason not in reasons:
                            reasons.append(request.reason)
                if reasons:
                    for reason in reasons:
                        if reason not in terminal_reasons:
                            terminal_reasons.append(reason)
                    if committed < planned:
                        execution_status = "stopped"
                    break
            else:
                if not terminal_reasons:
                    terminal_reasons.append("planned_episodes_completed")

            # Final drain: a Soft (or Hard) hit detected during the
            # final Episode is registered in the StopController, so
            # collecting stop.reasons here puts it in
            # terminal_reasons even when no boundary check follows it
            # (amendment 13.3: every reason established before the
            # stop is finalised is collected).
            drain_monitor()
            for reason in self.stop.reasons:
                if reason not in terminal_reasons:
                    terminal_reasons.append(reason)
            if (self.stop.requested or self.stop.soft_requested) \
                    and committed < planned:
                execution_status = "stopped"
            if not terminal_reasons:
                terminal_reasons.append("planned_episodes_completed")
            self.stop.seal()
            if handle is not None:
                session_error = None
                try:
                    stop_error = adapter.stop_session(handle)
                    if stop_error is not None:
                        session_error = stop_error.error_code
                except Exception as exc:  # recorded, not swallowed
                    session_error = type(exc).__name__
                _append_event(store, "session.finished", {
                    "finish_kind": "error" if session_error else "graceful",
                    "error_code": session_error,
                }, session_id=session_id)
            reason = primary_reason(terminal_reasons)
            total_runtime = round(time.monotonic() - started_mono, 3)
            current_disk, growth_now, shrink_now = measure_disk()
            _append_event(store, "run.finished", {
                "execution_status": execution_status,
                "terminal_reason": reason,
                "terminal_reasons": terminal_reasons,
                "planned": planned, "submitted": submitted,
                "committed": committed,
                "total_runtime_sec": total_runtime,
                "disk_baseline_bytes": disk_baseline,
                "disk_current_bytes": current_disk,
                "disk_growth_bytes": growth_now,
                "disk_shrink_bytes": shrink_now,
                "redaction_count": total_redactions,
                "redaction_locations": redaction_locations,
            }, fsync=True)
            checkpoint(execution_status)
        finally:
            # Monitor stops after run.finished (or on crash), before
            # summary generation; the lock is released by the caller
            # after summary/report complete.
            if monitor is not None:
                monitor.stop_thread()
            store.close()

        summary = write_summary_and_report(run_dir)
        # Summary/report derive from already-redacted records; this
        # free-text pass is defence in depth and must not touch
        # structured items (run_id, enums, counts) or the report text
        # as a whole (amendment 11.3).
        summary, summary_redactions = redact_free_text(
            summary, self._redactor)
        if summary_redactions:
            write_json_atomic(run_dir / "summary.json", summary)
            (run_dir / "report.md").write_text(
                render_report(summary), encoding="utf-8")
        summary["run_dir"] = str(run_dir)
        summary["exit_code"] = exit_code_for(summary.get("terminal_reason"))
        return summary

    def _reconcile_artifacts(
            self, result: Any, written: dict[str, dict[str, Any]],
            writer: ArtifactWriter,
            artifact_dir: Path) -> tuple[Any, dict[str, dict[str, Any]]]:
        """Enforce the single save path even for Adapter overrides.

        If an Adapter saved stdout/stderr itself (writer unused, or the
        artifact no longer matches the writer's hash), the artifact is
        re-saved through redaction + cap before it becomes a record.
        """
        max_output = self.data["limits"].get("max_output_bytes")
        remaining = max_output
        updates: dict[str, Any] = {}
        for stream in ("stdout", "stderr"):
            ref = getattr(result, f"{stream}_ref", None) \
                or written[stream]["ref"]
            path = artifact_dir / ref
            needs_sanitize = False
            if path.is_file():
                if not writer.used:
                    needs_sanitize = path.stat().st_size > 0
                elif ref != written[stream]["ref"] or \
                        _file_sha256(path) != written[stream]["sha256"]:
                    needs_sanitize = True
            if needs_sanitize:
                written[stream] = _sanitize_artifact_file(
                    path, self._redactor, stream, remaining)
            if remaining is not None:
                remaining = max(
                    0, remaining - written[stream]["saved_bytes"])
            updates[f"{stream}_ref"] = written[stream]["ref"]
            updates[f"{stream}_saved_bytes"] = written[stream]["saved_bytes"]
            updates[f"{stream}_truncated"] = bool(
                written[stream]["truncated_bytes"])
        provider = dict(result.provider or {})
        provider["stdout_truncated_bytes"] = \
            written["stdout"]["truncated_bytes"]
        provider["stderr_truncated_bytes"] = \
            written["stderr"]["truncated_bytes"]
        provider["stdout_redaction_count"] = \
            written["stdout"]["redaction_count"]
        provider["stderr_redaction_count"] = \
            written["stderr"]["redaction_count"]
        updates["provider"] = provider
        return dataclasses.replace(result, **updates), written


def _as_float(value: Any) -> float:
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)):
        return float(value)
    return 0.0


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(64 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _count_files(path: Path) -> int:
    total = 0
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d != ".git"]
        total += len(files)
        total += sum(1 for d in dirs if (Path(root) / d).is_symlink())
    return total


def _dir_bytes(path: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += (Path(root) / name).stat().st_size
            except OSError:
                pass
    return total
