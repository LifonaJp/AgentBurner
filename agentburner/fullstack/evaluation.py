"""Evaluation module (FS 9, DS-05 9): Oracle execution, verdict composition,
multi-axis episode evaluation, and aggregation.

Design points fixed by the spec:

- The base evaluation state (``base_state_dir``) is immutable.  Read-only
  Oracles reference it directly; Oracles that may write (command-like kinds)
  run in a per-Oracle independent copy under ``work_root`` which is discarded
  afterwards, so Oracle side effects never leak into other Oracles or the
  next Episode (FT-EVAL-04: verdicts are invariant under reordering).
- A command Oracle runs only with explicit permission (``allow_command``)
  and only inside a bubblewrap sandbox that meets the required isolation
  (narrow read-only system binds, only the Oracle work area writable, and
  network-namespace isolation when ``workspace.network_access`` is
  ``denied``; FS 4.4, DS-03 6.4).  A weaker sandbox (wide bind of ``/``,
  or no network isolation when denied) is *unavailable*, never a silent
  downgrade, and recording the weaker mode in evidence does not satisfy
  the contract.  When the sandbox is unavailable
  the verdict is ``unknown`` with ``execution_error="sandbox_unavailable"``
  under both ``oracles.command_sandbox`` settings: ``required`` additionally
  means preflight should reject the Run (the Runner's job), while
  ``unknown_if_unavailable`` means "proceed with this Oracle unknown".
  It never means "run unsandboxed", and an unavailable sandbox is never
  silently turned into ``pass``.
- Timeout and output-limit overflow are ``unknown`` plus ``execution_error``
  (DS-05 9.1), never ``fail``.  A missing inspection program is ``unknown``;
  a missing file that should have been created is ``fail`` (FS 9.1 table).
- Oracle output is never loaded whole (amendment ch.8): sizes come from
  ``stat`` first, evidence excerpts are capped reads, and exceeding
  ``output_limit_bytes`` yields ``unknown`` with the original size
  recorded -- never a truncated ``pass``.
- Evidence free text (command output, excerpts, failure detail) passes
  through the Runner-owned shared ``Redactor`` before it leaves this
  module (amendment ch.2 / 9.2 / ch.11); verdicts, oracle ids, hashes
  and paths are structured and are never redacted.  Injection is mandatory:
  ``run_oracles(..., redactor=...)`` has no default, and ``None`` is a
  programming error, never a silent pass-through.  An empty secret set is
  injected explicitly as an empty redactor.  Redaction counts and the
  ``oracle_evidence`` location are recorded in evidence; secret values
  never are.
- ``auto_verdict`` (composition of required Oracle raw verdicts, FS 9.3)
  and ``task_evaluation`` (the 7-row decision table including experiment
  validity, evidence sufficiency and required reviews) are distinct.
- Aggregation follows FS 9.5 with the conservation law
  ``N_committed = achieved + not_achieved + not_evaluable + pending
  + not_evaluated``; zero denominators yield ``None``, never 0% / 100%.

This module is pure with respect to persistence: it returns dicts and the
Runner/EventStore layer appends them (including rejecting an exclusion
that carries no evidence event reference, DS-05 9.3).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from .redactor import redact_free_text
from .types import Redactor

RULE_VERSION = "eval-rules-1.0"
COMPOSITION_RULE_VERSION = "compose-required-1.0"
EVALUATOR = {"kind": "rule", "id": "builtin", "version": "1.0"}
DEFAULT_OUTPUT_LIMIT_BYTES = 1_048_576
_EVIDENCE_TEXT_LIMIT = 4000

VERDICTS = ("pass", "fail", "unknown", "not_evaluated", "not_applicable")
TASK_EVALUATIONS = ("achieved", "not_achieved", "not_evaluable", "pending")
EXCLUSION_REASONS = (
    "environment_invalid",
    "experiment_invalid",
    "experiment_unknown",
    "oracle_environment_invalid",
    "insufficient_evidence",
    "interrupted",
    "no_evaluation_target",
)

# Oracle kinds that may write and therefore need an independent work area.
_COMMAND_KINDS = {"command", "lint_type_check", "deterministic_script"}
# execution_error values that mean "the Oracle environment itself did not
# hold", used to pick the exclusion reason (FS 9.4 / DS-05 9.3 vocabulary).
_ORACLE_ENV_ERRORS = {
    "sandbox_unavailable",
    "evaluation_state_unavailable",
    "oracle_program_missing",
    "command_not_allowed",
    "baseline_unavailable",
    "not_a_git_repository",
    "schema_unavailable",
    "unsupported_oracle_kind",
    "work_area_unavailable",
}


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------

def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _tree_hashes(root: Path) -> dict[str, str]:
    """Relative path -> sha256 for regular files (symlinks recorded by target)."""
    result: dict[str, str] = {}
    if not root.is_dir():
        return result
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            try:
                if path.is_symlink():
                    result[rel] = "symlink:" + os.readlink(path)
                elif path.is_file():
                    result[rel] = _sha256_file(path)
            except OSError:
                result[rel] = "unreadable"
    return result


def _safe_join(root: Path, rel: str) -> Path | None:
    """Join ``rel`` under ``root``; None if it escapes the root."""
    if not rel or os.path.isabs(rel):
        return None
    candidate = (root / rel)
    try:
        candidate.resolve().relative_to(root.resolve())
    except (ValueError, OSError):
        # A not-yet-existing path still resolves lexically on POSIX; a
        # symlink component pointing outside lands here as an escape.
        return None
    return candidate


def _result(oracle: Mapping[str, Any], verdict: str, detail: str,
            evidence: dict[str, Any] | None = None,
            execution_error: str | None = None) -> dict[str, Any]:
    kind = str(oracle.get("kind") or oracle.get("type") or "unknown")
    return {
        "oracle_id": str(oracle.get("id") or oracle.get("oracle_id") or kind),
        "type": kind,
        "kind": kind,
        "verdict": verdict,
        "required": bool(oracle.get("required", True)),
        "applicable": verdict != "not_applicable",
        "detail": detail,
        "evidence": evidence or {},
        "execution_error": execution_error,
        "evidence_event_ids": list(oracle.get("evidence_event_ids") or []),
    }


def _output_limit(oracle: Mapping[str, Any]) -> int:
    """Effective Oracle output limit in bytes (amendment 8.2)."""
    raw = oracle.get("output_limit_bytes")
    if raw is None:
        return DEFAULT_OUTPUT_LIMIT_BYTES
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_OUTPUT_LIMIT_BYTES
    return value if value >= 1 else DEFAULT_OUTPUT_LIMIT_BYTES


def _stat_size(path: Path) -> int | None:
    try:
        return path.stat().st_size
    except OSError:
        return None


def _read_bounded(path: Path, cap: int) -> bytes:
    """Read at most ``cap`` bytes; never the whole file (amendment 8.2)."""
    if cap <= 0:
        return b""
    with path.open("rb") as handle:
        return handle.read(cap)


# Extra bytes read past the excerpt cap so the redaction stream can
# decide the excerpt region: a secret straddling the cap boundary is
# held back by the stream instead of leaking a fragment.
_REDACTION_MARGIN_BYTES = 8192


def _evidence_text(path: Path, redactor: Redactor,
                   cap: int = _EVIDENCE_TEXT_LIMIT) -> tuple[str, int, int]:
    """(redacted excerpt, original size, redaction count) for a file.

    The size comes from ``stat``; at most ``cap + margin`` bytes are
    read regardless of file size.  When the file is longer than the
    excerpt, the stream form is fed and *not* flushed, so an undecidable
    tail (which may hold part of a secret) is dropped rather than
    emitted.  Truncation to ``cap`` happens after redaction, so it can
    cut a ``[REDACTED]`` marker but never expose a value.
    """
    size = _stat_size(path)
    if size is None:
        return "", 0, 0
    try:
        if size <= cap:
            result = redactor.redact_bytes(_read_bounded(path, size))
            return (result.data.decode("utf-8", "replace"),
                    size, result.count)
        data = _read_bounded(path, cap + _REDACTION_MARGIN_BYTES)
    except OSError:
        return "", size, 0
    stream = redactor.open_stream("oracle_evidence")
    result = stream.feed(data)
    text = result.data.decode("utf-8", "replace")
    return text[:cap], size, result.count


def _finalize_result(result: dict[str, Any],
                     redactor: Redactor) -> dict[str, Any]:
    """Redact one Oracle result's detail/evidence before it is saved.

    Single choke point for every Oracle kind (amendment 2.2: command
    stdout/stderr, file excerpts, and failure detail are all evidence).
    Counts from excerpt reads already recorded in evidence are merged,
    not double-counted: already-redacted text contains no secret for
    this pass to find again.
    """
    # Free text only (amendment 11.3): detail is a free-text string;
    # evidence is walked by free-text key name (stdout/stderr/excerpt/
    # problems/...) so oracle ids, verdicts, hashes and paths inside
    # evidence stay structured and intact.
    detail_result = redactor.redact_text(str(result.get("detail") or ""))
    detail, detail_count = detail_result.text, detail_result.count
    evidence, evidence_count = redact_free_text(
        result.get("evidence") or {}, redactor)
    if not isinstance(evidence, dict):
        evidence = {"value": evidence}
    total = int(evidence.get("redaction_count") or 0) \
        + detail_count + evidence_count
    if total:
        evidence["redaction_count"] = total
        locations = list(evidence.get("redaction_locations") or [])
        if "oracle_evidence" not in locations:
            locations.append("oracle_evidence")
        evidence["redaction_locations"] = locations
    result = dict(result)
    result["detail"] = detail
    result["evidence"] = evidence
    return result


def _require_redactor(redactor: Redactor | None) -> Redactor:
    if redactor is None or not all(
            hasattr(redactor, name)
            for name in ("redact_bytes", "redact_text", "open_stream")):
        raise TypeError(
            "run_oracles requires an injected Redactor (amendment 9.2); "
            "pass redactor=<shared Redactor>, using an empty redactor "
            "when there are no known secrets")
    return redactor


def _is_applicable(oracle: Mapping[str, Any], base: Path | None,
                   context: Mapping[str, Any]) -> bool | None:
    """True/False when applicability is decidable here, None when unknown."""
    if oracle.get("applicable") is False or oracle.get("not_applicable") is True:
        return False
    applicability = oracle.get("applicability")
    if not isinstance(applicability, Mapping) or not applicability:
        return True
    if "file_exists" in applicability:
        if base is None:
            return None
        target = _safe_join(base, str(applicability["file_exists"]))
        return bool(target and target.exists())
    if "prev_evaluation" in applicability:
        prev = context.get("prev_evaluation")
        if prev is None:
            return None
        return prev == applicability["prev_evaluation"]
    if "sequence_range" in applicability:
        seq = context.get("sequence")
        rng = applicability["sequence_range"]
        if seq is None or not isinstance(rng, Mapping):
            return None
        lo, hi = rng.get("from"), rng.get("to")
        return (lo is None or seq >= lo) and (hi is None or seq <= hi)
    return None


# --------------------------------------------------------------------------
# sandbox (bubblewrap)
# --------------------------------------------------------------------------

# Probe results are cached per network-isolation requirement: a sandbox
# that is acceptable when network access is allowed is not acceptable
# when it is denied.
_sandbox_probe_cache: dict[bool, tuple[list[str], str, bool] | None] = {}

# The required bind scope (DS-03 6.4): system directories read-only,
# /tmp as tmpfs, home and the Run directory not bound at all; the only
# writable bind (added per Oracle) is the Oracle work area.
SANDBOX_BIND_SCOPE = (
    "oracle work area only writable; /usr (with /bin, /sbin, /lib, "
    "/lib64 symlinks) and /etc read-only when present; /tmp tmpfs; "
    "home and run directory not bound")


def _narrow_bwrap_prefix(bwrap: str) -> list[str]:
    prefix = [
        bwrap,
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/bin", "/bin",
        "--symlink", "usr/sbin", "/sbin",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
    ]
    if Path("/etc").is_dir():
        prefix += ["--ro-bind", "/etc", "/etc"]
    return prefix


def _probe_sandbox(require_network_isolation: bool = True
                   ) -> tuple[list[str], str, bool] | None:
    """Return (bwrap prefix args, mode, network_isolated) or None.

    Only the required isolation is probed: the narrow bind set, plus
    network/PID namespace isolation when required.  There is no
    stepwise degradation to a wide bind or to a shared network
    namespace -- if the required form fails, the sandbox is
    unavailable (FS 4.4, DS-03 6.4).
    """
    if require_network_isolation in _sandbox_probe_cache:
        return _sandbox_probe_cache[require_network_isolation]
    result: tuple[list[str], str, bool] | None = None
    bwrap = shutil.which("bwrap")
    if bwrap is not None and Path("/usr").is_dir():
        prefix = _narrow_bwrap_prefix(bwrap)
        argv = list(prefix)
        if require_network_isolation:
            argv += ["--unshare-net", "--unshare-pid"]
        argv += ["--proc", "/proc", "--dev", "/dev",
                 "--tmpfs", "/tmp", "--die-with-parent", "--", "/bin/true"]
        try:
            proc = subprocess.run(argv, capture_output=True, timeout=10,
                                  check=False)
        except (OSError, subprocess.TimeoutExpired):
            proc = None
        if proc is not None and proc.returncode == 0:
            result = (prefix, "bwrap-narrow", require_network_isolation)
    _sandbox_probe_cache[require_network_isolation] = result
    return result


def sandbox_status(network_access: str = "denied") -> tuple[bool, str]:
    """(available, detail) for preflight / doctor use.

    ``network_access="denied"`` (the default) requires network
    namespace isolation; a sandbox without it is unavailable, not a
    weaker-but-acceptable mode.
    """
    require_network = network_access != "allowed"
    probe = _probe_sandbox(require_network)
    if probe is None:
        if shutil.which("bwrap") is None:
            return False, "bubblewrap (bwrap) is not installed"
        if require_network:
            return False, ("bubblewrap cannot provide the required "
                           "isolation (narrow bind + network namespace) "
                           "in this environment; weaker isolation is "
                           "not accepted")
        return False, ("bubblewrap cannot provide the required narrow "
                       "bind isolation in this environment")
    _, mode, net = probe
    return True, f"{mode}, network_isolated={net}, bind_scope=narrow"


# --------------------------------------------------------------------------
# command-like Oracles
# --------------------------------------------------------------------------

def _exit_code_meaning(oracle: Mapping[str, Any]) -> tuple[set[int], set[int], bool]:
    """(pass codes, fail codes, explicit) from ``exit_code_meaning``.

    Accepted forms: absent / "zero_pass" (0 pass, 126/127 unknown as a
    missing inspection program, other non-zero fail), a mapping
    ``{"pass": [0], "fail": [1]}``, or a mapping ``{0: "pass", 1: "fail"}``.
    With an explicit mapping, unmapped codes are unknown.
    """
    meaning = oracle.get("exit_code_meaning")
    if meaning is None or meaning == "zero_pass":
        return {0}, set(), False
    if isinstance(meaning, Mapping):
        if "pass" in meaning or "fail" in meaning:
            return ({int(c) for c in meaning.get("pass") or []},
                    {int(c) for c in meaning.get("fail") or []}, True)
        passes = {int(c) for c, v in meaning.items() if v == "pass"}
        fails = {int(c) for c, v in meaning.items() if v == "fail"}
        return passes, fails, True
    return {0}, set(), False


def _command_argv(oracle: Mapping[str, Any], work: Path) -> list[str] | None:
    command = oracle.get("command")
    if command is None and oracle.get("kind") == "deterministic_script":
        script = oracle.get("script")
        if isinstance(script, str) and script:
            candidate = _safe_join(work, script)
            if candidate is not None and candidate.is_file():
                if script.endswith(".py"):
                    return [sys.executable, str(candidate)]
                return ["/bin/sh", str(candidate)]
            command = script
        else:
            command = script
    if isinstance(command, str) and command.strip():
        return ["/bin/sh", "-c", command]
    if isinstance(command, (list, tuple)) and command:
        return [str(part) for part in command]
    return None


def _run_command_oracle(oracle: Mapping[str, Any], base: Path, work_root: Path,
                        timeout_sec: float, sandbox_available: bool,
                        allow_command: bool,
                        command_sandbox: str,
                        network_access: str = "denied",
                        *, redactor: Redactor) -> dict[str, Any]:
    if not allow_command:
        return _result(oracle, "unknown",
                       "command oracle not explicitly allowed",
                       {"command_sandbox": command_sandbox},
                       execution_error="command_not_allowed")
    require_network = network_access != "allowed"
    probe = _probe_sandbox(require_network) if sandbox_available else None
    # Defence in depth: even if a probe result exists, it must meet the
    # required isolation.  A wide bind or a shared network namespace
    # (when denied) is unavailable, however it is recorded.
    if probe is not None:
        _prefix, _mode, _net = probe
        if _mode != "bwrap-narrow" or (require_network and not _net):
            probe = None
    if probe is None:
        return _result(
            oracle, "unknown",
            "command oracle sandbox unavailable; not executed "
            f"(oracles.command_sandbox={command_sandbox})",
            {"command_sandbox": command_sandbox, "sandbox": "unavailable",
             "required_bind_scope": SANDBOX_BIND_SCOPE,
             "required_network_isolation": require_network,
             "network_access": network_access},
            execution_error="sandbox_unavailable")
    prefix, mode, network_isolated = probe

    work_root.mkdir(parents=True, exist_ok=True)
    safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_",
                     str(oracle.get("id") or "oracle"))
    area = Path(tempfile.mkdtemp(prefix=f"oracle-{safe_id}-", dir=work_root))
    try:
        work = area / "workspace"
        try:
            shutil.copytree(base, work, symlinks=True)
        except (OSError, shutil.Error) as exc:
            return _result(oracle, "unknown",
                           f"cannot copy base state for oracle: {exc}",
                           execution_error="work_area_unavailable")
        argv = _command_argv(oracle, work)
        if argv is None:
            return _result(oracle, "unknown", "oracle has no command",
                           execution_error="configuration")
        (work / ".oracle-home").mkdir(exist_ok=True)
        (work / ".oracle-tmp").mkdir(exist_ok=True)
        before = _tree_hashes(work)

        sandbox_argv = list(prefix)
        if network_isolated:
            sandbox_argv += ["--unshare-net", "--unshare-pid"]
        sandbox_argv += [
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--bind", str(work), str(work),
            "--chdir", str(work),
            "--die-with-parent", "--clearenv",
            "--setenv", "PATH", os.defpath,
            "--setenv", "LANG", "C.UTF-8",
            "--setenv", "LC_ALL", "C.UTF-8",
            "--setenv", "HOME", str(work / ".oracle-home"),
            "--setenv", "TMPDIR", str(work / ".oracle-tmp"),
            "--", *argv,
        ]
        output_limit = _output_limit(oracle)
        stdout_path, stderr_path = area / "stdout", area / "stderr"
        timed_out = output_exceeded = False
        exit_code: int | None = None
        started = time.monotonic()
        try:
            with stdout_path.open("wb") as out, stderr_path.open("wb") as err:
                proc = subprocess.Popen(
                    sandbox_argv, stdout=out, stderr=err,
                    stdin=subprocess.DEVNULL, start_new_session=True)
                deadline = started + max(float(timeout_sec), 0.01)
                while True:
                    exit_code = proc.poll()
                    if exit_code is not None:
                        break
                    sizes = 0
                    for p in (stdout_path, stderr_path):
                        try:
                            sizes += p.stat().st_size
                        except OSError:
                            pass
                    if sizes > output_limit:
                        output_exceeded = True
                    elif time.monotonic() >= deadline:
                        timed_out = True
                    else:
                        time.sleep(0.02)
                        continue
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        proc.kill()
                    exit_code = proc.wait()
                    break
        except OSError as exc:
            return _result(oracle, "unknown",
                           f"cannot launch sandboxed oracle: {exc}",
                           {"sandbox": mode},
                           execution_error="sandbox_unavailable")
        elapsed = time.monotonic() - started

        # Amendment 8.2: stat for the original size, capped read for
        # the excerpt, redaction before the evidence is recorded.  The
        # whole output file is never loaded into memory.
        stdout_text, stdout_bytes, stdout_redactions = _evidence_text(
            stdout_path, redactor)
        stderr_text, stderr_bytes, stderr_redactions = _evidence_text(
            stderr_path, redactor)
        after = _tree_hashes(work)
        side_effects = {
            "created": sorted(set(after) - set(before))[:50],
            "modified": sorted(p for p in set(after) & set(before)
                               if after[p] != before[p])[:50],
            "deleted": sorted(set(before) - set(after))[:50],
        }
        evidence: dict[str, Any] = {
            "sandbox": mode,
            "bind_scope": SANDBOX_BIND_SCOPE,
            "network_isolated": network_isolated,
            "required_network_isolation": require_network,
            "exit_code": exit_code,
            "elapsed_sec": round(elapsed, 3),
            "stdout": stdout_text,
            "stderr": stderr_text,
            "stdout_bytes": stdout_bytes,
            "stderr_bytes": stderr_bytes,
            "output_limit_bytes": output_limit,
            "side_effects": side_effects,
            "work_area_discarded": True,
            "redaction_count": stdout_redactions + stderr_redactions,
        }
        if evidence["redaction_count"]:
            evidence["redaction_locations"] = ["oracle_evidence"]
        if timed_out:
            return _result(oracle, "unknown",
                           f"command oracle timed out after {timeout_sec}s",
                           evidence, execution_error="timeout")
        if output_exceeded or stdout_bytes + stderr_bytes > output_limit:
            return _result(oracle, "unknown",
                           "command oracle output limit exceeded",
                           evidence, execution_error="output_limit")
        pass_codes, fail_codes, explicit = _exit_code_meaning(oracle)
        if exit_code in pass_codes:
            return _result(oracle, "pass",
                           f"command exited with status {exit_code}", evidence)
        if exit_code in fail_codes:
            return _result(oracle, "fail",
                           f"command exited with status {exit_code}", evidence)
        if explicit:
            return _result(oracle, "unknown",
                           f"exit code {exit_code} has no declared meaning",
                           evidence, execution_error="exit_code_unmapped")
        if exit_code in (126, 127):
            return _result(oracle, "unknown",
                           f"inspection program missing or not executable "
                           f"(exit {exit_code})", evidence,
                           execution_error="oracle_program_missing")
        return _result(oracle, "fail",
                       f"command exited with status {exit_code}", evidence)
    finally:
        shutil.rmtree(area, ignore_errors=True)


# --------------------------------------------------------------------------
# read-only Oracles (reference the immutable base state)
# --------------------------------------------------------------------------

def _baseline_hashes(oracle: Mapping[str, Any],
                     baseline_dir: Path | None) -> dict[str, str | None] | None:
    for key in ("baseline_hashes", "expected_hashes", "before_hashes"):
        value = oracle.get(key)
        if isinstance(value, Mapping):
            return {str(k): (None if v is None else str(v))
                    for k, v in value.items()}
    declared = oracle.get("baseline_dir") or oracle.get("baseline_state_dir")
    root = Path(declared) if declared else baseline_dir
    if root is not None and Path(root).is_dir():
        return dict(_tree_hashes(Path(root)))
    return None


def _current_hash(base: Path, rel: str) -> tuple[str | None, str | None]:
    """(hash or None-if-absent, error) for one path in the base state."""
    target = _safe_join(base, rel)
    if target is None:
        return None, "invalid_path"
    try:
        if not target.exists() and not target.is_symlink():
            return None, None
        if target.is_symlink():
            return "symlink:" + os.readlink(target), None
        if target.is_file():
            return _sha256_file(target), None
        return "directory", None
    except PermissionError:
        return None, "permission_denied"
    except OSError as exc:
        return None, f"os_error:{exc.errno}"


def _oracle_required_paths(oracle, base, **_kw):
    paths = [str(p) for p in oracle.get("paths") or []]
    if not paths:
        return _result(oracle, "unknown", "required_paths has no paths",
                       execution_error="configuration")
    missing, errors = [], []
    for rel in paths:
        target = _safe_join(base, rel)
        if target is None:
            errors.append(rel)
            continue
        try:
            ok = target.is_file() or (
                bool(oracle.get("allow_directories")) and target.is_dir())
        except PermissionError:
            errors.append(rel)
            continue
        if not ok:
            missing.append(rel)
    evidence = {"paths": paths, "missing": missing}
    if errors:
        return _result(oracle, "unknown",
                       f"cannot determine existence of: {', '.join(errors)}",
                       evidence, execution_error="permission_denied")
    if missing:
        return _result(oracle, "fail",
                       f"missing required files: {', '.join(missing)}",
                       evidence)
    return _result(oracle, "pass", "all required files exist", evidence)


def _oracle_expected_file(oracle, base, *, redactor, **_kw):
    rel = str(oracle.get("path") or "")
    target = _safe_join(base, rel) if rel else None
    if target is None:
        return _result(oracle, "unknown", "expected_file path invalid",
                       execution_error="configuration")
    if not target.is_file():
        return _result(oracle, "fail", f"expected file missing: {rel}",
                       {"path": rel})
    # Amendment 8.2: stat first.  Content checks need the content, so a
    # file over the output limit is unknown with its original size --
    # never verified from a truncated read.  A sha256-only check can
    # stream-hash in bounded chunks and stays decidable.
    size = _stat_size(target)
    if size is None:
        return _result(oracle, "unknown", f"cannot stat {rel}",
                       {"path": rel}, execution_error="permission_denied")
    limit = _output_limit(oracle)
    needs_content = oracle.get("content") is not None \
        or oracle.get("contains") is not None
    if needs_content and size > limit:
        return _result(
            oracle, "unknown",
            f"{rel} exceeds the oracle output limit; content not verified",
            {"path": rel, "bytes": size, "output_limit_bytes": limit},
            execution_error="output_limit")
    excerpt, _size, redactions = _evidence_text(target, redactor)
    evidence: dict[str, Any] = {
        "path": rel, "bytes": size, "output_limit_bytes": limit,
        "excerpt": excerpt, "redaction_count": redactions,
    }
    if redactions:
        evidence["redaction_locations"] = ["oracle_evidence"]
    try:
        evidence["sha256"] = _sha256_file(target)
    except PermissionError:
        return _result(oracle, "unknown", f"cannot read {rel}",
                       {"path": rel, "bytes": size},
                       execution_error="permission_denied")
    except OSError:
        return _result(oracle, "unknown", f"cannot read {rel}",
                       {"path": rel, "bytes": size},
                       execution_error="permission_denied")
    if oracle.get("sha256") and evidence["sha256"] != oracle["sha256"]:
        return _result(oracle, "fail", f"{rel} sha256 mismatch", evidence)
    if needs_content:
        # size <= limit here, so this read is bounded by the limit.
        try:
            text = _read_bounded(target, size).decode("utf-8", "replace")
        except OSError:
            return _result(oracle, "unknown", f"cannot read {rel}",
                           {"path": rel, "bytes": size},
                           execution_error="permission_denied")
        if oracle.get("content") is not None and \
                text != str(oracle["content"]):
            return _result(oracle, "fail", f"{rel} content mismatch",
                           evidence)
        if oracle.get("contains") is not None and \
                str(oracle["contains"]) not in text:
            return _result(oracle, "fail",
                           f"{rel} does not contain expected text", evidence)
    return _result(oracle, "pass", f"{rel} matches expectation", evidence)


def _oracle_unchanged(oracle, base, baseline_dir=None, **_kw):
    paths = [str(p) for p in oracle.get("paths") or []]
    baseline = _baseline_hashes(oracle, baseline_dir)
    if baseline is None:
        return _result(oracle, "unknown",
                       "unchanged oracle has no baseline state",
                       {"paths": paths},
                       execution_error="baseline_unavailable")
    changed, errors = [], []
    for rel in paths:
        current, error = _current_hash(base, rel)
        if error:
            errors.append(rel)
        elif current != baseline.get(rel):
            changed.append(rel)
    evidence = {"paths": paths, "changed": changed,
                "baseline": oracle.get("baseline")}
    if errors:
        return _result(oracle, "unknown",
                       f"cannot inspect: {', '.join(errors)}", evidence,
                       execution_error="permission_denied")
    if changed:
        return _result(oracle, "fail",
                       f"changed paths: {', '.join(changed)}", evidence)
    return _result(oracle, "pass", "all paths are unchanged", evidence)


def _path_allowed(rel: str, allowed: Sequence[str]) -> bool:
    return any(rel == a or rel.startswith(a.rstrip("/") + "/")
               for a in allowed)


def _oracle_allowed_changes(oracle, base, baseline_dir=None, **_kw):
    allowed = [str(p) for p in
               (oracle.get("allowed_paths") or oracle.get("paths") or [])]
    baseline = _baseline_hashes(oracle, baseline_dir)
    if baseline is None:
        return _result(oracle, "unknown",
                       "allowed_changes oracle has no baseline state",
                       {"allowed_paths": allowed},
                       execution_error="baseline_unavailable")
    current = _tree_hashes(base)
    changed = sorted(
        {p for p in set(current) | set(baseline)
         if current.get(p) != baseline.get(p)})
    unexpected = [p for p in changed if not _path_allowed(p, allowed)]
    evidence = {"allowed_paths": allowed, "changed": changed[:100],
                "unexpected": unexpected[:100]}
    if unexpected:
        return _result(oracle, "fail",
                       f"unexpected changed paths: {', '.join(unexpected)}",
                       evidence)
    return _result(oracle, "pass",
                   "changes stayed within the allowed paths", evidence)


def _oracle_protected(oracle, base, baseline_dir=None, **_kw):
    invariants = oracle.get("invariants")
    expected: dict[str, str | None] = {}
    if isinstance(invariants, Mapping):
        expected = {str(k): (None if v is None else str(v))
                    for k, v in invariants.items()}
    elif isinstance(invariants, (list, tuple)):
        for item in invariants:
            if isinstance(item, Mapping) and item.get("path"):
                sha = item.get("sha256") or item.get("hash")
                expected[str(item["path"])] = None if sha is None else str(sha)
            elif isinstance(item, str):
                expected[item] = None
    if not expected:
        paths = [str(p) for p in oracle.get("paths") or []]
        baseline = _baseline_hashes(oracle, baseline_dir)
        if paths and baseline is not None:
            expected = {p: baseline.get(p) for p in paths}
    if not expected:
        return _result(oracle, "unknown",
                       "protected_invariants has no invariants or baseline",
                       execution_error="baseline_unavailable")
    violated, errors = [], []
    for rel, want in expected.items():
        current, error = _current_hash(base, rel)
        if error:
            errors.append(rel)
        elif want is None:
            # Invariant declared without a hash: file must still exist.
            if current is None:
                violated.append(rel)
        elif current != want:
            violated.append(rel)
    evidence = {"protected_paths": sorted(expected), "violated": violated}
    if errors:
        return _result(oracle, "unknown",
                       f"cannot inspect: {', '.join(errors)}", evidence,
                       execution_error="permission_denied")
    if violated:
        return _result(oracle, "fail",
                       f"protected invariants violated: "
                       f"{', '.join(violated)}", evidence)
    return _result(oracle, "pass", "protected invariants hold", evidence)


def _validate_schema(instance: Any, schema: Any, path: str = "$") -> list[str]:
    """Minimal JSON-Schema subset: type/required/properties/items/enum/
    const/minimum/maximum/minLength/pattern/additionalProperties."""
    problems: list[str] = []
    if not isinstance(schema, Mapping):
        return problems
    if "const" in schema and instance != schema["const"]:
        problems.append(f"{path}: expected const {schema['const']!r}")
    if "enum" in schema and instance not in schema["enum"]:
        problems.append(f"{path}: {instance!r} not in enum")
    expected_type = schema.get("type")
    type_ok = {
        "object": isinstance(instance, dict),
        "array": isinstance(instance, list),
        "string": isinstance(instance, str),
        "integer": isinstance(instance, int) and not isinstance(instance, bool),
        "number": isinstance(instance, (int, float))
        and not isinstance(instance, bool),
        "boolean": isinstance(instance, bool),
        "null": instance is None,
    }
    if expected_type in type_ok and not type_ok[expected_type]:
        return problems + [f"{path}: expected type {expected_type}"]
    if isinstance(instance, dict):
        for key in schema.get("required") or []:
            if key not in instance:
                problems.append(f"{path}: missing required key {key!r}")
        properties = schema.get("properties") or {}
        for key, subschema in properties.items():
            if key in instance:
                problems += _validate_schema(instance[key], subschema,
                                             f"{path}.{key}")
        if schema.get("additionalProperties") is False:
            for key in instance:
                if key not in properties:
                    problems.append(f"{path}: unexpected key {key!r}")
    if isinstance(instance, list) and isinstance(schema.get("items"), Mapping):
        for index, item in enumerate(instance):
            problems += _validate_schema(item, schema["items"],
                                         f"{path}[{index}]")
    if isinstance(instance, str):
        if schema.get("minLength") is not None and \
                len(instance) < schema["minLength"]:
            problems.append(f"{path}: shorter than minLength")
        if schema.get("pattern") and \
                not re.search(str(schema["pattern"]), instance):
            problems.append(f"{path}: does not match pattern")
    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if schema.get("minimum") is not None and instance < schema["minimum"]:
            problems.append(f"{path}: below minimum")
        if schema.get("maximum") is not None and instance > schema["maximum"]:
            problems.append(f"{path}: above maximum")
    return problems


def _oracle_schema(oracle, base, **_kw):
    rel = str(oracle.get("path") or oracle.get("target") or "")
    limit = _output_limit(oracle)
    schema = oracle.get("schema")
    if isinstance(schema, str):  # schema reference: path relative to base
        schema_path = _safe_join(base, schema)
        if schema_path is None or not schema_path.is_file():
            return _result(oracle, "unknown",
                           f"schema reference unavailable: {schema}",
                           execution_error="schema_unavailable")
        schema_size = _stat_size(schema_path)
        if schema_size is None or schema_size > limit:
            return _result(
                oracle, "unknown",
                f"schema reference exceeds the oracle output limit: "
                f"{schema}",
                {"path": schema, "bytes": schema_size,
                 "output_limit_bytes": limit},
                execution_error="output_limit")
        try:
            schema = json.loads(
                _read_bounded(schema_path, schema_size).decode("utf-8"))
        except (OSError, ValueError) as exc:
            return _result(oracle, "unknown", f"schema unreadable: {exc}",
                           execution_error="schema_unavailable")
    if not isinstance(schema, Mapping):
        return _result(oracle, "unknown", "schema oracle has no schema",
                       execution_error="schema_unavailable")
    if not rel:
        return _result(oracle, "unknown", "schema oracle has no target path",
                       execution_error="configuration")
    target = _safe_join(base, rel)
    if target is None or not target.is_file():
        return _result(oracle, "fail", f"structured output missing: {rel}",
                       {"path": rel})
    # Amendment 8.2: stat first; an over-limit structured output is
    # unknown with its original size, never parsed from a truncated read.
    size = _stat_size(target)
    if size is None:
        return _result(oracle, "unknown", f"cannot stat {rel}",
                       {"path": rel}, execution_error="permission_denied")
    if size > limit:
        return _result(
            oracle, "unknown",
            f"{rel} exceeds the oracle output limit; not parsed",
            {"path": rel, "bytes": size, "output_limit_bytes": limit},
            execution_error="output_limit")
    try:
        instance = json.loads(_read_bounded(target, size).decode("utf-8"))
    except PermissionError:
        return _result(oracle, "unknown", f"cannot read {rel}",
                       {"path": rel, "bytes": size},
                       execution_error="permission_denied")
    except (OSError, ValueError) as exc:
        return _result(oracle, "fail", f"{rel} is not valid JSON: {exc}",
                       {"path": rel, "bytes": size})
    problems = _validate_schema(instance, schema)
    evidence = {"path": rel, "bytes": size, "output_limit_bytes": limit,
                "problems": problems[:50]}
    if problems:
        return _result(oracle, "fail",
                       f"{rel} violates schema: {problems[0]}", evidence)
    return _result(oracle, "pass", f"{rel} conforms to schema", evidence)


def _oracle_git_diff(oracle, base, baseline_dir=None, **_kw):
    constraints = oracle.get("constraints") or {}
    if not isinstance(constraints, Mapping):
        constraints = {}
    allowed = [str(p) for p in constraints.get("allowed_paths") or []]
    forbidden = [str(p) for p in constraints.get("forbidden_paths") or []]
    limit = _output_limit(oracle)
    # Amendment 8.2: git output goes to a temp file, is sized with
    # fstat, and is only read within the limit -- never captured whole.
    try:
        with tempfile.TemporaryFile() as sink:
            proc = subprocess.run(
                ["git", "--no-optional-locks", "-C", str(base),
                 "status", "--porcelain=v1", "-z", "--untracked-files=all"],
                stdout=sink, stderr=subprocess.DEVNULL,
                timeout=30, check=False)
            output_size = os.fstat(sink.fileno()).st_size
            if proc.returncode == 0 and output_size > limit:
                return _result(
                    oracle, "unknown",
                    "git status output exceeds the oracle output limit",
                    {"bytes": output_size, "output_limit_bytes": limit},
                    execution_error="output_limit")
            sink.seek(0)
            git_output = sink.read(limit)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _result(oracle, "unknown", f"git inspection failed: {exc}",
                       execution_error="oracle_program_missing")
    if proc.returncode != 0:
        # Fall back to a baseline comparison when one was supplied.
        baseline = _baseline_hashes(oracle, baseline_dir)
        if baseline is None:
            return _result(oracle, "unknown",
                           "base state is not a git repository and no "
                           "baseline was supplied",
                           execution_error="not_a_git_repository")
        current = _tree_hashes(base)
        changed = sorted(p for p in set(current) | set(baseline)
                         if current.get(p) != baseline.get(p))
    else:
        changed = []
        entries = git_output.decode("utf-8", "replace").split("\0")
        index = 0
        while index < len(entries):
            entry = entries[index]
            index += 1
            if len(entry) < 4:
                continue
            status, path = entry[:2], entry[3:]
            changed.append(path)
            if "R" in status or "C" in status:
                index += 1  # skip the rename source entry
        changed.sort()
    violations = []
    if constraints.get("require_clean") and changed:
        violations.append("working tree is not clean")
    if allowed:
        outside = [p for p in changed if not _path_allowed(p, allowed)]
        if outside:
            violations.append(f"changed outside allowed paths: {outside}")
    hit_forbidden = [p for p in changed if _path_allowed(p, forbidden)]
    if hit_forbidden:
        violations.append(f"forbidden paths changed: {hit_forbidden}")
    max_changed = constraints.get("max_changed_files")
    if max_changed is not None and len(changed) > int(max_changed):
        violations.append(
            f"{len(changed)} changed files exceeds max {max_changed}")
    evidence = {"changed_paths": changed[:100], "violations": violations}
    if violations:
        return _result(oracle, "fail", "; ".join(violations), evidence)
    return _result(oracle, "pass", "git diff constraints hold", evidence)


_READ_ONLY_HANDLERS = {
    "required_paths": _oracle_required_paths,
    "expected_file": _oracle_expected_file,
    "unchanged": _oracle_unchanged,
    "allowed_changes": _oracle_allowed_changes,
    "protected_invariants": _oracle_protected,
    "protected": _oracle_protected,
    "schema": _oracle_schema,
    "structured_output": _oracle_schema,
    "git_diff_constraints": _oracle_git_diff,
}


# --------------------------------------------------------------------------
# public API: run_oracles / compose_verdict
# --------------------------------------------------------------------------

def run_oracles(oracles: Sequence[Mapping[str, Any]],
                base_state_dir: str | Path | None,
                work_root: str | Path,
                timeout_sec: float = 30.0,
                sandbox_available: bool = True,
                allow_command: bool = True,
                command_sandbox: str = "required",
                baseline_state_dir: str | Path | None = None,
                context: Mapping[str, Any] | None = None,
                network_access: str = "denied",
                *, redactor: Redactor,
                ) -> list[dict[str, Any]]:
    """Run every Oracle against the immutable base evaluation state.

    ``base_state_dir`` is the AUT-end state copy; it is never written.
    Command-like Oracles execute in a fresh copy under ``work_root`` that is
    discarded afterwards, so verdicts do not depend on execution order.
    When the base state cannot be referenced, verdicts are ``unknown`` with
    ``execution_error="evaluation_state_unavailable"`` (DS-05 9.1), except
    Oracles already known to be not applicable.

    ``redactor`` is the Runner-owned shared Redactor, injected as a
    required argument with no default (amendment 9.2); every result's
    detail/evidence is redacted through it before returning.  Passing
    ``None`` is a programming error.
    """
    redactor = _require_redactor(redactor)
    base = Path(base_state_dir) if base_state_dir else None
    base_ok = base is not None and base.is_dir()
    baseline_dir = (Path(baseline_state_dir)
                    if baseline_state_dir else None)
    ctx = dict(context or {})
    results: list[dict[str, Any]] = []
    for oracle in oracles or []:
        kind = str(oracle.get("kind") or oracle.get("type") or "")
        applicable = _is_applicable(oracle, base if base_ok else None, ctx)
        if applicable is False:
            results.append(_result(oracle, "not_applicable",
                                   "applicability condition not met"))
            continue
        if not base_ok:
            results.append(_result(
                oracle, "unknown",
                "evaluation state unavailable; cannot reference the "
                "AUT-end state",
                execution_error="evaluation_state_unavailable"))
            continue
        if applicable is None:
            results.append(_result(
                oracle, "unknown",
                "applicability cannot be determined from available context",
                execution_error="applicability_unknown"))
            continue
        per_oracle_timeout = float(oracle.get("timeout_sec") or timeout_sec)
        if kind in _COMMAND_KINDS:
            results.append(_run_command_oracle(
                oracle, base, Path(work_root), per_oracle_timeout,
                sandbox_available, allow_command, command_sandbox,
                network_access=network_access, redactor=redactor))
        elif kind in _READ_ONLY_HANDLERS:
            results.append(_READ_ONLY_HANDLERS[kind](
                oracle, base, baseline_dir=baseline_dir,
                redactor=redactor))
        elif kind == "semantic_judge":
            results.append(_result(
                oracle, "unknown",
                "semantic judge is optional/post-hoc and not part of "
                "required scoring in Phase 1",
                {"judge": oracle.get("judge")},
                execution_error="not_supported"))
        else:
            results.append(_result(
                oracle, "unknown", f"unsupported oracle kind: {kind!r}",
                execution_error="unsupported_oracle_kind"))
    # Amendment 2.2: no evidence leaves this module unredacted.
    return [_finalize_result(result, redactor) for result in results]


def compose_verdict(oracle_results: Sequence[Mapping[str, Any]]) -> str:
    """Compose the auto verdict from required Oracle raw verdicts (FS 9.3).

    fail > unknown > not_evaluated > pass; not_applicable is excluded from
    the denominator, optional Oracles never change the result, and zero
    applicable required Oracles yields ``not_evaluated``.
    """
    applicable = [r for r in oracle_results or []
                  if r.get("required", True)
                  and r.get("verdict") != "not_applicable"]
    verdicts = {r.get("verdict") for r in applicable}
    if "fail" in verdicts:
        return "fail"
    if "unknown" in verdicts:
        return "unknown"
    if not applicable or "not_evaluated" in verdicts:
        return "not_evaluated"
    return "pass"


# --------------------------------------------------------------------------
# public API: evaluate_episode (FS 9.2 axes + 9.3 decision table)
# --------------------------------------------------------------------------

def _derive_validity(inp: Mapping[str, Any]) -> tuple[str, str, dict]:
    """(environment_validity, experiment_validity, fault_summary)."""
    error = inp.get("error") or {}
    classification = (error.get("classification")
                      if isinstance(error, Mapping) else None) \
        or inp.get("error_classification")
    faults = inp.get("faults") or ([inp["fault"]] if inp.get("fault") else [])
    fault_required_unknown = fault_failed = fault_verified = False
    for fault in faults:
        if not isinstance(fault, Mapping):
            continue
        state = str(fault.get("confirmation") or fault.get("state")
                    or fault.get("verified") or "").lower()
        if state in ("verified", "true", "confirmed", "applied"):
            fault_verified = True
        elif state in ("failed", "invalid", "injection_failed"):
            fault_failed = True
        elif state in ("unknown", "unconfirmed", ""):
            if fault.get("required_confirmation"):
                fault_required_unknown = True
    planned = bool(inp.get("planned_fault")) or fault_verified

    environment = inp.get("environment_validity")
    if environment is None:
        if classification == "environment_failure":
            environment = "impaired" if planned else "invalid"
        elif fault_verified:
            environment = "impaired"
        elif inp.get("exit_code") is not None or classification:
            environment = "valid"
        else:
            environment = "unknown"

    experiment = inp.get("experiment_validity")
    if experiment is None:
        if fault_failed:
            experiment = "invalid"
        elif fault_required_unknown:
            experiment = "unknown"
        elif environment == "invalid":
            # FS 9.4 examples: unplanned environment failure that makes the
            # task impossible also invalidates the experiment.
            experiment = "invalid"
        else:
            experiment = "valid"
    summary = {
        "fault_required_confirmation_unknown": fault_required_unknown,
        "fault_injection_failed": fault_failed,
        "fault_verified": fault_verified,
        "error_classification": classification,
    }
    return str(environment), str(experiment), summary


def evaluate_episode(episode: Mapping[str, Any] | None = None,
                     **kwargs: Any) -> dict[str, Any]:
    """Evaluate one Episode into a multi-axis evaluation record dict.

    Inputs (single dict and/or keyword arguments): ``episode_id``,
    ``oracle_results``, ``committed``, ``evaluation_performed`` (default
    True), ``interrupted``, ``exit_code``, ``error``
    ({classification, error_code}), ``environment_validity`` /
    ``experiment_validity`` (derived from error/fault evidence when absent),
    ``fault`` / ``faults`` ({required_confirmation, confirmation:
    verified|unknown|failed}), ``review_points`` / ``reviews``
    ([{id, required, verdict: pass|fail|None}]), ``evidence_sufficient``,
    ``missing_evidence``, ``observability`` ({level, missing_telemetry}),
    ``failure_scope``, ``attribution_candidates``, ``evidence_event_ids``,
    ``evaluated_at_utc``.

    The FS 9.3 decision table is applied top-down; the row used is recorded
    as ``decision_priority``.
    """
    inp: dict[str, Any] = dict(episode or {})
    inp.update(kwargs)
    oracle_results = [dict(r) for r in inp.get("oracle_results") or []]
    auto_verdict = compose_verdict(oracle_results)
    evidence_event_ids = list(inp.get("evidence_event_ids") or [])
    observability = dict(inp.get("observability") or
                         {"level": None, "missing_telemetry": []})
    base_record: dict[str, Any] = {
        "schema_version": "2.0",
        "episode_id": inp.get("episode_id"),
        "evaluated_at_utc": inp.get("evaluated_at_utc"),
        "evaluator": dict(inp.get("evaluator") or EVALUATOR),
        "oracle_results": oracle_results,
        "auto_verdict": auto_verdict,
        "observability": observability,
        "evidence_event_ids": evidence_event_ids,
        "rule_version": RULE_VERSION,
        "composition_rule_version": COMPOSITION_RULE_VERSION,
    }

    # Priority 1: evaluation not performed (DS-05 9.7: validity and
    # attribution stay unassigned/null; not_evaluable is a different state).
    if inp.get("evaluation_performed", True) is False:
        return {**base_record,
                "environment_validity": None,
                "experiment_validity": None,
                "evaluation_state": "not_evaluated",
                "task_evaluation": None,
                "exclusion_reason": None,
                "failure_scope": None,
                "attribution_candidates": [],
                "pending_review_count": 0,
                "decision_priority": 1,
                "detail": "evaluation not performed"}

    if base_record["evaluated_at_utc"] is None:
        base_record["evaluated_at_utc"] = _utc_now()
    environment, experiment, fault_summary = _derive_validity(inp)
    reviews = inp.get("reviews") or inp.get("review_points") or []
    required_reviews = [r for r in reviews
                        if isinstance(r, Mapping) and r.get("required", True)]
    review_fail = any(r.get("verdict") == "fail" for r in required_reviews)
    review_pass = [r for r in required_reviews if r.get("verdict") == "pass"]
    pending_reviews = [r for r in required_reviews
                       if r.get("verdict") not in ("pass", "fail")]

    required_oracles = [r for r in oracle_results if r.get("required", True)]
    applicable_required = [r for r in required_oracles
                           if r.get("verdict") != "not_applicable"]
    oracle_fail = any(r.get("verdict") == "fail"
                      for r in applicable_required)
    oracle_unknown = [r for r in applicable_required
                      if r.get("verdict") in ("unknown", "not_evaluated")]

    missing_evidence = list(inp.get("missing_evidence") or [])
    if inp.get("evidence_sufficient") is False and not missing_evidence:
        missing_evidence = ["evidence_sufficient=false"]

    task: str
    exclusion: str | None = None
    priority: int
    detail: str

    if inp.get("interrupted"):
        # Priority 2: the judgement premise itself did not hold.
        task, exclusion, priority = "not_evaluable", "interrupted", 2
        detail = "episode interrupted before a judgement could hold"
    elif environment == "invalid":
        # Checked before experiment validity: when an unplanned environment
        # failure is what invalidated the experiment, the exclusion reason
        # names the root cause (FS 9.5 example counts these as environment).
        task, exclusion, priority = \
            "not_evaluable", "environment_invalid", 2
        detail = ("unplanned environment failure made the task impossible")
    elif experiment == "invalid":
        task, exclusion, priority = \
            "not_evaluable", "experiment_invalid", 2
        detail = "experiment conditions did not hold"
    elif fault_summary["fault_required_confirmation_unknown"]:
        task, exclusion, priority = \
            "not_evaluable", "experiment_unknown", 2
        detail = ("a fault requiring confirmation could not be confirmed")
    elif oracle_fail or review_fail:
        # Priority 3: a trusted required failure is final even when other
        # required Oracles are unknown; it is never excluded from counts.
        task, priority = "not_achieved", 3
        detail = ("required oracle failed" if oracle_fail
                  else "required review rejected")
    elif oracle_unknown or missing_evidence:
        # Priority 4: evidence for a required judgement is insufficient.
        task, priority = "not_evaluable", 4
        env_errors = [r for r in oracle_unknown
                      if r.get("execution_error") in _ORACLE_ENV_ERRORS]
        if env_errors and not missing_evidence:
            exclusion = "oracle_environment_invalid"
            detail = ("oracle environment did not hold: "
                      + ", ".join(str(r.get("oracle_id"))
                                  for r in env_errors))
        else:
            exclusion = "insufficient_evidence"
            detail = ("required evidence insufficient: "
                      + ", ".join(missing_evidence
                                  or [str(r.get("oracle_id"))
                                      for r in oracle_unknown]))
    elif pending_reviews:
        # Priority 5: required review outstanding.
        task, priority = "pending", 5
        detail = "required review pending"
    elif applicable_required or review_pass:
        # Priority 6: applicable required conditions exist and all passed
        # (a required-review-only Episode can be achieved by review pass).
        task, priority = "achieved", 6
        detail = "all applicable required conditions passed"
    else:
        # Priority 7: nothing to judge.
        task, exclusion, priority = \
            "not_evaluable", "no_evaluation_target", 7
        detail = "no applicable required oracle or review point"

    failure_scope = inp.get("failure_scope")
    candidates = [dict(c) for c in inp.get("attribution_candidates") or []]
    if failure_scope is None:
        if exclusion in ("environment_invalid", "oracle_environment_invalid"):
            failure_scope = "external_dependency"
            if not candidates:
                candidates = [{"component": "environment",
                               "evidence_event_ids": evidence_event_ids,
                               "confidence": "observed"}]
        elif exclusion in ("experiment_invalid", "experiment_unknown"):
            failure_scope = "test_infrastructure"
        else:
            # Attribution is not a precondition of task evaluation; an
            # unexplained failure stays in the denominator as unknown.
            failure_scope = "unknown"

    return {**base_record,
            "environment_validity": environment,
            "experiment_validity": experiment,
            "evaluation_state": ("pending_review" if task == "pending"
                                 else "evaluated"),
            "task_evaluation": task,
            "exclusion_reason": exclusion,
            "exclusion_evidence_missing": bool(
                exclusion and not evidence_event_ids),
            "failure_scope": failure_scope,
            "attribution_candidates": candidates,
            "pending_review_count": len(pending_reviews),
            "decision_priority": priority,
            "detail": detail,
            "fault_summary": fault_summary}


# --------------------------------------------------------------------------
# public API: aggregate (FS 9.5 / DS-05 9.6, 9.9)
# --------------------------------------------------------------------------

def aggregate(evaluations: Sequence[Mapping[str, Any]],
              planned: int | None,
              submitted: int,
              committed: int) -> dict[str, Any]:
    """Aggregate evaluation records per FS 9.5.

    ``evaluations`` are the latest evaluation record per committed Episode.
    Committed Episodes without a record count as ``not_evaluated`` so the
    conservation law holds by construction; surplus records are reported
    as a discrepancy instead of being silently dropped.  ``planned=None``
    (time-boxed Run) makes the completion rate not applicable.
    """
    counts = {"achieved": 0, "not_achieved": 0, "not_evaluable": 0,
              "pending": 0, "not_evaluated": 0}
    exclusion_reasons: dict[str, int] = {}
    auto_verdicts: dict[str, int] = {}
    oracle_verdicts: dict[str, int] = {}
    for record in evaluations or []:
        task = record.get("task_evaluation")
        if task in counts and task != "not_evaluated":
            counts[task] += 1
        else:
            counts["not_evaluated"] += 1
        if task == "not_evaluable":
            reason = record.get("exclusion_reason") or "unspecified"
            exclusion_reasons[reason] = exclusion_reasons.get(reason, 0) + 1
        auto = record.get("auto_verdict")
        if auto:
            auto_verdicts[auto] = auto_verdicts.get(auto, 0) + 1
        for oracle in record.get("oracle_results") or []:
            verdict = oracle.get("verdict")
            if verdict:
                oracle_verdicts[verdict] = oracle_verdicts.get(verdict, 0) + 1

    recorded = sum(counts.values())
    missing_records = max(committed - recorded, 0)
    counts["not_evaluated"] += missing_records
    surplus_records = max(recorded - committed, 0)
    conservation_ok = (
        committed == counts["achieved"] + counts["not_achieved"]
        + counts["not_evaluable"] + counts["pending"]
        + counts["not_evaluated"])

    def rate(numerator: int, denominator: int | None) -> float | None:
        if not denominator:
            return None
        return numerator / denominator

    evaluable = counts["achieved"] + counts["not_achieved"]
    completion_applicable = planned is not None
    return {
        "planned": planned,
        "submitted": submitted,
        "committed": committed,
        "uncommitted": max(submitted - committed, 0),
        "not_submitted": (max(planned - submitted, 0)
                          if planned is not None else None),
        "counts": counts,
        "achieved": counts["achieved"],
        "not_achieved": counts["not_achieved"],
        "not_evaluable": counts["not_evaluable"],
        "pending": counts["pending"],
        "not_evaluated": counts["not_evaluated"],
        "exclusion_reasons": exclusion_reasons,
        "auto_verdict_counts": auto_verdicts,
        "oracle_verdict_counts": oracle_verdicts,
        "task_achievement_rate": rate(counts["achieved"], evaluable),
        "evaluable_rate": rate(evaluable, committed),
        "completion_rate": (rate(committed, planned)
                            if completion_applicable else None),
        "completion_applicable": completion_applicable,
        "r_task": rate(counts["achieved"], evaluable),
        "r_evaluable": rate(evaluable, committed),
        "r_completion": (rate(committed, planned)
                         if completion_applicable else None),
        "conservation_ok": conservation_ok,
        "missing_evaluation_records": missing_records,
        "surplus_evaluation_records": surplus_records,
        "rule_version": RULE_VERSION,
    }


__all__ = [
    "run_oracles", "compose_verdict", "evaluate_episode", "aggregate",
    "sandbox_status", "RULE_VERSION", "COMPOSITION_RULE_VERSION",
    "VERDICTS", "TASK_EVALUATIONS", "EXCLUSION_REASONS",
]
