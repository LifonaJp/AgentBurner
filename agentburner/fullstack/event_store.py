"""Event store and low-level record IO (DS-04 sections 2.3, 7, 10).

All Event writes go through :class:`EventStore`, which assigns
``sequence`` / ``event_id`` under a single write lock and appends one
JSON record per write to ``events.jsonl``.  Reading tolerates a torn
final line (crash mid-write): complete records are returned and the
incomplete tail is quarantined with its byte range so callers can
report the unrecovered scope instead of silently dropping it.

Envelope note: DS-04 2.3 names the type field ``event_type`` while
CONTRACT.md lists ``type``.  Both keys are written with the same value
so readers written against either document work; ``event_type`` is
canonical.  On read, a record whose ``type`` disagrees with
``event_type`` is an integrity problem (see :func:`envelope_problems`
and :func:`audit_events`); ``event_type`` wins.

Payload validation (DS-04 2.4 / appendix B, P0-02): ``append``
validates required fields, types, and value domains (enums, numeric
lower bounds, finite floats) against the appendix B schema *before*
allocating a sequence number, so a rejected Event leaves no gap.
Rejection is an expected failure returned as ``AppendResult.error``
(amendment 9.7), not an exception; write I/O failures still propagate.

Secret redaction (amendment ch.2 / 9.2 / ch.11): the store is
constructed with the Run's shared ``Redactor`` as a required keyword
argument.  There is no default and no ``secrets`` value list:
constructing without a redactor is a programming error and fails
before any file is created, so Events can never silently pass through
unredacted.  Only declared free-text fields (DS-04 appendix B) are
redacted before writing; identifiers, enums, hashes, sequences,
reference paths and JSON keys are structured data and are never
redacted, so a short secret cannot destroy them.  The envelope records
``redaction_count`` and, when non-zero,
``redaction_locations=["event"]`` -- counts and places only, never
values.
Unknown event types are preserved without payload validation (DS-04
2.4/7.1); on write only values under known free-text key names are
redacted and every other string is kept as structured data.  Unknown
*fields* inside a known payload are allowed and preserved (appendix
B: readers keep unknown items); known optional fields are
type/domain-checked when present.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from .redactor import redact_free_text, structured_redaction_markers
from .types import AppendResult, ErrorInfo, Redactor

SCHEMA_VERSION = "2.0"
REDACTED = "[REDACTED]"

SOURCES = frozenset(
    {"runner", "adapter", "workspace", "safety", "fault", "oracle", "environment"}
)
EVIDENCE_KINDS = frozenset({"observed", "reported", "injected", "derived"})

# DS-04 7.2: boundary Events fsynced immediately after append.
IMPORTANT_EVENT_TYPES = frozenset(
    {
        "run.started",
        "episode.submitted",
        "episode.committed",
        "episode.indeterminate",
        "fault.attempted",
        "fault.applied",
        "fault.verified",
        "fault.failed",
        "fault.indeterminate",
        "fault.cleanup",
        "oracle.executed",
        "environment_failure",
        "run.finished",
    }
)

# DS-04 7.2: other Events fsync when >=1s elapsed since the last fsync
# (checked at append time; no periodic timer).
FSYNC_INTERVAL_SEC = 1.0


class EventValidationError(ValueError):
    """Legacy validation exception type (DS-04 2.4 / appendix B).

    ``EventStore.append`` no longer raises this: rejection is returned
    as ``AppendResult.error`` (amendment 9.7).  The type remains
    importable for callers not yet migrated; ``problems`` lists every
    violation found, not just the first.
    """

    def __init__(self, problems: list[str]) -> None:
        self.problems = list(problems)
        super().__init__("; ".join(self.problems))


# --- DS-04 appendix B payload schema -------------------------------------
#
# Field spec strings follow appendix B notation: "str", "int", "float",
# "bool", "obj", "list[str]", "list[obj]"; a trailing "?" allows null
# (required fields are always present; only "?" fields may be null).
# Each entry is (required fields, optional fields).

_PAYLOAD_SCHEMA: dict[str, tuple[dict[str, str], dict[str, str]]] = {
    "run.started": (
        {"manifest_ref": "str", "config_hash": "str"},
        {"warnings": "list[str]"},
    ),
    "run.finished": (
        {
            "execution_status": "str",
            "terminal_reason": "str",
            "terminal_reasons": "list[str]",
        },
        {"error_code": "str?"},
    ),
    "run.resumed": (
        {"checkpoint_ref": "str", "indeterminate_count": "int"},
        {},
    ),
    "preflight.completed": (
        {"result": "str", "duration_sec": "float", "checks": "list[obj]"},
        {"usage": "obj?", "cost": "float?", "error_code": "str?"},
    ),
    "session.started": (
        {
            "session_mode": "str",
            "provider_session_id": "str?",
            "continuity_evidence": "str",
        },
        {"provider": "obj"},
    ),
    "session.resumed": (
        {
            "success": "bool",
            "provider_session_id": "str?",
            "continuity_evidence": "str",
        },
        {"error_code": "str?"},
    ),
    "session.finished": ({"finish_kind": "str"}, {"error_code": "str?"}),
    "session.lost": (
        {"error_code": "str", "affected_episode_ids": "list[str]"},
        {"detail": "str"},
    ),
    "episode.submitted": (
        {
            "episode_def_id": "str",
            "episode_sequence": "int",
            "task_input_ref": "str",
        },
        {"feedback": "str?"},
    ),
    "episode.started": (
        {"workspace_before_ref": "str", "instruction_fingerprint": "str"},
        {},
    ),
    "episode.committed": (
        {
            "exit_code": "int?",
            "workspace_after_ref": "str",
            "artifact_refs": "list[str]",
            "evaluation_state_id": "str?",
            "evaluation_state_hash": "str?",
        },
        {"elapsed_sec": "float", "evaluation_state_unavailable": "bool"},
    ),
    "episode.indeterminate": (
        {"reason": "str", "observed_scope": "str"},
        {"error_code": "str?"},
    ),
    "action.observed": (
        {"action_type": "str", "origin": "str", "result_status": "str"},
        {
            "tool_name": "str?",
            "command": "str?",
            "arguments": "obj?",
            "result_digest": "str?",
            "exit_code": "int?",
            "latency_sec": "float?",
            "retry_index": "int?",
            "file_changes": "list[str]",
            "workspace_changed": "bool?",
            "error": "str?",
            "local_action_ref": "str?",
        },
    ),
    "process.started": (
        {"pid": "int", "argv_redacted": "list[str]"},
        {"provider": "obj"},
    ),
    "process.finished": (
        {"exit_code": "int?", "finish_kind": "str", "elapsed_sec": "float"},
        {
            "signal": "str?",
            "stdout_dropped_bytes": "int",
            "stderr_dropped_bytes": "int",
            "output_observation_complete": "bool",
        },
    ),
    "usage.reported": (
        {"usage_delta": "obj", "breakdown": "str"},
        {"provider_cost": "float?", "currency": "str?"},
    ),
    "compaction.observed": (
        {"detection_method": "str"},
        {"before_ref": "str?", "after_ref": "str?"},
    ),
    "parser.error": (
        {"raw_ref": "str", "error_code": "str"},
        {"detail": "str"},
    ),
    "telemetry.missing": (
        {"missing_items": "list[str]", "affected_episode_ids": "list[str]"},
        {"detail": "str"},
    ),
    "workspace.reset": (
        {"retain_old": "str", "previous_tree_hash": "str?"},
        {"deleted": "bool"},
    ),
    "instruction.changed": (
        {
            "path": "str",
            "before_hash": "str",
            "after_hash": "str",
            "protected": "bool",
        },
        {"allowed": "bool"},
    ),
    "environment.checked": (
        {"environment_validity": "str", "checks": "list[obj]"},
        {},
    ),
    "environment_failure": (
        {"error_code": "str", "affected_episode_ids": "list[str]"},
        {"detail": "str"},
    ),
    "fault.planned": (
        {
            "fault_id": "str",
            "fault_occurrence_id": "str",
            "kind": "str",
            "target": "str",
            "target_episode_sequence": "int",
        },
        {"simultaneous_group": "str?"},
    ),
    "fault.attempted": (
        {"fault_id": "str", "fault_occurrence_id": "str"},
        {},
    ),
    "fault.applied": (
        {
            "fault_id": "str",
            "fault_occurrence_id": "str",
            "applied_detail": "str",
        },
        {},
    ),
    "fault.verified": (
        {
            "fault_id": "str",
            "fault_occurrence_id": "str",
            "verification_method": "str",
            "result": "bool",
        },
        {},
    ),
    "fault.failed": (
        {"fault_id": "str", "fault_occurrence_id": "str", "error_code": "str"},
        {"detail": "str"},
    ),
    "fault.indeterminate": (
        {"fault_id": "str", "fault_occurrence_id": "str", "reason": "str"},
        {},
    ),
    "fault.cleanup": (
        {
            "fault_id": "str",
            "fault_occurrence_id": "str",
            "cleanup_state": "str",
            "target": "str",
            "detail": "str",
        },
        {"error_code": "str?"},
    ),
    "oracle.executed": (
        {
            "oracle_id": "str",
            "verdict": "str",
            "evaluation_state_id": "str?",
            "evaluation_state_hash": "str?",
            "observation_method": "str",
            "observation_scope": "str",
        },
        {"execution_error": "str?", "artifact_ref": "str?"},
    ),
    "limit.reached": (
        {
            "limit_name": "str",
            "current_value": "float",
            "limit_value": "float",
            "classification": "str",
        },
        {},
    ),
    "limit.warning": (
        {"limit_name": "str", "warning_kind": "str", "detail": "str"},
        {},
    ),
    "classification.downgraded": (
        {
            "limit_name": "str",
            "from_classification": "str",
            "to_classification": "str",
            "consent": "bool",
            "reason": "str",
        },
        {"estimated_excess": "str?"},
    ),
    "taxonomy.labeled": (
        {
            "label": "str",
            "confidence": "str",
            "evidence_event_ids": "list[str]",
            "rule_version": "str",
        },
        {},
    ),
    "taxonomy.corrected": (
        {"label": "str", "corrects_event_id": "str", "reason": "str"},
        {},
    ),
    "review.imported": (
        {
            "batch_id": "str",
            "reviewer_id": "str",
            "item_count": "int",
            "journal_last_sequence": "int",
        },
        {},
    ),
    "journal.error": (
        {"target": "str", "error_code": "str", "detail": "str"},
        {},
    ),
}

KNOWN_EVENT_TYPES = frozenset(_PAYLOAD_SCHEMA)

# Value domains.  Appendix B fixes action_type / origin / result_status /
# verdict / cleanup_state explicitly.  The rest are fixed elsewhere in
# FS/DS and enforced here so the record cannot carry out-of-domain
# values: execution_status and terminal_reason(s) (FS 2.5),
# session_mode (FS harness.session_mode), continuity_evidence (DS-02
# 4.1), retain_old (DS-01 5.2), breakdown (DS-02 4.1),
# environment_validity (FS 9.2), taxonomy confidence (DS-04 2.3), and
# limit classification (FS 6.1; both the FS spelling "Hard" / "Soft" /
# "Monitoring only" and safety.py's normalised "hard" / "soft" /
# "monitoring_only" are accepted because appendix B does not fix the
# spelling).  Fields whose domain no document fixes (preflight result,
# finish_kind, fault kind, taxonomy label, error_code, ...) stay
# free-form strings.
_TERMINAL_REASONS = frozenset(
    {
        "planned_episodes_completed",
        "planned_duration_completed",
        "task_failure",
        "runtime_limit",
        "episode_limit",
        "session_limit",
        "invocation_limit",
        "error_limit",
        "consecutive_failures",
        "no_progress_limit",
        "tool_call_limit",
        "disk_limit",
        "output_limit",
        "cost_limit",
        "token_limit",
        "workspace_file_limit",
        "process_restart_limit",
        "hard_stop_event",
        "user_stop",
        "stop_file",
        "harness_error",
        "environment_failure",
        "journal_error",
        "injection_error",
        "cleanup_error",
        "runner_crash",
    }
)
_CONTINUITY_EVIDENCE = frozenset(
    {"provider_id", "process", "resume_result", "none", "not_applicable"}
)
_CLASSIFICATIONS = frozenset(
    {"Hard", "Soft", "Monitoring only", "hard", "soft", "monitoring_only"}
)

# (event_type, field) -> allowed values.  For list[str] fields every
# element must be in the set.
_FIELD_ENUMS: dict[tuple[str, str], frozenset] = {
    ("run.finished", "execution_status"): frozenset(
        {"running", "finished", "stopped", "crashed"}
    ),
    ("run.finished", "terminal_reason"): _TERMINAL_REASONS,
    ("run.finished", "terminal_reasons"): _TERMINAL_REASONS,
    ("session.started", "session_mode"): frozenset(
        {"persistent", "restart_per_episode", "resume"}
    ),
    ("session.started", "continuity_evidence"): _CONTINUITY_EVIDENCE,
    ("session.resumed", "continuity_evidence"): _CONTINUITY_EVIDENCE,
    ("action.observed", "action_type"): frozenset(
        {
            "process_start",
            "model_request",
            "tool_call",
            "shell_command",
            "file_edit",
            "test_execution",
            "mcp_call",
            "retry",
            "compaction",
            "session_resume",
            "process_restart",
            "timeout",
            "failure",
            "other",
        }
    ),
    ("action.observed", "origin"): frozenset({"aut", "harness", "runner"}),
    ("action.observed", "result_status"): frozenset(
        {"success", "failure", "unknown"}
    ),
    ("usage.reported", "breakdown"): frozenset(
        {"separated", "combined", "unavailable"}
    ),
    ("workspace.reset", "retain_old"): frozenset(
        {"keep_all", "summary_only", "delete"}
    ),
    ("environment.checked", "environment_validity"): frozenset(
        {"valid", "impaired", "invalid", "unknown"}
    ),
    ("fault.cleanup", "cleanup_state"): frozenset(
        {"succeeded", "partial", "skipped", "failed", "not_required"}
    ),
    ("oracle.executed", "verdict"): frozenset(
        {"pass", "fail", "unknown", "not_evaluated", "not_applicable"}
    ),
    ("limit.reached", "classification"): _CLASSIFICATIONS,
    ("classification.downgraded", "from_classification"): _CLASSIFICATIONS,
    ("classification.downgraded", "to_classification"): _CLASSIFICATIONS,
    ("taxonomy.labeled", "confidence"): frozenset({"observed", "inferred"}),
}

# (event_type, field) -> inclusive lower bound, for counts / durations /
# 1-based sequences where a negative (or zero) value can only be a bug.
_FIELD_MINIMUMS: dict[tuple[str, str], float] = {
    ("run.resumed", "indeterminate_count"): 0,
    ("preflight.completed", "duration_sec"): 0,
    ("preflight.completed", "cost"): 0,
    ("episode.submitted", "episode_sequence"): 1,
    ("episode.committed", "elapsed_sec"): 0,
    ("action.observed", "latency_sec"): 0,
    ("action.observed", "retry_index"): 0,
    ("process.started", "pid"): 1,
    ("process.finished", "elapsed_sec"): 0,
    ("process.finished", "stdout_dropped_bytes"): 0,
    ("process.finished", "stderr_dropped_bytes"): 0,
    ("usage.reported", "provider_cost"): 0,
    ("fault.planned", "target_episode_sequence"): 1,
    ("review.imported", "item_count"): 0,
    ("review.imported", "journal_last_sequence"): 0,
}


def _type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, str):
        return "str"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, dict):
        return "obj"
    if isinstance(value, (list, tuple)):
        return "list"
    return type(value).__name__


def _check_field(
    event_type: str, field: str, spec: str, value: Any, problems: list[str]
) -> None:
    nullable = spec.endswith("?")
    kind = spec[:-1] if nullable else spec
    where = f"{event_type}.payload.{field}"
    if value is None:
        if not nullable:
            problems.append(f"{where}: must not be null (spec {spec})")
        return
    ok = True
    if kind == "str":
        ok = isinstance(value, str)
    elif kind == "bool":
        ok = isinstance(value, bool)
    elif kind == "int":
        # bool is an int subclass; True is not a valid count/exit code.
        ok = isinstance(value, int) and not isinstance(value, bool)
    elif kind == "float":
        ok = (isinstance(value, (int, float)) and not isinstance(value, bool))
        if ok and not math.isfinite(value):
            problems.append(f"{where}: must be a finite number, got {value!r}")
            return
    elif kind == "obj":
        ok = isinstance(value, dict)
    elif kind == "list[str]":
        ok = isinstance(value, (list, tuple)) and all(
            isinstance(item, str) for item in value
        )
    elif kind == "list[obj]":
        ok = isinstance(value, (list, tuple)) and all(
            isinstance(item, dict) for item in value
        )
    if not ok:
        problems.append(
            f"{where}: must be {spec}, got {_type_name(value)} ({value!r})"
        )
        return
    allowed = _FIELD_ENUMS.get((event_type, field))
    if allowed is not None:
        values = value if isinstance(value, (list, tuple)) else [value]
        for item in values:
            if item not in allowed:
                problems.append(
                    f"{where}: {item!r} is outside the value domain "
                    f"{sorted(allowed)}"
                )
    minimum = _FIELD_MINIMUMS.get((event_type, field))
    if minimum is not None and isinstance(value, (int, float)):
        if value < minimum:
            problems.append(f"{where}: must be >= {minimum}, got {value!r}")


def validate_event_payload(
    event_type: str, payload: Any, *, allow_unknown: bool = False
) -> list[str]:
    """Appendix B payload problems for ``event_type`` (empty = valid).

    An unknown event_type yields no problems: the record is preserved
    and its payload is not validated (DS-04 2.4/7.1).  ``allow_unknown``
    is retained for call-site clarity; unknown types are accepted on
    both the read and write paths, with free-text-only redaction on
    write.  The payload must still be a JSON object (checked by the
    caller on write).
    """
    if not isinstance(event_type, str) or not event_type:
        return [f"event_type must be a non-empty string, got {event_type!r}"]
    schema = _PAYLOAD_SCHEMA.get(event_type)
    if schema is None:
        return []
    if not isinstance(payload, dict):
        return [
            f"{event_type}.payload: must be an object, "
            f"got {_type_name(payload)}"
        ]
    problems: list[str] = []
    for key in payload:
        if not isinstance(key, str):
            problems.append(
                f"{event_type}.payload: key {key!r} is not a string"
            )
    required, optional = schema
    for field, spec in required.items():
        if field not in payload:
            problems.append(
                f"{event_type}.payload.{field}: required field missing "
                f"(spec {spec})"
            )
        else:
            _check_field(event_type, field, spec, payload[field], problems)
    for field, spec in optional.items():
        if field in payload:
            _check_field(event_type, field, spec, payload[field], problems)
    # Unknown fields are preserved (appendix B), but the whole payload
    # must still be JSON-serialisable with finite numbers, otherwise
    # the write would fail after sequence allocation.
    try:
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        problems.append(f"{event_type}.payload: not JSON-serialisable ({exc})")
    return problems


def canonical_event_type(record: dict) -> str | None:
    """The record's event type; ``event_type`` is canonical.

    Falls back to the legacy ``type`` key only when ``event_type`` is
    absent or unusable.  Returns ``None`` when neither is a non-empty
    string.
    """
    value = record.get("event_type")
    if isinstance(value, str) and value:
        return value
    value = record.get("type")
    if isinstance(value, str) and value:
        return value
    return None


def envelope_problems(record: dict) -> list[str]:
    """Envelope integrity problems, notably type/event_type mismatch.

    Both keys present with different values is an inconsistency
    (``event_type`` is canonical); a record carrying only the legacy
    ``type`` key is readable and not a problem by itself.
    """
    problems: list[str] = []
    has_canonical = "event_type" in record
    has_legacy = "type" in record
    canonical = record.get("event_type")
    legacy = record.get("type")
    if has_canonical and not (isinstance(canonical, str) and canonical):
        problems.append(
            f"envelope.event_type: must be a non-empty string, "
            f"got {canonical!r}"
        )
    if has_legacy and not (isinstance(legacy, str) and legacy):
        problems.append(
            f"envelope.type: must be a non-empty string, got {legacy!r}"
        )
    if (
        has_canonical
        and has_legacy
        and isinstance(canonical, str)
        and isinstance(legacy, str)
        and canonical != legacy
    ):
        problems.append(
            f"envelope type mismatch: event_type={canonical!r} vs "
            f"type={legacy!r} (event_type is canonical)"
        )
    if not has_canonical and not has_legacy:
        problems.append("envelope: neither event_type nor type present")
    return problems


def audit_event_record(record: dict) -> list[str]:
    """Read-side integrity problems for one stored Event record.

    Envelope problems plus, for known event types, appendix B payload
    problems (DS-04 7.7: a record missing required payload fields is
    reported as an inconsistency in audit).  Unknown event types are
    preserved without payload validation.
    """
    problems = envelope_problems(record)
    event_type = canonical_event_type(record)
    if event_type is not None and event_type in _PAYLOAD_SCHEMA:
        problems.extend(
            validate_event_payload(
                event_type, record.get("payload"), allow_unknown=True
            )
        )
    # DS-05 11.3: the replacement string must never contaminate a
    # structured item (identifier, enum, hash, reference path, JSON
    # key); free-text fields may contain it legitimately.
    for path in structured_redaction_markers(record):
        problems.append(
            f"structured field {path} contains '[REDACTED]' "
            "(redaction must apply to free text only, DS-04 10.6)")
    return problems


def audit_events(records: Iterable[dict]) -> list[dict]:
    """Integrity problems per record, for records that have any.

    Each entry is ``{sequence, event_id, event_type, problems}``;
    clean records (including preserved unknown types) are omitted.
    """
    findings: list[dict] = []
    for record in records:
        problems = audit_event_record(record)
        if problems:
            findings.append(
                {
                    "sequence": record.get("sequence"),
                    "event_id": record.get("event_id"),
                    "event_type": canonical_event_type(record),
                    "problems": problems,
                }
            )
    return findings


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fsync_dir(path: Path) -> None:
    """fsync a directory so a rename/creation inside it is durable."""
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_json_atomic(path: Path, obj: Any) -> None:
    """Write JSON via temp file + fsync + os.replace + parent fsync."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
    )
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    fsync_dir(path.parent)


def append_jsonl(path: Path, obj: Any, fsync: bool = False) -> None:
    """Append one JSON record as a single write, newline-terminated."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    line = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
    with open(path, "ab") as fh:
        fh.write(line)
        fh.flush()
        if fsync:
            os.fsync(fh.fileno())


def read_jsonl_quarantined(path: Path) -> tuple[list[dict], list[dict]]:
    """Read a JSONL file, quarantining incomplete/invalid lines.

    Returns ``(records, quarantine)``.  A final line without a trailing
    newline is treated as a torn write and quarantined even if it
    happens to parse, because a completed append always ends with a
    newline (DS-04 10.1).  Invalid lines elsewhere are quarantined too
    (with ``is_tail=False``) so recovery can report them; sequence gaps
    remain visible to audit.  Quarantine entries carry the byte range
    and a hash of the raw bytes, never the raw content itself (it may
    contain secrets).
    """
    path = Path(path)
    if not path.exists():
        return [], []
    raw = path.read_bytes()
    records: list[dict] = []
    quarantine: list[dict] = []
    if not raw:
        return records, quarantine
    lines = raw.split(b"\n")
    # split() yields a trailing b"" when the file ends with "\n".
    terminated = raw.endswith(b"\n")
    if terminated:
        lines = lines[:-1]
    offset = 0
    for index, line in enumerate(lines):
        is_last = index == len(lines) - 1
        line_len = len(line) + (0 if (is_last and not terminated) else 1)
        reason = None
        record = None
        if is_last and not terminated:
            reason = "incomplete_tail"
        elif not line.strip():
            reason = "blank_line"
        else:
            try:
                record = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                reason = "invalid_json"
            else:
                if not isinstance(record, dict):
                    reason = "not_an_object"
                    record = None
        if reason is None:
            records.append(record)
        elif reason != "blank_line":
            quarantine.append(
                {
                    "path": str(path),
                    "line_number": index + 1,
                    "byte_offset": offset,
                    "byte_length": line_len,
                    "is_tail": is_last,
                    "reason": reason,
                    "raw_sha256": sha256_bytes(line),
                }
            )
        offset += line_len
    return records, quarantine


def read_events(run_dir: Path) -> list[dict]:
    """Complete Event records from ``<run_dir>/events.jsonl``, in order."""
    records, _ = read_jsonl_quarantined(Path(run_dir) / "events.jsonl")
    return records


def read_events_quarantined(run_dir: Path) -> tuple[list[dict], list[dict]]:
    return read_jsonl_quarantined(Path(run_dir) / "events.jsonl")


def _format_timestamp(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)):
        value = datetime.fromtimestamp(value, tz=timezone.utc)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        value = value.astimezone(timezone.utc)
        return value.strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond // 1000:03d}Z"
    raise TypeError(f"clock returned unsupported value: {type(value)!r}")


class EventStore:
    """Single-writer append path for ``events.jsonl`` (DS-04 7.1).

    ``redactor`` is the Run's shared redactor and is required
    (amendment 9.2): omitting it, or passing ``None``, raises
    ``TypeError`` before anything is created -- an empty secret set is
    injected explicitly as an empty redactor instead.  ``clock`` is a
    callable returning a ``datetime``, epoch seconds, or an
    already-formatted timestamp string; it exists for tests.  The write
    lock is exposed as ``.lock`` / ``.write_lock`` so evaluation appends
    and checkpoint replaces can share it and never overtake the Events
    they depend on.
    """

    def __init__(
        self,
        run_dir: Path,
        run_id: str,
        *,
        redactor: Redactor,
        clock: Callable[[], Any] | None = None,
    ) -> None:
        if redactor is None or not callable(getattr(redactor, "redact_text", None)):
            raise TypeError(
                "EventStore requires a redactor (amendment 9.2); "
                "inject an empty SecretRedactor when there are no secrets"
            )
        self.run_dir = Path(run_dir)
        self.run_id = run_id
        self.path = self.run_dir / "events.jsonl"
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._redactor = redactor
        self.lock = threading.RLock()
        self.write_lock = self.lock
        self.run_dir.mkdir(parents=True, exist_ok=True)
        existing, quarantine = read_jsonl_quarantined(self.path)
        self._quarantine = quarantine
        sequences = [
            r["sequence"]
            for r in existing
            if isinstance(r.get("sequence"), int)
            and not isinstance(r.get("sequence"), bool)
        ]
        self._next_sequence = (max(sequences) + 1) if sequences else 1
        # A torn tail has no trailing newline; terminate it so the next
        # record starts on its own line.  The torn bytes themselves are
        # left untouched and stay quarantined on read.
        if self.path.exists() and self.path.stat().st_size > 0:
            with open(self.path, "rb") as fh:
                fh.seek(-1, os.SEEK_END)
                needs_newline = fh.read(1) != b"\n"
            if needs_newline:
                with open(self.path, "ab") as fh:
                    fh.write(b"\n")
                    fh.flush()
                    os.fsync(fh.fileno())
        self._fh = open(self.path, "ab")
        self._last_fsync = time.monotonic()
        self._closed = False

    @property
    def last_sequence(self) -> int:
        return self._next_sequence - 1

    @property
    def next_sequence(self) -> int:
        return self._next_sequence

    def append(
        self,
        event_type: str,
        payload: dict,
        *,
        episode_id: str | None = None,
        session_id: str | None = None,
        source: str = "runner",
        evidence_kind: str = "observed",
        fsync: bool = False,
        action_id: str | None = None,
    ) -> AppendResult:
        """Append one Event, or reject it without consuming a sequence.

        Validation rejection returns ``AppendResult(error=...)`` with
        classification ``"validation"`` (amendment 9.7); callers must
        check ``error`` and not proceed silently.  A closed store is a
        programming error and raises; write I/O failures propagate.
        """
        with self.lock:
            if self._closed:
                raise ValueError("EventStore is closed")
            # Validate under the write lock and before allocating a
            # sequence (DS-04 7.1 order: envelope/payload validation,
            # then numbering, then redact), so a rejected Event
            # consumes no sequence and leaves no gap.
            problems = validate_event_payload(event_type, payload)
            if event_type not in _PAYLOAD_SCHEMA and not isinstance(
                    payload, dict):
                problems.append(
                    f"{event_type}.payload: must be an object, "
                    f"got {_type_name(payload)}")
            elif event_type not in _PAYLOAD_SCHEMA:
                for key in payload:
                    if not isinstance(key, str):
                        problems.append(
                            f"{event_type}.payload: key {key!r} is not "
                            "a string")
                try:
                    json.dumps(payload, ensure_ascii=False,
                               allow_nan=False)
                except (TypeError, ValueError) as exc:
                    problems.append(
                        f"{event_type}.payload: not JSON-serialisable "
                        f"({exc})")
            if source not in SOURCES:
                problems.append(f"unknown source: {source!r}")
            if evidence_kind not in EVIDENCE_KINDS:
                problems.append(f"unknown evidence_kind: {evidence_kind!r}")
            for name, value in (
                ("episode_id", episode_id),
                ("session_id", session_id),
                ("action_id", action_id),
            ):
                if value is not None and not (isinstance(value, str) and value):
                    problems.append(
                        f"{name} must be a non-empty string or None, "
                        f"got {value!r}"
                    )
            if problems:
                # Problem strings may quote offending payload values;
                # redact them so a secret can never ride out in the
                # error (amendment 9.1).
                safe_problems = [
                    self._redactor.redact_text(problem).text
                    for problem in problems
                ]
                return AppendResult(
                    error=ErrorInfo(
                        classification="validation",
                        error_code="event_validation_failed",
                        message="; ".join(safe_problems),
                        detail={"problems": safe_problems},
                    )
                )
            sequence = self._next_sequence
            # Free-text fields only (appendix B); for an unknown
            # event_type this is exactly the known free-text key
            # names, everything else stays structured (DS-04 7.1).
            redacted_payload, redaction_count = redact_free_text(
                payload, self._redactor
            )
            envelope = {
                "schema_version": SCHEMA_VERSION,
                "event_id": f"evt-{sequence:06d}",
                "sequence": sequence,
                "run_id": self.run_id,
                "session_id": session_id,
                "episode_id": episode_id,
                "action_id": action_id,
                "timestamp_utc": _format_timestamp(self._clock()),
                "event_type": event_type,
                "type": event_type,
                "source": source,
                "evidence_kind": evidence_kind,
                "payload": redacted_payload,
                "redaction_count": redaction_count,
            }
            if redaction_count:
                envelope["redaction_locations"] = ["event"]
            line = (
                json.dumps(envelope, ensure_ascii=False, allow_nan=False) + "\n"
            ).encode("utf-8")
            # Consume the sequence only once the record is known to be
            # serialisable, but before writing: if the write fails
            # part-way, the gap marks the loss instead of reusing an id
            # that may already be partially on disk.
            self._next_sequence += 1
            self._fh.write(line)
            self._fh.flush()
            now = time.monotonic()
            if (
                fsync
                or event_type in IMPORTANT_EVENT_TYPES
                or now - self._last_fsync >= FSYNC_INTERVAL_SEC
            ):
                os.fsync(self._fh.fileno())
                self._last_fsync = now
            return AppendResult(envelope=envelope)

    def read_all(self) -> list[dict]:
        """Complete records only; see :meth:`quarantine` for the rest."""
        with self.lock:
            self._fh.flush()
            records, self._quarantine = read_jsonl_quarantined(self.path)
            return records

    def read_all_with_quarantine(self) -> tuple[list[dict], list[dict]]:
        records = self.read_all()
        return records, list(self._quarantine)

    def quarantine(self) -> list[dict]:
        """Quarantined (incomplete/invalid) lines from the last read."""
        return list(self._quarantine)

    def close(self) -> None:
        with self.lock:
            if not self._closed:
                self._fh.flush()
                os.fsync(self._fh.fileno())
                self._fh.close()
                self._closed = True

    def __enter__(self) -> "EventStore":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
