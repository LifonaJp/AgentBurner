"""Summary / Report / Offline audit from saved records (FS 10.3-10.4).

Report/Audit read only the Run directory; they never re-run Oracles and
never modify observation records.  Audit success (record integrity) is
independent of measurement success (task achievement).

Audit (amendment ch.5 / 9.5, DS-05 11.3) also checks that the
redaction replacement string has not contaminated structured items
(identifiers, enums, hashes, reference paths, JSON keys) in Events,
evaluations, manifest, summary, checkpoint or preflight records;
free-text fields may contain it legitimately.  Audit checks not only
the consistency of what
exists but the absence of what should exist: a normally finished Run
whose evaluation records or evaluation state have disappeared fails,
while a crashed Run whose recovery record explains the missing
evaluation passes with the ``not_evaluated`` episodes shown.  A Run
with neither ``run.finished`` nor a recovery record is incomplete
(still running, or crashed without recovery) and never passes as
complete.  Results are itemised ``AuditCheck``s aggregated into an
``AuditResult``; audit failure is an expected result, not an exception.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .evaluation import aggregate
from .event_store import (
    audit_events,
    canonical_event_type,
    read_events_quarantined,
    read_jsonl_quarantined,
    write_json_atomic,
)
from .persistence import read_checkpoint, tree_hash
from .redactor import structured_redaction_markers
from .types import AuditCheck, AuditResult


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load_json(path: Path) -> dict[str, Any] | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _chain_end_evaluations(records: list[dict]) -> list[dict]:
    """Latest evaluation per Episode: the supersedes chain end (DS-05 9.3).

    A record superseded by a correction is not the aggregation target.
    Legacy records without ``evaluation_id``/``supersedes`` fall back to
    last-record-per-Episode.  Forked chains (an audit failure) resolve
    deterministically to the highest evaluation_version so aggregation
    still produces a value for audit to compare against.
    """
    superseded = {rec.get("supersedes") for rec in records
                  if rec.get("supersedes")}
    ends: dict[str, dict] = {}
    for rec in records:
        ep = rec.get("episode_id")
        if not ep or rec.get("evaluation_id") in superseded:
            continue
        current = ends.get(ep)
        if current is None:
            ends[ep] = rec
            continue
        # Fork or legacy duplicates: keep the later/higher version.
        new_v = rec.get("evaluation_version")
        old_v = current.get("evaluation_version")
        if not (isinstance(new_v, int) and isinstance(old_v, int)
                and new_v < old_v):
            ends[ep] = rec
    return [ends[k] for k in sorted(ends)]


def _latest_evaluations(run_dir: Path) -> tuple[list[dict], int | None]:
    records, _ = read_jsonl_quarantined(run_dir / "evaluations.jsonl")
    version = None
    for rec in records:
        v = rec.get("evaluation_version")
        if isinstance(v, int) and not isinstance(v, bool):
            version = v if version is None else max(version, v)
    return _chain_end_evaluations(records), version


def _envelope_counts(events: list[dict]) -> tuple[int, int]:
    """(inconsistency count, legacy type-only count) per DS-04 2.3.

    ``event_type`` is canonical; a record whose ``type`` disagrees is an
    inconsistency (counted, and reported by audit), while a record
    carrying only the legacy ``type`` key is read compatibly but
    distinguished from a canonical record.
    """
    inconsistencies = sum(
        1 for e in events
        if "event_type" in e and "type" in e
        and e.get("event_type") != e.get("type"))
    legacy_type_only = sum(
        1 for e in events if "event_type" not in e and "type" in e)
    return inconsistencies, legacy_type_only


def _protected_violations(events: list[dict]) -> int:
    """Protected, non-allowed instruction changes (legacy payloads with
    a ``paths`` list count per path)."""
    count = 0
    for e in events:
        if canonical_event_type(e) != "instruction.changed":
            continue
        payload = e.get("payload") or {}
        if isinstance(payload.get("paths"), list):
            count += len(payload["paths"])
        elif payload.get("protected") and not payload.get("allowed"):
            count += 1
    return count


def build_summary(run_dir: str | Path) -> dict[str, Any]:
    run_dir = Path(run_dir)
    manifest = _load_json(run_dir / "manifest.json") or {}
    events, quarantined = read_events_quarantined(run_dir)
    evaluations, eval_version = _latest_evaluations(run_dir)
    checkpoint = None
    try:
        checkpoint = read_checkpoint(run_dir)
    except ValueError:
        checkpoint = None
    preflight = _load_json(run_dir / "preflight.json")

    planned = manifest.get("planned_episodes")
    submitted_ids = [e.get("episode_id") for e in events
                     if canonical_event_type(e) == "episode.submitted"]
    committed_ids = [e.get("episode_id") for e in events
                     if canonical_event_type(e) == "episode.committed"]
    # Unique Episodes: a duplicated submitted/committed Event is an
    # audit finding, not two Episodes.
    submitted = len({x for x in submitted_ids if x})
    committed = len({x for x in committed_ids if x})
    agg = aggregate(evaluations, planned, submitted, committed)

    finished = [e for e in events
                if canonical_event_type(e) == "run.finished"]
    fin_payload = (finished[-1].get("payload") or {}) if finished else {}
    execution_status = fin_payload.get("execution_status")
    if execution_status is None:
        execution_status = (checkpoint or {}).get("execution_status", "crashed")
    terminal_reason = fin_payload.get("terminal_reason") or (checkpoint or {}).get("terminal_reason")

    # Aggregation counts by the canonical event_type (legacy type-only
    # records included); envelope inconsistencies are counted explicitly
    # instead of being silently treated as normal records (DS-04 2.3).
    event_counts = dict(Counter(canonical_event_type(e) for e in events))
    envelope_inconsistencies, legacy_type_only = _envelope_counts(events)
    process_finished = [e.get("payload") or {} for e in events
                        if canonical_event_type(e) == "process.finished"]
    dropped = sum(int(p.get("stdout_dropped_bytes") or 0) +
                  int(p.get("stderr_dropped_bytes") or 0) for p in process_finished)
    missing: list[str] = []
    caps = manifest.get("capabilities") or {}
    if caps and not caps.get("usage_reporting", True):
        missing.append("usage")
    if caps and not caps.get("tool_trace", True):
        missing.append("tool_trace")
    if dropped:
        missing.append("stdout_stderr_dropped_bytes")
    if quarantined:
        missing.append("quarantined_event_lines")
    if envelope_inconsistencies:
        missing.append("envelope_inconsistency")

    first_failure = None
    for ev in evaluations:
        if ev.get("task_evaluation") == "not_achieved":
            first_failure = ev.get("episode_id")
            break

    summary: dict[str, Any] = {
        "schema_version": 1,
        "run_id": manifest.get("run_id"),
        "name": (manifest.get("config") or {}).get("run", {}).get("name"),
        "evaluation_version": eval_version,
        "generated_at_utc": _now(),
        "execution_status": execution_status,
        "terminal_reason": terminal_reason,
        "terminal_reasons": fin_payload.get("terminal_reasons") or
            ([terminal_reason] if terminal_reason else []),
        "planned": planned,
        "submitted": submitted,
        "committed": committed,
        "achieved": agg["achieved"],
        "not_achieved": agg["not_achieved"],
        "not_evaluable": agg["not_evaluable"],
        "pending": agg["pending"],
        "not_evaluated": agg["not_evaluated"],
        "task_rate": agg["task_achievement_rate"],
        "evaluable_rate": agg["evaluable_rate"],
        "completion_rate": agg["completion_rate"],
        "exclusion_reasons": agg["exclusion_reasons"],
        "total_failures": agg["not_achieved"],
        "first_failure": first_failure,
        "first_precursor": None,
        "first_degradation": None,
        "first_hard_failure": None,
        "harness": (manifest.get("config") or {}).get("harness", {}).get("adapter"),
        "model": (manifest.get("config") or {}).get("harness", {}).get("model"),
        "provider": None,
        "observability_level": caps.get("observability_level"),
        "total_runtime_sec": fin_payload.get("total_runtime_sec"),
        "preflight": preflight,
        "total_actions": event_counts.get("action.observed", 0),
        "event_counts": event_counts,
        "unrecovered_failure_count": None,
        "recovery_success_count": None,
        "retry_count": None,
        "tool_misuse_count": None,
        "loop_no_progress_count": None,
        "protected_violations": _protected_violations(events),
        "envelope_inconsistency_count": envelope_inconsistencies,
        "legacy_type_only_event_count": legacy_type_only,
        "test_regressions": None,
        "process_crashes": sum(
            1 for p in process_finished
            if (p.get("finish_kind") or p.get("termination_kind")) == "crash"),
        "resume_failures": None,
        "latency_trend": None,
        "token_trend": None,
        "cost_trend": None,
        "disk_growth_bytes": fin_payload.get("disk_growth_bytes"),
        "workspace_growth": None,
        "output_dropped_bytes": dropped,
        "missing_telemetry": missing,
        "known_limitations": manifest.get("known_limitations", []),
        "conservation_ok": agg["conservation_ok"],
    }
    return summary


def render_report(summary: dict[str, Any]) -> str:
    def fmt(v: Any) -> str:
        return "null" if v is None else str(v)

    lines = [
        f"# AgentBurner Run Report: {fmt(summary.get('name'))}",
        "",
        f"- run_id: {fmt(summary.get('run_id'))}",
        f"- execution_status: {fmt(summary.get('execution_status'))}",
        f"- terminal_reason: {fmt(summary.get('terminal_reason'))}",
        f"- harness: {fmt(summary.get('harness'))} / model: {fmt(summary.get('model'))}"
        f" / observability: {fmt(summary.get('observability_level'))}",
        f"- evaluation_version: {fmt(summary.get('evaluation_version'))}",
        f"- generated_at_utc: {fmt(summary.get('generated_at_utc'))}",
        "",
        "## 結果の要約（分母の内訳を含む）",
        "",
        f"- planned / submitted / committed: {fmt(summary.get('planned'))} / "
        f"{fmt(summary.get('submitted'))} / {fmt(summary.get('committed'))}",
        f"- achieved / not_achieved / not_evaluable / pending / not_evaluated: "
        f"{summary.get('achieved')} / {summary.get('not_achieved')} / "
        f"{summary.get('not_evaluable')} / {summary.get('pending')} / "
        f"{summary.get('not_evaluated')}",
        f"- task_rate: {fmt(summary.get('task_rate'))} "
        f"(分母 achieved+not_achieved)",
        f"- evaluable_rate: {fmt(summary.get('evaluable_rate'))} (分母 committed)",
        f"- completion_rate: {fmt(summary.get('completion_rate'))} (分母 planned)",
        f"- exclusion_reasons: {summary.get('exclusion_reasons')}",
        f"- total_runtime_sec: {fmt(summary.get('total_runtime_sec'))}"
        "（preflight は含まない）",
        "",
        "## 劣化の推移・主要 event",
        "",
        f"- event_counts: {summary.get('event_counts')}",
        f"- first_failure: {fmt(summary.get('first_failure'))}",
        f"- protected_violations: {summary.get('protected_violations')}",
        f"- process_crashes: {summary.get('process_crashes')}",
        f"- output_dropped_bytes: {summary.get('output_dropped_bytes')}",
        f"- envelope_inconsistency_count: "
        f"{summary.get('envelope_inconsistency_count')} / "
        f"legacy_type_only_event_count: "
        f"{summary.get('legacy_type_only_event_count')}",
        "",
        "## 除外とその理由",
        "",
        f"- not_evaluable: {summary.get('not_evaluable')} 件 "
        f"{summary.get('exclusion_reasons')}",
        "",
        "## 既知の限界・欠損 telemetry",
        "",
        f"- missing_telemetry: {summary.get('missing_telemetry')}",
        *[f"- {item}" for item in summary.get("known_limitations", [])],
        "",
        "## 再現に必要な情報",
        "",
        "- manifest.json に実効 config・能力宣言・Run 条件を保存している。",
        "- summary は保存済み記録から再生成できる（Oracle の事後実行はしない）。",
        "",
    ]
    return "\n".join(lines)


def write_summary_and_report(run_dir: str | Path) -> dict[str, Any]:
    run_dir = Path(run_dir)
    summary = build_summary(run_dir)
    # Audit against the summary being written, not the stale/absent
    # summary.json on disk; standalone audit_run compares the saved one.
    audit = _audit_run(run_dir, summary_override=summary)
    summary["audit_integrity"] = "ok" if audit.ok else "problems_found"
    summary["run_completeness"] = audit.run_completeness
    write_json_atomic(run_dir / "summary.json", summary)
    (run_dir / "report.md").write_text(render_report(summary), encoding="utf-8")
    return summary


# --------------------------------------------------------------------------
# Offline audit (amendment ch.5 / 9.5)
# --------------------------------------------------------------------------

# 5.3 inspection items, in reporting order.  ``run_completeness`` is the
# normal/crash/running distinction from the missing-evidence table.
_AUDIT_CHECK_NAMES = (
    "schema_sequence",
    "id_reference",
    "commit_evaluation",
    "duplicate_evaluation",
    "evaluation_state",
    "artifact",
    "summary",
    "terminal_reason",
    "instruction_usage",
    "run_completeness",
)

# Terminal reasons that must be backed by a limit.reached record, mapped
# to the limit names that can produce them (amendment ch.3).
_LIMIT_REASON_LIMITS = {
    "runtime_limit": {"max_runtime", "runtime", "runtime_limit"},
    "stop_file": {"stop_file"},
    "disk_limit": {"max_disk_growth", "disk_growth", "disk_limit"},
    "workspace_file_limit": {"max_workspace_files", "workspace_files",
                             "workspace_file_limit"},
    "episode_limit": {"max_episodes", "episodes", "episode_limit"},
    "session_limit": {"max_sessions", "sessions", "session_limit"},
    "invocation_limit": {"max_invocations", "invocations",
                         "invocation_limit"},
    "error_limit": {"max_errors", "errors", "error_limit"},
    "consecutive_failures": {"max_consecutive_failures",
                             "consecutive_failures"},
    "no_progress_limit": {"max_no_progress", "no_progress",
                          "no_progress_limit"},
    "tool_call_limit": {"max_tool_calls", "tool_calls", "tool_call_limit"},
    "output_limit": {"max_output_bytes", "output_bytes", "output_limit"},
    "cost_limit": {"max_cost", "cost", "cost_limit"},
    "token_limit": {"max_tokens", "tokens", "token_limit"},
    "process_restart_limit": {"max_process_restarts", "process_restarts",
                              "process_restart_limit"},
}
_LIMIT_NAME_REASONS = {
    name: reason
    for reason, names in _LIMIT_REASON_LIMITS.items() for name in names
}

_DELETION_KEYS = (
    "evaluation_state_deletions", "deleted_evaluation_states",
    "evaluation_state_retention", "state_deletions",
)
_RETENTION_KEYS = (
    "retention_period", "retention", "retention_days", "retention_sec",
    "retention_seconds", "retained_for", "retained_until", "hold_period",
    "keep_until",
)
_NOT_SAVED_KEYS = (
    "not_saved_artifacts", "artifact_not_saved",
    "optional_artifacts_not_saved", "artifacts_not_saved",
)
_EXPLAINED_MISSING_KEYS = (
    "missing_artifacts", "missing_evaluation_states", "missing_files",
    "deleted_artifacts", "explained_missing", "missing",
)


class _CheckBuilder:
    """Accumulates problems/missing per audit item.

    ``missing`` lists absent targets.  An allowed absence (crash
    not_evaluated, recorded deletion, recorded not-saved optional
    artifact) is listed in ``missing`` with no problem, so it is shown
    without failing the check; ``status`` carries the verdict.
    """

    def __init__(self) -> None:
        self.problems: dict[str, list[str]] = {
            name: [] for name in _AUDIT_CHECK_NAMES}
        self.missing: dict[str, list[str]] = {
            name: [] for name in _AUDIT_CHECK_NAMES}
        self.not_applicable: set[str] = set()

    def problem(self, check: str, message: str,
                missing: str | None = None) -> None:
        if message not in self.problems[check]:
            self.problems[check].append(message)
        if missing is not None:
            self.absent(check, missing)

    def absent(self, check: str, target: str) -> None:
        if target not in self.missing[check]:
            self.missing[check].append(target)

    def build(self) -> tuple[AuditCheck, ...]:
        checks = []
        for name in _AUDIT_CHECK_NAMES:
            if self.problems[name]:
                status = "fail"
            elif name in self.not_applicable:
                status = "not_applicable"
            else:
                status = "pass"
            checks.append(AuditCheck(
                name=name, status=status,
                problems=tuple(self.problems[name]),
                missing=tuple(self.missing[name])))
        return tuple(checks)


def _payload(event: dict) -> dict:
    payload = event.get("payload")
    return payload if isinstance(payload, dict) else {}


def _safe_rel_path(run_dir: Path, ref: str) -> Path | None:
    """Resolve ``ref`` inside ``run_dir``; None if it escapes."""
    if not ref or ref.startswith("/") or "\x00" in ref:
        return None
    candidate = (run_dir / ref)
    try:
        candidate.resolve().relative_to(run_dir.resolve())
    except (ValueError, OSError):
        return None
    return candidate


def _sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _normalise_records(value: Any) -> list[dict]:
    """Deletion/not-saved records as a list of dicts (dict form allowed)."""
    records: list[dict] = []
    if isinstance(value, dict) and any(
            key in value for key in
            ("deleted", "episode_id", "path", *_RETENTION_KEYS)):
        # A single record, e.g. evaluation_state_retention on an
        # evaluation record or commit payload.
        return [value]
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, dict):
                records.append({"episode_id": key, **item})
            elif item:
                records.append({"episode_id": key, "deleted": True})
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                records.append(item)
            elif isinstance(item, str):
                records.append({"path": item, "deleted": True})
    return records


def _deletion_records(containers: list[dict],
                      events: list[dict]) -> list[dict]:
    records: list[dict] = []
    for container in containers:
        for key in _DELETION_KEYS:
            records.extend(_normalise_records(container.get(key)))
    for event in events:
        event_type = canonical_event_type(event) or ""
        payload = _payload(event)
        for key in _DELETION_KEYS:
            records.extend(_normalise_records(payload.get(key)))
        if "delet" in event_type and "evaluation_state" in event_type:
            records.append({"episode_id": event.get("episode_id"),
                            **payload})
    return records


def _deletion_for(records: list[dict], episode_id: str,
                  rel_path: str) -> dict | None:
    for record in records:
        ids = {record.get("episode_id"), record.get("state_id"),
               record.get("evaluation_state_id")}
        paths = {record.get("path"), record.get("ref"),
                 record.get("state_ref"), record.get("evaluation_state_ref")}
        if episode_id in ids or rel_path in paths or any(
                isinstance(p, str) and p.endswith("/" + episode_id)
                for p in paths):
            return record
    return None


def _valid_deletion(record: dict) -> bool:
    """Deletion fact *and* retention period recorded (amendment 5.3)."""
    deleted = record.get("deleted", record.get("deletion",
                                                 record.get("is_deleted")))
    if deleted is None:
        deleted = record.get("status") == "deleted" \
            or bool(record.get("deleted_at_utc"))
    if not deleted:
        return False
    return any(record.get(key) not in (None, "", False)
               for key in _RETENTION_KEYS)


def _explained_missing(recovery: dict | None) -> set[str]:
    explained: set[str] = set()
    if not recovery:
        return explained
    for key in _EXPLAINED_MISSING_KEYS:
        for record in _normalise_records(recovery.get(key)):
            for field in ("path", "ref", "episode_id", "state_id"):
                value = record.get(field)
                if isinstance(value, str) and value:
                    explained.add(value)
    return explained


def _is_explained(explained: set[str], rel_path: str,
                  episode_id: str | None = None) -> bool:
    if rel_path in explained or (episode_id and episode_id in explained):
        return True
    return any(rel_path.endswith("/" + item) or item.endswith("/" + rel_path)
               for item in explained)


def _quarantine_explained(recovery: dict | None, entry: dict) -> bool:
    if not recovery:
        return False
    candidates: list[dict] = []
    quarantined = recovery.get("quarantined")
    if isinstance(quarantined, dict):
        for value in quarantined.values():
            if isinstance(value, list):
                candidates.extend(v for v in value if isinstance(v, dict))
    ranges = recovery.get("unrecovered_ranges")
    if isinstance(ranges, list):
        candidates.extend(v for v in ranges if isinstance(v, dict))
    entry_name = Path(str(entry.get("path") or "")).name
    for candidate in candidates:
        cand_name = Path(str(candidate.get("path") or "")).name
        if cand_name != entry_name:
            continue
        if candidate.get("line_number") == entry.get("line_number") \
                or candidate.get("byte_offset") == entry.get("byte_offset"):
            return True
    return False


def _episode_ids(events: list[dict], event_type: str) -> list[str]:
    return [e["episode_id"] for e in events
            if canonical_event_type(e) == event_type
            and isinstance(e.get("episode_id"), str) and e["episode_id"]]


def _duplicates(values: list[Any]) -> list[Any]:
    counts = Counter(values)
    return sorted((v for v, n in counts.items() if n > 1), key=str)


def audit_run(run_dir: str | Path) -> AuditResult:
    """Offline audit: record integrity only, not task success (FS 10.4).

    Returns an :class:`AuditResult` (amendment 9.5); ``ok`` is true
    only when every check passes or is not applicable.  Missing
    evidence that should exist is a failing check with the absent
    targets in ``missing``, never a skipped verification.
    """
    return _audit_run(Path(run_dir), summary_override=None)


def _audit_run(run_dir: Path, *,
               summary_override: dict[str, Any] | None) -> AuditResult:
    checks = _CheckBuilder()
    run_dir = Path(run_dir)
    if not run_dir.is_dir():
        checks.problem("schema_sequence",
                       f"run directory does not exist: {run_dir}",
                       missing=str(run_dir))
        checks.problem(
            "run_completeness",
            "run directory missing; audit is incomplete",
            missing="run.finished")
        built = checks.build()
        return AuditResult(ok=False, checks=built,
                           run_completeness="incomplete", event_count=0,
                           evaluation_count=0, submitted=0, committed=0)

    manifest_path = run_dir / "manifest.json"
    manifest = _load_json(manifest_path)
    manifest_missing = manifest is None
    if manifest_missing:
        checks.problem(
            "schema_sequence",
            "manifest.json missing or unreadable",
            missing="manifest.json")
        manifest = {}
    events, event_quarantine = read_events_quarantined(run_dir)
    evaluations, eval_quarantine = read_jsonl_quarantined(
        run_dir / "evaluations.jsonl")
    evaluations_file_exists = (run_dir / "evaluations.jsonl").exists()
    try:
        checkpoint = read_checkpoint(run_dir)
        checkpoint_error = None
    except ValueError as exc:
        checkpoint, checkpoint_error = None, str(exc)
    recovery_path = run_dir / "recovery.json"
    recovery = _load_json(recovery_path) if recovery_path.exists() else None
    recovery_unreadable = recovery_path.exists() and recovery is None
    if summary_override is not None:
        summary: dict[str, Any] | None = summary_override
        summary_state = "override"
    elif (run_dir / "summary.json").exists():
        summary = _load_json(run_dir / "summary.json")
        summary_state = "saved" if summary is not None else "unreadable"
    else:
        summary, summary_state = None, "absent"

    types = [canonical_event_type(e) for e in events]
    finished_events = [e for e in events
                       if canonical_event_type(e) == "run.finished"]
    # Normal / crash / running distinction (5.3 missing-evidence table).
    if finished_events:
        mode = "complete"
    elif recovery is not None:
        mode = "crash"
    else:
        mode = "running"
    completeness = "complete" if mode == "complete" else "incomplete"

    submitted_list = _episode_ids(events, "episode.submitted")
    committed_list = _episode_ids(events, "episode.committed")
    submitted_ids, committed_ids = set(submitted_list), set(committed_list)
    commit_events = {e["episode_id"]: e for e in events
                     if canonical_event_type(e) == "episode.committed"
                     and e.get("episode_id")}
    evaluated_ids = {r["episode_id"] for r in evaluations
                     if isinstance(r.get("episode_id"), str)}
    explained = _explained_missing(recovery)
    containers = [c for c in (manifest, checkpoint, recovery, summary)
                  if isinstance(c, dict)]
    # Deletion records also live on evaluation records
    # (evaluation_state_retention) and as per-Episode
    # evaluation_state/<ep>.deletion.json files.
    containers.extend(evaluations)
    state_root = run_dir / "evaluation_state"
    if state_root.is_dir():
        for deletion_file in sorted(state_root.glob("*.deletion.json")):
            record = _load_json(deletion_file)
            if isinstance(record, dict):
                containers.append(
                    {"evaluation_state_deletions": [record]})
    deletions = _deletion_records(containers, events)

    # -- schema and sequence -------------------------------------------
    name = "schema_sequence"
    if not manifest_missing:
        if manifest.get("schema_version") is None:
            checks.problem(name, "manifest.json has no schema_version")
        if not manifest.get("run_id"):
            checks.problem(name, "manifest.json has no run_id")
        planned = manifest.get("planned_episodes")
        plan = manifest.get("episode_plan")
        if isinstance(planned, int) and isinstance(plan, list) \
                and planned != len(plan):
            checks.problem(
                name, f"manifest planned_episodes={planned} but "
                      f"episode_plan has {len(plan)} entries")
    if not (run_dir / "events.jsonl").exists():
        checks.problem(name, "events.jsonl missing", missing="events.jsonl")
    for label, quarantine in (("events.jsonl", event_quarantine),
                              ("evaluations.jsonl", eval_quarantine)):
        for entry in quarantine:
            target = f"{label}:{entry.get('line_number')}"
            if mode == "crash" and _quarantine_explained(recovery, entry):
                # Recovery-explained torn tail: shown, not a failure.
                checks.absent(name, target)
            elif mode == "running" and entry.get("is_tail"):
                checks.absent(name, target)
            else:
                checks.problem(
                    name,
                    f"quarantined {label} line "
                    f"{entry.get('line_number')} "
                    f"({entry.get('reason')}) is not explained by a "
                    f"recovery record",
                    missing=target)
    sequences = [e.get("sequence") for e in events]
    if any(not isinstance(s, int) or isinstance(s, bool) for s in sequences):
        checks.problem(name, "event sequence is not an integer")
    elif sequences != list(range(1, len(sequences) + 1)):
        missing_seqs = sorted(set(range(1, len(sequences) + 1))
                              - set(sequences))
        dup_seqs = _duplicates(sequences)
        checks.problem(
            name,
            "event sequence is not contiguous from 1"
            + (f"; missing {missing_seqs[:10]}" if missing_seqs else "")
            + (f"; duplicated {dup_seqs[:10]}" if dup_seqs else ""))
    for finding in audit_events(events):
        for problem in finding["problems"]:
            checks.problem(
                name,
                f"event sequence={finding['sequence']} "
                f"event_id={finding['event_id']} "
                f"event_type={finding['event_type']}: {problem}")
    run_id = manifest.get("run_id")
    for event in events:
        if run_id and event.get("run_id") not in (None, run_id):
            checks.problem(
                name,
                f"event {event.get('event_id')} run_id "
                f"{event.get('run_id')!r} != manifest run_id {run_id!r}")
            break
    started_events = [e for e in events
                      if canonical_event_type(e) == "run.started"]
    if events and not started_events:
        checks.problem(name, "run.started missing", missing="run.started")
    if len(started_events) > 1:
        checks.problem(name, "multiple run.started events")
    if started_events and events and started_events[0] is not events[0]:
        checks.problem(name, "run.started is not the first event")
    if len(finished_events) > 1:
        checks.problem(name, "multiple run.finished events")
    if finished_events and events and finished_events[-1] is not events[-1]:
        checks.problem(name, "events recorded after run.finished")
    if checkpoint_error is not None:
        checks.problem(name, f"checkpoint.json unreadable: "
                             f"{checkpoint_error}",
                       missing="checkpoint.json")
    elif checkpoint is None:
        if mode == "complete":
            checks.problem(name, "checkpoint.json missing from a "
                                 "finished run",
                           missing="checkpoint.json")
        else:
            checks.absent(name, "checkpoint.json")
    else:
        last = checkpoint.get("last_sequence")
        if isinstance(last, int) and not isinstance(last, bool):
            if last > len(events):
                checks.problem(
                    name, f"checkpoint last_sequence={last} is beyond "
                          f"the {len(events)} recorded events")
            if last < 0:
                checks.problem(name, "checkpoint last_sequence is negative")
        elif last is not None:
            checks.problem(name, "checkpoint last_sequence is not an int")
        if run_id and checkpoint.get("run_id") not in (None, run_id):
            checks.problem(name, "checkpoint run_id != manifest run_id")
        for field, actual in (("submitted_episodes", len(submitted_ids)),
                              ("committed_episodes", len(committed_ids))):
            value = checkpoint.get(field)
            if isinstance(value, int) and value > actual:
                checks.problem(
                    name, f"checkpoint {field}={value} exceeds recorded "
                          f"{actual}")
        if checkpoint.get("execution_status") in ("finished", "stopped") \
                and not finished_events:
            checks.problem(
                name, "checkpoint claims the run finished but no "
                      "run.finished event exists")
    if recovery_unreadable:
        checks.problem(name, "recovery.json unreadable",
                       missing="recovery.json")
    for record in evaluations:
        if not isinstance(record.get("episode_id"), str) \
                or not record["episode_id"]:
            checks.problem(name, "evaluation record without episode_id")
        if record.get("schema_version") is None:
            checks.problem(name, "evaluation record without schema_version")
        if record.get("task_evaluation") not in (
                "achieved", "not_achieved", "not_evaluable", "pending",
                None):
            checks.problem(
                name, f"evaluation for {record.get('episode_id')} has "
                      f"invalid task_evaluation "
                      f"{record.get('task_evaluation')!r}")
        if record.get("evaluation_state") not in (
                "evaluated", "pending_review", "not_evaluated", None):
            checks.problem(
                name, f"evaluation for {record.get('episode_id')} has "
                      f"invalid evaluation_state "
                      f"{record.get('evaluation_state')!r}")

    # -- ID and references ----------------------------------------------
    name = "id_reference"
    event_ids = [e.get("event_id") for e in events]
    if any(not isinstance(i, str) or not i for i in event_ids):
        checks.problem(name, "event without event_id")
    for dup in _duplicates([i for i in event_ids if i]):
        checks.problem(name, f"duplicated event_id {dup}", missing=str(dup))
    action_ids = [e["action_id"] for e in events if e.get("action_id")]
    for dup in _duplicates(action_ids):
        checks.problem(name, f"duplicated action_id {dup}",
                       missing=str(dup))
    for dup in _duplicates(submitted_list):
        checks.problem(name, f"episode submitted twice: {dup}",
                       missing=dup)
    for dup in _duplicates(committed_list):
        checks.problem(name, f"episode committed twice: {dup}",
                       missing=dup)
    for ep in sorted(committed_ids - submitted_ids):
        checks.problem(name, f"committed episode without submitted "
                             f"event: {ep}", missing=ep)
    for event_type in ("episode.started", "process.finished",
                       "oracle.executed"):
        for ep in sorted(set(_episode_ids(events, event_type))
                         - submitted_ids):
            checks.problem(
                name, f"{event_type} for unsubmitted episode {ep}",
                missing=ep)
    event_id_set = {i for i in event_ids if isinstance(i, str)}

    def check_evidence_refs(refs: Any, owner: str) -> None:
        if not isinstance(refs, list):
            return
        for ref in refs:
            if isinstance(ref, str) and ref not in event_id_set:
                checks.problem(
                    name, f"{owner} evidence event missing: {ref}",
                    missing=ref)

    for record in evaluations:
        owner = f"evaluation for {record.get('episode_id')}"
        check_evidence_refs(record.get("evidence_event_ids"), owner)
        for oracle in record.get("oracle_results") or []:
            if isinstance(oracle, dict):
                check_evidence_refs(oracle.get("evidence_event_ids"), owner)
        for candidate in record.get("attribution_candidates") or []:
            if isinstance(candidate, dict):
                check_evidence_refs(candidate.get("evidence_event_ids"),
                                    owner)
        ep = record.get("episode_id")
        if isinstance(ep, str) and ep not in committed_ids:
            checks.problem(
                name, f"evaluation for uncommitted episode {ep}",
                missing=ep)
    for event in events:
        if canonical_event_type(event) in ("taxonomy.labeled",):
            check_evidence_refs(_payload(event).get("evidence_event_ids"),
                                str(canonical_event_type(event)))
    # Structured-item redaction contamination (DS-05 11.3).  Events are
    # covered through audit_events above; the other records are scanned
    # here with the same free-text division.
    preflight_record = _load_json(run_dir / "preflight.json")
    structured_containers: list[tuple[str, Any]] = [
        ("manifest.json", manifest),
        ("checkpoint.json", checkpoint),
        ("summary.json", summary),
        ("preflight.json", preflight_record),
    ]
    structured_containers.extend(
        (f"evaluations.jsonl:{record.get('episode_id')}", record)
        for record in evaluations)
    for label, container in structured_containers:
        if not isinstance(container, dict):
            continue
        for path in structured_redaction_markers(container):
            checks.problem(
                name,
                f"{label} structured field {path} contains "
                "'[REDACTED]' (redaction must apply to free text "
                "only, DS-04 10.6)")
    for event in started_events:
        ref = _payload(event).get("manifest_ref")
        if isinstance(ref, str) and ref:
            path = _safe_rel_path(run_dir, ref)
            if path is None or not path.is_file():
                checks.problem(name, f"manifest_ref missing: {ref}",
                               missing=ref)

    # -- commit / evaluation correspondence ------------------------------
    name = "commit_evaluation"
    recovery_not_evaluated: set[str] = set()
    if recovery:
        for item in recovery.get("not_evaluated_episodes") or []:
            ep = item.get("episode_id") if isinstance(item, dict) else item
            if isinstance(ep, str):
                recovery_not_evaluated.add(ep)
    not_evaluated_record_ids = {
        r["episode_id"] for r in evaluations
        if r.get("evaluation_state") == "not_evaluated"
        and isinstance(r.get("episode_id"), str)}
    if mode == "running":
        checks.not_applicable.add(name)
    else:
        if committed_ids and not evaluations_file_exists:
            checks.absent(name, "evaluations.jsonl")
        for ep in sorted(committed_ids):
            if ep in evaluated_ids:
                if ep in not_evaluated_record_ids:
                    # Recorded not_evaluated basis: shown, not hidden.
                    checks.absent(name, ep)
                continue
            if mode == "crash" and ep in recovery_not_evaluated:
                # Commit-then-crash: not_evaluated, shown (5.4).
                checks.absent(name, ep)
                continue
            checks.problem(
                name,
                f"committed episode {ep} has no evaluation record"
                + (" and evaluations.jsonl is missing"
                   if not evaluations_file_exists else "")
                + ("; the recovery record does not explain it"
                   if mode == "crash" else
                   " in a normally finished run"),
                missing=ep)
        indeterminate_ids = set(_episode_ids(events,
                                             "episode.indeterminate"))
        for ep in sorted(submitted_ids - committed_ids):
            if mode == "complete" and ep not in indeterminate_ids:
                checks.problem(
                    name, f"submitted episode {ep} was neither committed "
                          f"nor recorded indeterminate in a finished run",
                    missing=ep)
        latest = _chain_end_evaluations(evaluations)
        if len(latest) > len(committed_ids):
            checks.problem(
                name, f"{len(latest)} latest evaluations for "
                      f"{len(committed_ids)} committed episodes")

    # -- duplicate evaluation / supersedes chain -------------------------
    name = "duplicate_evaluation"
    eval_ids = [r["evaluation_id"] for r in evaluations
                if isinstance(r.get("evaluation_id"), str)]
    for dup in _duplicates(eval_ids):
        checks.problem(name, f"duplicated evaluation_id {dup}",
                       missing=dup)
    versions = [r.get("evaluation_version") for r in evaluations]
    if any(v is not None for v in versions):
        if any(not isinstance(v, int) or isinstance(v, bool)
               for v in versions):
            checks.problem(
                name, "evaluation_version missing or not an integer on "
                      "some evaluation records")
        elif sorted(versions) != list(range(1, len(versions) + 1)):
            checks.problem(
                name, f"evaluation_version values are not the contiguous "
                      f"sequence 1..{len(versions)}: {sorted(versions)}")
    by_eval_id = {r["evaluation_id"]: r for r in evaluations
                  if isinstance(r.get("evaluation_id"), str)}
    supersedes_targets: list[str] = []
    for record in evaluations:
        target_id = record.get("supersedes")
        if target_id is None:
            continue
        if not isinstance(target_id, str) or target_id not in by_eval_id:
            checks.problem(
                name, f"evaluation {record.get('evaluation_id')} "
                      f"supersedes unknown evaluation {target_id!r}",
                missing=str(target_id))
            continue
        supersedes_targets.append(target_id)
        target = by_eval_id[target_id]
        if target.get("episode_id") != record.get("episode_id"):
            checks.problem(
                name, f"evaluation {record.get('evaluation_id')} "
                      f"supersedes an evaluation of another episode "
                      f"({target.get('episode_id')})")
        if target_id == record.get("evaluation_id"):
            checks.problem(name, "evaluation supersedes itself")
    for dup in _duplicates(supersedes_targets):
        checks.problem(
            name, f"supersedes chain forks at {dup}: two corrections "
                  f"supersede the same evaluation", missing=dup)
    # Cycle detection over the supersedes graph.
    for record in evaluations:
        seen: set[str] = set()
        cursor = record
        while isinstance(cursor, dict) and cursor.get("supersedes"):
            target_id = cursor["supersedes"]
            if target_id in seen:
                checks.problem(
                    name, f"supersedes cycle involving {target_id}",
                    missing=str(target_id))
                break
            seen.add(target_id)
            cursor = by_eval_id.get(target_id)
    superseded = set(supersedes_targets)
    ends_by_episode: dict[str, list[dict]] = {}
    for record in evaluations:
        ep = record.get("episode_id")
        if isinstance(ep, str) and record.get("evaluation_id") not in superseded:
            ends_by_episode.setdefault(ep, []).append(record)
    for ep, ends in sorted(ends_by_episode.items()):
        if len(ends) > 1:
            checks.problem(
                name, f"episode {ep} has {len(ends)} evaluation chain "
                      f"ends; duplicate evaluations must be linked by "
                      f"supersedes", missing=ep)

    # -- evaluation target state -----------------------------------------
    name = "evaluation_state"
    oracle_state_hashes: dict[str, set[str]] = {}
    for event in events:
        if canonical_event_type(event) == "oracle.executed":
            state_hash = _payload(event).get("evaluation_state_hash")
            ep = event.get("episode_id")
            if ep and isinstance(state_hash, str):
                oracle_state_hashes.setdefault(ep, set()).add(state_hash)
    for ep in sorted(committed_ids):
        payload = _payload(commit_events[ep])
        state_id = payload.get("evaluation_state_id") or ep
        state_hash = payload.get("evaluation_state_hash")
        ref = payload.get("workspace_after_ref")
        rel_path = ref if isinstance(ref, str) and ref.startswith(
            "evaluation_state/") else f"evaluation_state/{state_id}"
        if payload.get("evaluation_state_unavailable"):
            checks.absent(name, rel_path)
            continue
        if not state_hash and not ref:
            checks.problem(
                name, f"committed episode {ep} records no evaluation "
                      f"state (id/hash/ref all absent)", missing=ep)
            continue
        if not state_hash:
            checks.problem(
                name, f"committed episode {ep} records an evaluation "
                      f"state without its tree hash", missing=ep)
        path = _safe_rel_path(run_dir, rel_path)
        if path is None:
            checks.problem(name, f"evaluation state ref escapes the run "
                                 f"directory: {rel_path}",
                           missing=rel_path)
            continue
        if not path.is_dir():
            deletion = _deletion_for(deletions, ep, rel_path)
            if deletion is not None and _valid_deletion(deletion):
                # Recorded deletion with retention: shown, allowed.
                checks.absent(name, rel_path)
            elif deletion is not None:
                checks.problem(
                    name, f"evaluation state {rel_path} is missing and "
                          f"its deletion record lacks a retention "
                          f"period", missing=rel_path)
            elif mode == "crash" and _is_explained(explained, rel_path,
                                                   ep):
                checks.absent(name, rel_path)
            else:
                checks.problem(
                    name, f"evaluation state missing for committed "
                          f"episode {ep}: {rel_path}", missing=rel_path)
            continue
        if isinstance(state_hash, str):
            try:
                actual = tree_hash(path)
            except OSError as exc:
                checks.problem(name, f"evaluation state {rel_path} "
                                     f"unreadable: {exc}",
                               missing=rel_path)
            else:
                if actual != state_hash:
                    checks.problem(
                        name, f"evaluation_state hash mismatch: {ep} "
                              f"(recorded {state_hash}, actual {actual})",
                        missing=rel_path)
            for oracle_hash in oracle_state_hashes.get(ep, set()):
                if oracle_hash != state_hash:
                    checks.problem(
                        name, f"oracle.executed for {ep} references a "
                              f"different evaluation_state_hash than the "
                              f"commit")

    # -- artifacts ---------------------------------------------------------
    name = "artifact"
    not_saved: set[str] = set()
    for container in containers:
        for key in _NOT_SAVED_KEYS:
            for record in _normalise_records(container.get(key)):
                for field in ("path", "ref", "artifact_ref"):
                    if isinstance(record.get(field), str):
                        not_saved.add(record[field])
    artifact_refs: dict[str, dict[str, Any]] = {}

    def add_artifact_ref(ref: Any, meta: dict[str, Any] | None = None,
                         *, under_artifacts: bool = False) -> None:
        entry_meta: dict[str, Any] = dict(meta or {})
        if isinstance(ref, dict):
            entry_meta = {**ref, **entry_meta}
            ref = ref.get("path") or ref.get("ref") \
                or ref.get("artifact_ref")
        if not isinstance(ref, str) or not ref:
            return
        rel = ref if "/" in ref or not under_artifacts \
            else f"artifacts/{ref}"
        existing = artifact_refs.setdefault(rel, {})
        for key in ("size", "sha256", "optional", "saved"):
            if key in entry_meta and entry_meta[key] is not None:
                if key in existing and existing[key] != entry_meta[key]:
                    checks.problem(
                        name, f"conflicting recorded {key} for artifact "
                              f"{rel}", missing=rel)
                existing[key] = entry_meta[key]

    for event in events:
        payload = _payload(event)
        event_type = canonical_event_type(event)
        if event_type == "episode.committed":
            for ref in payload.get("artifact_refs") or []:
                add_artifact_ref(ref)
            for key in _NOT_SAVED_KEYS:
                for record in _normalise_records(payload.get(key)):
                    for field in ("path", "ref", "artifact_ref"):
                        if isinstance(record.get(field), str):
                            not_saved.add(record[field])
        if event_type == "process.finished":
            for stream in ("stdout", "stderr"):
                meta = {}
                if isinstance(payload.get(f"{stream}_saved_bytes"), int):
                    meta["size"] = payload[f"{stream}_saved_bytes"]
                if isinstance(payload.get(f"{stream}_sha256"), str):
                    meta["sha256"] = payload[f"{stream}_sha256"]
                add_artifact_ref(payload.get(f"{stream}_ref"), meta,
                                 under_artifacts=True)
        if event_type == "episode.submitted":
            meta = {}
            if isinstance(payload.get("task_input_sha256"), str):
                meta["sha256"] = payload["task_input_sha256"]
            if isinstance(payload.get("task_input_saved_bytes"), int):
                meta["size"] = payload["task_input_saved_bytes"]
            add_artifact_ref(payload.get("task_input_ref"), meta)
        # Recorded artifact metadata maps: {path: sha256} / {path: size}.
        for key, meta_key in (("artifact_hashes", "sha256"),
                              ("artifact_sha256", "sha256"),
                              ("artifact_sizes", "size")):
            mapping = payload.get(key)
            if isinstance(mapping, dict):
                for ref, value in mapping.items():
                    add_artifact_ref(ref, {meta_key: value})
        if event_type == "oracle.executed":
            add_artifact_ref(payload.get("artifact_ref"))
            for ref in payload.get("artifact_refs") or []:
                add_artifact_ref(ref)
        artifacts_meta = payload.get("artifacts")
        if isinstance(artifacts_meta, list):
            for ref in artifacts_meta:
                add_artifact_ref(ref)
    for rel, meta in sorted(artifact_refs.items()):
        path = _safe_rel_path(run_dir, rel)
        if path is None:
            checks.problem(name, f"artifact ref escapes the run "
                                 f"directory: {rel}", missing=rel)
            continue
        if not path.is_file():
            recorded_not_saved = rel in not_saved or (
                meta.get("optional") and meta.get("saved") is False)
            if recorded_not_saved:
                checks.absent(name, rel)
            elif mode == "crash" and _is_explained(explained, rel):
                checks.absent(name, rel)
            else:
                checks.problem(name, f"artifact missing: {rel}",
                               missing=rel)
            continue
        if isinstance(meta.get("size"), int):
            actual_size = path.stat().st_size
            if actual_size != meta["size"]:
                checks.problem(
                    name, f"artifact size mismatch: {rel} (recorded "
                          f"{meta['size']}, actual {actual_size})",
                    missing=rel)
        if isinstance(meta.get("sha256"), str):
            try:
                actual_sha = _sha256_path(path)
            except OSError as exc:
                checks.problem(name, f"artifact unreadable: {rel}: {exc}",
                               missing=rel)
            else:
                if actual_sha != meta["sha256"]:
                    checks.problem(
                        name, f"artifact sha256 mismatch: {rel}",
                        missing=rel)

    # -- summary re-aggregation and conservation ---------------------------
    name = "summary"
    latest = _chain_end_evaluations(evaluations)
    planned = manifest.get("planned_episodes")
    agg = aggregate(latest, planned if isinstance(planned, int) else None,
                    len(submitted_ids), len(committed_ids))
    if agg["surplus_evaluation_records"]:
        checks.problem(
            name, f"aggregation has {agg['surplus_evaluation_records']} "
                  f"surplus evaluation records over committed episodes")
    if mode == "running":
        checks.not_applicable.add(name)
    elif summary_state == "unreadable":
        checks.problem(name, "summary.json unreadable",
                       missing="summary.json")
    elif summary is None:
        if mode == "complete":
            checks.problem(name, "summary.json missing from a finished "
                                 "run", missing="summary.json")
        else:
            checks.not_applicable.add(name)
            checks.absent(name, "summary.json")
    else:
        if mode == "complete" and agg["missing_evaluation_records"]:
            checks.problem(
                name, f"{agg['missing_evaluation_records']} committed "
                      f"episodes have no evaluation record; summary "
                      f"not_evaluated must not mask lost evaluations")
        categories = ("achieved", "not_achieved", "not_evaluable",
                      "pending", "not_evaluated")
        for field in ("planned", "submitted", "committed", *categories):
            if field not in summary:
                checks.problem(name, f"summary.json has no {field} count")
        if all(isinstance(summary.get(f), int)
               for f in ("committed", *categories)):
            total = sum(summary[f] for f in categories)
            if summary["committed"] != total:
                checks.problem(
                    name, f"summary conservation violated: committed="
                          f"{summary['committed']} but achieved + "
                          f"not_achieved + not_evaluable + pending + "
                          f"not_evaluated = {total}")
        if summary.get("conservation_ok") is False:
            checks.problem(name, "summary records conservation_ok=false")
        expected_counts = {
            "planned": planned if isinstance(planned, int) else None,
            "submitted": len(submitted_ids),
            "committed": len(committed_ids),
            "achieved": agg["achieved"],
            "not_achieved": agg["not_achieved"],
            "not_evaluable": agg["not_evaluable"],
            "pending": agg["pending"],
            "not_evaluated": agg["not_evaluated"],
            "total_failures": agg["not_achieved"],
            "exclusion_reasons": agg["exclusion_reasons"],
            "evaluation_version": max(
                (r["evaluation_version"] for r in evaluations
                 if isinstance(r.get("evaluation_version"), int)),
                default=None),
            "run_id": run_id,
            "event_counts": dict(Counter(types)),
            "total_actions": types.count("action.observed"),
            "protected_violations": _protected_violations(events),
            "output_dropped_bytes": sum(
                int(_payload(e).get("stdout_dropped_bytes") or 0)
                + int(_payload(e).get("stderr_dropped_bytes") or 0)
                for e in events
                if canonical_event_type(e) == "process.finished"),
            "envelope_inconsistency_count": _envelope_counts(events)[0],
            "legacy_type_only_event_count": _envelope_counts(events)[1],
            "first_failure": next(
                (r.get("episode_id") for r in latest
                 if r.get("task_evaluation") == "not_achieved"), None),
        }
        for field, expected in expected_counts.items():
            if field in summary and summary[field] != expected:
                checks.problem(
                    name, f"summary {field}={summary[field]!r} does not "
                          f"match re-aggregation {expected!r}")
        for field, expected in (
                ("task_rate", agg["task_achievement_rate"]),
                ("evaluable_rate", agg["evaluable_rate"]),
                ("completion_rate", agg["completion_rate"])):
            if field not in summary:
                continue
            actual = summary[field]
            if (actual is None) != (expected is None) or (
                    actual is not None and expected is not None
                    and abs(actual - expected) > 1e-9):
                checks.problem(
                    name, f"summary {field}={actual!r} does not match "
                          f"re-aggregation {expected!r} (zero "
                          f"denominators are null, never 0/100%)")

    # -- terminal reason ---------------------------------------------------
    name = "terminal_reason"
    limit_events = [e for e in events
                    if canonical_event_type(e) == "limit.reached"]
    if mode == "complete":
        payload = _payload(finished_events[-1])
        reason = payload.get("terminal_reason")
        reasons = payload.get("terminal_reasons")
        if not isinstance(reason, str) or not reason:
            checks.problem(name, "run.finished has no terminal_reason")
        if not isinstance(reasons, list) or not reasons:
            checks.problem(name, "run.finished has no terminal_reasons")
        elif reason not in reasons:
            checks.problem(
                name, f"terminal_reason {reason!r} is not in "
                      f"terminal_reasons {reasons!r}")
        for field, actual in (("planned", planned),
                              ("submitted", len(submitted_ids)),
                              ("committed", len(committed_ids))):
            value = payload.get(field)
            if isinstance(value, int) and isinstance(actual, int) \
                    and value != actual:
                checks.problem(
                    name, f"run.finished {field}={value} does not match "
                          f"recorded {actual}")
        if summary is not None and summary_state != "unreadable":
            for field in ("execution_status", "terminal_reason"):
                if field in summary and payload.get(field) is not None \
                        and summary[field] != payload[field]:
                    checks.problem(
                        name, f"summary {field}={summary[field]!r} does "
                              f"not match run.finished "
                              f"{payload[field]!r}")
        # Limit reasons need a limit.reached record (or an equivalent
        # limit record in checkpoint/summary/recovery -- the reason
        # string alone, e.g. summary.terminal_reason, is not a record
        # of the limit being reached).
        def limit_record_strings(obj: Any) -> set[str]:
            found: set[str] = set()
            if isinstance(obj, dict):
                for key, value in obj.items():
                    if "limit" in str(key):
                        if isinstance(value, str):
                            found.add(value)
                        elif isinstance(value, list):
                            found.update(v for v in value
                                         if isinstance(v, str))
                            for item in value:
                                found |= limit_record_strings(item)
                        elif isinstance(value, dict):
                            found |= limit_record_strings(value)
                    else:
                        found |= limit_record_strings(value)
            elif isinstance(obj, list):
                for item in obj:
                    found |= limit_record_strings(item)
            return found

        alternative_records = set()
        for container in (checkpoint, summary, recovery):
            if isinstance(container, dict):
                alternative_records |= limit_record_strings(container)
        for candidate in reasons if isinstance(reasons, list) else []:
            limit_names = _LIMIT_REASON_LIMITS.get(candidate)
            if not limit_names:
                continue
            if candidate == "episode_limit" and isinstance(planned, int) \
                    and len(committed_ids) >= planned:
                continue
            recorded = any(
                _payload(e).get("limit_name") in limit_names
                or _payload(e).get("reason") == candidate
                for e in limit_events)
            if not recorded and candidate not in alternative_records:
                checks.problem(
                    name, f"terminal reason {candidate!r} has no "
                          f"limit.reached record")
        for event in limit_events:
            limit_payload = _payload(event)
            classification = str(limit_payload.get("classification")
                                 or "").lower()
            if classification in ("monitoring_only", "monitoring only"):
                checks.problem(
                    name, "limit.reached recorded for a monitoring-only "
                          "limit; that belongs in limit.warning")
                continue
            mapped = _LIMIT_NAME_REASONS.get(
                str(limit_payload.get("limit_name") or ""))
            if mapped and isinstance(reasons, list) \
                    and mapped not in reasons \
                    and classification in ("hard", "soft"):
                checks.problem(
                    name, f"limit.reached for "
                          f"{limit_payload.get('limit_name')!r} is not "
                          f"reflected in terminal_reasons")
    elif mode == "crash":
        assert recovery is not None
        if recovery.get("already_finished"):
            checks.problem(
                name, "recovery record claims the run already finished "
                      "but no run.finished event exists")
        if recovery.get("execution_status") not in (None, "crashed"):
            checks.problem(
                name, f"recovery execution_status="
                      f"{recovery.get('execution_status')!r} for a run "
                      f"without run.finished")
        if recovery.get("event_count") not in (None, len(events)) \
                or recovery.get("evaluation_count") not in (
                    None, len(evaluations)):
            checks.problem(
                name, "recovery record is stale: its event/evaluation "
                      "counts do not match the saved records")
        for field, actual in (
                ("submitted_episodes", submitted_ids),
                ("committed_episodes", committed_ids),
                ("evaluated_episodes", evaluated_ids)):
            recorded = recovery.get(field)
            if isinstance(recorded, list) \
                    and set(recorded) != actual:
                checks.problem(
                    name, f"recovery {field} does not match the saved "
                          f"records")
        recorded_not_evaluated = recovery_not_evaluated
        actual_not_evaluated = committed_ids - evaluated_ids
        if recorded_not_evaluated != actual_not_evaluated:
            checks.problem(
                name, "recovery not_evaluated_episodes does not match "
                      "committed-but-unevaluated episodes")
        indeterminate = recovery.get("indeterminate_episodes")
        if isinstance(indeterminate, list):
            recorded_indeterminate = {
                item.get("episode_id") if isinstance(item, dict) else item
                for item in indeterminate}
            if recorded_indeterminate != submitted_ids - committed_ids:
                checks.problem(
                    name, "recovery indeterminate_episodes does not "
                          "match submitted-but-uncommitted episodes")
    else:
        checks.not_applicable.add(name)

    # -- instruction fingerprint / snapshot and usage -----------------------
    name = "instruction_usage"
    fingerprints = manifest.get("instruction_fingerprints")
    usage_records: list[dict] = []
    for event in events:
        payload = _payload(event)
        if canonical_event_type(event) == "episode.committed" \
                and isinstance(payload.get("usage"), dict):
            usage_records.append(payload["usage"])
        if canonical_event_type(event) == "usage.reported":
            delta = payload.get("usage_delta")
            if isinstance(delta, dict):
                usage_records.append(delta)
    summary_usage = None
    if isinstance(summary, dict):
        for key in ("usage", "total_usage"):
            if isinstance(summary.get(key), dict):
                summary_usage = summary[key]
                break
    if not fingerprints and not usage_records and summary_usage is None:
        declared_files = ((manifest.get("config") or {})
                          .get("instructions") or {}).get("files")
        if declared_files:
            checks.problem(
                name, "manifest declares instruction files but records "
                      "no instruction_fingerprints",
                missing="instruction_fingerprints")
        else:
            checks.not_applicable.add(name)
    if isinstance(fingerprints, dict):
        for rel, entry in sorted(fingerprints.items()):
            if not isinstance(entry, dict):
                checks.problem(name, f"instruction fingerprint for "
                                     f"{rel} is not an object")
                continue
            if entry.get("exists") and not entry.get("sha256"):
                checks.problem(
                    name, f"instruction {rel} exists but has no recorded "
                          f"sha256", missing=rel)
            declared_ref = next(
                (entry[key] for key in
                 ("snapshot_ref", "snapshot", "ref", "path_ref")
                 if isinstance(entry.get(key), str)), None)
            conventional = f"artifacts/instructions/{rel}"
            snapshot_rel = declared_ref or conventional
            snapshot_path = _safe_rel_path(run_dir, snapshot_rel)
            if declared_ref and (snapshot_path is None
                                 or not snapshot_path.is_file()):
                checks.problem(
                    name, f"instruction snapshot missing: {declared_ref}",
                    missing=declared_ref)
                continue
            if snapshot_path is not None and snapshot_path.is_file():
                if isinstance(entry.get("sha256"), str):
                    actual_sha = _sha256_path(snapshot_path)
                    if actual_sha != entry["sha256"]:
                        checks.problem(
                            name, f"instruction snapshot sha256 mismatch "
                                  f"for {rel}: {snapshot_rel}",
                            missing=snapshot_rel)
                if isinstance(entry.get("size"), int) \
                        and snapshot_path.stat().st_size != entry["size"]:
                    checks.problem(
                        name, f"instruction snapshot size mismatch for "
                              f"{rel}: {snapshot_rel}",
                        missing=snapshot_rel)
            # No snapshot recorded and none at the conventional path:
            # the fingerprint itself is still checked below.  Snapshot
            # production is the Runner's contract (DS-01 5.4); audit
            # verifies recorded snapshots rather than inventing one.
        # Combined fingerprint must match the first Episode's start.
        started = [e for e in events
                   if canonical_event_type(e) == "episode.started"]
        if fingerprints and started:
            digest = hashlib.sha256()
            for rel in sorted(fingerprints):
                entry = fingerprints[rel]
                sha = entry.get("sha256") if isinstance(entry, dict) \
                    else None
                digest.update(rel.encode("utf-8"))
                digest.update(b"\x00")
                digest.update((sha or "<missing>").encode("ascii"))
                digest.update(b"\x00")
            recorded_fp = _payload(started[0]).get(
                "instruction_fingerprint")
            if isinstance(recorded_fp, str) \
                    and recorded_fp != digest.hexdigest():
                checks.problem(
                    name, "manifest instruction_fingerprints do not "
                          "combine to the first episode.started "
                          "instruction_fingerprint")
    usage_fields = ("input_tokens", "cache_input_tokens", "output_tokens",
                    "reasoning_tokens", "provider_cost")
    recomputed: dict[str, float] = {}
    incomplete_fields: set[str] = set()
    for record in usage_records:
        for field in usage_fields:
            if field not in record:
                continue
            value = record[field]
            if value is None:
                incomplete_fields.add(field)
            elif isinstance(value, bool) \
                    or not isinstance(value, (int, float)) or value < 0:
                checks.problem(
                    name, f"usage {field} has invalid value {value!r}")
            else:
                recomputed[field] = recomputed.get(field, 0) + value
    if summary_usage is not None:
        for field, actual in summary_usage.items():
            if field not in usage_fields or actual is None:
                continue
            expected = recomputed.get(field, 0)
            if not isinstance(actual, (int, float)) \
                    or isinstance(actual, bool) \
                    or abs(actual - expected) > 1e-9:
                checks.problem(
                    name, f"summary usage {field}={actual!r} does not "
                          f"match recomputation from usage records "
                          f"{expected!r}")
    if isinstance(summary, dict):
        for field in ("total_cost", "provider_cost"):
            actual = summary.get(field)
            if isinstance(actual, (int, float)) \
                    and not isinstance(actual, bool):
                expected = recomputed.get("provider_cost", 0)
                if abs(actual - expected) > 1e-9:
                    checks.problem(
                        name, f"summary {field}={actual!r} does not match "
                              f"recomputed provider_cost {expected!r}")

    # -- completeness --------------------------------------------------------
    name = "run_completeness"
    if mode == "running":
        checks.problem(
            name,
            "run.finished is missing and there is no recovery record: "
            "the run may be in progress (or crashed without recovery), "
            "so the audit is incomplete and must not pass as complete",
            missing="run.finished")

    built = checks.build()
    return AuditResult(
        ok=all(c.status in ("pass", "not_applicable") for c in built),
        checks=built,
        run_completeness=completeness,
        event_count=len(events),
        evaluation_count=len(evaluations),
        submitted=len(submitted_ids),
        committed=len(committed_ids),
    )
