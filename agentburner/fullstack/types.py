"""Core types for the Full-Stack implementation (DS-02 section 4.1).

Phase 1 lives in ``agentburner.fullstack`` alongside the existing
implementation (DS-06 migration: parallel output first, no flag day).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol, runtime_checkable


@dataclass(frozen=True)
class AdapterError:
    classification: str  # harness_error/environment_failure/timeout/not_supported/invalid_input
    error_code: str
    message: str
    provider: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "classification": self.classification,
            "error_code": self.error_code,
            "message": self.message,
            "provider": self.provider,
        }


@dataclass(frozen=True)
class ErrorInfo:
    """Expected-failure value for core-internal result types (amendment 9.1).

    Same shape as :class:`AdapterError`, which stays in use at the Adapter
    boundary.  ``message`` / ``detail`` must never carry a secret value.
    """

    classification: str  # locked / validation / audit_failed / not_supported / invalid_input
    error_code: str
    message: str
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "classification": self.classification,
            "error_code": self.error_code,
            "message": self.message,
            "detail": dict(self.detail),
        }


@dataclass(frozen=True)
class UsageDelta:
    input_tokens: int | None = None
    cache_input_tokens: int | None = None
    output_tokens: int | None = None
    reasoning_tokens: int | None = None
    breakdown: str = "unavailable"  # separated / combined / unavailable
    provider_cost: float | None = None
    currency: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "input_tokens": self.input_tokens,
            "cache_input_tokens": self.cache_input_tokens,
            "output_tokens": self.output_tokens,
            "reasoning_tokens": self.reasoning_tokens,
            "breakdown": self.breakdown,
            "provider_cost": self.provider_cost,
            "currency": self.currency,
        }


@dataclass(frozen=True)
class SessionHandle:
    session_id: str
    provider_session_id: str | None = None
    continuity_evidence: str = "not_applicable"
    provider: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EpisodeRequest:
    episode_id: str
    episode_def_id: str
    sequence: int
    prompt: str
    workspace_path: Path
    timeout_sec: float
    feedback: str | None = None
    env_names: tuple[str, ...] = ()


@dataclass(frozen=True)
class ObservedEvent:
    kind: str  # action / usage / compaction / harness_error
    payload: dict[str, Any] = field(default_factory=dict)
    occurred_at_utc: str | None = None


@dataclass(frozen=True)
class EmitResult:
    event_id: str
    action_id: str | None = None


@dataclass(frozen=True)
class EpisodeResult:
    exit_code: int | None
    elapsed_sec: float
    usage_delta: UsageDelta = field(default_factory=UsageDelta)
    provider_session_id: str | None = None
    continuity_evidence: str = "none"
    stdout_ref: str | None = None
    stderr_ref: str | None = None
    error: AdapterError | None = None
    provider: dict[str, Any] = field(default_factory=dict)
    # Phase 1 extensions (recorded in process.finished / Episode Record):
    stdout_bytes: int = 0
    stderr_bytes: int = 0
    stdout_saved_bytes: int = 0
    stderr_saved_bytes: int = 0
    stdout_dropped_bytes: int = 0
    stderr_dropped_bytes: int = 0
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    termination_kind: str = "graceful"
    pid: int | None = None
    command: tuple[str, ...] = ()


@dataclass(frozen=True)
class EvaluationStateRef:
    state_id: str
    tree_hash: str
    observation_method: str
    observation_scope: str
    oracle_path: Path
    immutable_during_oracle: bool
    stored_bytes: int


EmitFn = Callable[[ObservedEvent], EmitResult]
StopCheckFn = Callable[[], bool]


class Adapter(Protocol):
    def probe(self) -> tuple[dict[str, Any], AdapterError | None]: ...
    def prepare(self, workspace_path: Path) -> AdapterError | None: ...
    def start_session(self, session_id: str) -> SessionHandle | AdapterError: ...
    def run_episode(
        self, request: EpisodeRequest, emit: EmitFn, stop_check: StopCheckFn
    ) -> EpisodeResult: ...
    def resume_session(
        self, handle: SessionHandle
    ) -> tuple[bool, str, AdapterError | None]: ...
    def stop_session(self, handle: SessionHandle) -> AdapterError | None: ...
    def collect_metadata(self) -> dict[str, Any]: ...
    def capture_evaluation_state(
        self, workspace_path: Path, episode_id: str
    ) -> EvaluationStateRef | None: ...
    def release_evaluation_state(
        self, ref: EvaluationStateRef
    ) -> AdapterError | None: ...


# --- Amendment ch.9 shared types -------------------------------------------
#
# Expected failures are returned as result types carrying ``ErrorInfo``
# (9.1); exceptions are reserved for programming errors and unexpected
# I/O.  Success is ``error is None`` unless noted (audit aggregates its
# per-check results, 9.5).


@dataclass(frozen=True)
class RedactionResult:
    """Redacted bytes plus count/offsets only; never the secret value (9.2).

    ``locations`` are replacement start offsets in the input byte string.
    For a stream ``feed``/``flush`` they are offsets in the whole stream
    fed so far, since a replacement may start in bytes held from an
    earlier chunk.
    """

    data: bytes
    count: int
    locations: tuple[int, ...]


@dataclass(frozen=True)
class RedactionTextResult:
    """Text counterpart of :class:`RedactionResult`; offsets are char offsets."""

    text: str
    count: int
    locations: tuple[int, ...]


@runtime_checkable
class RedactionStream(Protocol):
    """Chunk-boundary-safe redaction for one output stream (9.2).

    ``feed`` holds back an undecidable tail (at most longest-secret - 1
    bytes) instead of emitting it; ``flush`` at EOF decides and emits the
    held tail.  A second ``flush`` returns an empty result.
    """

    def feed(self, chunk: bytes) -> RedactionResult: ...
    def flush(self) -> RedactionResult: ...

    @property
    def total_count(self) -> int: ...


@runtime_checkable
class Redactor(Protocol):
    """Shared known-secret redactor, injected by its owner (9.2).

    Only the Runner (or the standalone-preflight executor acting as
    Runner) constructs the concrete redactor; every other module receives
    it by constructor injection, as a required argument with no default.
    An empty secret set is injected explicitly as an empty redactor.
    """

    def redact_bytes(self, data: bytes) -> RedactionResult: ...
    def redact_text(self, text: str) -> RedactionTextResult: ...
    def open_stream(self, location: str) -> RedactionStream: ...


@dataclass(frozen=True)
class AppendResult:
    """Outcome of ``EventStore.append`` (9.7).

    A validation rejection carries ``error`` (classification
    ``"validation"``), writes nothing, and consumes no sequence number.
    """

    envelope: dict[str, Any] | None = None
    error: ErrorInfo | None = None


@dataclass(frozen=True)
class LimitHit:
    """One safety-limit judgement result (9.3)."""

    limit: str
    reason: str
    value: float | int | bool | None
    limit_value: float | int | bool | None
    classification: str  # hard / soft / monitoring_only


@dataclass(frozen=True)
class StopRequest:
    """A stop state, not a failure (9.1/9.3): never put in ``error``.

    ``classification`` decides the stop timing (amendment 13.3):
    ``"hard"`` (and ``None``, e.g. user stop) stops immediately,
    ``"soft"`` only schedules a stop for after the current Episode
    is finalised -- it stays in ``StopController.requests`` but is
    not in ``requested`` and does not make ``stop_check()`` true --
    and ``"monitoring_only"`` registers no stop request at all.
    """

    reason: str
    detected_at_utc: str
    detected_monotonic: float
    value: float | int | bool | None = None
    limit_value: float | int | bool | None = None
    classification: str | None = None
    source: str | None = None


@runtime_checkable
class RunLock(Protocol):
    """Held run lock (9.4); the concrete lock lives with its owner module.

    Release is idempotent, including on exception via the context
    manager protocol.
    """

    def __enter__(self) -> RunLock: ...
    def __exit__(self, *exc: Any) -> None: ...
    def release(self) -> None: ...


@dataclass(frozen=True)
class LockAcquisition:
    """Outcome of acquiring the run lock (9.4).

    Failure is an expected outcome: ``error`` classification ``"locked"``,
    error_code ``"run_locked"``, and no lock object.
    """

    acquired: bool
    lock: RunLock | None = None
    error: ErrorInfo | None = None


#: Formal ``RecoverResult.status`` value domain (amendment 12.3,
#: DS-04 10.5).  Exit code is 0 for the first two, 1 for the last two.
RECOVER_STATUSES: tuple[str, ...] = (
    "recovered",
    "already_finished",
    "running_refused",
    "invalid_input",
)


@dataclass(frozen=True)
class RecoverResult:
    """Outcome of ``recover_run`` (9.4, amendment ch.12, DS-04 10.5).

    ``status`` is one of ``RECOVER_STATUSES``; ``record`` is the
    recovery record content when one was created or maintained.
    ``invalid_input`` covers a missing target
    (``error_code="run_dir_not_found"``), an existing target that
    cannot be identified as a Run record
    (``"run_not_identified"``), and an existing ``recovery.json``
    belonging to another Run or unreadable
    (``"recovery_record_mismatch"``); all are ``error`` classification
    ``"invalid_input"``, never exceptions, and write nothing (the
    identification is read-only and precedes any lock creation).
    """

    status: str
    record: dict[str, Any] | None = None
    error: ErrorInfo | None = None


@dataclass(frozen=True)
class AuditCheck:
    """One audit item's verdict (9.5); missing evidence is a failure."""

    name: str
    status: str  # pass / fail / not_applicable
    problems: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()


@dataclass(frozen=True)
class AuditResult:
    """Aggregated audit outcome (9.5).

    ``ok`` is true only when every check is ``pass`` or
    ``not_applicable``; a run still in progress is
    ``run_completeness="incomplete"`` and must not pass as complete.
    """

    ok: bool
    checks: tuple[AuditCheck, ...]
    run_completeness: str  # complete / incomplete
    event_count: int
    evaluation_count: int
    submitted: int
    committed: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checks": [
                {
                    "name": check.name,
                    "status": check.status,
                    "problems": list(check.problems),
                    "missing": list(check.missing),
                }
                for check in self.checks
            ],
            # Flat problem list derived from the per-check record, which
            # stays canonical (9.5).
            "problems": [
                problem for check in self.checks for problem in check.problems
            ],
            "run_completeness": self.run_completeness,
            "event_count": self.event_count,
            "evaluation_count": self.evaluation_count,
            "submitted": self.submitted,
            "committed": self.committed,
        }
