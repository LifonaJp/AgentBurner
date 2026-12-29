"""Safety Controller and stop-reason handling (DS-03 section 6).

Design notes
------------
* ``StopController`` is the single, thread-safe registry of stop requests.
  The monitor thread and the SIGINT handler only *register* a
  ``StopRequest`` here; they never kill a process directly (DS-03 6.1).
  The first request per reason wins (its detection time and evidence are
  kept); once the Runner finalises the stop (``seal()``) no new reasons
  are added.
* ``SafetyController`` is a pure judge (amendment 9.3): it receives the
  effective ``limits`` / ``classification`` dicts plus a plain ``state``
  mapping of values the Runner already measured, and returns
  ``tuple[LimitHit, ...]``.  It performs no file I/O, owns no thread,
  and writes no events: measuring runtime / disk / workspace files /
  stop-file existence is the Runner's job, so the same judgement can be
  replayed from recorded counters.  ``check_periodic`` judges only the
  monitored family (runtime, stop_file, disk growth, workspace files);
  ``check_boundary`` judges every configured limit.
* A limit classified ``Monitoring only`` is still returned as a hit,
  marked ``classification="monitoring_only"``, so the Runner can record
  ``limit.warning``; it registers no stop request at all, not even a
  scheduled one (FS 6.1, amendment 9.3/13.3).
* Stop timing is decided by classification, not by limit kind
  (amendment ch.13): Hard (and unclassified requests such as user
  stop) stop immediately -- ``StopController.requested`` /
  ``stop_check()`` become true.  Soft only registers a scheduled
  stop: the request stays in ``requests`` (so ``limit.reached`` and
  ``terminal_reasons`` can include it) but ``requested`` stays false
  and ``stop_check()`` stays false, so the running Episode is not
  interrupted; the Runner checks ``soft_requests`` after the Episode
  is finalised, stops there, and submits no next Episode.
* Disk growth is a difference from a baseline, never an absolute size
  (P1-02): state may carry ``disk_current_bytes`` +
  ``disk_baseline_bytes`` (preferred; the difference is computed here)
  or a precomputed ``disk_growth_bytes``.
* ``max_output_bytes`` never stops a run: overflow is truncated and the
  episode continues (FS 6.2), so it never yields a terminal reason here.
* Missing usage (``None``) is *not* counted as zero by the helpers in
  this module: ``sum_usage_tokens`` skips ``None`` fields and returns
  ``None`` when nothing was reported at all, so callers can record the
  episode as usage-missing instead of silently adding 0 (DS-03 6.2).

Limit keys accepted (canonical name first, aliases after):
    max_runtime / max_runtime_sec          seconds (wall-clock)
    max_episodes                           submitted episodes
    max_sessions                           started sessions
    max_harness_invocations                harness process launches
    max_process_restarts                   restarts excluding the first
    max_errors                             harness_error+environment_failure
    max_consecutive_failures               consecutive not_achieved
    max_no_progress_actions                consecutive no-progress actions
    max_tool_calls                         observed tool calls
    max_disk_growth_bytes / max_disk_growth (bytes) / max_disk_growth_mib
    max_estimated_cost                     cumulative estimated cost
    max_token_usage                        cumulative tokens
    max_workspace_files                    files in workspace
    max_output_bytes                       truncation only, never stops
    stop_file                              path (str) / True; existence is
                                           measured by the Runner into
                                           state["stop_file_exists"]
    hard_stop_events                       list of taxonomy labels

Only limits present in the dict (and not ``None``) are enforced; ``None``
means "no limit" (FS 6.2).  Applying FS defaults is the config layer's
job, so an empty limits dict enforces nothing.
"""
from __future__ import annotations

import math
import threading
from pathlib import Path
from typing import Any, Iterable, Mapping

from .types import LimitHit, StopRequest

__all__ = [
    "TERMINAL_REASONS",
    "LIMIT_TO_REASON",
    "DEFAULT_CLASSIFICATION",
    "StopController",
    "SafetyController",
    "primary_reason",
    "exit_code_for",
    "evaluate_progress",
    "update_no_progress",
    "NoProgressTracker",
    "update_consecutive_failures",
    "sum_usage_tokens",
    "estimate_cost",
    "disk_growth_bytes",
    "disk_shrink_bytes",
]

# FS 2.5 value domain, in the order the FS lists them.  This order is
# also the deterministic tie-break inside one priority group.
TERMINAL_REASONS: tuple[str, ...] = (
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
)

# FS 2.5 / DS-01 3.6 primary-reason priority groups (lower wins):
# runner_crash > journal_error > cleanup_error > hard_stop_event >
# user_stop/stop_file > environment_failure > harness_error/injection_error >
# safety limits > consecutive_failures > task_failure > planned completion.
_SAFETY_LIMIT_REASONS = frozenset(
    {
        "runtime_limit",
        "episode_limit",
        "session_limit",
        "invocation_limit",
        "error_limit",
        "no_progress_limit",
        "tool_call_limit",
        "disk_limit",
        "output_limit",
        "cost_limit",
        "token_limit",
        "workspace_file_limit",
        "process_restart_limit",
    }
)

_PRIORITY_GROUP: dict[str, int] = {
    "runner_crash": 0,
    "journal_error": 1,
    "cleanup_error": 2,
    "hard_stop_event": 3,
    "user_stop": 4,
    "stop_file": 4,
    "environment_failure": 5,
    "harness_error": 6,
    "injection_error": 6,
    "consecutive_failures": 8,
    "task_failure": 9,
    "planned_episodes_completed": 10,
    "planned_duration_completed": 10,
}
_PRIORITY_GROUP.update({r: 7 for r in _SAFETY_LIMIT_REASONS})

# FS 3.6 exit-code table.
_EXIT_CODES: dict[str, int] = {}
_EXIT_CODES.update(
    {
        r: 0
        for r in (
            "planned_episodes_completed",
            "planned_duration_completed",
            "task_failure",
        )
    }
)
_EXIT_CODES.update({r: 2 for r in _SAFETY_LIMIT_REASONS})
_EXIT_CODES.update({"consecutive_failures": 2, "hard_stop_event": 2})
_EXIT_CODES.update({"environment_failure": 3})
_EXIT_CODES.update({"user_stop": 130, "stop_file": 130})
_EXIT_CODES.update(
    {
        r: 1
        for r in (
            "harness_error",
            "journal_error",
            "injection_error",
            "cleanup_error",
            "runner_crash",
        )
    }
)

# DS-03 6.7 limit -> terminal_reason.
LIMIT_TO_REASON: dict[str, str] = {
    "max_runtime": "runtime_limit",
    "max_episodes": "episode_limit",
    "max_sessions": "session_limit",
    "max_harness_invocations": "invocation_limit",
    "max_process_restarts": "process_restart_limit",
    "max_errors": "error_limit",
    "max_consecutive_failures": "consecutive_failures",
    "max_no_progress_actions": "no_progress_limit",
    "max_tool_calls": "tool_call_limit",
    "max_disk_growth": "disk_limit",
    "max_estimated_cost": "cost_limit",
    "max_token_usage": "token_limit",
    "max_workspace_files": "workspace_file_limit",
    "hard_stop_events": "hard_stop_event",
    "stop_file": "stop_file",
    # max_output_bytes intentionally absent: truncation only, no reason.
}

# FS 6.2 default classification per limit.
DEFAULT_CLASSIFICATION: dict[str, str] = {
    "max_runtime": "hard",
    "max_episodes": "hard",
    "max_sessions": "hard",
    "max_process_restarts": "hard",
    "max_harness_invocations": "hard",
    "max_errors": "soft",
    "max_consecutive_failures": "soft",
    "max_no_progress_actions": "soft",
    "max_tool_calls": "soft",
    "max_disk_growth": "soft",
    "max_output_bytes": "hard",
    "max_estimated_cost": "soft",
    "max_token_usage": "soft",
    "max_workspace_files": "soft",
    "stop_file": "hard",
    "hard_stop_events": "hard",
}

# limit key aliases -> canonical limit name
_LIMIT_ALIASES: dict[str, str] = {
    "max_runtime_sec": "max_runtime",
    "max_runtime_seconds": "max_runtime",
    "max_disk_growth_bytes": "max_disk_growth",
    "max_disk_growth_mib": "max_disk_growth",  # value converted below
    "max_cost": "max_estimated_cost",
    "max_tokens": "max_token_usage",
}

# canonical limit -> state keys that may carry its current value
_STATE_KEYS: dict[str, tuple[str, ...]] = {
    "max_runtime": ("runtime_sec", "elapsed_sec", "runtime", "wall_clock_sec"),
    "max_episodes": (
        "episodes_submitted",
        "submitted_episodes",
        "episodes_committed",
        "committed_episodes",
        "episodes",
    ),
    "max_sessions": ("sessions", "session_count", "sessions_started"),
    "max_harness_invocations": (
        "invocations",
        "harness_invocations",
        "invocation_count",
    ),
    "max_process_restarts": ("process_restarts", "restart_count", "restarts"),
    "max_errors": ("errors", "error_count", "total_errors"),
    "max_consecutive_failures": (
        "consecutive_failures",
        "consecutive_failure_count",
    ),
    "max_no_progress_actions": (
        "no_progress_count",
        "consecutive_no_progress",
        "no_progress_actions",
        "no_progress",
    ),
    "max_tool_calls": ("tool_calls", "tool_call_count", "total_tool_calls"),
    # Absolute-size keys (the old "disk_bytes") are deliberately not
    # accepted: growth is current-minus-baseline (P1-02), computed in
    # _state_value when both measurements are supplied.
    "max_disk_growth": (
        "disk_growth_bytes",
        "disk_growth",
    ),
    "max_estimated_cost": ("estimated_cost", "cost", "total_cost", "cost_total"),
    "max_token_usage": ("total_tokens", "token_usage", "usage_tokens", "tokens"),
    "max_workspace_files": ("workspace_files", "file_count", "workspace_file_count"),
}


def _canonical_order(reason: str) -> int:
    try:
        return TERMINAL_REASONS.index(reason)
    except ValueError:
        return len(TERMINAL_REASONS)


def primary_reason(reasons: Iterable[str] | None) -> str | None:
    """Pick the primary terminal_reason by FS 2.5 priority.

    Returns ``None`` for an empty/``None`` input.  Duplicates are
    ignored.  Unknown reasons sort after every known reason (stable
    input order among themselves) rather than raising, so a stray label
    can never mask a real stop reason.
    """
    if not reasons:
        return None
    seen: list[str] = []
    for r in reasons:
        if r and r not in seen:
            seen.append(r)
    if not seen:
        return None
    return min(
        seen,
        key=lambda r: (
            _PRIORITY_GROUP.get(r, 11),
            _canonical_order(r),
            seen.index(r),
        ),
    )


def exit_code_for(reason: str | None) -> int:
    """FS 3.6 exit code for a primary terminal_reason.

    ``None`` (no stop reason recorded) is a normal completion -> 0.
    An unknown reason is a runtime error -> 1.
    """
    if reason is None:
        return 0
    return _EXIT_CODES.get(reason, 1)


def _stop_timing(classification: str | None) -> str:
    """Stop timing for a request classification (amendment 13.3).

    ``"soft"`` schedules the stop for the Episode boundary,
    ``"monitoring_only"`` registers nothing, and everything else --
    ``"hard"``, ``None`` (user stop, journal error, ...), or an
    unrecognised label -- stops immediately, so an unknown
    classification can never silently defer a stop.  FS spellings
    (``"Soft limit"``, ``"Monitoring only"``) are accepted.
    """
    if classification is None:
        return "immediate"
    value = (
        str(classification).strip().lower()
        .replace("-", "_").replace(" ", "_")
    )
    if value.endswith("_limit"):
        value = value[: -len("_limit")]
    if value == "soft":
        return "soft"
    if value in ("monitoring_only", "monitoring", "monitor", "observe_only"):
        return "monitoring_only"
    return "immediate"


class StopController:
    """Thread-safe registry of stop requests (DS-03 6.1, amendment 9.3/13.3).

    ``request()`` only registers a ``StopRequest``; the Runner and
    Adapter poll ``requested`` / ``stop_check()`` and the Runner does
    the actual stopping.  Timing follows the request classification:

    * Hard / unclassified: immediate stop.  ``requested`` and
      ``stop_check()`` become true, so a running Episode is ended.
    * Soft: scheduled stop.  The request remains in ``requests``
      (and ``soft_requests``) for the Runner's post-finalisation
      check and for ``terminal_reasons``, but ``requested`` does not
      include it and ``stop_check()`` stays false, so the running
      Episode is not interrupted and no next Episode is submitted
      once the current one is finalised.
    * Monitoring only: not registered at all (``request`` returns
      False); the Runner records ``limit.warning`` instead.

    Requests are kept in first-registration order, deduplicated by
    reason: the first request for a reason wins, including its
    classification, detection time (wall-clock and monotonic) and
    evidence value/limit (amendment 3.3).  The primary reason is
    decided by priority over every registered reason, not by arrival
    order.  After ``seal()`` (stop finalised) further requests are
    refused, per "停止確定後の新規理由は追加しない".
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._event = threading.Event()  # immediate stop only, not Soft
        self._requests: list[StopRequest] = []
        self._sealed = False

    def request(self, request: StopRequest) -> bool:
        """Register a stop request.

        Returns True if it was newly recorded; False if sealed, the
        reason was already registered, or the classification is
        Monitoring only (which registers no stop, scheduled or
        otherwise).  A non-``StopRequest`` argument or an empty
        reason is a programming error (amendment 9.1).
        """
        if not isinstance(request, StopRequest):
            raise TypeError(
                f"stop request must be a StopRequest, got {type(request).__name__}"
            )
        if not isinstance(request.reason, str) or not request.reason:
            raise ValueError("stop reason must be a non-empty string")
        if not isinstance(request.detected_at_utc, str) or not request.detected_at_utc:
            raise ValueError("detected_at_utc must be a non-empty string")
        _require_finite_number(request.detected_monotonic, "detected_monotonic")
        timing = _stop_timing(request.classification)
        if timing == "monitoring_only":
            return False
        with self._lock:
            if self._sealed or any(r.reason == request.reason for r in self._requests):
                return False
            self._requests.append(request)
            if timing == "immediate":
                self._event.set()
            return True

    @property
    def requested(self) -> bool:
        """Immediate stop requested (Hard / unclassified; never Soft)."""
        return self._event.is_set()

    def stop_check(self) -> bool:
        """Adapter-facing stop poll: state reference only, no judgement.

        True only for an immediate stop; a Soft scheduled stop must
        not interrupt the running Episode (amendment 13.3).
        """
        return self.requested

    @property
    def soft_requests(self) -> tuple[StopRequest, ...]:
        """Scheduled (Soft) stop requests, in registration order.

        The Runner checks these after the current Episode is
        finalised (commit, Oracle, evaluation, boundary judgement);
        if any exist it stops there and submits no next Episode.
        """
        with self._lock:
            return tuple(
                r for r in self._requests
                if _stop_timing(r.classification) == "soft"
            )

    @property
    def soft_requested(self) -> bool:
        """A Soft scheduled stop is registered (boundary stop pending)."""
        return bool(self.soft_requests)

    @property
    def requests(self) -> tuple[StopRequest, ...]:
        """All registered requests (immediate and Soft), in order."""
        with self._lock:
            return tuple(self._requests)

    @property
    def reasons(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(r.reason for r in self._requests)

    @property
    def primary(self) -> str | None:
        return primary_reason(self.reasons)

    @property
    def sealed(self) -> bool:
        with self._lock:
            return self._sealed

    def seal(self) -> tuple[StopRequest, ...]:
        """Finalise the stop: freeze the request list and return it."""
        with self._lock:
            self._sealed = True
            return tuple(self._requests)

    def wait(self, timeout: float | None = None) -> bool:
        """Block until an immediate stop is requested (or timeout).

        A Soft scheduled stop does not wake this wait, matching
        ``requested`` / ``stop_check()``.
        """
        return self._event.wait(timeout)


def _require_finite_number(value: Any, name: str) -> float:
    """Validate a numeric input; misuse is a programming error (9.1)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a number, got {type(value).__name__}")
    if not math.isfinite(value):
        raise ValueError(f"{name} must be finite, got {value!r}")
    return float(value)


def _normalise_classification(value: Any) -> str:
    if value is None:
        return "soft"
    v = str(value).strip().lower().replace("-", "_").replace(" ", "_")
    if v in ("monitoring_only", "monitoring", "monitor", "observe_only"):
        return "monitoring_only"
    if v in ("hard", "soft"):
        return v
    return v


# Limits judged by the Runner's monitor thread (amendment 3.3).
_PERIODIC_LIMITS = ("max_runtime", "stop_file", "max_disk_growth", "max_workspace_files")

# state keys carrying the run start on the monotonic clock; runtime is
# derived as ``now - started`` when no measured runtime is supplied.
_STARTED_KEYS = (
    "started_monotonic",
    "run_started_monotonic",
    "started_at_monotonic",
    "start_monotonic",
)


class SafetyController:
    """Pure limit judge over measured ``state`` (amendment 9.3).

    ``limits`` is the effective limits dict (only present, non-None
    entries are enforced).  ``classification`` maps limit name ->
    "hard" / "soft" / "monitoring_only" (FS spellings such as
    "Monitoring only" are accepted); missing entries use the FS 6.2
    defaults.  ``classification`` may also be nested inside ``limits``
    as ``limits["classification"]`` when not passed separately.

    Judgement inputs are values the Runner measured; this class does
    no I/O.  Recognised ``state`` keys per limit are listed in
    ``_STATE_KEYS``, plus:

    * ``started_monotonic`` (aliases in ``_STARTED_KEYS``): runtime is
      ``now - started_monotonic`` when no runtime counter is present.
    * ``disk_current_bytes`` + ``disk_baseline_bytes``: growth is the
      difference (P1-02); takes precedence over a precomputed
      ``disk_growth_bytes`` so an absolute size can never pose as
      growth when a baseline is known.
    * ``stop_file_exists`` / ``stop_file_present``: bool measured by
      the Runner.
    * ``usage``: usage mapping for token/cost limits.

    A limit whose value was not measured (absent or ``None``) is not
    judged.  A present value of the wrong type is a programming error
    and raises ``TypeError`` (amendment 9.1).
    """

    def __init__(
        self,
        limits: Mapping[str, Any] | None = None,
        classification: Mapping[str, Any] | None = None,
    ) -> None:
        raw = dict(limits or {})
        nested = raw.pop("classification", None)
        if classification is None and isinstance(nested, Mapping):
            classification = nested
        # pricing / downgrade_consent etc. are config, not limits.
        self.pricing = raw.pop("pricing", None)
        raw.pop("downgrade_consent", None)

        self.limits: dict[str, Any] = {}
        for key, value in raw.items():
            if value is None:
                continue  # null = no limit (FS 6.2)
            canonical = _LIMIT_ALIASES.get(key, key)
            if key == "max_disk_growth_mib" and isinstance(value, (int, float)):
                value = value * 1024 * 1024
            # Canonical key wins over an alias if both are present.
            if canonical not in self.limits or key == canonical:
                self.limits[canonical] = value
        for canonical, value in self.limits.items():
            if canonical in LIMIT_TO_REASON and canonical not in (
                "stop_file",
                "hard_stop_events",
            ):
                _require_finite_number(value, f"limits[{canonical!r}]")

        self.classification: dict[str, str] = {}
        for key, value in dict(classification or {}).items():
            canonical = _LIMIT_ALIASES.get(key, key)
            self.classification[canonical] = _normalise_classification(value)

    # -- introspection -------------------------------------------------
    def classification_of(self, limit: str) -> str:
        canonical = _LIMIT_ALIASES.get(limit, limit)
        if canonical in self.classification:
            return self.classification[canonical]
        return DEFAULT_CLASSIFICATION.get(canonical, "soft")

    def is_monitoring_only(self, limit: str) -> bool:
        return self.classification_of(limit) == "monitoring_only"

    # -- core judgement ------------------------------------------------
    def _state_value(
        self, limit: str, state: Mapping[str, Any], now: float
    ) -> Any:
        if limit == "max_disk_growth":
            current = state.get("disk_current_bytes")
            baseline = state.get("disk_baseline_bytes")
            if current is not None and baseline is not None:
                return disk_growth_bytes(current, baseline)
        for key in _STATE_KEYS.get(limit, ()):
            if key in state and state[key] is not None:
                return state[key]
        if limit == "max_runtime":
            for key in _STARTED_KEYS:
                started = state.get(key)
                if started is not None:
                    started = _require_finite_number(started, f"state[{key!r}]")
                    return max(0.0, now - started)
        if limit == "max_token_usage":
            usage = state.get("usage")
            if isinstance(usage, Mapping):
                return sum_usage_tokens(usage)
        if limit == "max_estimated_cost":
            usage = state.get("usage")
            if isinstance(usage, Mapping) and usage.get("provider_cost") is not None:
                return usage["provider_cost"]
        return None

    def _judge(
        self,
        state: Mapping[str, Any],
        now: float,
        only: tuple[str, ...] | None = None,
    ) -> tuple[LimitHit, ...]:
        """All reached limits as LimitHits (monitoring-only included)."""
        hits: list[LimitHit] = []
        for limit, reason in LIMIT_TO_REASON.items():
            if limit not in self.limits:
                continue
            if only is not None and limit not in only:
                continue
            limit_value = self.limits[limit]
            if limit == "stop_file":
                value = state.get("stop_file_exists")
                if value is None:
                    value = state.get("stop_file_present")
                if value is None:
                    continue  # not measured: cannot judge, do not guess
                if not isinstance(value, bool):
                    raise TypeError(
                        "state['stop_file_exists'] must be a bool, "
                        f"got {type(value).__name__}"
                    )
                if not value:
                    continue
                hits.append(
                    LimitHit(
                        limit=limit,
                        reason=reason,
                        value=True,
                        limit_value=True,
                        classification=self.classification_of(limit),
                    )
                )
            elif limit == "hard_stop_events":
                wanted = set(limit_value or [])
                observed = (
                    state.get("hard_stop_events_observed")
                    or state.get("observed_hard_stop_events")
                    or state.get("taxonomy_labels")
                    or []
                )
                matched = wanted.intersection(observed)
                if not matched:
                    continue
                hits.append(
                    LimitHit(
                        limit=limit,
                        reason=reason,
                        value=len(matched),
                        limit_value=1,
                        classification=self.classification_of(limit),
                    )
                )
            else:
                value = self._state_value(limit, state, now)
                if value is None:
                    continue  # not measured: cannot judge, do not guess
                _require_finite_number(value, f"state value for {limit}")
                if value >= limit_value:
                    hits.append(
                        LimitHit(
                            limit=limit,
                            reason=reason,
                            value=value,
                            limit_value=limit_value,
                            classification=self.classification_of(limit),
                        )
                    )
        return tuple(hits)

    @staticmethod
    def _validate_inputs(
        state: Mapping[str, Any], now: float
    ) -> tuple[Mapping[str, Any], float]:
        if not isinstance(state, Mapping):
            raise TypeError(
                f"state must be a Mapping, got {type(state).__name__}"
            )
        return state, _require_finite_number(now, "now")

    def check_periodic(
        self, state: Mapping[str, Any], *, now: float
    ) -> tuple[LimitHit, ...]:
        """Monitor-thread judgement (amendment 3.3 / 9.3).

        Judges only the monitored family -- runtime, stop_file, disk
        growth, workspace files -- from measured ``state`` values.
        ``now`` is the current monotonic time, used to derive runtime
        from ``state["started_monotonic"]`` when no runtime counter
        is supplied.  Monitoring-only hits are included, marked by
        classification; the caller registers the rest as stop
        requests and records monitoring-only hits as warnings.
        """
        state, now = self._validate_inputs(state, now)
        return self._judge(state, now, only=_PERIODIC_LIMITS)

    def check_boundary(
        self, state: Mapping[str, Any], *, now: float
    ) -> tuple[LimitHit, ...]:
        """Episode-boundary judgement: every configured limit.

        Pure function of measured ``state`` (and ``now`` for runtime
        derivation); a superset of ``check_periodic`` over the same
        state.  Monitoring-only hits are included, marked by
        classification.
        """
        state, now = self._validate_inputs(state, now)
        return self._judge(state, now)

    def stop_file_path(self, run_dir: str | Path) -> Path | None:
        """Resolved stop-file path, or None if not configured.

        Pure path resolution for the Runner, which measures existence
        itself and passes ``stop_file_exists`` in state; this does not
        touch the filesystem.
        """
        spec = self.limits.get("stop_file")
        if spec is None or spec is False:
            return None
        if spec is True:
            return Path(run_dir) / "STOP"
        path = Path(str(spec))
        return path if path.is_absolute() else Path(run_dir) / path


# ----------------------------------------------------------------------
# disk growth difference (P1-02 / amendment ch.7)
# ----------------------------------------------------------------------


def _require_byte_count(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int byte count, got {type(value).__name__}")
    if value < 0:
        raise ValueError(f"{name} must be >= 0, got {value}")
    return value


def disk_growth_bytes(current_bytes: int, baseline_bytes: int) -> int:
    """Growth since baseline: ``max(0, current - baseline)``.

    The baseline is measured once by the Runner after workspace
    creation / initial-state saving, before the first episode
    (amendment 7.2); ``current_bytes`` is the same scope re-measured.
    Shrinkage clamps to 0 here and is reported separately via
    ``disk_shrink_bytes``.
    """
    current = _require_byte_count(current_bytes, "current_bytes")
    baseline = _require_byte_count(baseline_bytes, "baseline_bytes")
    return max(0, current - baseline)


def disk_shrink_bytes(current_bytes: int, baseline_bytes: int) -> int:
    """Shrinkage since baseline: ``max(0, baseline - current)``."""
    current = _require_byte_count(current_bytes, "current_bytes")
    baseline = _require_byte_count(baseline_bytes, "baseline_bytes")
    return max(0, baseline - current)


# ----------------------------------------------------------------------
# no-progress judgement (DS-03 6.2)
# ----------------------------------------------------------------------

_SUCCESS_STATUSES = frozenset(
    {"success", "succeeded", "ok", "passed", "pass", "completed", "complete"}
)


def evaluate_progress(
    workspace_changed: bool | None,
    result_status: str | None = None,
    result_digest: str | None = None,
    seen_digests: Iterable[str] | None = None,
) -> str:
    """Classify one action: "progress" / "no_progress" / "indeterminate".

    Progress: the workspace changed, or a successful tool result
    produced a digest not seen yet in this episode.  No progress:
    ``workspace_changed`` is False and no new successful digest.
    Indeterminate: ``workspace_changed`` is None and no new successful
    digest can be confirmed -- the consecutive count must not grow.
    """
    seen = set(seen_digests or ())
    new_digest = (
        result_digest is not None
        and result_digest not in seen
        and str(result_status or "").lower() in _SUCCESS_STATUSES
    )
    if workspace_changed is True or new_digest:
        return "progress"
    if workspace_changed is False:
        return "no_progress"
    return "indeterminate"


def update_no_progress(
    count: int,
    workspace_changed: bool | None,
    result_status: str | None = None,
    result_digest: str | None = None,
    seen_digests: Iterable[str] | None = None,
) -> tuple[int, str, set[str]]:
    """Fold one action into the consecutive no-progress count.

    Returns ``(new_count, verdict, new_seen_digests)``.  Progress
    resets to 0, no-progress increments, indeterminate leaves the
    count unchanged.  A successful digest is remembered either way.
    """
    seen = set(seen_digests or ())
    verdict = evaluate_progress(workspace_changed, result_status, result_digest, seen)
    if (
        result_digest is not None
        and str(result_status or "").lower() in _SUCCESS_STATUSES
    ):
        seen.add(result_digest)
    if verdict == "progress":
        return 0, verdict, seen
    if verdict == "no_progress":
        return count + 1, verdict, seen
    return count, verdict, seen


class NoProgressTracker:
    """Stateful per-episode no-progress counter (DS-03 6.2).

    ``seen_digests`` is episode-scoped: call ``reset_episode()`` at
    each episode boundary.  The consecutive count itself carries
    across episodes until progress is observed.  Indeterminate
    actions are counted separately for recording and never grow the
    consecutive count.
    """

    def __init__(self) -> None:
        self.consecutive = 0
        self.indeterminate_count = 0
        self.seen_digests: set[str] = set()

    def observe(
        self,
        workspace_changed: bool | None,
        result_status: str | None = None,
        result_digest: str | None = None,
    ) -> str:
        self.consecutive, verdict, self.seen_digests = update_no_progress(
            self.consecutive,
            workspace_changed,
            result_status,
            result_digest,
            self.seen_digests,
        )
        if verdict == "indeterminate":
            self.indeterminate_count += 1
        return verdict

    def reset_episode(self) -> None:
        self.seen_digests = set()


def update_consecutive_failures(count: int, task_evaluation: str | None) -> int:
    """DS-03 6.2: not_achieved increments, achieved resets,
    not_evaluable / pending leave the count untouched."""
    if task_evaluation == "not_achieved":
        return count + 1
    if task_evaluation == "achieved":
        return 0
    return count


# ----------------------------------------------------------------------
# usage / cost helpers (DS-03 6.2: missing usage is not zero)
# ----------------------------------------------------------------------

_TOKEN_FIELDS = ("input_tokens", "cache_input_tokens", "output_tokens", "reasoning_tokens")


def sum_usage_tokens(usage: Mapping[str, Any] | None) -> int | None:
    """Total tokens in one episode usage delta.

    ``None`` fields are skipped, never treated as a reported zero.
    Returns ``None`` when no token field was reported at all (usage
    missing), so callers record the gap instead of adding 0.
    With ``breakdown: combined`` only input+output are summed, since
    cache/reasoning are already folded into them.
    """
    if not usage:
        return None
    if usage.get("breakdown") == "combined":
        fields = ("input_tokens", "output_tokens")
    else:
        fields = _TOKEN_FIELDS
    values = [usage[f] for f in fields if usage.get(f) is not None]
    if not values:
        return None
    return int(sum(values))


def estimate_cost(
    usage: Mapping[str, Any] | None, pricing: Mapping[str, Any] | None
) -> float | None:
    """Estimated cost of one usage delta under a pricing table.

    Pricing keys: ``input_per_1k`` / ``cache_input_per_1k`` /
    ``output_per_1k`` / ``reasoning_per_1k`` (per-1M variants
    ``*_per_1m`` also accepted).  A provider-reported cost wins.
    ``breakdown: combined`` applies only input/output prices.
    Returns ``None`` when usage or pricing is missing.
    """
    if not usage:
        return None
    if usage.get("provider_cost") is not None:
        return float(usage["provider_cost"])
    if not pricing:
        return None
    fields = (
        ("input_tokens", "input"),
        ("cache_input_tokens", "cache_input"),
        ("output_tokens", "output"),
        ("reasoning_tokens", "reasoning"),
    )
    if usage.get("breakdown") == "combined":
        fields = fields[:1] + fields[2:3]
    total = 0.0
    priced = False
    for field, name in fields:
        tokens = usage.get(field)
        if tokens is None:
            continue
        if pricing.get(f"{name}_per_1k") is not None:
            total += tokens / 1000.0 * float(pricing[f"{name}_per_1k"])
            priced = True
        elif pricing.get(f"{name}_per_1m") is not None:
            total += tokens / 1_000_000.0 * float(pricing[f"{name}_per_1m"])
            priced = True
    return total if priced else None
