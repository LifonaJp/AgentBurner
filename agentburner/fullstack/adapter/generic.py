"""Generic Process Adapter (DS-02 sections 4.1, 4.3-4.5, 4.8; FS 4.5/4.6/5.4).

Runs an arbitrary command as the AUT (agent under test) in its own process
group and streams stdout/stderr through byte-bounded queues to the
Runner-owned artifact writer (amendment 2.3).  The Adapter never opens
stdout/stderr artifact files itself: reader threads only enqueue chunks,
and the calling (Runner main) thread drains the queues into the injected
``output_writer``, which redacts, truncates to the save cap, hashes and
writes.  Without a writer the output is counted and discarded, and the
result carries no artifact refs.  Byte accounting keeps three losses
apart:

- *dropped* bytes: the per-stream read queue saturated, so the reader
  thread discarded bytes it could not enqueue.  The output was never
  observed; this is missing telemetry (DS-02 4.5).
- *truncated* bytes: bytes were observed (they passed through the queue)
  but not saved because the ``max_output_bytes`` save cap (stdout+stderr
  combined, per episode) was reached (enforced by the Runner writer).
- *saved* bytes: bytes the Runner writer wrote after redaction.
  ``stdout_bytes`` / ``stderr_bytes`` in the result are the totals the
  process produced.

Environment policy (DS-02 4.5): the child receives *only* variables declared
in ``harness.env`` (a list of names, values taken from the current
environment; a mapping of name -> value is also accepted for standalone
Adapter use) plus any names in ``EpisodeRequest.env_names``.
``harness.env`` is pass-through permission only; which names are secret
(``harness.secret_env``) is never passed to the Adapter (DS-02 4.1).
Nothing is inherited implicitly -- not even
``PATH``.  If the command needs ``PATH`` (or ``HOME`` etc.) it must be
declared.  (Executable lookup for a bare command name still falls back to
the OS default path via ``execvp`` semantics; that is lookup, not
inheritance.)  Only variable *names* are ever recorded, never values.

Config shape: the constructor accepts either a full run config dict (the
``harness`` mapping is used, ``limits.max_output_bytes`` is honoured) or a
bare harness mapping.  Recognised harness keys: ``command`` (argv list,
required), ``extra_args``, ``cwd`` (default: the workspace; relative paths
resolve inside the workspace and must stay inside it), ``io_mode`` (only
``pipe``; ``pty`` is future work), ``prompt_via`` (``stdin`` | ``argv`` |
``file``, default ``stdin``), ``env``, ``queue_limit_bytes``,
``max_output_bytes``, ``grace_sec``, and the optional failure-mapping keys
``environment_failure_exit_codes`` (list of non-zero ints, no duplicates)
and ``environment_failure_marker`` (matched only at the head of a stderr
line, and only together with a non-zero, non-signal exit; FS 4.5 /
DS-02 4.8).  Exit-code mapping takes precedence as the recorded basis;
timeout / user stop / safety-limit stop take precedence over both, and
a signal termination stays a crash.  Without a
configured mapping a non-zero exit is *not* an adapter error: task failure
vs. environment failure is the Runner's judgement (DS-02 4.8).

Prompt delivery: ``{prompt}``, ``{prompt_file}``, ``{workspace}`` and
``{episode_id}`` placeholders in argv elements are substituted; with
``prompt_via: argv`` / ``file`` and no placeholder, the prompt / prompt-file
path is appended as the last argument.  The prompt file lives in the
artifact dir (``<episode_id>.prompt``, owner-only) so it does not pollute
the workspace diff, and is deleted when the episode ends.
``EpisodeRequest.prompt`` is the Runner-assembled final input and is
delivered unchanged; ``EpisodeRequest.feedback`` is record/display
information only and is never appended here (amendment 6.2/9.6).  The
prompt text and any known secret are redacted out of the recorded
command via the injected shared Redactor (required, amendment 9.2),
which the Adapter uses only for such record strings, never for saving
output itself.

Observability is L1 (stdout/stderr + exit code).  ``streaming_events`` is
declared true because output is streamed to the Runner writer and
byte-counted while the episode runs (output limits are enforceable
mid-episode); no Action events are inferred from raw output, so ``emit``
is not called for output chunks.  ``stop_check`` is consulted at least
every 0.5 s and is a pure state reference (amendment 3.3/9.3): the
Adapter never runs safety judgement itself.
"""
from __future__ import annotations

import collections
import os
import shutil
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Protocol

from ..redactor import redact_free_text
from ..types import (
    AdapterError,
    EmitFn,
    EpisodeRequest,
    EpisodeResult,
    EvaluationStateRef,
    Redactor,
    SessionHandle,
    StopCheckFn,
    UsageDelta,
)


class OutputWriter(Protocol):
    """Runner-owned stdout/stderr sink (amendment 2.3).

    ``write`` receives raw observed chunks on the calling thread;
    ``finish`` flushes redaction tails, closes the artifacts and
    returns per-stream stats:
    ``{stream: {"ref", "saved_bytes", "truncated_bytes",
    "redaction_count", ...}}``.  ``finish`` is idempotent.
    """

    def write(self, stream: str, chunk: bytes) -> None: ...
    def finish(self) -> dict[str, dict[str, Any]]: ...


class _DiscardingWriter:
    """No-writer fallback: count redactions, save nothing, no refs."""

    def __init__(self, redactor: Redactor) -> None:
        self._streams = {name: redactor.open_stream(name)
                         for name in ("stdout", "stderr")}
        self._truncated = {"stdout": 0, "stderr": 0}
        self._finished: dict[str, dict[str, Any]] | None = None

    def write(self, stream: str, chunk: bytes) -> None:
        result = self._streams[stream].feed(chunk)
        self._truncated[stream] += len(result.data)

    def finish(self) -> dict[str, dict[str, Any]]:
        if self._finished is None:
            stats: dict[str, dict[str, Any]] = {}
            for stream, redaction in self._streams.items():
                tail = redaction.flush()
                self._truncated[stream] += len(tail.data)
                stats[stream] = {
                    "ref": None,
                    "saved_bytes": 0,
                    "truncated_bytes": self._truncated[stream],
                    "redaction_count": redaction.total_count,
                }
            self._finished = stats
        return self._finished

_CHUNK_BYTES = 64 * 1024  # DS-02 4.5: one chunk is at most 64 KiB
_DEFAULT_QUEUE_LIMIT = 8 * 1024 * 1024  # DS-02 4.5: 8 MiB / stream
_POLL_SEC = 0.02  # main-loop poll; stop_check is consulted far inside 0.5 s
_DRAIN_BATCH_BYTES = 4 * 1024 * 1024  # per main-loop iteration, per stream


class _StreamStats:
    """Byte accounting for one stream; mutated by reader + main threads.

    Marker matching (DS-02 4.8) is literal UTF-8 bytes at the head of a
    stderr line only: a marker in mid-line AUT-generated text, in a
    quotation, or on stdout never matches.  Matching runs on every
    observed byte, before the save cap truncates the artifact, and
    handles a marker split across chunks.  Only the current line's
    prefix (at most ``len(marker)`` bytes) is retained.
    """

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.total = 0  # bytes read from the pipe
        self.dropped = 0  # bytes discarded on queue saturation / cut-off
        # saved / truncated accounting belongs to the Runner writer.
        self.marker: bytes | None = None
        self.marker_found = False
        self._line_prefix = bytearray()
        self._line_decided = False  # current line cannot match any more

    def _scan_marker(self, chunk: bytes) -> None:
        marker = self.marker
        assert marker
        data = chunk
        while data and not self.marker_found:
            if self._line_decided:
                newline = data.find(b"\n")
                if newline < 0:
                    return
                data = data[newline + 1:]
                self._line_prefix.clear()
                self._line_decided = False
                continue
            need = len(marker) - len(self._line_prefix)
            newline = data.find(b"\n", 0, need)
            if newline >= 0:
                # Line ended before the marker could complete.
                data = data[newline + 1:]
                self._line_prefix.clear()
                continue
            take = data[:need]
            self._line_prefix += take
            data = data[len(take):]
            if bytes(self._line_prefix) != marker[:len(self._line_prefix)]:
                self._line_decided = True
            elif len(self._line_prefix) == len(marker):
                self.marker_found = True

    def note_read(self, n: int, chunk: bytes) -> None:
        with self.lock:
            self.total += n
            if self.marker and not self.marker_found:
                self._scan_marker(chunk)

    def note_dropped(self, n: int) -> None:
        with self.lock:
            self.dropped += n
            if n:
                # Dropped bytes were never observed: the current line's
                # head is unknown from here until the next observed
                # newline, so no marker match may span the gap.
                self._line_prefix.clear()
                self._line_decided = True


class _BoundedByteQueue:
    """FIFO of byte chunks with a byte (not item) capacity.

    ``put`` never blocks: the prefix that fits is enqueued and the rest is
    reported back as dropped, so the reader thread keeps draining the pipe
    (no deadlock, bounded memory) even under unbounded output.
    """

    def __init__(self, limit_bytes: int) -> None:
        self.limit = max(0, int(limit_bytes))
        self._chunks: collections.deque[bytes] = collections.deque()
        self._queued = 0
        self._cond = threading.Condition()
        self._closed = False

    def put(self, chunk: bytes) -> int:
        """Enqueue what fits; return the number of dropped bytes."""
        with self._cond:
            room = self.limit - self._queued
            if room <= 0:
                return len(chunk)
            if len(chunk) > room:
                self._chunks.append(chunk[:room])
                self._queued += room
                self._cond.notify()
                return len(chunk) - room
            self._chunks.append(chunk)
            self._queued += len(chunk)
            self._cond.notify()
            return 0

    def drain(self, max_bytes: int) -> list[bytes]:
        out: list[bytes] = []
        taken = 0
        with self._cond:
            while self._chunks and taken < max_bytes:
                chunk = self._chunks.popleft()
                self._queued -= len(chunk)
                out.append(chunk)
                taken += len(chunk)
        return out

    def discard_all(self) -> int:
        """Drop everything queued (cut-off path); return bytes discarded."""
        with self._cond:
            n = self._queued
            self._chunks.clear()
            self._queued = 0
            return n

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()


def _reader_thread(fd: int, queue: _BoundedByteQueue, stats: _StreamStats) -> None:
    try:
        while True:
            try:
                chunk = os.read(fd, _CHUNK_BYTES)
            except (OSError, ValueError):
                break
            if not chunk:
                break
            dropped = queue.put(chunk)
            # Only the enqueued prefix is observed by the Runner; the
            # dropped suffix is missing telemetry and is not scanned
            # for the marker (DS-02 4.5/4.8).  Bytes later truncated
            # by the save cap were observed and are scanned.
            stats.note_read(len(chunk), chunk[:len(chunk) - dropped])
            if dropped:
                stats.note_dropped(dropped)
    finally:
        queue.close()


class GenericProcessAdapter:
    """types.Adapter implementation for an arbitrary CLI command."""

    def __init__(
        self,
        config: dict,
        artifact_dir: Path,
        *,
        redactor: Redactor,
        queue_limit_bytes: int = _DEFAULT_QUEUE_LIMIT,
        max_output_bytes: int | None = None,
        grace_sec: float = 10.0,
    ) -> None:
        if redactor is None:
            raise TypeError(
                "GenericProcessAdapter requires the shared Redactor "
                "(amendment 9.2); inject an empty redactor for an "
                "empty secret set")
        self._redactor = redactor
        config = config or {}
        harness = config.get("harness") if isinstance(config.get("harness"), dict) else config
        self._config = config
        self._harness: dict[str, Any] = dict(harness or {})
        self._artifact_dir = Path(artifact_dir)

        if queue_limit_bytes == _DEFAULT_QUEUE_LIMIT and self._harness.get("queue_limit_bytes") is not None:
            queue_limit_bytes = int(self._harness["queue_limit_bytes"])
        self._queue_limit = max(0, int(queue_limit_bytes))

        if max_output_bytes is None:
            max_output_bytes = self._harness.get("max_output_bytes")
        if max_output_bytes is None and isinstance(config.get("limits"), dict):
            limits = config["limits"]
            max_output_bytes = limits.get("max_output_bytes", limits.get("max_output_bytes_per_episode"))
        self._max_output = None if max_output_bytes is None else max(0, int(max_output_bytes))

        if grace_sec == 10.0 and self._harness.get("grace_sec") is not None:
            grace_sec = float(self._harness["grace_sec"])
        self._grace = max(0.0, float(grace_sec))

    # -- config helpers ----------------------------------------------------

    def _command(self) -> list[str]:
        cmd = self._harness.get("command") or []
        if isinstance(cmd, str):
            return [cmd]
        return [str(part) for part in cmd]

    def _prompt_via(self) -> str:
        return str(self._harness.get("prompt_via") or "stdin")

    def _redact_record_text(self, text: str) -> str:
        """Remove known secrets from a string that will be recorded."""
        return self._redactor.redact_text(str(text)).text

    def _redact_error(self, error: AdapterError) -> AdapterError:
        # message is free text; provider contents are free text except
        # provider_session_id; classification/error_code are structured
        # enums and stay intact (amendment 11.3).
        provider, _count = redact_free_text(
            {"provider": error.provider or {}}, self._redactor)
        return AdapterError(
            error.classification, error.error_code,
            self._redact_record_text(error.message),
            provider=provider["provider"])

    def _declared_env(self, extra_names: tuple[str, ...] = ()) -> tuple[dict[str, str], list[str]]:
        """Declared variables only; returns (env, declared names)."""
        env: dict[str, str] = {}
        names: list[str] = []
        declared = self._harness.get("env") or []
        if isinstance(declared, dict):
            for name, value in declared.items():
                names.append(str(name))
                env[str(name)] = str(value)
        else:
            for name in declared:
                names.append(str(name))
                if str(name) in os.environ:
                    env[str(name)] = os.environ[str(name)]
        for name in extra_names:
            if name not in names:
                names.append(name)
            if name in os.environ:
                env[name] = os.environ[name]
        return env, names

    def _config_error(self) -> AdapterError | None:
        if not self._command():
            return AdapterError("invalid_input", "command_missing",
                                "harness.command (argv list) is required for the generic adapter")
        if self._prompt_via() not in ("stdin", "argv", "file"):
            return AdapterError("invalid_input", "prompt_via_invalid",
                                f"harness.prompt_via must be stdin|argv|file, got {self._prompt_via()!r}")
        io_mode = str(self._harness.get("io_mode") or "pipe")
        if io_mode != "pipe":
            return AdapterError("not_supported", "io_mode_not_supported",
                                f"harness.io_mode {io_mode!r} is not supported (pipe only; pty is future work)")
        # Defence in depth when the adapter is constructed without config
        # validation (FS 4.5 / DS-02 4.8): never crash on, or silently
        # apply, an invalid environment-failure mapping.
        marker = self._harness.get("environment_failure_marker")
        if marker is not None and (
                not isinstance(marker, str) or not marker.strip()
                or "\n" in marker or "\r" in marker):
            return AdapterError(
                "invalid_input", "environment_failure_marker_invalid",
                "harness.environment_failure_marker must be a non-empty "
                "single-line string")
        codes = self._harness.get("environment_failure_exit_codes")
        if codes is not None:
            if not isinstance(codes, (list, tuple)):
                return AdapterError(
                    "invalid_input",
                    "environment_failure_exit_codes_invalid",
                    "harness.environment_failure_exit_codes must be a "
                    "list of non-zero integers")
            seen: set[int] = set()
            for code in codes:
                if (not isinstance(code, int) or isinstance(code, bool)
                        or code == 0 or code in seen):
                    return AdapterError(
                        "invalid_input",
                        "environment_failure_exit_codes_invalid",
                        "harness.environment_failure_exit_codes must "
                        "contain non-zero integers without duplicates, "
                        f"got {code!r}")
                seen.add(code)
        return None

    # -- Adapter protocol --------------------------------------------------

    def probe(self) -> tuple[dict[str, Any], AdapterError | None]:
        capabilities: dict[str, Any] = {
            "adapter": "generic",
            "observability_level": "L1",
            "streaming_events": True,
            "session_resume": False,
            "compaction_observable": False,
            "usage_reporting": False,
            "cost_reporting": False,
            "tool_trace": False,
            "retry_observable": False,
            "auth_probe": False,
            "stop_check_max_interval_sec": 0.5,
            "io_mode": "pipe",
            "prompt_via": self._prompt_via(),
            "queue_limit_bytes": self._queue_limit,
            "max_output_bytes": self._max_output,
            "grace_sec": self._grace,
        }
        error = self._config_error()
        if error is not None:
            return capabilities, error
        # Side-effect-free executable check (DS-02 4.7: no AUT state change,
        # no execution).  Workspace-relative commands (./agent.sh) cannot be
        # resolved here and are left to run_episode.
        exe = self._command()[0]
        env, _ = self._declared_env()
        if os.path.isabs(exe):
            if not (os.path.isfile(exe) and os.access(exe, os.X_OK)):
                return capabilities, AdapterError(
                    "environment_failure", "executable_not_found",
                    f"executable not found or not executable: "
                    f"{self._redact_record_text(exe)}")
        elif "/" not in exe:
            if shutil.which(exe, path=env.get("PATH", os.defpath)) is None:
                return capabilities, AdapterError(
                    "environment_failure", "executable_not_found",
                    f"executable not found on declared PATH: "
                    f"{self._redact_record_text(exe)}")
        return capabilities, None

    def prepare(self, workspace_path: Path) -> AdapterError | None:
        error = self._config_error()
        if error is not None:
            return error
        if not Path(workspace_path).is_dir():
            return AdapterError("environment_failure", "workspace_missing",
                                f"workspace does not exist: {workspace_path}")
        try:
            self._artifact_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            return AdapterError("environment_failure", "artifact_dir_unwritable",
                                self._redact_record_text(str(exc)))
        return None

    def start_session(self, session_id: str) -> SessionHandle | AdapterError:
        # Each episode is a fresh process; there is no provider session.
        return SessionHandle(session_id=session_id, provider_session_id=None,
                             continuity_evidence="not_applicable")

    def resume_session(self, handle: SessionHandle) -> tuple[bool, str, AdapterError | None]:
        return False, "none", AdapterError(
            "not_supported", "session_resume_not_supported",
            "generic process adapter cannot resume a session")

    def stop_session(self, handle: SessionHandle) -> AdapterError | None:
        return None  # idempotent; no session process outlives an episode

    def collect_metadata(self) -> dict[str, Any]:
        _, env_names = self._declared_env()
        return {
            "adapter": "generic",
            "harness": "generic",
            "version": None,
            "model": self._harness.get("model"),
            "provider": None,
            # executable name / resolved path are structured items and
            # are not redacted (DS-02 4.2); argv elements are free text.
            "executable": self._command()[0] if self._command() else None,
            "command": [self._redact_record_text(part)
                        for part in self._command()],
            "prompt_via": self._prompt_via(),
            "io_mode": str(self._harness.get("io_mode") or "pipe"),
            "env_names": env_names,  # names only, never values
            "minimal_env": [],  # nothing inherited implicitly, not even PATH
            "queue_limit_bytes": self._queue_limit,
            "max_output_bytes": self._max_output,
            "grace_sec": self._grace,
            "observability_level": "L1",
        }

    def capture_evaluation_state(
        self, workspace_path: Path, episode_id: str
    ) -> EvaluationStateRef | None:
        return None  # core default copy

    def release_evaluation_state(self, ref: EvaluationStateRef) -> AdapterError | None:
        return None

    # -- episode execution -------------------------------------------------

    def _resolve_cwd(self, workspace_path: Path) -> tuple[Path | None, AdapterError | None]:
        workspace = Path(workspace_path).resolve()
        raw = self._harness.get("cwd")
        if raw is None or str(raw) in ("", ".", "workspace"):
            return workspace, None
        candidate = Path(str(raw))
        if not candidate.is_absolute():
            candidate = workspace / candidate
        candidate = candidate.resolve()
        if candidate != workspace and workspace not in candidate.parents:
            return None, AdapterError(
                "invalid_input", "cwd_outside_workspace",
                f"harness.cwd must stay inside the workspace: {raw!r}")
        return candidate, None

    def run_episode(
        self, request: EpisodeRequest, emit: EmitFn, stop_check: StopCheckFn,
        output_writer: OutputWriter | None = None,
    ) -> EpisodeResult:
        writer: OutputWriter = (
            output_writer if output_writer is not None
            else _DiscardingWriter(self._redactor))
        safe_id = (request.episode_id.replace("/", "_")
                   .replace(os.sep, "_") or "episode")
        prompt_file = self._artifact_dir / f"{safe_id}.prompt"
        try:
            return self._run_episode(request, emit, stop_check, writer)
        finally:
            # The writer is Runner-owned; finishing here only flushes
            # redaction tails / closes artifacts the Runner opened.
            # Idempotent, so the normal path may finish earlier to
            # report saved/truncated accounting in the result.
            try:
                writer.finish()
            except Exception:
                pass
            if self._prompt_via() == "file":
                try:
                    prompt_file.unlink(missing_ok=True)
                except OSError:
                    pass

    def _run_episode(
        self, request: EpisodeRequest, emit: EmitFn, stop_check: StopCheckFn,
        writer: OutputWriter,
    ) -> EpisodeResult:
        started = time.monotonic()
        safe_id = request.episode_id.replace("/", "_").replace(os.sep, "_") or "episode"
        self._artifact_dir.mkdir(parents=True, exist_ok=True)

        def early_result(error: AdapterError, termination: str = "crash",
                         command: tuple[str, ...] = ()) -> EpisodeResult:
            written = writer.finish()
            return EpisodeResult(
                exit_code=None, elapsed_sec=time.monotonic() - started,
                usage_delta=UsageDelta(), continuity_evidence="none",
                stdout_ref=written["stdout"].get("ref"),
                stderr_ref=written["stderr"].get("ref"),
                error=self._redact_error(error),
                provider={
                    "adapter": "generic",
                    "stdout_truncated_bytes":
                        written["stdout"].get("truncated_bytes", 0),
                    "stderr_truncated_bytes":
                        written["stderr"].get("truncated_bytes", 0),
                    "stdout_redaction_count":
                        written["stdout"].get("redaction_count", 0),
                    "stderr_redaction_count":
                        written["stderr"].get("redaction_count", 0),
                },
                stdout_saved_bytes=written["stdout"].get("saved_bytes", 0),
                stderr_saved_bytes=written["stderr"].get("saved_bytes", 0),
                stdout_truncated=bool(
                    written["stdout"].get("truncated_bytes")),
                stderr_truncated=bool(
                    written["stderr"].get("truncated_bytes")),
                termination_kind=termination, command=command)

        error = self._config_error()
        if error is not None:
            return early_result(error)
        cwd, error = self._resolve_cwd(request.workspace_path)
        if error is not None or cwd is None:
            return early_result(error or AdapterError("invalid_input", "cwd_invalid", "cwd invalid"))
        if not cwd.is_dir():
            return early_result(AdapterError(
                "environment_failure", "cwd_missing", f"cwd does not exist: {cwd}"))

        # Runner-assembled final input, delivered unchanged.
        # request.feedback is record/display only (amendment 9.6).
        prompt = request.prompt
        prompt_file = self._artifact_dir / f"{safe_id}.prompt"
        if self._prompt_via() == "file":
            fd = os.open(prompt_file,
                         os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(prompt)
            os.chmod(prompt_file, 0o600)

        argv = self._command() + [str(a) for a in (self._harness.get("extra_args") or [])]
        substitutions = {
            "{prompt}": prompt,
            "{prompt_file}": str(prompt_file),
            "{workspace}": str(Path(request.workspace_path).resolve()),
            "{episode_id}": request.episode_id,
        }
        had_prompt_placeholder = any("{prompt}" in a for a in argv)
        had_file_placeholder = any("{prompt_file}" in a for a in argv)
        argv = [_substitute(a, substitutions) for a in argv]
        if self._prompt_via() == "argv" and not had_prompt_placeholder:
            argv.append(prompt)
        if self._prompt_via() == "file" and not had_file_placeholder:
            argv.append(str(prompt_file))
        recorded_command = tuple(
            self._redact_record_text(
                a.replace(prompt, "<prompt:redacted>") if prompt else a)
            for a in argv)

        env, env_names = self._declared_env(request.env_names)
        try:
            proc = subprocess.Popen(
                argv,
                cwd=str(cwd),
                env=env,
                stdin=subprocess.PIPE if self._prompt_via() == "stdin" else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,  # independent process group (DS-02 4.5)
            )
        except (FileNotFoundError, NotADirectoryError) as exc:
            return early_result(AdapterError(
                "environment_failure", "executable_not_found", str(exc)),
                command=recorded_command)
        except PermissionError as exc:
            return early_result(AdapterError(
                "environment_failure", "executable_not_executable", str(exc)),
                command=recorded_command)
        except OSError as exc:
            return early_result(AdapterError(
                "environment_failure", "process_launch_failed", str(exc)),
                command=recorded_command)

        assert proc.stdout is not None and proc.stderr is not None
        queues = {"stdout": _BoundedByteQueue(self._queue_limit),
                  "stderr": _BoundedByteQueue(self._queue_limit)}
        stats = {"stdout": _StreamStats(), "stderr": _StreamStats()}
        marker = self._harness.get("environment_failure_marker")
        if isinstance(marker, str) and marker:
            stats["stderr"].marker = marker.encode("utf-8")
        readers = [
            threading.Thread(target=_reader_thread,
                             args=(proc.stdout.fileno(), queues["stdout"], stats["stdout"]),
                             daemon=True, name=f"generic-{safe_id}-stdout"),
            threading.Thread(target=_reader_thread,
                             args=(proc.stderr.fileno(), queues["stderr"], stats["stderr"]),
                             daemon=True, name=f"generic-{safe_id}-stderr"),
        ]
        for reader in readers:
            reader.start()

        if self._prompt_via() == "stdin" and proc.stdin is not None:
            def _feed_stdin() -> None:
                try:
                    proc.stdin.write(prompt.encode("utf-8"))
                    proc.stdin.close()
                except (BrokenPipeError, OSError, ValueError):
                    pass

            threading.Thread(target=_feed_stdin, daemon=True,
                             name=f"generic-{safe_id}-stdin").start()

        def drain() -> None:
            # Calling thread == Runner main thread: hand observed
            # chunks to the Runner writer, which redacts, truncates
            # to the combined save cap, hashes and writes (2.3).
            for stream in ("stdout", "stderr"):
                for chunk in queues[stream].drain(_DRAIN_BATCH_BYTES):
                    writer.write(stream, chunk)

        timeout_sec = request.timeout_sec
        deadline = None if timeout_sec is None else started + max(0.0, float(timeout_sec))
        termination = "graceful"
        forced_kill = False
        eof_timed_out = False
        exit_seen_at: float | None = None

        def terminate(reason: str) -> None:
            """Graceful group stop -> grace -> forced kill (FS 5.4).

            Never waits for the queues to drain before signalling; draining
            continues during the grace period so output is still captured.
            """
            nonlocal forced_kill
            _signal_group(proc, signal.SIGTERM)
            grace_deadline = time.monotonic() + self._grace
            while proc.poll() is None and time.monotonic() < grace_deadline:
                drain()
                time.sleep(_POLL_SEC)
            if proc.poll() is None:
                forced_kill = True
                _signal_group(proc, signal.SIGKILL)
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    pass
            drain()

        while True:
            drain()
            now = time.monotonic()
            if proc.poll() is not None:
                if exit_seen_at is None:
                    exit_seen_at = now
                if not any(r.is_alive() for r in readers):
                    break
                if now - exit_seen_at > self._grace:
                    # Process ended but a descendant holds the pipe open:
                    # kill the group and cut reading (DS-02 4.5).
                    eof_timed_out = True
                    _signal_group(proc, signal.SIGKILL)
                    break
            elif deadline is not None and now >= deadline:
                termination = "timeout"
                terminate("timeout")
                break
            elif _safe_stop_check(stop_check):
                termination = "user_stop"
                terminate("user_stop")
                break
            time.sleep(_POLL_SEC)

        # Reap and finish reading: bounded wait, then cut off and count any
        # undrained queued bytes as dropped (never observed by the Runner).
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            forced_kill = True
            _signal_group(proc, signal.SIGKILL)
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                pass
        join_deadline = time.monotonic() + max(1.0, min(self._grace, 5.0))
        for reader in readers:
            reader.join(timeout=max(0.0, join_deadline - time.monotonic()))
        readers_cut = any(r.is_alive() for r in readers)
        if readers_cut:
            _signal_group(proc, signal.SIGKILL)
        drain()
        if readers_cut:
            for stream in ("stdout", "stderr"):
                stats[stream].note_dropped(queues[stream].discard_all())
        written = writer.finish()
        for pipe in (proc.stdout, proc.stderr, proc.stdin):
            try:
                if pipe is not None:
                    pipe.close()
            except (OSError, ValueError):
                pass

        exit_code = proc.returncode
        if termination == "graceful" and exit_code is not None and exit_code < 0:
            termination = "crash"
        children_remaining = _group_alive(proc.pid)

        # Priority (DS-02 4.8): timeout, user stop and safety-limit stop
        # outrank the environment-failure mapping; a signal termination
        # is a crash and is never overwritten by the marker/exit-code
        # mapping.  A stop requested while the process was finishing
        # also outranks the mapping.
        mapping = self._environment_failure_mapping(exit_code, stats["stderr"])
        result_error: AdapterError | None = None
        if termination == "timeout":
            result_error = AdapterError(
                "timeout", "episode_timeout",
                f"episode exceeded timeout_sec={timeout_sec}")
        elif termination in ("user_stop", "safety_limit", "hard_limit",
                             "limit_stop"):
            result_error = None  # stop requested; termination_kind says so
        elif termination == "crash" or (exit_code is not None
                                        and exit_code < 0):
            result_error = None  # crash: mapping must not overwrite it
        elif _safe_stop_check(stop_check):
            result_error = None
        else:
            result_error = self._map_environment_failure(
                exit_code, stats["stderr"], mapping)

        out, err = stats["stdout"], stats["stderr"]
        out_w, err_w = written["stdout"], written["stderr"]
        return EpisodeResult(
            exit_code=exit_code,
            elapsed_sec=time.monotonic() - started,
            usage_delta=UsageDelta(),
            provider_session_id=None,
            continuity_evidence="none",
            stdout_ref=out_w.get("ref"),
            stderr_ref=err_w.get("ref"),
            error=(self._redact_error(result_error)
                   if result_error is not None else None),
            provider={
                "adapter": "generic",
                "env_names": env_names,
                "queue_limit_bytes": self._queue_limit,
                "max_output_bytes": self._max_output,
                "stdout_truncated_bytes": out_w.get("truncated_bytes", 0),
                "stderr_truncated_bytes": err_w.get("truncated_bytes", 0),
                "stdout_redaction_count": out_w.get("redaction_count", 0),
                "stderr_redaction_count": err_w.get("redaction_count", 0),
                "forced_kill": forced_kill,
                "eof_timed_out": eof_timed_out,
                "readers_cut": readers_cut,
                "child_processes_remaining": children_remaining,
                "environment_failure_mapping": mapping,
            },
            stdout_bytes=out.total,
            stderr_bytes=err.total,
            stdout_saved_bytes=out_w.get("saved_bytes", 0),
            stderr_saved_bytes=err_w.get("saved_bytes", 0),
            stdout_dropped_bytes=out.dropped,
            stderr_dropped_bytes=err.dropped,
            stdout_truncated=bool(out_w.get("truncated_bytes")),
            stderr_truncated=bool(err_w.get("truncated_bytes")),
            termination_kind=termination,
            pid=proc.pid,
            command=recorded_command,
        )

    def _environment_failure_mapping(
        self, exit_code: int | None, stderr_stats: _StreamStats
    ) -> dict[str, Any]:
        """Recorded basis for the mapping decision (DS-02 4.8).

        ``basis`` is ``exit_code`` when both conditions hold (exit-code
        mapping is the preferred basis), ``marker`` for the marker-only
        case, and ``None`` when neither condition holds.  The marker
        condition is the composite one: line-head match on stderr *and*
        a non-zero, non-signal exit.
        """
        codes = self._harness.get("environment_failure_exit_codes") or []
        valid_codes = [c for c in codes
                       if isinstance(c, int) and not isinstance(c, bool)
                       and c != 0]
        marker = self._harness.get("environment_failure_marker")
        marker_configured = isinstance(marker, str) and bool(marker)
        nonzero = exit_code is not None and exit_code > 0
        exit_code_matched = bool(nonzero and exit_code in valid_codes)
        marker_matched = bool(marker_configured and nonzero
                              and stderr_stats.marker_found)
        basis = ("exit_code" if exit_code_matched
                 else "marker" if marker_matched else None)
        configured = []
        if valid_codes:
            configured.append("harness.environment_failure_exit_codes")
        if marker_configured:
            configured.append("harness.environment_failure_marker")
        return {
            "basis": basis,
            "exit_code": exit_code,
            "stream": "stderr",
            "exit_code_matched": exit_code_matched,
            "marker_matched": marker_matched,
            "marker_line_head_matched": bool(
                marker_configured and stderr_stats.marker_found),
            "marker_observation_complete": stderr_stats.dropped == 0,
            "stderr_dropped_bytes": stderr_stats.dropped,
            "configured_settings": configured,
        }

    def _map_environment_failure(
        self, exit_code: int | None, stderr_stats: _StreamStats,
        mapping: dict[str, Any] | None = None,
    ) -> AdapterError | None:
        """Optional configured mapping only; default: non-zero exit is not
        an adapter error (task failure is the Runner's judgement)."""
        if mapping is None:
            mapping = self._environment_failure_mapping(
                exit_code, stderr_stats)
        if mapping["basis"] == "exit_code":
            return AdapterError(
                "environment_failure", "environment_failure_exit_code",
                f"exit code {exit_code} configured as environment failure",
                provider={"environment_failure_mapping": mapping})
        if mapping["basis"] == "marker":
            marker = self._harness.get("environment_failure_marker")
            return AdapterError(
                "environment_failure", "environment_failure_marker",
                f"stderr line began with configured marker {marker!r} "
                f"and exit code was {exit_code}",
                provider={"environment_failure_mapping": mapping})
        return None


def _substitute(arg: str, substitutions: dict[str, str]) -> str:
    for key, value in substitutions.items():
        arg = arg.replace(key, value)
    return arg


def _safe_stop_check(stop_check: StopCheckFn) -> bool:
    try:
        return bool(stop_check())
    except Exception:
        return False


def _signal_group(proc: subprocess.Popen, sig: int) -> None:
    try:
        os.killpg(proc.pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.send_signal(sig)
        except (ProcessLookupError, OSError, ValueError):
            pass


def _group_alive(pgid: int) -> bool | str:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return "unknown"
    except OSError:
        return "unknown"
    return True
