"""Checkpoint, tree hash, tree copy, run lock, and crash recovery.

Implements DS-04 10.4/10.5/12.5 and the ``tree-hash-1`` definition in
DS-01 5.7.  Recovery only determines state from saved records: it never
re-runs Oracles, never finalises evaluations, and never rewrites the
original records; its result is a separate ``recovery.json``.

Run exclusion (amendment ch.4 / 9.4): ``control/run.lock`` is an
``flock`` held by the Runner from just after Run-directory creation
until summary/report generation completes, and by ``recover_run``
from before crash judgement until the recovery record is saved.
Acquisition failure is an expected failure returned as a result type
(``LockAcquisition`` / ``RecoverResult`` with ``ErrorInfo``), never an
exception; the residual lock *file* alone never means "running".

Recover target identification (P1-04, amendment ch.12, DS-04 10.5):
``recover_run`` first identifies the target read-only, before
creating any lock file, ``control/`` directory, or recovery record.
Primary evidence (manifest / events / checkpoint carrying ``run_id``)
must agree: >=2 primary evidences with the same ``run_id``, or 1
primary plus >=1 auxiliary evidence (effective config / evaluations /
preflight record).  ``recovery.json`` alone is never evidence, and
damaged evidence simply does not count, so one corrupt file does not
block identification by the rest.  An unidentifiable target is
``invalid_input`` with no writes at all; only an identified Run gets
a lock attempt (``running_refused`` on contention), and an existing
``recovery.json`` for another Run, or an unreadable one, is
``invalid_input`` / ``recovery_record_mismatch``, never overwritten.
"""
from __future__ import annotations

import errno
import fnmatch
import hashlib
import json
import os
import shutil
import stat
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .event_store import (
    canonical_event_type,
    envelope_problems,
    read_jsonl_quarantined,
    write_json_atomic,
)
from .types import ErrorInfo, LockAcquisition, RecoverResult

__all__ = [
    "SCHEMA_VERSION",
    "TREE_HASH_VERSION",
    "write_checkpoint",
    "read_checkpoint",
    "tree_hash",
    "tree_hash_detail",
    "copy_tree",
    "RunLock",
    "acquire_run_lock",
    "recover_run",
]

SCHEMA_VERSION = "2.0"
TREE_HASH_VERSION = "tree-hash-1"


def _now_utc() -> str:
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


# ---------------------------------------------------------------- checkpoint


def write_checkpoint(run_dir: Path, data: dict) -> Path:
    """Atomically replace ``checkpoint.json`` (DS-04 10.4 stages 4/9)."""
    if not isinstance(data, dict):
        raise ValueError("checkpoint data must be a dict")
    record = dict(data)
    record.setdefault("schema_version", SCHEMA_VERSION)
    record.setdefault("updated_at_utc", _now_utc())
    path = Path(run_dir) / "checkpoint.json"
    write_json_atomic(path, record)
    return path


def read_checkpoint(run_dir: Path) -> dict | None:
    """Checkpoint dict, or ``None`` when absent.

    A present-but-corrupt checkpoint raises ``ValueError``: atomic
    replace should prevent torn checkpoints, so corruption is an
    integrity problem audit must see, not a silent ``None``.
    """
    path = Path(run_dir) / "checkpoint.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"corrupt checkpoint: {path}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"checkpoint is not an object: {path}")
    return data


# ---------------------------------------------------------------- tree hash
#
# tree-hash-1 (DS-01 5.7): every regular file and symlink under the
# root, excluding only `.git` and paths matching explicit relative
# globs.  Entries are sorted by relative path as UTF-8 bytes ascending.
# Each entry contributes, in order:
#   len64(path_bytes)  + path_bytes          (POSIX relative path)
#   len64(kind_bytes)  + kind_bytes          ("file" / "symlink")
#   exec_byte                                (0x01 if any exec bit, else 0x00)
#   len64(hash_bytes)  + hash_bytes          (sha256 hex of file content,
#                                             or of the symlink target string)
# where len64 is the byte length as unsigned 64-bit big-endian.
# The tree hash is the sha256 hex of the concatenation.  Symlinks are
# never followed.  Empty directories, special files, and unreadable
# files are excluded from the hash and reported by tree_hash_detail().


def _len_prefix(data: bytes) -> bytes:
    return len(data).to_bytes(8, "big") + data


def _excluded_by_glob(rel_posix: str, globs: tuple[str, ...]) -> bool:
    for pattern in globs:
        pat = pattern.strip().rstrip("/")
        if not pat:
            continue
        if fnmatch.fnmatchcase(rel_posix, pat):
            return True
        # A glob naming a directory excludes its whole subtree.
        if rel_posix.startswith(pat + "/"):
            return True
        if pat.endswith("/**") and rel_posix.startswith(pat[:-3] + "/"):
            return True
    return False


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tree_hash_detail(path: Path, exclude_globs: Iterable[str] = ()) -> dict:
    """Full tree-hash-1 computation with the excluded-entry report."""
    root = Path(path)
    globs = tuple(exclude_globs)
    if not root.exists() and not root.is_symlink():
        raise FileNotFoundError(f"tree_hash path does not exist: {root}")

    entries: list[dict] = []  # {rel, kind, executable, content_hash, size}
    excluded: list[dict] = []  # {path, reason}

    def add_entry(abs_path: Path, rel_posix: str) -> None:
        st = os.lstat(abs_path)
        executable = bool(st.st_mode & 0o111)
        if stat.S_ISLNK(st.st_mode):
            # Symlink mode bits are not settable / FS-dependent; the
            # exec bit is canonicalised to False for symlinks.
            executable = False
            target = os.readlink(abs_path)
            content_hash = hashlib.sha256(os.fsencode(target)).hexdigest()
            entries.append(
                {
                    "path": rel_posix,
                    "kind": "symlink",
                    "executable": executable,
                    "content_hash": content_hash,
                    "size": len(os.fsencode(target)),
                }
            )
        elif stat.S_ISREG(st.st_mode):
            try:
                content_hash = _file_sha256(abs_path)
            except OSError:
                excluded.append({"path": rel_posix, "reason": "unreadable"})
                return
            entries.append(
                {
                    "path": rel_posix,
                    "kind": "file",
                    "executable": executable,
                    "content_hash": content_hash,
                    "size": st.st_size,
                }
            )
        else:
            excluded.append({"path": rel_posix, "reason": "special_file"})

    if root.is_symlink() or not root.is_dir():
        add_entry(root, root.name)
    else:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dir_abs = Path(dirpath)
            rel_dir = dir_abs.relative_to(root).as_posix()
            if rel_dir == ".":
                rel_dir = ""
            kept_dirs = []
            for name in sorted(dirnames):
                rel = f"{rel_dir}/{name}" if rel_dir else name
                child = dir_abs / name
                if name == ".git":
                    excluded.append({"path": rel, "reason": "git_dir"})
                    continue
                if _excluded_by_glob(rel, globs):
                    excluded.append({"path": rel, "reason": "excluded_glob"})
                    continue
                if child.is_symlink():
                    add_entry(child, rel)  # symlink to a dir: entry, not descended
                    continue
                kept_dirs.append(name)
            dirnames[:] = kept_dirs
            for name in sorted(filenames):
                rel = f"{rel_dir}/{name}" if rel_dir else name
                if not rel_dir and name == ".git":
                    excluded.append({"path": rel, "reason": "git_dir"})
                    continue
                if _excluded_by_glob(rel, globs):
                    excluded.append({"path": rel, "reason": "excluded_glob"})
                    continue
                add_entry(dir_abs / name, rel)
            # Literal empty directories are reported, not hashed.
            if rel_dir and not os.listdir(dir_abs):
                excluded.append({"path": rel_dir, "reason": "empty_directory"})

    entries.sort(key=lambda e: e["path"].encode("utf-8", "surrogateescape"))
    digest = hashlib.sha256()
    for entry in entries:
        digest.update(_len_prefix(entry["path"].encode("utf-8", "surrogateescape")))
        digest.update(_len_prefix(entry["kind"].encode("ascii")))
        digest.update(b"\x01" if entry["executable"] else b"\x00")
        digest.update(_len_prefix(entry["content_hash"].encode("ascii")))
    excluded.sort(key=lambda e: e["path"].encode("utf-8", "surrogateescape"))
    return {
        "tree_hash": digest.hexdigest(),
        "tree_hash_version": TREE_HASH_VERSION,
        "file_count": len(entries),
        "total_bytes": sum(e["size"] for e in entries if e["kind"] == "file"),
        "files": entries,
        "tree_hash_excluded": excluded,
    }


def tree_hash(path: Path, exclude_globs: Iterable[str] = ()) -> str:
    """tree-hash-1 of ``path`` (DS-01 5.7)."""
    return tree_hash_detail(path, exclude_globs)["tree_hash"]


# ---------------------------------------------------------------- copy tree


def copy_tree(src: Path, dst: Path) -> Path:
    """Copy a tree without following symlinks.

    Symlinks are recreated as symlinks with the same target, file
    permission bits (including the exec bit) are preserved, and empty
    directories are kept.  Special files are skipped rather than opened
    (opening a fifo would block).  ``dst`` must not exist or be an
    empty directory; existing content is never overwritten.
    """
    src = Path(src)
    dst = Path(dst)
    if not src.is_dir() or src.is_symlink():
        raise NotADirectoryError(f"copy_tree source is not a directory: {src}")
    if dst.exists() and any(dst.iterdir()):
        raise FileExistsError(f"copy_tree destination is not empty: {dst}")
    dst.mkdir(parents=True, exist_ok=True)
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        dir_abs = Path(dirpath)
        rel_dir = dir_abs.relative_to(src)
        out_dir = dst / rel_dir
        out_dir.mkdir(parents=True, exist_ok=True)
        kept = []
        for name in dirnames:
            child = dir_abs / name
            if child.is_symlink():
                os.symlink(os.readlink(child), out_dir / name)
            else:
                kept.append(name)
        dirnames[:] = kept
        for name in filenames:
            child = dir_abs / name
            target = out_dir / name
            st = os.lstat(child)
            if stat.S_ISLNK(st.st_mode):
                os.symlink(os.readlink(child), target)
            elif stat.S_ISREG(st.st_mode):
                shutil.copyfile(child, target, follow_symlinks=False)
                shutil.copymode(child, target, follow_symlinks=False)
            # special files: skipped (see docstring)
        shutil.copymode(dir_abs, out_dir, follow_symlinks=False)
    return dst


# ---------------------------------------------------------------- recovery


# ---------------------------------------------------------------- run lock


class RunLock:
    """A held ``control/run.lock`` flock (amendment 9.4).

    Instances come from ``acquire_run_lock`` already locked; use as a
    context manager (``with acquisition.lock: ...``) or call
    ``release()``.  Release is idempotent and also happens implicitly
    when the holding process exits (flock semantics), so a crashed
    Runner never leaves a run permanently locked.  The lock file
    itself is left in place, empty; its existence means nothing.
    """

    def __init__(self, lock_path: Path, fd: int) -> None:
        self._lock_path = Path(lock_path)
        self._fd: int | None = fd

    @property
    def path(self) -> Path:
        return self._lock_path

    @property
    def released(self) -> bool:
        return self._fd is None

    def __enter__(self) -> "RunLock":
        if self._fd is None:
            raise RuntimeError("run lock already released; acquire a new one")
        return self

    def __exit__(self, *exc: Any) -> None:
        self.release()

    def release(self) -> None:
        """Release the flock and close the fd.  Idempotent."""
        fd, self._fd = self._fd, None
        if fd is None:
            return
        try:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def acquire_run_lock(run_dir: Path) -> LockAcquisition:
    """Try to exclusively lock ``<run_dir>/control/run.lock``.

    Non-blocking: contention is an expected failure returned as
    ``LockAcquisition(acquired=False, error=ErrorInfo(
    classification="locked", error_code="run_locked"))``, and nothing
    is written.  A missing ``run_dir`` is ``invalid_input`` and is not
    created.  ``control/`` is created if absent, because the Runner
    acquires immediately after creating the Run directory, before any
    other record exists (amendment 4.3).  Unexpected I/O failures
    propagate as exceptions (amendment 9.1).
    """
    run_dir = Path(run_dir)
    if not run_dir.is_dir():
        return LockAcquisition(
            acquired=False,
            lock=None,
            error=ErrorInfo(
                classification="invalid_input",
                error_code="run_dir_not_found",
                message=f"run directory does not exist: {run_dir}",
                detail={"run_dir": str(run_dir)},
            ),
        )
    try:
        import fcntl
    except ImportError as exc:  # non-POSIX: refuse rather than fake exclusion
        raise RuntimeError(
            "flock is unavailable on this platform; run exclusion cannot be enforced"
        ) from exc
    control_dir = run_dir / "control"
    control_dir.mkdir(exist_ok=True)
    lock_path = control_dir / "run.lock"
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES):
            return LockAcquisition(
                acquired=False,
                lock=None,
                error=ErrorInfo(
                    classification="locked",
                    error_code="run_locked",
                    message=f"run lock is held, run may be active: {lock_path}",
                    detail={"run_dir": str(run_dir), "lock_path": str(lock_path)},
                ),
            )
        raise
    return LockAcquisition(acquired=True, lock=RunLock(lock_path, fd), error=None)


# ------------------------------------------------------- identification
#
# P1-04 / DS-04 10.5 evidence table.  Everything in this section is
# read-only: it must never create a lock file, control/, a recovery
# record, or summary/report, and never overwrite an existing file.

_PRIMARY_EVIDENCE = ("manifest.json", "events.jsonl", "checkpoint.json")
_AUXILIARY_EVIDENCE = ("config.effective.json", "evaluations.jsonl", "preflight.json")


@dataclass(frozen=True)
class _Evidence:
    name: str
    kind: str  # "primary" / "auxiliary"
    state: str  # "valid" / "damaged" / "missing"
    run_id: str | None = None
    detail: str = ""
    extra_run_ids: tuple[str, ...] = ()  # other run_ids inside events.jsonl


@dataclass(frozen=True)
class _Identification:
    run_id: str
    primary: tuple[_Evidence, ...]  # agreeing valid primary evidence
    auxiliary: tuple[_Evidence, ...]  # valid auxiliary evidence
    damaged: tuple[_Evidence, ...]  # present but not countable
    mismatched: tuple[dict, ...]  # valid evidence for another run_id
    missing: tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "primary_evidence": [
                {"name": e.name, "run_id": e.run_id} for e in self.primary
            ],
            "auxiliary_evidence": [
                {"name": e.name, "run_id": e.run_id} for e in self.auxiliary
            ],
            "damaged_evidence": [
                {"name": e.name, "kind": e.kind, "detail": e.detail}
                for e in self.damaged
            ],
            "mismatched_evidence": [dict(m) for m in self.mismatched],
            "missing_evidence": list(self.missing),
        }


def _is_regular_file(path: Path) -> bool:
    try:
        return stat.S_ISREG(path.stat().st_mode)
    except OSError:
        return False


def _read_evidence_bytes(path: Path) -> tuple[bytes | None, str, str]:
    """(content, state, detail) for one evidence file, read-only.

    Only regular files are opened: a directory, fifo, or device at an
    evidence path is damaged evidence, never something to block on.
    """
    if not os.path.lexists(path):
        return None, "missing", ""
    try:
        mode = path.stat().st_mode
    except OSError:
        return None, "damaged", "unreadable"
    if not stat.S_ISREG(mode):
        return None, "damaged", "not_a_regular_file"
    try:
        return path.read_bytes(), "valid", ""
    except OSError:
        return None, "damaged", "unreadable"


def _valid_run_id(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value
    return None


def _json_object_evidence(
    run_dir: Path, name: str, kind: str
) -> tuple[_Evidence, dict | None]:
    raw, state, detail = _read_evidence_bytes(run_dir / name)
    if state != "valid":
        return _Evidence(name, kind, state, detail=detail), None
    assert raw is not None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _Evidence(name, kind, "damaged", detail="invalid_json"), None
    if not isinstance(data, dict):
        return _Evidence(name, kind, "damaged", detail="not_an_object"), None
    return _Evidence(name, kind, "valid", run_id=_valid_run_id(data.get("run_id"))), data


def _manifest_evidence(run_dir: Path) -> _Evidence:
    evidence, data = _json_object_evidence(run_dir, "manifest.json", "primary")
    if data is None:
        return evidence
    schema_version = data.get("schema_version")
    if isinstance(schema_version, bool) or not (
        (isinstance(schema_version, str) and schema_version.strip())
        or isinstance(schema_version, (int, float))
    ):
        return _Evidence("manifest.json", "primary", "damaged",
                         detail="missing_schema_version")
    if evidence.run_id is None:
        return _Evidence("manifest.json", "primary", "damaged",
                         detail="missing_run_id")
    return evidence


def _checkpoint_evidence(run_dir: Path) -> _Evidence:
    evidence, data = _json_object_evidence(run_dir, "checkpoint.json", "primary")
    if data is None:
        return evidence
    if evidence.run_id is None:
        return _Evidence("checkpoint.json", "primary", "damaged",
                         detail="missing_run_id")
    last_sequence = data.get("last_sequence")
    if (
        isinstance(last_sequence, bool)
        or not isinstance(last_sequence, int)
        or last_sequence < 0
    ):
        return _Evidence("checkpoint.json", "primary", "damaged",
                         detail="invalid_last_sequence")
    return evidence


def _jsonl_records(run_dir: Path, name: str) -> tuple[list[dict] | None, str, str]:
    """(records, state, detail); records is None when not countable."""
    path = run_dir / name
    if not os.path.lexists(path):
        return None, "missing", ""
    if not _is_regular_file(path):
        return None, "damaged", "not_a_regular_file"
    try:
        records, _quarantine = read_jsonl_quarantined(path)
    except OSError:
        return None, "damaged", "unreadable"
    return records, "valid", ""


def _events_evidence(run_dir: Path) -> _Evidence:
    records, state, detail = _jsonl_records(run_dir, "events.jsonl")
    if records is None:
        return _Evidence("events.jsonl", "primary", state, detail=detail)
    run_ids: list[str] = []
    for record in records:
        run_id = _valid_run_id(record.get("run_id"))
        sequence = record.get("sequence")
        event_type = record.get("event_type")
        if (
            run_id is not None
            and isinstance(sequence, int)
            and not isinstance(sequence, bool)
            and sequence >= 0
            and isinstance(event_type, str)
            and event_type.strip()
        ):
            run_ids.append(run_id)
    if not run_ids:
        return _Evidence("events.jsonl", "primary", "damaged",
                         detail="no_valid_envelope")
    counts = Counter(run_ids)
    # Majority run_id wins; ties keep first occurrence.  Any other
    # run_id inside the journal is an inconsistency to record, not a
    # reason to discard the whole evidence.
    chosen = max(counts, key=lambda rid: (counts[rid], -run_ids.index(rid)))
    extra = tuple(rid for rid in dict.fromkeys(run_ids) if rid != chosen)
    return _Evidence("events.jsonl", "primary", "valid",
                     run_id=chosen, extra_run_ids=extra)


def _auxiliary_evidence(run_dir: Path, name: str) -> _Evidence:
    if name == "evaluations.jsonl":
        records, state, detail = _jsonl_records(run_dir, name)
        if records is None:
            return _Evidence(name, "auxiliary", state, detail=detail)
        if not records:
            return _Evidence(name, "auxiliary", "damaged",
                             detail="no_readable_record")
        run_ids = [
            rid for record in records
            if (rid := _valid_run_id(record.get("run_id"))) is not None
        ]
        return _Evidence(
            name, "auxiliary", "valid",
            run_id=run_ids[0] if run_ids else None,
            extra_run_ids=tuple(dict.fromkeys(run_ids[1:])),
        )
    evidence, _data = _json_object_evidence(run_dir, name, "auxiliary")
    return evidence


def _identify_run(
    run_dir: Path,
) -> tuple[_Identification | None, tuple[_Evidence, ...]]:
    """Read-only Run identification (P1-04, DS-04 10.5).

    Returns ``(identification, all_evidence)``; identification is
    ``None`` when the minimum condition is not met: >=2 primary
    evidences agreeing on one ``run_id``, or exactly 1 valid primary
    evidence plus >=1 auxiliary evidence (an auxiliary record that
    explicitly carries a different ``run_id`` does not corroborate).
    Disagreeing primary evidence with no agreeing group does not
    identify, even with auxiliary evidence, because auxiliary records
    carry no ``run_id`` agreement of their own.  ``recovery.json`` is
    never evidence.  This function writes nothing.
    """
    evidence = (
        _manifest_evidence(run_dir),
        _events_evidence(run_dir),
        _checkpoint_evidence(run_dir),
        *(_auxiliary_evidence(run_dir, name) for name in _AUXILIARY_EVIDENCE),
    )
    primary_valid = [e for e in evidence if e.kind == "primary" and e.state == "valid"]
    auxiliary_valid = [
        e for e in evidence if e.kind == "auxiliary" and e.state == "valid"
    ]
    groups: dict[str, list[_Evidence]] = {}
    for item in primary_valid:
        assert item.run_id is not None
        groups.setdefault(item.run_id, []).append(item)
    agreeing = [group for group in groups.values() if len(group) >= 2]

    run_id: str | None = None
    primary: tuple[_Evidence, ...] = ()
    if agreeing:
        primary = tuple(max(agreeing, key=len))
        run_id = primary[0].run_id
    elif len(primary_valid) == 1:
        candidate = primary_valid[0]
        corroborating = [
            e for e in auxiliary_valid
            if e.run_id is None or e.run_id == candidate.run_id
        ]
        if corroborating:
            primary = (candidate,)
            run_id = candidate.run_id
    if run_id is None:
        return None, evidence

    mismatched: list[dict] = []
    for item in primary_valid:
        if item.run_id != run_id:
            mismatched.append(
                {"name": item.name, "kind": item.kind, "run_id": item.run_id})
        for extra in item.extra_run_ids:
            if extra != run_id:
                mismatched.append(
                    {"name": item.name, "kind": item.kind, "run_id": extra})
    for item in auxiliary_valid:
        for rid in (item.run_id, *item.extra_run_ids):
            if rid is not None and rid != run_id:
                mismatched.append(
                    {"name": item.name, "kind": item.kind, "run_id": rid})
    identification = _Identification(
        run_id=run_id,
        primary=primary,
        auxiliary=tuple(auxiliary_valid),
        damaged=tuple(e for e in evidence if e.state == "damaged"),
        mismatched=tuple(mismatched),
        missing=tuple(e.name for e in evidence if e.state == "missing"),
    )
    return identification, evidence


def _evidence_summary(evidence: tuple[_Evidence, ...]) -> list[dict]:
    return [
        {"name": e.name, "kind": e.kind, "state": e.state, "run_id": e.run_id}
        for e in evidence
    ]


def recover_run(run_dir: Path) -> RecoverResult:
    """Determine the final state of a crashed (or finished) Run.

    Order is fixed by P1-04 (amendment 12.3, DS-04 10.5):

    1. Identify the target read-only (``_identify_run``).  A missing
       target is ``invalid_input`` / ``run_dir_not_found``; an
       existing target that is not identifiable as a Run record is
       ``invalid_input`` / ``run_not_identified``.  Either way no
       lock file, ``control/``, recovery record, or summary/report
       is created and no existing file is overwritten.
    2. Only for an identified Run, acquire the run lock.  Contention
       is ``running_refused`` with the records unchanged.
    3. Under the lock, re-read and re-identify, then judge.  An
       existing ``recovery.json`` for another Run, or an unreadable
       one, is ``invalid_input`` / ``recovery_record_mismatch`` and
       is not overwritten; the same Run's record is maintained
       idempotently.

    Episodes submitted but never committed are listed as
    indeterminate; episodes committed but never evaluated stay
    ``not_evaluated`` with ``task_evaluation: None``.  No post-hoc
    evaluation is performed, and summary/report are not regenerated
    here (``report`` regeneration reflects the recovery record).
    Unexpected I/O failures while saving propagate as exceptions
    (amendment 9.4).
    """
    run_dir = Path(run_dir)
    if not os.path.lexists(run_dir):
        return RecoverResult(
            status="invalid_input",
            record=None,
            error=ErrorInfo(
                classification="invalid_input",
                error_code="run_dir_not_found",
                message=f"run directory does not exist: {run_dir}",
                detail={"run_dir": str(run_dir)},
            ),
        )
    if not run_dir.is_dir():
        return RecoverResult(
            status="invalid_input",
            record=None,
            error=ErrorInfo(
                classification="invalid_input",
                error_code="run_not_identified",
                message=f"recover target is not a directory: {run_dir}",
                detail={"run_dir": str(run_dir), "reason": "not_a_directory"},
            ),
        )
    identification, evidence = _identify_run(run_dir)
    if identification is None:
        return RecoverResult(
            status="invalid_input",
            record=None,
            error=ErrorInfo(
                classification="invalid_input",
                error_code="run_not_identified",
                message=(
                    "target cannot be identified as a Run record "
                    f"(need >=2 agreeing primary evidences, or 1 primary "
                    f"+ >=1 auxiliary): {run_dir}"
                ),
                detail={
                    "run_dir": str(run_dir),
                    "evidence": _evidence_summary(evidence),
                },
            ),
        )
    acquisition = acquire_run_lock(run_dir)
    if not acquisition.acquired or acquisition.lock is None:
        return RecoverResult(
            status="running_refused",
            record=None,
            error=acquisition.error,
        )
    with acquisition.lock:
        # Records may have changed between identification and lock
        # acquisition; judge only what is there under the lock.
        locked_identification, locked_evidence = _identify_run(run_dir)
        if (
            locked_identification is None
            or locked_identification.run_id != identification.run_id
        ):
            return RecoverResult(
                status="invalid_input",
                record=None,
                error=ErrorInfo(
                    classification="invalid_input",
                    error_code="run_not_identified",
                    message=(
                        "Run record changed before the lock was acquired "
                        f"and no longer identifies as {identification.run_id}: "
                        f"{run_dir}"
                    ),
                    detail={
                        "run_dir": str(run_dir),
                        "evidence": _evidence_summary(locked_evidence),
                    },
                ),
            )
        return _recover_locked(run_dir, locked_identification)


def _read_jsonl_for_recovery(
    run_dir: Path, name: str
) -> tuple[list[dict], list[dict]]:
    """Quarantined JSONL read that never opens a non-regular file."""
    path = run_dir / name
    if os.path.lexists(path) and not _is_regular_file(path):
        return [], [{
            "path": str(path),
            "line_number": None,
            "byte_offset": None,
            "byte_length": None,
            "is_tail": False,
            "reason": "not_a_regular_file",
            "raw_sha256": None,
        }]
    return read_jsonl_quarantined(path)


def _recover_locked(
    run_dir: Path, identification: _Identification
) -> RecoverResult:
    """Recovery judgement + record save; caller holds the run lock."""

    events, event_quarantine = _read_jsonl_for_recovery(run_dir, "events.jsonl")
    evaluations, eval_quarantine = _read_jsonl_for_recovery(
        run_dir, "evaluations.jsonl"
    )
    checkpoint: dict | None = None
    checkpoint_error = None
    if _is_regular_file(run_dir / "checkpoint.json"):
        try:
            checkpoint = read_checkpoint(run_dir)
        except ValueError as exc:
            checkpoint_error = str(exc)
    elif os.path.lexists(run_dir / "checkpoint.json"):
        checkpoint_error = "checkpoint.json is not a regular file"

    existing_path = run_dir / "recovery.json"
    if os.path.lexists(existing_path):
        existing_evidence, existing = _json_object_evidence(
            run_dir, "recovery.json", "auxiliary"
        )
        if existing is None or existing.get("run_id") != identification.run_id:
            # Another Run's record, or an unreadable one: never
            # overwrite it (amendment 12.3).  Nothing has been
            # written except, possibly, the lock file itself.
            return RecoverResult(
                status="invalid_input",
                record=None,
                error=ErrorInfo(
                    classification="invalid_input",
                    error_code="recovery_record_mismatch",
                    message=(
                        "existing recovery.json does not belong to "
                        f"identified run {identification.run_id} or is "
                        f"unreadable; refusing to overwrite: {existing_path}"
                    ),
                    detail={
                        "run_dir": str(run_dir),
                        "identified_run_id": identification.run_id,
                        "recovery_run_id": (
                            existing.get("run_id") if existing else None
                        ),
                        "recovery_state": existing_evidence.state,
                        "recovery_detail": existing_evidence.detail,
                    },
                ),
            )
        if (
            existing.get("event_count") == len(events)
            and existing.get("evaluation_count") == len(evaluations)
            and "envelope_problems" in existing
        ):
            return RecoverResult(
                status=(
                    "already_finished"
                    if existing.get("already_finished")
                    else "recovered"
                ),
                record=existing,
                error=None,
            )

    def event_type(ev: dict) -> str:
        # event_type is canonical; the legacy type key is only a
        # fallback when event_type is absent (DS-04 2.3).
        return canonical_event_type(ev) or ""

    # Envelope integrity (e.g. type/event_type disagreement) is
    # reported, never silently resolved the other way: state above is
    # determined from event_type, and the mismatch stays visible here.
    envelope_findings = [
        {
            "sequence": ev.get("sequence"),
            "event_id": ev.get("event_id"),
            "event_type": canonical_event_type(ev),
            "problems": problems,
        }
        for ev in events
        if (problems := envelope_problems(ev))
    ]

    submitted: list[str] = []
    committed: list[str] = []
    already_indeterminate: list[str] = []
    finished_event = None
    journal_error_code = None
    for ev in events:
        kind = event_type(ev)
        episode_id = ev.get("episode_id")
        if kind in ("episode.submitted", "episode.started") and episode_id:
            if episode_id not in submitted:
                submitted.append(episode_id)
        elif kind == "episode.committed" and episode_id:
            if episode_id not in committed:
                committed.append(episode_id)
        elif kind == "episode.indeterminate" and episode_id:
            if episode_id not in already_indeterminate:
                already_indeterminate.append(episode_id)
        elif kind == "run.finished":
            finished_event = ev
        elif kind == "journal.error":
            payload = ev.get("payload") or {}
            journal_error_code = payload.get("error_code") or "journal_error"

    evaluated = []
    for record in evaluations:
        episode_id = record.get("episode_id")
        if episode_id and episode_id not in evaluated:
            evaluated.append(episode_id)

    indeterminate_ids = [
        ep for ep in submitted if ep not in committed
    ] + [ep for ep in already_indeterminate if ep not in submitted and ep not in committed]
    not_evaluated_ids = [ep for ep in committed if ep not in evaluated]

    sequences = [
        ev["sequence"]
        for ev in events
        if isinstance(ev.get("sequence"), int)
        and not isinstance(ev.get("sequence"), bool)
    ]
    last_sequence = max(sequences) if sequences else 0
    checkpoint_last = (checkpoint or {}).get("last_sequence")

    # The identified run_id is authoritative: a disagreeing primary
    # evidence is recorded under identification.mismatched_evidence,
    # never silently adopted and never overwritten.
    run_id = identification.run_id

    if finished_event is not None:
        payload = finished_event.get("payload") or {}
        already_finished = True
        execution_status = payload.get("execution_status") or "finished"
        terminal_reason = payload.get("terminal_reason")
        error_code = payload.get("error_code")
    else:
        already_finished = False
        execution_status = "crashed"
        terminal_reason = "runner_crash"
        error_code = journal_error_code or "runner_crash"

    recovery = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "recovered_at_utc": _now_utc(),
        "already_finished": already_finished,
        "execution_status": execution_status,
        "terminal_reason": terminal_reason,
        "error_code": error_code,
        "event_count": len(events),
        "evaluation_count": len(evaluations),
        "last_sequence": last_sequence,
        "last_committed_episode_id": committed[-1] if committed else None,
        "submitted_episodes": submitted,
        "committed_episodes": committed,
        "evaluated_episodes": evaluated,
        "indeterminate_episodes": [
            {
                "episode_id": ep,
                "evaluation_state": "indeterminate",
                "task_evaluation": None,
            }
            for ep in indeterminate_ids
        ],
        "not_evaluated_episodes": [
            {
                "episode_id": ep,
                "evaluation_state": "not_evaluated",
                "task_evaluation": None,
            }
            for ep in not_evaluated_ids
        ],
        "quarantined": {
            "events": event_quarantine,
            "evaluations": eval_quarantine,
        },
        "unrecovered_ranges": event_quarantine + eval_quarantine,
        "envelope_problems": envelope_findings,
        "checkpoint_last_sequence": checkpoint_last,
        "checkpoint_consistent": (
            checkpoint_error is None
            and (checkpoint_last is None or checkpoint_last <= last_sequence)
        ),
        "checkpoint_error": checkpoint_error,
        # Evidence used for identification, damaged evidence, and
        # run_id inconsistencies (DS-04 10.5).
        "identification": identification.to_dict(),
    }
    write_json_atomic(existing_path, recovery)
    return RecoverResult(
        status="already_finished" if already_finished else "recovered",
        record=recovery,
        error=None,
    )
