"""Workspace creation, reset, snapshots and diffs (DS-01 chapter 5).

* The workspace is a copy of the fixture; the fixture itself is never
  modified (DS-01 5.1/5.6).  ``.git`` is copied with everything else,
  symlinks are recreated as links and never followed.
* ``reset()`` rebuilds the workspace from the fixture (clean baseline,
  DS-01 5.2).  The old tree is handled per ``policy["retain_old"]``:
  ``delete`` (default), ``summary_only`` (deleted; caller keeps the
  snapshot it took), or ``keep_all`` (moved under
  ``<run_dir>/workspace_retained/retained-<n>``).
* ``snapshot()`` returns the DS-01 5.7 state shape plus the file list
  and per-file hashes needed for diffing: ``tree_hash`` (tree-hash-1),
  ``files``, ``file_hashes``, ``file_count``, ``total_bytes``,
  ``protected_hashes``, ``git_status`` (``None`` when git is
  unavailable, with ``git_available`` saying so explicitly) and
  ``tree_hash_excluded``.
* Tree hash: ``persistence.tree_hash`` is the single tree-hash-1
  implementation for the whole pipeline (DS-01 5.7).  There is no
  local fallback encoding: a second encoding would silently produce
  different hashes for the same tree.  ``tree_hash_local`` remains as
  a compatibility alias delegating to it.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

__all__ = [
    "WorkspaceManager",
    "WorkspaceError",
    "copy_tree",
    "snapshot",
    "diff_snapshots",
    "protected_changed",
    "file_sha256",
    "instruction_fingerprint",
    "instruction_fingerprints",
    "tree_hash_local",
]

TREE_HASH_VERSION = "tree-hash-1"


class WorkspaceError(RuntimeError):
    pass


# ----------------------------------------------------------------------
# hashing helpers
# ----------------------------------------------------------------------

def file_sha256(path: str | Path) -> str | None:
    """sha256 hex of a regular file, or None if missing/not a file.

    A symlink is hashed by its target string (never followed), so a
    repointed instruction link is detected as a change.
    """
    p = Path(path)
    try:
        if p.is_symlink():
            # Same encoding as persistence.tree_hash_detail: the link
            # target string in the OS filename encoding, unresolved.
            return hashlib.sha256(os.fsencode(os.readlink(p))).hexdigest()
        if not p.is_file():
            return None
        h = hashlib.sha256()
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def instruction_fingerprints(
    paths: Iterable[str | Path], base: str | Path | None = None
) -> dict[str, dict[str, Any]]:
    """Per-file fingerprint: {path: {sha256, size, exists}} (DS-01 5.4).

    Relative paths are resolved against ``base`` (usually the
    workspace); the dict key keeps the path as given.
    """
    result: dict[str, dict[str, Any]] = {}
    for raw in paths:
        key = str(raw)
        p = Path(raw)
        if not p.is_absolute() and base is not None:
            p = Path(base) / p
        exists = p.is_symlink() or p.is_file()
        size = None
        if exists and not p.is_symlink():
            try:
                size = p.stat().st_size
            except OSError:
                size = None
        result[key] = {"sha256": file_sha256(p), "size": size, "exists": exists}
    return result


def instruction_fingerprint(
    paths: Iterable[str | Path], base: str | Path | None = None
) -> str:
    """One combined fingerprint hash over an instruction file set.

    Order-independent (paths sorted); a missing file contributes an
    explicit marker so deletion changes the fingerprint.
    """
    fps = instruction_fingerprints(paths, base)
    h = hashlib.sha256()
    for key in sorted(fps):
        digest = fps[key]["sha256"] or "<missing>"
        h.update(key.encode("utf-8"))
        h.update(b"\x00")
        h.update(digest.encode("ascii"))
        h.update(b"\x00")
    return h.hexdigest()


# ----------------------------------------------------------------------
# tree walk (hashing itself lives in persistence; see module docstring)
# ----------------------------------------------------------------------

def _iter_entries(root: Path) -> list[tuple[str, Path, str]]:
    """(relative posix path, absolute path, kind) for files+symlinks.

    ``.git`` directories are pruned at any depth.  Symlinked
    directories are reported as symlinks, never descended into.
    Special files (fifo/socket/device) are reported as "special".
    """
    entries: list[tuple[str, Path, str]] = []
    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        try:
            children = sorted(current.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for child in children:
            rel = child.relative_to(root).as_posix()
            if child.is_symlink():
                entries.append((rel, child, "symlink"))
            elif child.is_dir():
                if child.name != ".git":
                    stack.append(child)
            elif child.is_file():
                entries.append((rel, child, "file"))
            else:
                entries.append((rel, child, "special"))
    entries.sort(key=lambda e: e[0].encode("utf-8"))
    return entries


def tree_hash_local(path: str | Path, exclude_globs: Sequence[str] = ()) -> str:
    """tree-hash-1 over ``path`` (DS-01 5.7).

    Compatibility alias: delegates to ``persistence.tree_hash``, the
    single implementation, so workspace snapshots and evaluation-state
    hashes can never diverge by encoding.
    """
    from .persistence import tree_hash

    return tree_hash(Path(path), exclude_globs=tuple(exclude_globs))


def _tree_hash(path: Path, exclude_globs: Sequence[str]) -> str:
    return tree_hash_local(path, exclude_globs)


# ----------------------------------------------------------------------
# copying
# ----------------------------------------------------------------------

def copy_tree(src: str | Path, dst: str | Path) -> list[str]:
    """Copy ``src`` to ``dst`` including ``.git``; symlinks stay links.

    Returns relative paths that could not be copied (special files,
    unreadable entries) so the caller can record an incomplete copy
    instead of silently losing files.  ``dst`` must not exist or must
    be an empty directory.
    """
    src, dst = Path(src), Path(dst)
    if not src.is_dir():
        raise WorkspaceError(f"fixture is not a directory: {src}")
    if dst.exists() and any(dst.iterdir()):
        raise WorkspaceError(f"destination is not empty: {dst}")
    skipped: list[str] = []
    dst.mkdir(parents=True, exist_ok=True)
    stack: list[tuple[Path, Path]] = [(src, dst)]
    while stack:
        s_dir, d_dir = stack.pop()
        try:
            children = sorted(s_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            skipped.append(s_dir.relative_to(src).as_posix())
            continue
        for child in children:
            target = d_dir / child.name
            rel = child.relative_to(src).as_posix()
            try:
                if child.is_symlink():
                    os.symlink(os.readlink(child), target)
                elif child.is_dir():
                    target.mkdir(exist_ok=True)
                    stack.append((child, target))
                elif child.is_file():
                    shutil.copy2(child, target, follow_symlinks=False)
                else:
                    skipped.append(rel)  # fifo/socket/device: not copied
            except OSError:
                skipped.append(rel)
    return sorted(skipped)


def _remove_tree(path: Path) -> None:
    def _on_error(func: Any, p: str, _exc: Any) -> None:
        # .git objects are often read-only; make writable and retry.
        try:
            os.chmod(p, 0o700)
            func(p)
        except OSError:
            raise

    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path, onerror=_on_error)


# ----------------------------------------------------------------------
# snapshot / diff
# ----------------------------------------------------------------------

def _git_status(root: Path) -> dict[str, Any] | None:
    if not (root / ".git").exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain=v1", "--branch"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    branch: str | None = None
    modified: list[str] = []
    untracked: list[str] = []
    added: list[str] = []
    deleted: list[str] = []
    for line in proc.stdout.splitlines():
        if line.startswith("## "):
            branch = line[3:].split("...")[0].strip() or None
            continue
        if len(line) < 4:
            continue
        code, name = line[:2], line[3:]
        if " -> " in name:
            name = name.split(" -> ", 1)[1]
        if code == "??":
            untracked.append(name)
        elif "D" in code:
            deleted.append(name)
        elif "A" in code:
            added.append(name)
        else:
            modified.append(name)
    return {
        "branch": branch,
        "clean": not (modified or untracked or added or deleted),
        "modified": sorted(modified),
        "untracked": sorted(untracked),
        "added": sorted(added),
        "deleted": sorted(deleted),
    }


def snapshot(
    path: str | Path,
    protected_paths: Sequence[str] = (),
    exclude_globs: Sequence[str] = (),
) -> dict[str, Any]:
    """Workspace state snapshot (DS-01 5.7 shape + diff inputs)."""
    root = Path(path)
    files: list[str] = []
    file_hashes: dict[str, str] = {}
    symlinks: list[str] = []
    excluded: list[str] = []
    total_bytes = 0
    if root.is_dir():
        for rel, abs_path, kind in _iter_entries(root):
            if kind == "special":
                excluded.append(rel)
                continue
            digest = file_sha256(abs_path)
            if digest is None:
                excluded.append(rel)
                continue
            files.append(rel)
            file_hashes[rel] = digest
            if kind == "symlink":
                symlinks.append(rel)
            else:
                try:
                    total_bytes += abs_path.stat().st_size
                except OSError:
                    pass
    protected_hashes = {
        str(p): file_sha256(root / p) for p in protected_paths
    }
    git_status = _git_status(root) if root.is_dir() else None
    return {
        "path": str(root),
        "exists": root.is_dir(),
        "tree_hash": _tree_hash(root, exclude_globs) if root.is_dir() else None,
        "tree_hash_version": TREE_HASH_VERSION,
        "files": files,
        "file_hashes": file_hashes,
        "symlinks": symlinks,
        "file_count": len(files),
        "total_bytes": total_bytes,
        "protected_hashes": protected_hashes,
        "git_status": git_status,
        "git_available": git_status is not None,
        "diff_summary": None,  # filled by callers that diff against a base
        "tree_hash_excluded": sorted(excluded),
    }


def protected_changed(before: Mapping[str, Any], after: Mapping[str, Any]) -> list[str]:
    """Protected paths whose hash differs between two snapshots
    (creation and deletion count as changes)."""
    b = dict(before.get("protected_hashes") or {})
    a = dict(after.get("protected_hashes") or {})
    return sorted(p for p in set(b) | set(a) if b.get(p) != a.get(p))


def diff_snapshots(before: Mapping[str, Any], after: Mapping[str, Any]) -> dict[str, Any]:
    """Added / modified / deleted files between two snapshots."""
    b = dict(before.get("file_hashes") or {})
    a = dict(after.get("file_hashes") or {})
    added = sorted(set(a) - set(b))
    deleted = sorted(set(b) - set(a))
    modified = sorted(p for p in set(a) & set(b) if a[p] != b[p])
    return {
        "added": added,
        "modified": modified,
        "changed": modified,
        "deleted": deleted,
        "removed": deleted,
        "unchanged_count": len(set(a) & set(b)) - len(modified),
        "workspace_changed": bool(added or modified or deleted),
        "protected_changed": protected_changed(before, after),
        "tree_hash_before": before.get("tree_hash"),
        "tree_hash_after": after.get("tree_hash"),
    }


# ----------------------------------------------------------------------
# manager
# ----------------------------------------------------------------------

class WorkspaceManager:
    """Owns ``<run_dir>/workspace`` as a copy of ``fixture``.

    ``policy`` is a dict (or a bare policy string such as
    ``"reset_each_episode"``, kept for the Runner's mode logic) with
    optional keys: ``protected_paths``, ``tree_hash_exclusions``,
    ``retain_old`` (delete/summary_only/keep_all), ``workspace_name``
    (default ``"workspace"``).
    """

    def __init__(
        self,
        fixture: str | Path,
        run_dir: str | Path,
        policy: Mapping[str, Any] | str | None = None,
    ) -> None:
        self.fixture = Path(fixture)
        self.run_dir = Path(run_dir)
        if isinstance(policy, str):
            policy = {"policy": policy}
        self.policy: dict[str, Any] = dict(policy or {})
        self.workspace_path = self.run_dir / str(
            self.policy.get("workspace_name", "workspace")
        )
        self.protected_paths: list[str] = [
            str(p) for p in self.policy.get("protected_paths", ())
        ]
        self.exclude_globs: list[str] = [
            str(g) for g in self.policy.get("tree_hash_exclusions", ())
        ]
        self.last_copy_skipped: list[str] = []
        self._reset_count = 0

    # -- lifecycle -----------------------------------------------------
    def prepare(self) -> Path:
        """Create the workspace fresh from the fixture."""
        self._check_paths()
        if self.workspace_path.exists() or self.workspace_path.is_symlink():
            _remove_tree(self.workspace_path)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.last_copy_skipped = copy_tree(self.fixture, self.workspace_path)
        return self.workspace_path

    def reset(self) -> Path:
        """Rebuild the workspace from the fixture (clean baseline)."""
        self._check_paths()
        retain = str(self.policy.get("retain_old", "delete"))
        if self.workspace_path.exists() or self.workspace_path.is_symlink():
            if retain == "keep_all":
                retained_root = self.run_dir / "workspace_retained"
                retained_root.mkdir(parents=True, exist_ok=True)
                self._reset_count += 1
                dest = retained_root / f"retained-{self._reset_count}"
                while dest.exists():
                    self._reset_count += 1
                    dest = retained_root / f"retained-{self._reset_count}"
                shutil.move(str(self.workspace_path), str(dest))
            else:
                # delete / summary_only: caller keeps any snapshot.
                _remove_tree(self.workspace_path)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.last_copy_skipped = copy_tree(self.fixture, self.workspace_path)
        return self.workspace_path

    def _check_paths(self) -> None:
        if not self.fixture.is_dir():
            raise WorkspaceError(f"fixture is not a directory: {self.fixture}")
        fixture_resolved = self.fixture.resolve()
        workspace_resolved = (self.run_dir / self.workspace_path.name).resolve()
        if workspace_resolved == fixture_resolved:
            raise WorkspaceError("workspace must not be the fixture itself")
        if fixture_resolved == self.run_dir.resolve():
            raise WorkspaceError("run_dir must not be the fixture itself")
        if str(workspace_resolved) in ("/", str(Path.home())):
            raise WorkspaceError(f"refusing unsafe workspace path: {workspace_resolved}")

    # -- state ---------------------------------------------------------
    def snapshot(self, path: str | Path | None = None) -> dict[str, Any]:
        return snapshot(
            Path(path) if path is not None else self.workspace_path,
            protected_paths=self.protected_paths,
            exclude_globs=self.exclude_globs,
        )

    def fixture_snapshot(self) -> dict[str, Any]:
        return snapshot(
            self.fixture,
            protected_paths=self.protected_paths,
            exclude_globs=self.exclude_globs,
        )

    @staticmethod
    def diff_snapshots(
        before: Mapping[str, Any], after: Mapping[str, Any]
    ) -> dict[str, Any]:
        return diff_snapshots(before, after)

    def instruction_fingerprint(
        self, paths: Iterable[str | Path] | None = None
    ) -> str:
        return instruction_fingerprint(
            list(paths) if paths is not None else self.protected_paths,
            base=self.workspace_path,
        )
