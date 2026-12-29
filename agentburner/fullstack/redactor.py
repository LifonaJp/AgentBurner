"""Known-secret redaction (amendment ch.2 / 9.2 / ch.11).

Only the Runner (or the standalone-preflight executor acting as Runner)
constructs :class:`SecretRedactor`, once per Run, from the actual values
of ``harness.secret_env`` variables only.  ``harness.env`` is pass-through
permission, not a secret designation, so env-only values never enter the
set.  Every other module receives the shared instance by constructor
injection; the secret values themselves are never copied into requests,
payloads, manifests, or results.  Results carry only the redacted
content, a count, and offsets.

Application scope is free text and raw output only (DS-04 10.6 /
appendix B): :func:`redact_free_text` redacts the declared free-text
fields of a structured record and leaves identifiers, enums, hashes,
sequences, counts, timestamps, exit codes, reference paths and JSON
keys untouched, so a short secret cannot destroy structured data.  The
guarantee is by path, never by length: a 1-character secret is redacted
in free text exactly like a long one.

Matching is leftmost-longest: scanning left to right, at each position
the longest secret starting there wins, so a secret that is a prefix of
another cannot leave the longer one's remainder behind.  Empty secrets
are ignored.  Replacement is ``[REDACTED]``.

The stream form holds back an undecidable tail of at most
``longest_secret_len - 1`` bytes: a position is only decided once a full
longest-secret lookahead is buffered (or at EOF ``flush``), so a secret
split across chunk boundaries is still removed whole, and a multi-byte
UTF-8 character split across chunks passes through unharmed because
matching is on bytes.
"""
from __future__ import annotations

from typing import Iterable

from .types import RedactionResult, RedactionTextResult

REDACTED_BYTES = b"[REDACTED]"
REDACTED_TEXT = "[REDACTED]"


def _scan(
    data: bytes | str,
    secrets_by_first: dict,
    replacement: bytes | str,
    max_len: int,
    *,
    final: bool,
    base_offset: int,
) -> tuple[bytes | str, int, tuple[int, ...], int]:
    """Leftmost-longest scan of ``data``.

    Returns ``(output, count, locations, consumed)`` where ``consumed``
    is how many input units were decided.  With ``final=False`` (stream
    feed) scanning stops at the first position without a full
    ``max_len`` lookahead; the undecided tail (``< max_len`` units) is
    left for the caller to hold.  With ``final=True`` every position is
    decided.  ``locations`` are ``base_offset``-relative input offsets.
    """
    if not secrets_by_first:
        return data, 0, (), len(data)
    parts: list = []
    locations: list[int] = []
    i = 0
    n = len(data)
    while i < n:
        if not final and i + max_len > n:
            break
        candidates = secrets_by_first.get(data[i])
        matched = 0
        if candidates:
            # Candidates are sorted longest-first; the first full match
            # at this position is the longest secret starting here.
            for secret in candidates:
                if data.startswith(secret, i):  # type: ignore[arg-type]
                    matched = len(secret)
                    break
        if matched:
            parts.append(replacement)
            locations.append(base_offset + i)
            i += matched
        else:
            parts.append(data[i : i + 1])
            i += 1
    joiner = b"" if isinstance(data, bytes) else ""
    return joiner.join(parts), len(locations), tuple(locations), i


class _SecretRedactionStream:
    """One output stream's redaction state (see module docstring)."""

    def __init__(self, redactor: SecretRedactor, location: str) -> None:
        self._redactor = redactor
        self.location = location
        self._buffer = b""
        self._base_offset = 0  # input offset of self._buffer[0]
        self._total_count = 0
        self._flushed = False

    @property
    def total_count(self) -> int:
        return self._total_count

    def feed(self, chunk: bytes) -> RedactionResult:
        if self._flushed:
            raise ValueError("redaction stream already flushed (EOF)")
        if isinstance(chunk, (bytearray, memoryview)):
            chunk = bytes(chunk)
        if not isinstance(chunk, bytes):
            raise TypeError(
                f"feed expects bytes, got {type(chunk).__name__}"
            )
        self._buffer += chunk
        output, count, locations, consumed = _scan(
            self._buffer,
            self._redactor._bytes_by_first,
            REDACTED_BYTES,
            self._redactor._max_bytes_len,
            final=False,
            base_offset=self._base_offset,
        )
        self._buffer = self._buffer[consumed:]
        self._base_offset += consumed
        self._total_count += count
        return RedactionResult(data=output, count=count, locations=locations)  # type: ignore[arg-type]

    def flush(self) -> RedactionResult:
        if self._flushed:
            return RedactionResult(data=b"", count=0, locations=())
        self._flushed = True
        output, count, locations, consumed = _scan(
            self._buffer,
            self._redactor._bytes_by_first,
            REDACTED_BYTES,
            self._redactor._max_bytes_len,
            final=True,
            base_offset=self._base_offset,
        )
        self._buffer = b""
        self._base_offset += consumed
        self._total_count += count
        return RedactionResult(data=output, count=count, locations=locations)  # type: ignore[arg-type]


class SecretRedactor:
    """Shared known-secret redactor (amendment 9.2).

    ``secrets`` may mix ``str`` (matched as its UTF-8 encoding in bytes,
    and as-is in text) and ``bytes`` (matched as-is in bytes; in text
    only when valid UTF-8, since other byte sequences cannot occur in a
    ``str``).  Empty values are ignored and duplicates collapsed.
    """

    def __init__(self, secrets: Iterable[str | bytes]) -> None:
        if secrets is None or isinstance(secrets, (str, bytes)):
            # A bare string would iterate into single characters; that is
            # a programming error, never a secret set.
            raise TypeError("secrets must be an iterable of str/bytes values")
        byte_secrets: set[bytes] = set()
        text_secrets: set[str] = set()
        for secret in secrets:
            if isinstance(secret, str):
                if not secret:
                    continue
                text_secrets.add(secret)
                byte_secrets.add(secret.encode("utf-8", "surrogateescape"))
            elif isinstance(secret, (bytes, bytearray, memoryview)):
                raw = bytes(secret)
                if not raw:
                    continue
                byte_secrets.add(raw)
                try:
                    text_secrets.add(raw.decode("utf-8"))
                except UnicodeDecodeError:
                    pass  # cannot occur in text; bytes matching still applies
            else:
                # Never include the offending value: it may be a secret
                # passed in the wrong shape.
                raise TypeError(
                    f"secret values must be str or bytes, got {type(secret).__name__}"
                )
        self._bytes_by_first = self._group(byte_secrets)
        self._text_by_first = self._group(text_secrets)
        self._max_bytes_len = max((len(s) for s in byte_secrets), default=0)

    @staticmethod
    def _group(secrets: set) -> dict:
        grouped: dict = {}
        for secret in sorted(secrets, key=len, reverse=True):
            grouped.setdefault(secret[0], []).append(secret)
        return grouped

    def __repr__(self) -> str:
        # Counts only; values must never reach logs or records.
        count = sum(len(v) for v in self._bytes_by_first.values())
        return f"SecretRedactor(secret_count={count})"

    def redact_bytes(self, data: bytes) -> RedactionResult:
        if isinstance(data, (bytearray, memoryview)):
            data = bytes(data)
        if not isinstance(data, bytes):
            raise TypeError(f"redact_bytes expects bytes, got {type(data).__name__}")
        output, count, locations, _ = _scan(
            data,
            self._bytes_by_first,
            REDACTED_BYTES,
            self._max_bytes_len,
            final=True,
            base_offset=0,
        )
        return RedactionResult(data=output, count=count, locations=locations)  # type: ignore[arg-type]

    def redact_text(self, text: str) -> RedactionTextResult:
        if not isinstance(text, str):
            raise TypeError(f"redact_text expects str, got {type(text).__name__}")
        output, count, locations, _ = _scan(
            text,
            self._text_by_first,
            REDACTED_TEXT,
            0,
            final=True,
            base_offset=0,
        )
        return RedactionTextResult(text=output, count=count, locations=locations)  # type: ignore[arg-type]

    def open_stream(self, location: str) -> _SecretRedactionStream:
        """Open a chunk-boundary-safe stream for one output location.

        ``location`` is the recording name (``stdout``, ``stderr``,
        ``oracle_evidence``, ``preflight``, ...); the caller records it
        in ``redaction_locations`` alongside the stream's counts.
        """
        if not isinstance(location, str) or not location:
            raise ValueError("open_stream location must be a non-empty string")
        return _SecretRedactionStream(self, location)


# --- Free-text field scope (DS-04 appendix B / 10.6, amendment 11.3) ---
#
# Appendix B declares the Event free-text fields: detail, message,
# command, arguments (nested keys and values included), argv_redacted
# elements, applied_detail, observed_scope, feedback, warnings elements,
# and provider contents (except provider_session_id).  The same division
# applies to evaluation records, manifest, summary, checkpoint and
# preflight records, so the raw-output / detail keys those records use
# (stdout, stderr, excerpt, actual file content, problems/violations
# detail lists, known_limitations, retention_reason, argv-shaped config
# values) are declared here too.  Matching is by key name at any depth,
# which is also the rule for unknown event types: only values under a
# known free-text key name are redacted.
FREE_TEXT_KEYS = frozenset({
    # DS-04 appendix B
    "detail", "message", "command", "arguments", "argv_redacted",
    "applied_detail", "observed_scope", "feedback", "warnings",
    "provider",
    # Raw output / evidence excerpts (Oracle evidence, preflight)
    "stdout", "stderr", "excerpt", "actual",
    # Detail lists and free-text record fields
    "problems", "violations", "known_limitations", "retention_reason",
    # argv-shaped / diagnostic config values recorded in the manifest
    "extra_args", "test_command", "environment_failure_marker",
})

# Keys whose whole subtree is free text, keys included (appendix B:
# arguments nested keys and values; provider contents).
_FREE_CONTAINER_KEYS = frozenset({"arguments", "provider"})


def _redact_any(obj, redactor, *, in_provider=False):
    """Redact every string in a free-text subtree, keys included.

    ``provider_session_id`` is the one structured value inside a
    provider subtree and is preserved (appendix B).
    """
    if isinstance(obj, str):
        result = redactor.redact_text(obj)
        return result.text, result.count
    if isinstance(obj, dict):
        count = 0
        out = {}
        for key, value in obj.items():
            if in_provider and key == "provider_session_id":
                out[key] = value
                continue
            new_key, key_count = _redact_any(key, redactor)
            new_value, value_count = _redact_any(
                value, redactor, in_provider=in_provider)
            out[new_key] = new_value
            count += key_count + value_count
        return out, count
    if isinstance(obj, (list, tuple)):
        count = 0
        items = []
        for value in obj:
            new_value, value_count = _redact_any(
                value, redactor, in_provider=in_provider)
            items.append(new_value)
            count += value_count
        return items, count
    return obj, 0


def redact_free_text(obj, redactor):
    """Redact only declared free-text fields of a structured record.

    Returns ``(redacted_copy, count)``.  Values under a
    :data:`FREE_TEXT_KEYS` key name (at any depth) are redacted;
    ``arguments`` / ``provider`` subtrees are redacted whole (keys
    included, ``provider_session_id`` excepted); an ``error`` string is
    free text while an ``error`` object is walked field by field so its
    classification / error_code stay structured.  Everything else --
    identifiers, enums, hashes, sequences, reference paths, JSON keys --
    is copied unchanged.  This replaces whole-record recursive
    redaction everywhere (amendment 11.3).
    """
    if isinstance(obj, dict):
        count = 0
        out = {}
        for key, value in obj.items():
            if key in _FREE_CONTAINER_KEYS:
                new_value, value_count = _redact_any(
                    value, redactor, in_provider=(key == "provider"))
            elif key in FREE_TEXT_KEYS:
                new_value, value_count = _redact_any(value, redactor)
            elif key == "error" and isinstance(value, (str, list, tuple)):
                new_value, value_count = _redact_any(value, redactor)
            else:
                new_value, value_count = redact_free_text(value, redactor)
            out[key] = new_value
            count += value_count
        return out, count
    if isinstance(obj, (list, tuple)):
        count = 0
        items = []
        for value in obj:
            new_value, value_count = redact_free_text(value, redactor)
            items.append(new_value)
            count += value_count
        return items, count
    return obj, 0


def structured_redaction_markers(obj, path=""):
    """Paths of structured values containing ``[REDACTED]`` (audit).

    Free-text fields may legitimately contain the replacement string;
    identifiers, enums, hashes, reference paths and JSON keys may not
    (DS-05 11.3: contamination of a structured item is an
    inconsistency).  Returns dotted paths, never values.
    """
    found = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            child = f"{path}.{key}" if path else str(key)
            if isinstance(key, str) and REDACTED_TEXT in key:
                found.append(child)
            if key in FREE_TEXT_KEYS or key in _FREE_CONTAINER_KEYS:
                if key == "provider" and isinstance(value, dict):
                    session_id = value.get("provider_session_id")
                    if isinstance(session_id, str) \
                            and REDACTED_TEXT in session_id:
                        found.append(f"{child}.provider_session_id")
                continue
            if key == "error" and isinstance(value, (str, list, tuple)):
                continue
            found.extend(structured_redaction_markers(value, child))
    elif isinstance(obj, (list, tuple)):
        for index, value in enumerate(obj):
            found.extend(
                structured_redaction_markers(value, f"{path}[{index}]"))
    elif isinstance(obj, str) and REDACTED_TEXT in obj:
        found.append(path or "<root>")
    return found
