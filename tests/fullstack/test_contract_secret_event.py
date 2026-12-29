"""Contract tests for amendment ch.2 / 9.1 / 9.2 / 9.7 (owner A).

External observation only: saved ``events.jsonl`` bytes, returned result
types, and the redacted output bytes/text.  No internal state is read.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from agentburner.fullstack import event_store as es
from agentburner.fullstack.redactor import SecretRedactor
from agentburner.fullstack.types import (
    AppendResult,
    AuditCheck,
    AuditResult,
    ErrorInfo,
    LimitHit,
    LockAcquisition,
    RecoverResult,
    RedactionResult,
    RedactionTextResult,
    StopRequest,
)

SECRET = "TEST_API_KEY-value-0123456789"
FIXED_CLOCK = lambda: datetime(2026, 12, 29, 8, 0, 0, tzinfo=timezone.utc)
RUN_STARTED = {"manifest_ref": "manifest.json", "config_hash": "abc123"}
ACTION = {"action_type": "other", "origin": "runner", "result_status": "unknown"}


class CommonTypesTest(unittest.TestCase):
    def test_error_info_to_dict(self) -> None:
        err = ErrorInfo(
            classification="validation",
            error_code="event_validation_failed",
            message="rejected",
            detail={"problems": ["x"]},
        )
        self.assertEqual(
            err.to_dict(),
            {
                "classification": "validation",
                "error_code": "event_validation_failed",
                "message": "rejected",
                "detail": {"problems": ["x"]},
            },
        )
        self.assertEqual(ErrorInfo("locked", "run_locked", "busy").detail, {})

    def test_result_type_defaults(self) -> None:
        self.assertIsNone(AppendResult().envelope)
        self.assertIsNone(AppendResult().error)
        self.assertFalse(LockAcquisition(acquired=False).acquired)
        self.assertIsNone(LockAcquisition(acquired=False).lock)
        self.assertEqual(RecoverResult(status="running_refused").status, "running_refused")
        hit = LimitHit(
            limit="max_runtime", reason="runtime_limit",
            value=3.0, limit_value=1.0, classification="hard",
        )
        self.assertEqual((hit.limit, hit.value, hit.limit_value), ("max_runtime", 3.0, 1.0))
        req = StopRequest(
            reason="runtime_limit",
            detected_at_utc="2026-12-29T08:00:00Z",
            detected_monotonic=12.5,
        )
        self.assertIsNone(req.value)
        self.assertIsNone(req.classification)
        self.assertIsNone(req.source)

    def test_audit_result_to_dict_derives_flat_problems(self) -> None:
        result = AuditResult(
            ok=False,
            checks=(
                AuditCheck(name="schema_and_sequence", status="pass"),
                AuditCheck(
                    name="commit_evaluation",
                    status="fail",
                    problems=("evaluation missing for ep-0001",),
                    missing=("ep-0001",),
                ),
                AuditCheck(name="artifact", status="not_applicable"),
            ),
            run_completeness="complete",
            event_count=4,
            evaluation_count=0,
            submitted=1,
            committed=1,
        )
        as_dict = result.to_dict()
        self.assertFalse(as_dict["ok"])
        self.assertEqual(as_dict["run_completeness"], "complete")
        self.assertEqual(as_dict["event_count"], 4)
        self.assertEqual(as_dict["problems"], ["evaluation missing for ep-0001"])
        self.assertEqual(as_dict["checks"][1]["missing"], ["ep-0001"])
        self.assertEqual(as_dict["checks"][1]["status"], "fail")
        # Round-trips through JSON (CLI / report output).
        self.assertEqual(json.loads(json.dumps(as_dict)), as_dict)


class SecretRedactorBytesTest(unittest.TestCase):
    def test_redact_bytes_count_locations_and_no_value(self) -> None:
        redactor = SecretRedactor([SECRET])
        result = redactor.redact_bytes(f"a {SECRET} b {SECRET} c".encode())
        self.assertIsInstance(result, RedactionResult)
        self.assertEqual(result.data, b"a [REDACTED] b [REDACTED] c")
        self.assertEqual(result.count, 2)
        self.assertEqual(result.locations, (2, 2 + len(SECRET) + 3))
        self.assertNotIn(SECRET.encode(), result.data)
        self.assertNotIn(SECRET, repr(redactor))

    def test_longest_secret_wins_at_same_start(self) -> None:
        redactor = SecretRedactor(["abc", "abcdef", "abcde"])
        result = redactor.redact_bytes(b"token=abcdef and abc!")
        self.assertEqual(result.data, b"token=[REDACTED] and [REDACTED]!")
        self.assertEqual(result.count, 2)

    def test_empty_and_duplicate_secrets_ignored(self) -> None:
        redactor = SecretRedactor(["", b"", "xyz", "xyz", b"xyz"])
        self.assertEqual(redactor.redact_bytes(b"xyz xyz").count, 2)
        empty = SecretRedactor([])
        self.assertEqual(empty.redact_bytes(b"unchanged").data, b"unchanged")
        self.assertEqual(empty.redact_bytes(b"unchanged").count, 0)
        self.assertEqual(empty.redact_text("unchanged").text, "unchanged")

    def test_bytes_secret_not_valid_utf8(self) -> None:
        redactor = SecretRedactor([b"\xff\xfe-secret"])
        result = redactor.redact_bytes(b"x\xff\xfe-secret y")
        self.assertEqual(result.data, b"x[REDACTED] y")
        self.assertEqual(result.locations, (1,))

    def test_invalid_inputs_raise_without_leaking_value(self) -> None:
        with self.assertRaises(TypeError):
            SecretRedactor(None)  # type: ignore[arg-type]
        with self.assertRaises(TypeError) as ctx:
            SecretRedactor([12345])  # type: ignore[list-item]
        self.assertNotIn("12345", str(ctx.exception))
        redactor = SecretRedactor([SECRET])
        with self.assertRaises(TypeError):
            redactor.redact_bytes(SECRET)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            redactor.redact_text(SECRET.encode())  # type: ignore[arg-type]


class SecretRedactorTextTest(unittest.TestCase):
    def test_redact_text_unicode_offsets_are_char_offsets(self) -> None:
        redactor = SecretRedactor(["秘密キー", SECRET])
        text = f"鍵=秘密キー と {SECRET} 終"
        result = redactor.redact_text(text)
        self.assertIsInstance(result, RedactionTextResult)
        self.assertEqual(result.text, "鍵=[REDACTED] と [REDACTED] 終")
        self.assertEqual(result.count, 2)
        self.assertEqual(result.locations, (2, 2 + len("秘密キー") + 3))
        self.assertNotIn(SECRET, result.text)
        self.assertNotIn("秘密キー", result.text)


class SecretRedactorStreamTest(unittest.TestCase):
    def _run_stream(self, redactor: SecretRedactor, chunks: list[bytes]) -> tuple[bytes, int, tuple[int, ...]]:
        stream = redactor.open_stream("stdout")
        out = b""
        locations: list[int] = []
        for chunk in chunks:
            result = stream.feed(chunk)
            out += result.data
            locations.extend(result.locations)
        tail = stream.flush()
        out += tail.data
        locations.extend(tail.locations)
        return out, stream.total_count, tuple(locations)

    def test_secret_split_across_chunk_boundary(self) -> None:
        redactor = SecretRedactor([SECRET])
        raw = f"before {SECRET} after".encode()
        # Every possible two-chunk split, including inside the secret.
        for cut in range(len(raw) + 1):
            out, count, locations = self._run_stream(redactor, [raw[:cut], raw[cut:]])
            self.assertEqual(out, b"before [REDACTED] after", f"cut={cut}")
            self.assertEqual(count, 1, f"cut={cut}")
            self.assertEqual(locations, (7,), f"cut={cut}")
            self.assertNotIn(SECRET.encode(), out)

    def test_secret_split_byte_by_byte_and_repeated(self) -> None:
        redactor = SecretRedactor([SECRET])
        raw = f"{SECRET}|{SECRET}".encode()
        out, count, locations = self._run_stream(
            redactor, [raw[i : i + 1] for i in range(len(raw))]
        )
        self.assertEqual(out, b"[REDACTED]|[REDACTED]")
        self.assertEqual(count, 2)
        self.assertEqual(locations, (0, len(SECRET) + 1))

    def test_tail_is_held_until_decidable(self) -> None:
        redactor = SecretRedactor(["0123456789"])
        stream = redactor.open_stream("stdout")
        # max_len - 1 = 9 tail bytes are held back, not emitted early.
        first = stream.feed(b"hello world, no secret here yet")
        self.assertEqual(first.data, b"hello world, no secret")
        self.assertEqual(first.count, 0)
        tail = stream.flush()
        self.assertEqual(tail.data, b" here yet")
        self.assertEqual(stream.total_count, 0)

    def test_utf8_char_split_across_chunks_preserved(self) -> None:
        redactor = SecretRedactor([SECRET])
        raw = f"日本語{SECRET}日本語".encode("utf-8")
        for cut in range(len(raw) + 1):
            out, count, _ = self._run_stream(redactor, [raw[:cut], raw[cut:]])
            self.assertEqual(out, "日本語[REDACTED]日本語".encode("utf-8"), f"cut={cut}")
            self.assertEqual(count, 1, f"cut={cut}")

    def test_double_flush_is_empty_and_feed_after_flush_fails(self) -> None:
        stream = SecretRedactor([SECRET]).open_stream("stderr")
        fed = stream.feed(f"x {SECRET}".encode())
        first = stream.flush()
        self.assertEqual(fed.data + first.data, b"x [REDACTED]")
        self.assertEqual(stream.total_count, 1)
        second = stream.flush()
        self.assertEqual((second.data, second.count, second.locations), (b"", 0, ()))
        with self.assertRaises(ValueError):
            stream.feed(b"late")

    def test_empty_redactor_stream_passes_through_immediately(self) -> None:
        stream = SecretRedactor([]).open_stream("stdout")
        self.assertEqual(stream.feed(b"abc").data, b"abc")
        self.assertEqual(stream.feed(b"").data, b"")
        self.assertEqual(stream.flush().data, b"")
        self.assertEqual(stream.total_count, 0)

    def test_overlapping_secret_lengths_across_boundary(self) -> None:
        # The short secret completes in chunk 1 but the long one may
        # still complete in chunk 2; the stream must wait and prefer it.
        redactor = SecretRedactor(["abc", "abcdef"])
        out, count, _ = self._run_stream(redactor, [b"x abc", b"def y abc z"])
        self.assertEqual(out, b"x [REDACTED] y [REDACTED] z")
        self.assertEqual(count, 2)
        # And when the long one does not complete, the short one applies.
        out, count, _ = self._run_stream(redactor, [b"x abc", b"defg".replace(b"def", b"XYZ")])
        self.assertEqual(out, b"x [REDACTED]XYZg")
        self.assertEqual(count, 1)

    def test_adjacent_secrets_and_secret_at_eof(self) -> None:
        redactor = SecretRedactor(["s1", "s2"])
        out, count, locations = self._run_stream(redactor, [b"s1s2", b"s1"])
        self.assertEqual(out, b"[REDACTED][REDACTED][REDACTED]")
        self.assertEqual(count, 3)
        self.assertEqual(locations, (0, 2, 4))

    def test_incomplete_secret_fragment_flushed_verbatim(self) -> None:
        # A fragment that never completes is not the secret; EOF flush
        # must not swallow output bytes.
        out, count, _ = self._run_stream(SecretRedactor([SECRET]), [b"prefix TEST_API_KEY-val"])
        self.assertEqual(out, b"prefix TEST_API_KEY-val")
        self.assertEqual(count, 0)


class EventStoreContractTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def test_redactor_is_required(self) -> None:
        with self.assertRaises(TypeError):
            es.EventStore(self.dir, "run-1")  # type: ignore[call-arg]
        with self.assertRaises(TypeError):
            es.EventStore(self.dir, "run-1", redactor=None)  # type: ignore[arg-type]
        # Failed construction must not create the record file.
        self.assertFalse((self.dir / "events.jsonl").exists())

    def test_legacy_secrets_argument_is_gone(self) -> None:
        with self.assertRaises(TypeError):
            es.EventStore(  # type: ignore[call-arg]
                self.dir, "run-1",
                redactor=SecretRedactor([]), secrets=[SECRET],
            )

    def test_append_returns_result_and_redacts_payload_and_argv(self) -> None:
        redactor = SecretRedactor([SECRET])
        with es.EventStore(self.dir, "run-1", redactor=redactor, clock=FIXED_CLOCK) as store:
            result = store.append(
                "action.observed",
                {
                    **ACTION,
                    "command": f"curl -H 'Authorization: {SECRET}'",
                    "arguments": {"argv": ["tool", SECRET], "nested": {"k": SECRET}},
                },
                episode_id="ep-0001",
            )
            plain = store.append("run.started", dict(RUN_STARTED))
        self.assertIsInstance(result, AppendResult)
        self.assertIsNone(result.error)
        self.assertIsNotNone(result.envelope)
        assert result.envelope is not None
        self.assertEqual(result.envelope["sequence"], 1)
        self.assertEqual(result.envelope["redaction_count"], 3)
        self.assertEqual(result.envelope["redaction_locations"], ["event"])
        assert plain.envelope is not None
        self.assertEqual(plain.envelope["redaction_count"], 0)
        saved = (self.dir / "events.jsonl").read_bytes()
        self.assertNotIn(SECRET.encode(), saved)
        self.assertIn(b"[REDACTED]", saved)
        records = [json.loads(line) for line in saved.decode().splitlines()]
        self.assertEqual(records[0]["payload"]["arguments"]["argv"], ["tool", "[REDACTED]"])

    def test_validation_rejection_consumes_no_sequence(self) -> None:
        redactor = SecretRedactor([SECRET])
        with es.EventStore(self.dir, "run-1", redactor=redactor, clock=FIXED_CLOCK) as store:
            ok = store.append("run.started", dict(RUN_STARTED))
            rejected = store.append("run.started", {"manifest_ref": "m.json"})  # missing field
            bad_source = store.append("run.started", dict(RUN_STARTED), source="bogus")
            # DS-04 7.1 (P0-05): an unknown event_type is written with
            # free-text-only redaction, not rejected.
            unknown = store.append("no.such.event", {"detail": SECRET,
                                                     "ref_id": "ep001"})
            after = store.append("run.started", dict(RUN_STARTED))
        assert ok.envelope is not None and after.envelope is not None
        self.assertEqual(ok.envelope["sequence"], 1)
        self.assertIsNone(unknown.error)
        assert unknown.envelope is not None
        self.assertEqual(unknown.envelope["sequence"], 2)
        self.assertEqual(unknown.envelope["payload"]["detail"],
                         "[REDACTED]")
        self.assertEqual(unknown.envelope["payload"]["ref_id"], "ep001")
        for result in (rejected, bad_source):
            self.assertIsInstance(result, AppendResult)
            self.assertIsNone(result.envelope)
            self.assertIsNotNone(result.error)
            assert result.error is not None
            self.assertEqual(result.error.classification, "validation")
            self.assertTrue(result.error.error_code)
            self.assertTrue(result.error.detail["problems"])
        # No gap from rejections: accepted Events are contiguous.
        self.assertEqual(after.envelope["sequence"], 3)
        self.assertEqual(after.envelope["event_id"], "evt-000003")
        records = es.read_events(self.dir)
        self.assertEqual([r["sequence"] for r in records], [1, 2, 3])

    def test_validation_error_never_carries_secret_value(self) -> None:
        # A wrongly-typed field whose value is the secret must not leak
        # through the returned error message/detail.
        redactor = SecretRedactor([SECRET])
        with es.EventStore(self.dir, "run-1", redactor=redactor, clock=FIXED_CLOCK) as store:
            result = store.append(
                "episode.submitted",
                {
                    "episode_def_id": "d1",
                    "episode_sequence": SECRET,  # wrong type; value is the secret
                    "task_input_ref": "task.txt",
                },
            )
        self.assertIsNotNone(result.error)
        assert result.error is not None
        self.assertNotIn(SECRET, json.dumps(result.error.to_dict()))
        self.assertFalse((self.dir / "events.jsonl").read_bytes().strip())


if __name__ == "__main__":
    unittest.main()
