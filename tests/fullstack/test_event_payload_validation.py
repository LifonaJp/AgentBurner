"""Write-time Event payload validation tests (DS-04 2.4 / appendix B).

P0-02 (Yua review 2026-12-29): required-field, type, and value-domain
violations are rejected before writing, a rejection consumes no
sequence number, unknown event types are preserved on read, and a
type/event_type envelope disagreement is detected with event_type
canonical.
"""
from __future__ import annotations

import copy
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from agentburner.fullstack import event_store as es
from agentburner.fullstack import persistence as ps
from agentburner.fullstack.redactor import SecretRedactor

FIXED_CLOCK = lambda: datetime(2026, 12, 29, 8, 0, 0, tzinfo=timezone.utc)

RUN_STARTED = {"manifest_ref": "manifest.json", "config_hash": "abc123"}
RUN_FINISHED = {
    "execution_status": "finished",
    "terminal_reason": "planned_episodes_completed",
    "terminal_reasons": ["planned_episodes_completed"],
}

# One minimal valid payload per appendix B event type.
VALID_PAYLOADS = {
    "run.started": RUN_STARTED,
    "run.finished": RUN_FINISHED,
    "run.resumed": {"checkpoint_ref": "checkpoint.json", "indeterminate_count": 0},
    "preflight.completed": {"result": "pass", "duration_sec": 1.5, "checks": []},
    "session.started": {
        "session_mode": "persistent",
        "provider_session_id": None,
        "continuity_evidence": "none",
    },
    "session.resumed": {
        "success": True,
        "provider_session_id": "p-1",
        "continuity_evidence": "provider_id",
    },
    "session.finished": {"finish_kind": "graceful"},
    "session.lost": {"error_code": "session_lost", "affected_episode_ids": []},
    "episode.submitted": {
        "episode_def_id": "d1",
        "episode_sequence": 1,
        "task_input_ref": "artifacts/ep-0001/task.txt",
    },
    "episode.started": {
        "workspace_before_ref": "artifacts/ep-0001/workspace_before.json",
        "instruction_fingerprint": "fp",
    },
    "episode.committed": {
        "exit_code": 0,
        "workspace_after_ref": "artifacts/ep-0001/workspace_after.json",
        "artifact_refs": [],
        "evaluation_state_id": None,
        "evaluation_state_hash": None,
    },
    "episode.indeterminate": {"reason": "crash", "observed_scope": "partial"},
    "action.observed": {
        "action_type": "tool_call",
        "origin": "aut",
        "result_status": "success",
    },
    "process.started": {"pid": 1234, "argv_redacted": ["agent", "run"]},
    "process.finished": {
        "exit_code": 0,
        "finish_kind": "graceful",
        "elapsed_sec": 2.0,
    },
    "usage.reported": {"usage_delta": {"input_tokens": 10}, "breakdown": "separated"},
    "compaction.observed": {"detection_method": "provider_event"},
    "parser.error": {"raw_ref": "artifacts/raw.txt", "error_code": "parse_failed"},
    "telemetry.missing": {"missing_items": ["usage"], "affected_episode_ids": []},
    "workspace.reset": {"retain_old": "summary_only", "previous_tree_hash": None},
    "instruction.changed": {
        "path": "AGENTS.md",
        "before_hash": "a",
        "after_hash": "b",
        "protected": True,
    },
    "environment.checked": {"environment_validity": "valid", "checks": []},
    "environment_failure": {"error_code": "tool_missing", "affected_episode_ids": []},
    "fault.planned": {
        "fault_id": "f1",
        "fault_occurrence_id": "f1-1",
        "kind": "missing_expected_file",
        "target": "input.txt",
        "target_episode_sequence": 1,
    },
    "fault.attempted": {"fault_id": "f1", "fault_occurrence_id": "f1-1"},
    "fault.applied": {
        "fault_id": "f1",
        "fault_occurrence_id": "f1-1",
        "applied_detail": "removed input.txt",
    },
    "fault.verified": {
        "fault_id": "f1",
        "fault_occurrence_id": "f1-1",
        "verification_method": "path_absent",
        "result": True,
    },
    "fault.failed": {
        "fault_id": "f1",
        "fault_occurrence_id": "f1-1",
        "error_code": "target_absent",
    },
    "fault.indeterminate": {
        "fault_id": "f1",
        "fault_occurrence_id": "f1-1",
        "reason": "confirmation_unavailable",
    },
    "fault.cleanup": {
        "fault_id": "f1",
        "fault_occurrence_id": "f1-1",
        "cleanup_state": "succeeded",
        "target": "input.txt",
        "detail": "restored",
    },
    "oracle.executed": {
        "oracle_id": "o1",
        "verdict": "pass",
        "evaluation_state_id": "ep-0001",
        "evaluation_state_hash": "hash",
        "observation_method": "state_copy",
        "observation_scope": "workspace",
    },
    "limit.reached": {
        "limit_name": "max_episodes",
        "current_value": 10,
        "limit_value": 10,
        "classification": "Hard",
    },
    "limit.warning": {
        "limit_name": "max_disk_growth",
        "warning_kind": "approaching",
        "detail": "80% of limit",
    },
    "classification.downgraded": {
        "limit_name": "max_tool_calls",
        "from_classification": "Soft",
        "to_classification": "Monitoring only",
        "consent": True,
        "reason": "tool calls not observable",
    },
    "taxonomy.labeled": {
        "label": "tool_failure",
        "confidence": "observed",
        "evidence_event_ids": ["evt-000001"],
        "rule_version": "1",
    },
    "taxonomy.corrected": {
        "label": "tool_failure",
        "corrects_event_id": "evt-000002",
        "reason": "manual review",
    },
    "review.imported": {
        "batch_id": "b1",
        "reviewer_id": "r1",
        "item_count": 3,
        "journal_last_sequence": 42,
    },
    "journal.error": {
        "target": "events.jsonl",
        "error_code": "journal_error",
        "detail": "write failed",
    },
}


class PayloadValidationTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def open_store(self) -> es.EventStore:
        store = es.EventStore(self.dir, "run-1",
                              redactor=SecretRedactor([]),
                              clock=FIXED_CLOCK)
        self.addCleanup(store.close)
        return store

    def assert_rejected(self, store, event_type, payload, **kwargs):
        """Validation rejection is an AppendResult error (9.7)."""
        result = store.append(event_type, payload, **kwargs)
        self.assertIsNone(result.envelope)
        self.assertIsNotNone(result.error)
        self.assertEqual(result.error.classification, "validation")
        self.assertEqual(result.error.error_code,
                         "event_validation_failed")
        return result.error

    def test_missing_required_field_rejected(self) -> None:
        store = self.open_store()
        error = self.assert_rejected(
            store, "run.started", {"manifest_ref": "manifest.json"})
        self.assertIn("config_hash", error.message)
        self.assertTrue(
            any("required field missing" in p
                for p in error.detail["problems"])
        )
        self.assertEqual(es.read_events(self.dir), [])

    def test_type_mismatch_rejected(self) -> None:
        store = self.open_store()
        cases = [
            # str field given an int
            ("run.started", {"manifest_ref": 1, "config_hash": "x"}),
            # int field given a bool (bool is an int subclass)
            (
                "episode.submitted",
                {
                    "episode_def_id": "d1",
                    "episode_sequence": True,
                    "task_input_ref": "t",
                },
            ),
            # non-nullable field given null
            ("session.finished", {"finish_kind": None}),
            # list[str] with a non-string element
            (
                "run.finished",
                {**RUN_FINISHED, "terminal_reasons": ["planned_episodes_completed", 3]},
            ),
            # known optional field with the wrong type
            ("run.started", {**RUN_STARTED, "warnings": "not-a-list"}),
            # payload itself not an object
            ("run.started", ["manifest.json"]),
        ]
        for event_type, payload in cases:
            with self.subTest(event_type=event_type, payload=payload):
                self.assert_rejected(store, event_type, payload)
        self.assertEqual(store.last_sequence, 0)
        self.assertEqual(es.read_events(self.dir), [])

    def test_enum_out_of_domain_rejected(self) -> None:
        store = self.open_store()
        cases = [
            (
                "oracle.executed",
                {**VALID_PAYLOADS["oracle.executed"], "verdict": "passed"},
            ),
            (
                "action.observed",
                {**VALID_PAYLOADS["action.observed"], "action_type": "teleport"},
            ),
            (
                "action.observed",
                {**VALID_PAYLOADS["action.observed"], "origin": "nobody"},
            ),
            (
                "run.finished",
                {**RUN_FINISHED, "terminal_reason": "gave_up"},
            ),
            (
                "fault.cleanup",
                {**VALID_PAYLOADS["fault.cleanup"], "cleanup_state": "done"},
            ),
            (
                "taxonomy.labeled",
                {**VALID_PAYLOADS["taxonomy.labeled"], "confidence": "certain"},
            ),
        ]
        for event_type, payload in cases:
            with self.subTest(event_type=event_type, payload=payload):
                error = self.assert_rejected(store, event_type, payload)
                self.assertIn("outside the value domain", error.message)
        self.assertEqual(store.last_sequence, 0)

    def test_rejection_leaves_sequence_contiguous(self) -> None:
        store = self.open_store()
        first = store.append("run.started", dict(RUN_STARTED)).envelope
        for bad_type, bad_payload in [
            ("run.started", {}),  # missing required
            ("oracle.executed", {**VALID_PAYLOADS["oracle.executed"],
                                 "verdict": "passed"}),  # enum
            ("run.started", dict(RUN_STARTED)),  # valid, but bad source below
        ]:
            if bad_type == "run.started" and bad_payload == RUN_STARTED:
                self.assert_rejected(store, bad_type, bad_payload,
                                     source="bogus")
            else:
                self.assert_rejected(store, bad_type, bad_payload)
            self.assertEqual(store.last_sequence, 1)
            self.assertEqual(store.next_sequence, 2)
        second = store.append("run.finished", dict(RUN_FINISHED)).envelope
        self.assertEqual((first["sequence"], second["sequence"]), (1, 2))
        records = es.read_events(self.dir)
        self.assertEqual([r["sequence"] for r in records], [1, 2])
        self.assertEqual(
            [r["event_id"] for r in records], ["evt-000001", "evt-000002"]
        )

    def test_unknown_event_preserved_on_read(self) -> None:
        # A record from a newer writer: unknown type, arbitrary payload.
        unknown = {
            "schema_version": "2.0",
            "event_id": "evt-000001",
            "sequence": 1,
            "run_id": "run-1",
            "session_id": None,
            "episode_id": None,
            "action_id": None,
            "timestamp_utc": "2026-12-29T08:00:00.000Z",
            "event_type": "future.thing_happened",
            "type": "future.thing_happened",
            "source": "runner",
            "evidence_kind": "observed",
            "payload": {"anything": [1, {"nested": True}], "n": None},
        }
        es.append_jsonl(self.dir / "events.jsonl", unknown)
        records = es.read_events(self.dir)
        self.assertEqual(records, [unknown])
        # No payload validation and no audit finding for unknown types.
        self.assertEqual(es.audit_events(records), [])
        # DS-04 7.1 (P0-05): writing an unknown type is accepted with
        # free-text-only redaction; structured values stay verbatim.
        store = self.open_store()
        result = store.append("future.thing_happened",
                              {"anything": 1, "ref_id": "ep001"})
        self.assertIsNone(result.error)
        self.assertEqual(result.envelope["payload"],
                         {"anything": 1, "ref_id": "ep001"})

    def test_envelope_type_mismatch_detected_event_type_canonical(self) -> None:
        records = [
            {
                "sequence": 1,
                "event_id": "evt-000001",
                "run_id": "run-1",
                "event_type": "run.started",
                "type": "run.started",
                "payload": dict(RUN_STARTED),
            },
            {
                "sequence": 2,
                "event_id": "evt-000002",
                "run_id": "run-1",
                "episode_id": "ep-0001",
                # Disagreement: canonical event_type says committed,
                # legacy type says submitted.
                "event_type": "episode.committed",
                "type": "episode.submitted",
                "payload": copy.deepcopy(VALID_PAYLOADS["episode.committed"]),
            },
        ]
        for record in records:
            es.append_jsonl(self.dir / "events.jsonl", record)
        # Amendment 12.3: events alone (one primary evidence, no
        # auxiliary) do not identify a Run for recovery below; add a
        # checkpoint as the second agreeing primary evidence, as a
        # real Run has.
        ps.write_checkpoint(self.dir, {"run_id": "run-1", "last_sequence": 2})
        loaded = es.read_events(self.dir)
        self.assertEqual(es.canonical_event_type(loaded[1]), "episode.committed")
        findings = es.audit_events(loaded)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["sequence"], 2)
        self.assertIn("envelope type mismatch", findings[0]["problems"][0])
        # Recovery determines state from event_type (committed, so not
        # indeterminate) and surfaces the mismatch.
        result = ps.recover_run(self.dir)
        self.assertEqual(result.status, "recovered")
        recovery = result.record
        self.assertEqual(recovery["committed_episodes"], ["ep-0001"])
        self.assertEqual(recovery["indeterminate_episodes"], [])
        self.assertEqual(len(recovery["envelope_problems"]), 1)
        self.assertEqual(
            recovery["envelope_problems"][0]["event_type"], "episode.committed"
        )

    def test_all_appendix_b_types_accept_minimal_valid_payload(self) -> None:
        self.assertEqual(set(VALID_PAYLOADS), set(es.KNOWN_EVENT_TYPES))
        store = self.open_store()
        for event_type, payload in VALID_PAYLOADS.items():
            with self.subTest(event_type=event_type):
                result = store.append(event_type, copy.deepcopy(payload))
                self.assertIsNone(result.error)
                env = result.envelope
                self.assertEqual(env["event_type"], event_type)
                self.assertEqual(env["type"], event_type)
        records = es.read_events(self.dir)
        self.assertEqual(
            [r["sequence"] for r in records],
            list(range(1, len(VALID_PAYLOADS) + 1)),
        )
        self.assertEqual(es.audit_events(records), [])

    def test_nullable_required_and_unknown_fields_preserved(self) -> None:
        store = self.open_store()
        payload = {
            **copy.deepcopy(VALID_PAYLOADS["episode.committed"]),
            "exit_code": None,  # int? allows null
            "future_field": {"kept": True},  # unknown field preserved
        }
        result = store.append("episode.committed", payload,
                              episode_id="ep-0001")
        self.assertIsNone(result.error)
        env = result.envelope
        self.assertIsNone(env["payload"]["exit_code"])
        self.assertEqual(env["payload"]["future_field"], {"kept": True})
        self.assertEqual(es.read_events(self.dir)[0]["payload"], env["payload"])

    def test_numeric_domain_rejected(self) -> None:
        store = self.open_store()
        cases = [
            ("process.finished",
             {**VALID_PAYLOADS["process.finished"], "elapsed_sec": -1.0}),
            ("process.finished",
             {**VALID_PAYLOADS["process.finished"], "elapsed_sec": float("nan")}),
            ("episode.submitted",
             {**VALID_PAYLOADS["episode.submitted"], "episode_sequence": 0}),
            ("run.started", {**RUN_STARTED, "extra": float("inf")}),
        ]
        for event_type, payload in cases:
            with self.subTest(event_type=event_type, payload=payload):
                self.assert_rejected(store, event_type, payload)
        self.assertEqual(store.last_sequence, 0)


if __name__ == "__main__":
    unittest.main()
