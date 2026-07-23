import json

from src.core.models import VisibilityAction
from src.runtime import RuntimeContext
from src.runtime.calibration import (
    ADAPTIVE_LOOSER,
    ADAPTIVE_STRICTER,
    EXACT_MATCH,
    NOT_COMPARABLE,
    CalibrationRecord,
    CalibrationTracker,
    build_calibration_record,
    classify_policy_comparison,
)


def _actions():
    return (
        VisibilityAction(
            client_id="client-a",
            action_type="hide",
            target_resource="admin",
            timestamp="2026-07-16T12:00:00Z",
        ),
        VisibilityAction(
            client_id="client-a",
            action_type="delay",
            target_resource="unknown_paths",
            timestamp="2026-07-16T12:00:00Z",
        ),
    )


def _record(client_id, legacy_policy, adaptive_policy, result):
    return CalibrationRecord(
        client_id=client_id,
        timestamp="2026-07-16T12:00:00Z",
        legacy_trust_level="normal",
        legacy_visibility_policy=legacy_policy,
        adaptive_risk_score=42.5,
        adaptive_policy=adaptive_policy,
        planned_visibility_actions=_actions(),
        comparison_result=result,
    )


def test_policy_comparison_classification():
    assert classify_policy_comparison("normal", "normal") == EXACT_MATCH
    assert classify_policy_comparison("normal", "restricted") == ADAPTIVE_STRICTER
    assert classify_policy_comparison("restricted", "normal") == ADAPTIVE_LOOSER
    assert classify_policy_comparison(None, "restricted") == NOT_COMPARABLE
    assert classify_policy_comparison("normal", "unknown") == NOT_COMPARABLE


def test_calibration_record_creation():
    record = build_calibration_record(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        legacy_trust_level="normal",
        legacy_visibility_policy="normal",
        adaptive_risk_score=42.5,
        adaptive_policy="restricted",
        planned_visibility_actions=_actions(),
    )

    assert record.client_id == "client-a"
    assert record.comparison_result == ADAPTIVE_STRICTER
    assert len(record.to_dict()["planned_visibility_actions"]) == 2


def test_calibration_record_preserves_status_provenance():
    record = build_calibration_record(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        legacy_trust_level="normal",
        legacy_visibility_policy="normal",
        adaptive_risk_score=42.5,
        adaptive_policy="restricted",
        planned_visibility_actions=_actions(),
        status_code=200,
        origin_status_code=200,
        client_visible_status_code=404,
        visibility_action="hidden",
        event_id="evt-1",
        request_id="req-1",
    )

    payload = record.to_dict()
    assert payload["status_code"] == 200
    assert payload["origin_status_code"] == 200
    assert payload["client_visible_status_code"] == 404
    assert payload["visibility_action"] == "hidden"
    assert payload["event_id"] == "evt-1"
    assert payload["request_id"] == "req-1"


def test_single_visibility_action_is_normalized_for_export():
    action = _actions()[0]

    record = build_calibration_record(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        legacy_trust_level="normal",
        legacy_visibility_policy="normal",
        adaptive_risk_score=42.5,
        adaptive_policy="restricted",
        planned_visibility_actions=action,
    )

    payload = record.to_dict()
    assert len(record.planned_visibility_actions) == 1
    assert payload["planned_visibility_actions"] == [
        {
            "client_id": "client-a",
            "action_type": "hide",
            "target_resource": "admin",
            "timestamp": "2026-07-16T12:00:00Z",
            "parameters": {},
        }
    ]


def test_empty_visibility_action_list_serializes_correctly():
    record = build_calibration_record(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        legacy_trust_level="normal",
        legacy_visibility_policy="normal",
        adaptive_risk_score=0.0,
        adaptive_policy="normal",
        planned_visibility_actions=[],
    )

    assert record.to_dict()["planned_visibility_actions"] == []


def test_summary_counts_percentages_and_per_client():
    tracker = CalibrationTracker()
    tracker.record(_record("client-a", "normal", "normal", EXACT_MATCH))
    tracker.record(_record("client-a", "normal", "restricted", ADAPTIVE_STRICTER))
    tracker.record(_record("client-b", "restricted", "normal", ADAPTIVE_LOOSER))
    tracker.record(_record("client-b", None, "deceptive", NOT_COMPARABLE))

    summary = tracker.summarize()

    assert summary["total_records"] == 4
    assert summary[EXACT_MATCH] == 1
    assert summary[ADAPTIVE_STRICTER] == 1
    assert summary[ADAPTIVE_LOOSER] == 1
    assert summary[NOT_COMPARABLE] == 1
    assert summary["percentages"][EXACT_MATCH] == 25.0
    assert summary["percentages"][ADAPTIVE_STRICTER] == 25.0
    assert summary["percentages"][ADAPTIVE_LOOSER] == 25.0
    assert summary["percentages"][NOT_COMPARABLE] == 25.0

    client_a = summary["per_client"]["client-a"]
    client_b = summary["per_client"]["client-b"]
    assert client_a["total_records"] == 2
    assert client_a["percentages"][EXACT_MATCH] == 50.0
    assert client_a["percentages"][ADAPTIVE_STRICTER] == 50.0
    assert client_b["total_records"] == 2
    assert client_b["percentages"][ADAPTIVE_LOOSER] == 50.0
    assert client_b["percentages"][NOT_COMPARABLE] == 50.0


def test_export_json_writes_expected_json(tmp_path):
    tracker = CalibrationTracker()
    tracker.record(
        CalibrationRecord(
            client_id="client-a",
            timestamp="2026-07-16T12:00:00Z",
            legacy_trust_level="normal",
            legacy_visibility_policy="normal",
            adaptive_risk_score=42.5,
            adaptive_policy="normal",
            observation_source="http_service",
            status_code=200,
            origin_status_code=200,
            client_visible_status_code=404,
            visibility_action="hidden",
            planned_visibility_actions=_actions(),
            comparison_result=EXACT_MATCH,
        )
    )
    tracker.record(_record("client-b", "restricted", "normal", ADAPTIVE_LOOSER))

    output_path = tmp_path / "calibration" / "export.json"
    tracker.export_json(str(output_path))

    payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert payload["summary"]["total_records"] == 2
    assert payload["summary"][EXACT_MATCH] == 1
    assert len(payload["records"]) == 2
    assert payload["records"][0]["client_id"] == "client-a"
    assert payload["records"][0]["observation_source"] == "http_service"
    assert payload["records"][0]["origin_status_code"] == 200
    assert payload["records"][0]["client_visible_status_code"] == 404
    assert payload["records"][0]["planned_visibility_actions"][0]["target_resource"] == "admin"


def test_reset_clears_counters_and_records():
    tracker = CalibrationTracker()
    tracker.record(_record("client-a", "normal", "normal", EXACT_MATCH))
    tracker.record(_record("client-b", "restricted", "normal", ADAPTIVE_LOOSER))

    tracker.reset()

    assert tracker.records() == []
    summary = tracker.summarize()
    assert summary["total_records"] == 0
    assert summary[EXACT_MATCH] == 0
    assert summary["percentages"][EXACT_MATCH] == 0.0


def test_runtime_context_delegates_summary_export_and_reset(tmp_path):
    context = RuntimeContext()
    context.record_calibration(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        legacy_trust_level="normal",
        legacy_visibility_policy="normal",
        adaptive_risk_score=10.0,
        adaptive_policy="normal",
        planned_visibility_actions=[],
        status_code=200,
        origin_status_code=200,
        client_visible_status_code=404,
        visibility_action="hidden",
        event_id="evt-1",
        request_id="req-1",
    )

    summary = context.calibration_summary()
    records = context.calibration_records()

    assert summary["total_records"] == 1
    assert records[0].client_id == "client-a"
    assert records[0].origin_status_code == 200
    assert records[0].client_visible_status_code == 404
    assert context.calibration_counters.exact_match == 1

    output_path = tmp_path / "context" / "calibration.json"
    context.export_calibration(str(output_path))
    payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert payload["summary"]["total_records"] == 1
    assert payload["records"][0]["visibility_action"] == "hidden"

    context.reset_calibration()
    assert context.calibration_summary()["total_records"] == 0
    assert context.calibration_records() == []


def test_calibration_helpers_do_not_trigger_enforcement_calls():
    class FailingVisibilityEngine:
        def plan_actions(self, *args, **kwargs):
            raise AssertionError("visibility planning should not be called")

    context = RuntimeContext(visibility_engine=FailingVisibilityEngine())
    context.record_calibration(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        legacy_trust_level="normal",
        legacy_visibility_policy="normal",
        adaptive_risk_score=10.0,
        adaptive_policy="normal",
        planned_visibility_actions=[],
        status_code=200,
    )

    assert context.calibration_summary()["total_records"] == 1
    assert context.calibration_records()[0].comparison_result == EXACT_MATCH
