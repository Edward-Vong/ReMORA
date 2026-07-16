from src.core.models import VisibilityAction
from src.runtime.calibration import (
    ADAPTIVE_LOOSER,
    ADAPTIVE_STRICTER,
    EXACT_MATCH,
    NOT_COMPARABLE,
    CalibrationCounters,
    build_calibration_record,
    classify_policy_comparison,
)
from src.runtime import RuntimeContext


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


def test_policy_comparison_classification():
    assert classify_policy_comparison("normal", "normal") == EXACT_MATCH
    assert classify_policy_comparison("normal", "restricted") == ADAPTIVE_STRICTER
    assert classify_policy_comparison("restricted", "normal") == ADAPTIVE_LOOSER
    assert classify_policy_comparison(None, "restricted") == NOT_COMPARABLE
    assert classify_policy_comparison("normal", "unknown") == NOT_COMPARABLE


def test_calibration_counters_update():
    counters = CalibrationCounters()

    counters.increment(EXACT_MATCH)
    counters.increment(ADAPTIVE_STRICTER)
    counters.increment(ADAPTIVE_LOOSER)
    counters.increment(NOT_COMPARABLE)

    assert counters.exact_match == 1
    assert counters.adaptive_stricter == 1
    assert counters.adaptive_looser == 1
    assert counters.not_comparable == 1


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
    assert record.timestamp == "2026-07-16T12:00:00Z"
    assert record.legacy_trust_level == "normal"
    assert record.legacy_visibility_policy == "normal"
    assert record.adaptive_risk_score == 42.5
    assert record.adaptive_policy == "restricted"
    assert record.comparison_result == ADAPTIVE_STRICTER
    assert len(record.planned_visibility_actions) == 2
    assert record.planned_visibility_actions[0].target_resource == "admin"


def test_runtime_context_delegates_calibration_recording():
    context = RuntimeContext()

    record = context.record_calibration(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        legacy_trust_level="normal",
        legacy_visibility_policy="normal",
        adaptive_risk_score=10.0,
        adaptive_policy="normal",
        planned_visibility_actions=[],
    )

    assert record.comparison_result == EXACT_MATCH
    assert context.calibration_counters.exact_match == 1
    assert context.calibration_counters.adaptive_stricter == 0
    assert context.calibration_counters.adaptive_looser == 0
    assert context.calibration_counters.not_comparable == 0
    assert context.calibration_records[-1] is record


def test_runtime_context_calibration_recording_does_not_affect_enforcement_state():
    context = RuntimeContext()
    state = context.get_client_state("client-a")
    state.risk_score = 33.0
    state.previous_policy = "low_risk"
    state.selected_policy = "restricted"

    context.record_calibration(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        legacy_trust_level="restricted",
        legacy_visibility_policy="high_risk",
        adaptive_risk_score=77.0,
        adaptive_policy="deceptive",
        planned_visibility_actions=[],
    )

    assert state.risk_score == 33.0
    assert state.previous_policy == "low_risk"
    assert state.selected_policy == "restricted"
