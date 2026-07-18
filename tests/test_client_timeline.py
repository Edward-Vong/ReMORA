import json

from src.runtime import RuntimeContext


def _record(context, client_id, timestamp, risk_score, policy):
    return context.record_calibration(
        client_id=client_id,
        timestamp=timestamp,
        legacy_trust_level="normal",
        legacy_visibility_policy="normal",
        adaptive_risk_score=risk_score,
        adaptive_policy=policy,
        planned_visibility_actions=[],
    )


def test_client_timeline_orders_risk_and_policy_history():
    context = RuntimeContext()

    _record(context, "client-a", "2026-07-16T12:05:00Z", 55.0, "restricted")
    _record(context, "client-a", "2026-07-16T12:00:00Z", 10.0, "normal")
    _record(context, "client-a", "2026-07-16T12:10:00Z", 80.0, "deceptive")

    timeline = context.client_timeline("client-a")

    assert timeline["client_id"] == "client-a"
    assert [entry["timestamp"] for entry in timeline["observations"]] == [
        "2026-07-16T12:00:00Z",
        "2026-07-16T12:05:00Z",
        "2026-07-16T12:10:00Z",
    ]
    assert timeline["risk_evolution"] == [10.0, 55.0, 80.0]
    assert timeline["policy_evolution"] == ["normal", "restricted", "deceptive"]


def test_multiple_clients_are_isolated_in_timeline_views():
    context = RuntimeContext()

    _record(context, "client-a", "2026-07-16T12:00:00Z", 10.0, "normal")
    _record(context, "client-b", "2026-07-16T12:01:00Z", 60.0, "high_risk")
    _record(context, "client-a", "2026-07-16T12:02:00Z", 20.0, "low_risk")

    client_a = context.client_timeline("client-a")
    client_b = context.client_timeline("client-b")

    assert len(client_a["observations"]) == 2
    assert len(client_b["observations"]) == 1
    assert client_a["risk_evolution"] == [10.0, 20.0]
    assert client_b["policy_evolution"] == ["high_risk"]


def test_export_timelines_writes_expected_json(tmp_path):
    context = RuntimeContext()
    _record(context, "client-a", "2026-07-16T12:00:00Z", 10.0, "normal")
    _record(context, "client-a", "2026-07-16T12:01:00Z", 60.0, "high_risk")
    _record(context, "client-b", "2026-07-16T12:02:00Z", 20.0, "low_risk")

    output_path = tmp_path / "timelines" / "calibration_timelines.json"
    context.export_timelines(str(output_path))

    payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert payload["summary"]["total_records"] == 3
    assert set(payload["timelines"].keys()) == {"client-a", "client-b"}
    assert payload["timelines"]["client-a"]["risk_evolution"] == [10.0, 60.0]
    assert payload["timelines"]["client-b"]["policy_evolution"] == ["low_risk"]


def test_reset_clears_timeline_state():
    context = RuntimeContext()
    _record(context, "client-a", "2026-07-16T12:00:00Z", 10.0, "normal")
    _record(context, "client-b", "2026-07-16T12:01:00Z", 60.0, "high_risk")

    context.reset_calibration()

    assert context.calibration_summary()["total_records"] == 0
    assert context.client_timeline("client-a")["observations"] == []
    assert context.client_timeline("client-b")["risk_evolution"] == []


def test_timeline_helpers_do_not_trigger_enforcement_calls():
    class FailingVisibilityEngine:
        def plan_actions(self, *args, **kwargs):
            raise AssertionError("visibility planning should not be called")

    context = RuntimeContext(visibility_engine=FailingVisibilityEngine())
    _record(context, "client-a", "2026-07-16T12:00:00Z", 10.0, "normal")

    timeline = context.client_timeline("client-a")
    assert timeline["policy_evolution"] == ["normal"]
