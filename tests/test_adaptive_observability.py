from __future__ import annotations

import ast
import csv
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.core.models import NormalizedFeatureSet, PolicyDecision, ReconObservation, RiskDecision, VisibilityAction
from src.runtime import RuntimeContext


def _passive_result(
    *,
    client_id: str,
    timestamp: str,
    feature_value: float,
    risk_before: float,
    risk_after: float,
    policy_before: str,
    policy_after: str,
    legacy_policy: Optional[str],
    observation_source: str = "http_service",
    service_name: str = "real_web",
    method: str = "GET",
    path: str = "/",
    status_code: int = 200,
    origin_status_code: Optional[int] = None,
    client_visible_status_code: Optional[int] = None,
    visibility_action: Optional[str] = None,
    runtime_mode: str = "adaptive_passive",
    visibility_profile: Optional[str] = None,
    planned_actions: Optional[List[str]] = None,
    adapter_invoked: bool = False,
    enforcement_applied: bool = False,
    legacy_enforcement: bool = True,
    fallback_to_legacy: bool = False,
    fallback_reason: Optional[str] = None,
    actions: Optional[List[VisibilityAction]] = None,
) -> Dict[str, Any]:
    if actions is None:
        actions = [
            VisibilityAction(
                client_id=client_id,
                action_type="hide",
                target_resource="admin",
                timestamp=timestamp,
            )
        ]
    if planned_actions is None:
        planned_actions = [f"{action.action_type}:{action.target_resource}" for action in actions]
    if visibility_profile is None:
        visibility_profile = policy_after

    observation = ReconObservation(
        client_id=client_id,
        timestamp=timestamp,
        protocol="http",
        raw_event_metadata={
            "observation_source": observation_source,
            "service_name": service_name,
            "method": method,
            "path": path,
            "status_code": status_code,
        },
    )
    if origin_status_code is not None:
        observation.raw_event_metadata["origin_status_code"] = origin_status_code
    if client_visible_status_code is not None:
        observation.raw_event_metadata["client_visible_status_code"] = client_visible_status_code
    if visibility_action is not None:
        observation.raw_event_metadata["visibility_action"] = visibility_action
    features = NormalizedFeatureSet(
        client_id=client_id,
        timestamp=timestamp,
        extractor_name="web_feature_extractor",
        behavior_features={"directory_enum": feature_value},
        temporal_features={"continued_probing": feature_value / 2.0},
        context_features={},
    )
    risk_decision = RiskDecision(
        client_id=client_id,
        risk_score=risk_after,
        timestamp=timestamp,
        contributing_features={
            "behavior_score": feature_value,
            "temporal_score": feature_value / 2.0,
            "behavior_feature_contributions": {"directory_enum": feature_value * 20.0},
            "temporal_feature_contributions": {"continued_probing": feature_value * 5.0},
        },
    )
    policy_decision = PolicyDecision(
        client_id=client_id,
        previous_policy=policy_before,
        selected_policy=policy_after,
        reason="test",
        timestamp=timestamp,
    )
    return {
        "observation": observation,
        "features": features,
        "risk_decision": risk_decision,
        "policy_decision": policy_decision,
        "actions": actions,
        "planned_actions": planned_actions,
        "legacy_visibility_policy": legacy_policy,
        "runtime_mode": runtime_mode,
        "visibility_profile": visibility_profile,
        "adapter_invoked": adapter_invoked,
        "enforcement_applied": enforcement_applied,
        "legacy_enforcement": legacy_enforcement,
        "fallback_to_legacy": fallback_to_legacy,
        "fallback_reason": fallback_reason,
        "state_before": {
            "risk_score": risk_before,
            "selected_policy": policy_before,
        },
        "state_after": {
            "risk_score": risk_after,
            "selected_policy": policy_after,
        },
        "recovery_decision": None,
        "policy_comparison": "exact_match" if legacy_policy == policy_after else "adaptive_stricter",
        "stage_timings": {
            "feature_extraction": 0.001,
            "risk_scoring": 0.002,
            "policy_selection": 0.003,
            "visibility_generation": 0.004,
            "enforcement_planning": 0.005,
            "total_passive_pipeline": 0.015,
            "openflow_adapter": 0.0,
        },
    }


def test_adaptive_debug_exports_csv_and_json(tmp_path):
    context = RuntimeContext()
    context.adaptive_decisions_path = tmp_path / "nested" / "debug" / "adaptive_decisions.csv"
    context.adaptive_timelines_path = tmp_path / "nested" / "debug" / "adaptive_timelines.json"

    record = context.record_adaptive_decision(
        _passive_result(
            client_id="10.0.0.1",
            timestamp="2026-07-17T12:00:00Z",
            feature_value=0.25,
            risk_before=10.0,
            risk_after=35.0,
            policy_before="normal",
            policy_after="low_risk",
            legacy_policy="normal",
        ),
        adaptive_enabled=True,
        adaptive_applied=False,
        fallback_used=True,
    )

    assert record is not None
    assert context.adaptive_decision_records()[0].client == "10.0.0.1"
    assert context.adaptive_timeline("10.0.0.1")["timeline"][0]["policy_after"] == "low_risk"
    assert context.adaptive_decisions_path.exists()
    assert context.adaptive_timelines_path.exists()

    with context.adaptive_decisions_path.open(encoding="utf-8") as csv_file:
        csv_rows = list(csv.DictReader(csv_file))
    assert len(csv_rows) == 1
    assert csv_rows[0]["timestamp"] == "2026-07-17T12:00:00Z"
    assert csv_rows[0]["client"] == "10.0.0.1"
    assert csv_rows[0]["adaptive_enabled"] == "true"
    assert csv_rows[0]["adaptive_applied"] == "false"
    assert csv_rows[0]["fallback_used"] == "true"
    assert csv_rows[0]["runtime_mode"] == "adaptive_passive"
    assert csv_rows[0]["observation_source"] == "http_service"
    assert csv_rows[0]["status_code"] == "200"
    assert csv_rows[0]["origin_status_code"] == "200"
    assert csv_rows[0]["client_visible_status_code"] == ""
    assert csv_rows[0]["visibility_profile"] == "low_risk"
    assert json.loads(csv_rows[0]["planned_actions"]) == ["hide:admin"]
    assert csv_rows[0]["adapter_invoked"] == "false"
    assert csv_rows[0]["enforcement_applied"] == "false"
    assert csv_rows[0]["legacy_enforcement"] == "true"
    assert csv_rows[0]["fallback_to_legacy"] == "false"
    assert "features_changed" in csv_rows[0]
    assert "visibility_actions" in csv_rows[0]

    payload = json.loads(context.adaptive_timelines_path.read_text(encoding="utf-8"))
    assert set(payload.keys()) == {"clients"}
    assert set(payload["clients"].keys()) == {"10.0.0.1"}
    event = payload["clients"]["10.0.0.1"]["timeline"][0]
    assert event["client"] == "10.0.0.1"
    assert event["observation_source"] == "http_service"
    assert event["service_name"] == "real_web"
    assert event["method"] == "GET"
    assert event["path"] == "/"
    assert event["status_code"] == 200
    assert event["origin_status_code"] == 200
    assert event["client_visible_status_code"] is None
    assert event["runtime_mode"] == "adaptive_passive"
    assert event["visibility_profile"] == "low_risk"
    assert event["planned_actions"] == ["hide:admin"]
    assert event["adapter_invoked"] is False
    assert event["enforcement_applied"] is False
    assert event["legacy_enforcement"] is True
    assert event["fallback_to_legacy"] is False
    assert event["visibility_actions"] == ["hide:admin"]


def test_adaptive_debug_preserves_packet_observation_source(tmp_path):
    context = RuntimeContext()
    context.adaptive_decisions_path = tmp_path / "debug" / "adaptive_decisions.csv"
    context.adaptive_timelines_path = tmp_path / "debug" / "adaptive_timelines.json"

    record = context.record_adaptive_decision(
        _passive_result(
            client_id="10.0.0.1",
            timestamp="2026-07-17T12:00:00Z",
            feature_value=0.25,
            risk_before=10.0,
            risk_after=35.0,
            policy_before="normal",
            policy_after="low_risk",
            legacy_policy="normal",
            observation_source="packet",
        ),
        adaptive_enabled=True,
        adaptive_applied=False,
        fallback_used=True,
    )

    assert record is not None
    assert record.observation_source == "packet"
    with context.adaptive_decisions_path.open(encoding="utf-8") as csv_file:
        csv_rows = list(csv.DictReader(csv_file))
    assert csv_rows[0]["observation_source"] == "packet"
    assert csv_rows[0]["origin_status_code"] == "200"
    payload = json.loads(context.adaptive_timelines_path.read_text(encoding="utf-8"))
    assert payload["clients"]["10.0.0.1"]["timeline"][0]["observation_source"] == "packet"


def test_adaptive_debug_exports_append_and_isolate_multiple_clients(tmp_path):
    context = RuntimeContext()
    context.adaptive_decisions_path = tmp_path / "debug" / "adaptive_decisions.csv"
    context.adaptive_timelines_path = tmp_path / "debug" / "adaptive_timelines.json"

    context.record_adaptive_decision(
        _passive_result(
            client_id="client-a",
            timestamp="2026-07-17T12:00:00Z",
            feature_value=0.10,
            risk_before=5.0,
            risk_after=20.0,
            policy_before="normal",
            policy_after="low_risk",
            legacy_policy="normal",
        ),
        adaptive_enabled=True,
        adaptive_applied=False,
        fallback_used=True,
    )
    context.record_adaptive_decision(
        _passive_result(
            client_id="client-a",
            timestamp="2026-07-17T12:01:00Z",
            feature_value=0.75,
            risk_before=20.0,
            risk_after=60.0,
            policy_before="low_risk",
            policy_after="restricted",
            legacy_policy="normal",
        ),
        adaptive_enabled=True,
        adaptive_applied=False,
        fallback_used=True,
    )
    context.record_adaptive_decision(
        _passive_result(
            client_id="client-b",
            timestamp="2026-07-17T12:02:00Z",
            feature_value=0.40,
            risk_before=3.0,
            risk_after=70.0,
            policy_before="normal",
            policy_after="high_risk",
            legacy_policy="suspicious",
            runtime_mode="adaptive_enforcing",
            visibility_profile="high_risk",
            planned_actions=["canary:admin"],
            adapter_invoked=True,
            enforcement_applied=True,
            legacy_enforcement=False,
            fallback_to_legacy=False,
            actions=[
                VisibilityAction(
                    client_id="client-b",
                    action_type="canary",
                    target_resource="admin",
                    timestamp="2026-07-17T12:02:00Z",
                )
            ],
        ),
        adaptive_enabled=True,
        adaptive_applied=True,
        fallback_used=False,
    )

    with context.adaptive_decisions_path.open(encoding="utf-8") as csv_file:
        csv_rows = list(csv.DictReader(csv_file))
    assert len(csv_rows) == 3
    assert csv_rows[0]["client"] == "client-a"
    assert csv_rows[1]["client"] == "client-a"
    assert csv_rows[2]["client"] == "client-b"
    assert csv_rows[2]["runtime_mode"] == "adaptive_enforcing"
    assert csv_rows[2]["observation_source"] == "http_service"
    assert csv_rows[2]["adapter_invoked"] == "true"
    assert csv_rows[2]["enforcement_applied"] == "true"
    assert csv_rows[2]["legacy_enforcement"] == "false"
    assert csv_rows[2]["fallback_to_legacy"] == "false"

    payload = json.loads(context.adaptive_timelines_path.read_text(encoding="utf-8"))
    assert set(payload["clients"].keys()) == {"client-a", "client-b"}
    assert len(payload["clients"]["client-a"]["timeline"]) == 2
    assert len(payload["clients"]["client-b"]["timeline"]) == 1

    client_a_timeline = context.adaptive_timeline("client-a")
    client_b_timeline = context.adaptive_timeline("client-b")
    assert [event["timestamp"] for event in client_a_timeline["timeline"]] == [
        "2026-07-17T12:00:00Z",
        "2026-07-17T12:01:00Z",
    ]
    assert client_b_timeline["timeline"][0]["visibility_actions"] == ["canary:admin"]


def test_adaptive_debug_normalizes_single_visibility_action_safely(tmp_path):
    context = RuntimeContext()
    context.adaptive_decisions_path = tmp_path / "debug" / "adaptive_decisions.csv"
    context.adaptive_timelines_path = tmp_path / "debug" / "adaptive_timelines.json"

    passive_result = _passive_result(
        client_id="client-a",
        timestamp="2026-07-17T12:00:00Z",
        feature_value=0.25,
        risk_before=10.0,
        risk_after=35.0,
        policy_before="normal",
        policy_after="low_risk",
        legacy_policy="normal",
    )
    passive_result["actions"] = VisibilityAction(
        client_id="client-a",
        action_type="hide",
        target_resource="admin",
        timestamp="2026-07-17T12:00:00Z",
    )
    passive_result["planned_actions"] = None

    record = context.record_adaptive_decision(
        passive_result,
        adaptive_enabled=True,
        adaptive_applied=False,
        fallback_used=True,
    )

    assert record is not None
    with context.adaptive_decisions_path.open(encoding="utf-8", newline="") as csv_file:
        csv_rows = list(csv.DictReader(csv_file))
    assert csv_rows[0]["planned_actions"] == '["hide:admin"]'
    payload = json.loads(context.adaptive_timelines_path.read_text(encoding="utf-8"))
    assert payload["clients"]["client-a"]["timeline"][0]["visibility_actions"] == ["hide:admin"]


def test_adaptive_debug_preserves_http_status_provenance(tmp_path):
    context = RuntimeContext()
    context.adaptive_decisions_path = tmp_path / "debug" / "adaptive_decisions.csv"
    context.adaptive_timelines_path = tmp_path / "debug" / "adaptive_timelines.json"

    context.record_adaptive_decision(
        _passive_result(
            client_id="10.0.0.1",
            timestamp="2026-07-17T12:00:00Z",
            feature_value=0.25,
            risk_before=10.0,
            risk_after=35.0,
            policy_before="normal",
            policy_after="low_risk",
            legacy_policy="normal",
            status_code=200,
            origin_status_code=200,
            client_visible_status_code=404,
            visibility_action="hidden",
        ),
        adaptive_enabled=True,
        adaptive_applied=False,
        fallback_used=True,
    )

    with context.adaptive_decisions_path.open(encoding="utf-8") as csv_file:
        csv_rows = list(csv.DictReader(csv_file))
    assert csv_rows[0]["status_code"] == "200"
    assert csv_rows[0]["origin_status_code"] == "200"
    assert csv_rows[0]["client_visible_status_code"] == "404"
    assert csv_rows[0]["visibility_action"] == "hidden"

    payload = json.loads(context.adaptive_timelines_path.read_text(encoding="utf-8"))
    event = payload["clients"]["10.0.0.1"]["timeline"][0]
    assert event["status_code"] == 200
    assert event["origin_status_code"] == 200
    assert event["client_visible_status_code"] == 404
    assert event["visibility_action"] == "hidden"


def test_adaptive_debug_reset_clears_records_and_exports(tmp_path):
    context = RuntimeContext()
    context.adaptive_decisions_path = tmp_path / "debug" / "adaptive_decisions.csv"
    context.adaptive_timelines_path = tmp_path / "debug" / "adaptive_timelines.json"

    context.record_adaptive_decision(
        _passive_result(
            client_id="client-a",
            timestamp="2026-07-17T12:00:00Z",
            feature_value=0.25,
            risk_before=10.0,
            risk_after=15.0,
            policy_before="normal",
            policy_after="low_risk",
            legacy_policy="normal",
        ),
        adaptive_enabled=True,
        adaptive_applied=False,
        fallback_used=True,
    )

    context.reset_adaptive_debug()

    assert context.adaptive_decision_records() == []
    assert context.adaptive_timeline("client-a")["timeline"] == []

    context.record_adaptive_decision(
        _passive_result(
            client_id="client-a",
            timestamp="2026-07-17T12:03:00Z",
            feature_value=0.5,
            risk_before=0.0,
            risk_after=30.0,
            policy_before="normal",
            policy_after="restricted",
            legacy_policy="normal",
        ),
        adaptive_enabled=True,
        adaptive_applied=False,
        fallback_used=True,
    )

    assert context.adaptive_decision_records()[0].client == "client-a"
    assert context.adaptive_decisions_path.exists()
    assert context.adaptive_timelines_path.exists()


def test_python_38_compatible_syntax_for_adaptive_debug_modules():
    for module_path in (
        Path("src/runtime/debug.py"),
        Path("src/runtime/context.py"),
    ):
        source = module_path.read_text(encoding="utf-8")
        ast.parse(source, filename=str(module_path), feature_version=(3, 8))
