from __future__ import annotations

import json

from src.http_observations import build_http_observation, convert_http_observation_to_recon_observation
from src.runtime import RuntimeContext
from src.runtime.calibration import NOT_COMPARABLE


def _write_http_observations(path, observations):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as file:
        for observation in observations:
            file.write(json.dumps(observation, sort_keys=True))
            file.write("\n")


def test_http_service_observations_update_client_state_passively(tmp_path):
    context = RuntimeContext()
    observation_path = tmp_path / "data" / "observations" / "http_observations.jsonl"
    _write_http_observations(
        observation_path,
        [
            build_http_observation(
                client_id="10.0.0.2",
                client_ip="10.0.0.2",
                timestamp="2026-07-17T12:00:00+00:00",
                method="GET",
                path="/admin",
                status_code=404,
                user_agent="gobuster/3.6",
                service_name="decoy_web",
                response_source="decoy",
                deception_metadata={"service_role": "decoy"},
            )
        ],
    )

    processed = context.ingest_http_observations(observation_path)

    state = context.get_client_state("10.0.0.2")
    assert len(processed) == 1
    assert state.risk_score > 0.0
    assert state.selected_policy in {"normal", "low_risk", "restricted", "high_risk", "deceptive"}
    assert state.metadata["last_audit_source"] == "http_service"
    assert context.calibration_summary()["total_records"] == 1
    assert context.calibration_records()[0].comparison_result == NOT_COMPARABLE
    assert context.calibration_records()[0].observation_source == "http_service"
    assert context.calibration_records()[0].origin_status_code == 404
    assert context.calibration_records()[0].client_visible_status_code is None
    assert context.adaptive_decision_records() == []
    assert context.adaptive_timeline("10.0.0.2")["timeline"] == []


def test_duplicate_http_observations_are_ignored(tmp_path):
    context = RuntimeContext()
    observation_path = tmp_path / "data" / "observations" / "http_observations.jsonl"
    observation = build_http_observation(
        client_id="10.0.0.2",
        client_ip="10.0.0.2",
        timestamp="2026-07-17T12:00:00+00:00",
        method="GET",
        path="/",
        status_code=200,
        user_agent="Mozilla/5.0",
        service_name="real_web",
        response_source="real",
        deception_metadata={"service_role": "real"},
    )
    _write_http_observations(observation_path, [observation])

    first = context.ingest_http_observations(observation_path)
    second = context.ingest_http_observations(observation_path)

    assert len(first) == 1
    assert second == []
    assert context.calibration_summary()["total_records"] == 1
    assert context.calibration_records()[0].comparison_result == NOT_COMPARABLE
    assert context.calibration_records()[0].origin_status_code == 200
    assert context.adaptive_decision_records() == []


def test_distinct_http_observations_with_distinct_timestamps_are_all_processed(tmp_path):
    context = RuntimeContext()
    observation_path = tmp_path / "data" / "observations" / "http_observations.jsonl"
    first_observation = build_http_observation(
        client_id="10.0.0.2",
        client_ip="10.0.0.2",
        timestamp="2026-07-17T12:00:00.000001+00:00",
        method="HEAD",
        path="/admin",
        status_code=404,
        user_agent="gobuster/3.6",
        service_name="decoy_web",
        response_source="decoy",
        deception_metadata={"service_role": "decoy"},
    )
    second_observation = build_http_observation(
        client_id="10.0.0.2",
        client_ip="10.0.0.2",
        timestamp="2026-07-17T12:00:00.000002+00:00",
        method="HEAD",
        path="/admin",
        status_code=404,
        user_agent="gobuster/3.6",
        service_name="decoy_web",
        response_source="decoy",
        deception_metadata={"service_role": "decoy"},
    )
    _write_http_observations(observation_path, [first_observation, second_observation])

    processed = context.ingest_http_observations(observation_path)

    assert len(processed) == 2
    assert context.calibration_summary()["total_records"] == 2
    assert [record.origin_status_code for record in context.calibration_records()] == [404, 404]
    assert context.adaptive_decision_records() == []


def test_http_observation_ingestion_does_not_touch_enforcement():
    class TrackingVisibilityEngine:
        def __init__(self):
            self.calls = 0

        def plan_actions(self, *args, **kwargs):
            self.calls += 1
            return []

    tracking_visibility_engine = TrackingVisibilityEngine()
    context = RuntimeContext(visibility_engine=tracking_visibility_engine)
    observation = build_http_observation(
        client_id="10.0.0.2",
        client_ip="10.0.0.2",
        timestamp="2026-07-17T12:00:00+00:00",
        method="GET",
        path="/admin",
        status_code=404,
        user_agent="gobuster/3.6",
        service_name="decoy_web",
        response_source="decoy",
        deception_metadata={"service_role": "decoy"},
    )
    recon_observation = convert_http_observation_to_recon_observation(observation)

    result = context.process_recon_observation(recon_observation)

    assert result["calibration_record"].comparison_result == NOT_COMPARABLE
    assert result["calibration_record"].origin_status_code == 404
    assert tracking_visibility_engine.calls == 1
    assert context.calibration_summary()["total_records"] == 1
