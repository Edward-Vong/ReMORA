from __future__ import annotations

import ast
import csv
import json
from pathlib import Path

from experiments.adaptive_defense_smoke import (
    DEFAULT_CLIENT_IP,
    FIXED_DEFENDER_SEQUENCE,
    collect_artifact_status,
    build_curl_command,
    build_fixed_request_sequence,
    execute_fixed_sequence,
    summarize_artifacts,
    wait_for_artifact_sync,
    write_result,
)
from src.core.models import ReconObservation
from src.runtime import RuntimeContext


def _observation(index, request):
    return ReconObservation(
        client_id=DEFAULT_CLIENT_IP,
        timestamp="2026-07-21T12:00:0{0}+00:00".format(index),
        protocol="http",
        raw_event_metadata={
            "observation_source": "http_service",
            "method": request.method,
            "path": request.path,
            "status_code": 200 if request.path == "/" else 404,
            "user_agent": request.user_agent,
            "service_name": "real_web",
        },
    )


def test_fixed_defender_sequence_is_short_ordered_and_non_branching():
    sequence = build_fixed_request_sequence()

    assert sequence is FIXED_DEFENDER_SEQUENCE
    assert [(item.method, item.path) for item in sequence] == [
        ("GET", "/"),
        ("GET", "/robots.txt"),
        ("GET", "/admin"),
        ("HEAD", "/admin"),
        ("GET", "/missing-1"),
        ("GET", "/missing-2"),
        ("HEAD", "/admin"),
    ]
    assert all("attacker" not in item.purpose.lower() for item in sequence)


def test_fixed_sequence_exercises_current_features_and_reaches_non_normal_policy():
    context = RuntimeContext()
    results = [context.process_recon_observation(_observation(index, request)) for index, request in enumerate(FIXED_DEFENDER_SEQUENCE)]

    assert results[0]["risk_decision"].risk_score == 0.0
    assert results[0]["policy_decision"].selected_policy == "normal"
    assert results[1]["features"].behavior_features["robots"] == 1.0
    assert results[1]["features"].behavior_features["user_agent"] == 1.0
    assert results[2]["features"].behavior_features["sensitive_path"] > 0.0
    assert results[3]["features"].behavior_features["head_options"] > 0.0
    assert results[4]["features"].behavior_features["ratio404"] > 0.0
    assert results[-1]["features"].temporal_features["repeated_verification"] == 0.0
    assert results[2]["policy_decision"].selected_policy == "low_risk"
    assert results[3]["policy_decision"].selected_policy == "restricted"
    assert results[4]["policy_decision"].selected_policy == "high_risk"
    assert results[-1]["policy_decision"].selected_policy == "high_risk"
    assert results[2]["actions"]
    assert results[-1]["actions"]


def test_curl_commands_are_bounded_and_preserve_fixed_signals():
    request = FIXED_DEFENDER_SEQUENCE[3]
    command = build_curl_command("http://10.0.0.10", request)

    assert "--max-time 3" in command
    assert "-I" in command
    assert "-X HEAD" not in command
    assert "__REMORA_HTTP_STATUS__" in command
    assert "gobuster/3.6" in command
    assert "/admin" in command


def test_enforcing_execution_stops_only_after_expected_network_failure():
    class FakeHost:
        def __init__(self):
            self.calls = 0

        def cmd(self, command):
            self.calls += 1
            if self.calls == 4:
                return "curl: (7) Failed to connect: No route to host\n__REMORA_EXIT__:7\n"
            return "ok\n__REMORA_EXIT__:0\n"

    host = FakeHost()
    results = execute_fixed_sequence(host, "adaptive_enforcing")

    assert len(results) == 4
    assert results[-1]["expected_enforcement_failure"] is True


def test_summary_filters_to_designated_request_client_and_warns_for_missing_artifacts(tmp_path):
    summary = summarize_artifacts(tmp_path, DEFAULT_CLIENT_IP, "adaptive_passive")

    assert summary["designated_client"] == DEFAULT_CLIENT_IP
    assert summary["controller_configured_mode"] is None
    assert summary["policy_sequence"] == []
    assert "adaptive decision CSV is missing" in summary["warnings"]
    assert "HTTP observation JSONL is missing" in summary["warnings"]

    debug_dir = tmp_path / "data" / "debug"
    debug_dir.mkdir(parents=True)
    with (debug_dir / "adaptive_decisions.csv").open("w", encoding="utf-8", newline="") as output_file:
        writer = csv.DictWriter(output_file, fieldnames=[
            "client", "risk", "policy", "visibility_profile", "planned_actions",
            "adapter_invoked", "enforcement_applied", "fallback_to_legacy", "fallback_reason",
        ])
        writer.writeheader()
        writer.writerow({
            "client": "10.0.0.10", "risk": "0.00", "policy": "normal",
            "visibility_profile": "normal", "planned_actions": "[]", "adapter_invoked": "false",
            "enforcement_applied": "false", "fallback_to_legacy": "false", "fallback_reason": "",
        })
        writer.writerow({
            "client": DEFAULT_CLIENT_IP, "risk": "29.33", "policy": "low_risk",
            "visibility_profile": "low_risk", "planned_actions": '["hide:admin"]', "adapter_invoked": "false",
            "enforcement_applied": "false", "fallback_to_legacy": "false", "fallback_reason": "",
        })

    summary = summarize_artifacts(tmp_path, DEFAULT_CLIENT_IP, "adaptive_passive")
    assert summary["clients_observed"] == ["10.0.0.10", DEFAULT_CLIENT_IP]
    assert summary["final_risk"] == 29.33
    assert summary["policy_sequence"] == ["low_risk"]
    assert summary["planned_actions"] == ["hide:admin"]


def test_smoke_summary_reads_nonzero_risk_and_features_after_ingestion(tmp_path):
    debug_dir = tmp_path / "data" / "debug"
    calibration_dir = tmp_path / "data" / "calibration"
    observations_dir = tmp_path / "data" / "observations"
    debug_dir.mkdir(parents=True)
    calibration_dir.mkdir(parents=True)
    observations_dir.mkdir(parents=True)

    with (debug_dir / "adaptive_decisions.csv").open("w", encoding="utf-8", newline="") as output_file:
        writer = csv.DictWriter(output_file, fieldnames=[
            "client", "status_code", "origin_status_code", "client_visible_status_code", "visibility_action",
            "risk", "policy", "visibility_profile", "planned_actions",
            "adapter_invoked", "enforcement_applied", "fallback_to_legacy", "fallback_reason",
        ])
        writer.writeheader()
        writer.writerow({
            "client": DEFAULT_CLIENT_IP,
            "status_code": "404",
            "origin_status_code": "404",
            "client_visible_status_code": "",
            "visibility_action": "",
            "risk": "29.33",
            "policy": "low_risk",
            "visibility_profile": "low_risk",
            "planned_actions": '["hide:admin"]',
            "adapter_invoked": "false",
            "enforcement_applied": "false",
            "fallback_to_legacy": "false",
            "fallback_reason": "",
        })

    with (debug_dir / "adaptive_timelines.json").open("w", encoding="utf-8") as output_file:
        json.dump(
            {
                "clients": {
                    DEFAULT_CLIENT_IP: {
                        "client_id": DEFAULT_CLIENT_IP,
                        "timeline": [
                            {
                                "timestamp": "2026-07-21T12:00:00+00:00",
                                "status_code": 404,
                                "origin_status_code": 404,
                                "client_visible_status_code": None,
                                "visibility_action": None,
                                "features_changed": {
                                    "robots": [0.0, 1.0],
                                    "repeated_verification": [0.0, 1.0],
                                },
                            }
                        ],
                    }
                }
            },
            output_file,
        )

    (calibration_dir / "passive_calibration.json").write_text("{}", encoding="utf-8")
    (observations_dir / "http_observations.jsonl").write_text(
        json.dumps({
            "client_id": DEFAULT_CLIENT_IP,
            "client_ip": DEFAULT_CLIENT_IP,
            "timestamp": "2026-07-21T12:00:00+00:00",
            "method": "GET",
            "path": "/admin",
            "status_code": 404,
            "user_agent": "gobuster/3.6",
            "service_name": "decoy_web",
            "observation_source": "http_service",
        }) + "\n",
        encoding="utf-8",
    )

    summary = summarize_artifacts(tmp_path, DEFAULT_CLIENT_IP, "adaptive_passive")

    assert summary["final_risk"] == 29.33
    assert summary["nonzero_behavior_features"]["robots"] == 1.0
    assert summary["nonzero_temporal_features"]["repeated_verification"] == 1.0
    assert summary["latest_status_code"] == "404"
    assert summary["latest_origin_status_code"] == "404"
    assert summary["latest_client_visible_status_code"] is None
    assert summary["latest_visibility_action"] is None
    assert summary["planned_actions"] == ["hide:admin"]


def test_smoke_artifact_sync_accounts_for_all_seven_requests(tmp_path):
    debug_dir = tmp_path / "data" / "debug"
    calibration_dir = tmp_path / "data" / "calibration"
    observations_dir = tmp_path / "data" / "observations"
    debug_dir.mkdir(parents=True)
    calibration_dir.mkdir(parents=True)
    observations_dir.mkdir(parents=True)

    with (debug_dir / "adaptive_decisions.csv").open("w", encoding="utf-8", newline="") as output_file:
        writer = csv.DictWriter(output_file, fieldnames=[
            "client", "risk", "policy", "visibility_profile", "planned_actions",
            "adapter_invoked", "enforcement_applied", "fallback_to_legacy", "fallback_reason",
        ])
        writer.writeheader()
        for index in range(7):
            writer.writerow({
                "client": DEFAULT_CLIENT_IP,
                "risk": str(10.0 + index),
                "policy": "low_risk",
                "visibility_profile": "low_risk",
                "planned_actions": "[]",
                "adapter_invoked": "false",
                "enforcement_applied": "false",
                "fallback_to_legacy": "false",
                "fallback_reason": "",
            })

    with (debug_dir / "adaptive_timelines.json").open("w", encoding="utf-8") as output_file:
        json.dump({"clients": {DEFAULT_CLIENT_IP: {"client_id": DEFAULT_CLIENT_IP, "timeline": []}}}, output_file)

    (calibration_dir / "passive_calibration.json").write_text("{}", encoding="utf-8")
    with (observations_dir / "http_observations.jsonl").open("w", encoding="utf-8") as output_file:
        for index in range(7):
            output_file.write(json.dumps({
                "client_id": DEFAULT_CLIENT_IP,
                "client_ip": DEFAULT_CLIENT_IP,
                "timestamp": "2026-07-21T12:00:0{0}+00:00".format(index),
                "method": "GET",
                "path": "/admin" if index else "/",
                "status_code": 404 if index else 200,
                "user_agent": "gobuster/3.6" if index else "Mozilla/5.0",
                "service_name": "real_web",
                "observation_source": "http_service",
            }, sort_keys=True))
            output_file.write("\n")

    status = wait_for_artifact_sync(
        tmp_path,
        DEFAULT_CLIENT_IP,
        7,
        timeout_seconds=0.0,
        poll_seconds=0.0,
    )

    assert status["observations_written"] == 7
    assert status["observations_ingested"] == 7
    assert status["decisions_exported"] is True
    assert status["timed_out"] is False


def test_smoke_artifact_sync_timeout_reports_clear_warning_state(tmp_path):
    status = wait_for_artifact_sync(
        tmp_path,
        DEFAULT_CLIENT_IP,
        7,
        timeout_seconds=0.0,
        poll_seconds=0.0,
    )

    assert status["observations_written"] == 0
    assert status["observations_ingested"] == 0
    assert status["decisions_exported"] is False
    assert status["timed_out"] is True


def test_collect_artifact_status_counts_written_and_ingested_separately(tmp_path):
    debug_dir = tmp_path / "data" / "debug"
    calibration_dir = tmp_path / "data" / "calibration"
    observations_dir = tmp_path / "data" / "observations"
    debug_dir.mkdir(parents=True)
    calibration_dir.mkdir(parents=True)
    observations_dir.mkdir(parents=True)

    with (debug_dir / "adaptive_decisions.csv").open("w", encoding="utf-8", newline="") as output_file:
        writer = csv.DictWriter(output_file, fieldnames=[
            "client", "risk", "policy", "visibility_profile", "planned_actions",
            "adapter_invoked", "enforcement_applied", "fallback_to_legacy", "fallback_reason",
        ])
        writer.writeheader()
        writer.writerow({
            "client": DEFAULT_CLIENT_IP,
            "risk": "1.23",
            "policy": "normal",
            "visibility_profile": "normal",
            "planned_actions": "[]",
            "adapter_invoked": "false",
            "enforcement_applied": "false",
            "fallback_to_legacy": "false",
            "fallback_reason": "",
        })

    (debug_dir / "adaptive_timelines.json").write_text(json.dumps({"clients": {DEFAULT_CLIENT_IP: {"timeline": []}}}), encoding="utf-8")
    (calibration_dir / "passive_calibration.json").write_text("{}", encoding="utf-8")
    (observations_dir / "http_observations.jsonl").write_text(
        json.dumps({"client_id": DEFAULT_CLIENT_IP, "client_ip": DEFAULT_CLIENT_IP}) + "\n",
        encoding="utf-8",
    )

    status = collect_artifact_status(tmp_path, DEFAULT_CLIENT_IP, 7)

    assert status["observations_written"] == 1
    assert status["observations_ingested"] == 1
    assert status["calibration_exported"] is True
    assert status["debug_csv_exported"] is True
    assert status["timelines_exported"] is True


def test_collect_artifact_status_ignores_packet_rows_for_http_service_counts(tmp_path):
    debug_dir = tmp_path / "data" / "debug"
    calibration_dir = tmp_path / "data" / "calibration"
    observations_dir = tmp_path / "data" / "observations"
    debug_dir.mkdir(parents=True)
    calibration_dir.mkdir(parents=True)
    observations_dir.mkdir(parents=True)

    run_started_at = "2026-07-21T12:00:00.000000+00:00"
    with (debug_dir / "adaptive_decisions.csv").open("w", encoding="utf-8", newline="") as output_file:
        writer = csv.DictWriter(output_file, fieldnames=[
            "timestamp", "client", "runtime_mode", "observation_source", "risk", "policy",
            "visibility_profile", "planned_actions", "adapter_invoked", "enforcement_applied",
            "fallback_to_legacy", "fallback_reason",
        ])
        writer.writeheader()
        writer.writerow({
            "timestamp": "2026-07-21T11:59:59.000000+00:00",
            "client": DEFAULT_CLIENT_IP,
            "runtime_mode": "adaptive_passive",
            "observation_source": "packet",
            "risk": "0.00",
            "policy": "normal",
            "visibility_profile": "normal",
            "planned_actions": "[]",
            "adapter_invoked": "false",
            "enforcement_applied": "false",
            "fallback_to_legacy": "false",
            "fallback_reason": "",
        })
        writer.writerow({
            "timestamp": "2026-07-21T12:00:00.000001+00:00",
            "client": DEFAULT_CLIENT_IP,
            "runtime_mode": "adaptive_passive",
            "observation_source": "http_service",
            "risk": "29.33",
            "policy": "low_risk",
            "visibility_profile": "low_risk",
            "planned_actions": '["hide:admin"]',
            "adapter_invoked": "false",
            "enforcement_applied": "false",
            "fallback_to_legacy": "false",
            "fallback_reason": "",
        })

    with (debug_dir / "adaptive_timelines.json").open("w", encoding="utf-8") as output_file:
        json.dump(
            {
                "clients": {
                    DEFAULT_CLIENT_IP: {
                        "client_id": DEFAULT_CLIENT_IP,
                        "timeline": [
                            {
                                "timestamp": "2026-07-21T11:59:59.000000+00:00",
                                "observation_source": "packet",
                                "features_changed": {"sensitive_path": [0.0, 0.25]},
                            },
                            {
                                "timestamp": "2026-07-21T12:00:00.000001+00:00",
                                "observation_source": "http_service",
                                "features_changed": {"robots": [0.0, 1.0]},
                            },
                        ],
                    }
                }
            },
            output_file,
        )

    (calibration_dir / "passive_calibration.json").write_text(
        json.dumps(
            {
                "summary": {"total_records": 2},
                "records": [
                    {
                        "client_id": DEFAULT_CLIENT_IP,
                        "timestamp": "2026-07-21T11:59:59.000000+00:00",
                        "observation_source": "packet",
                    },
                    {
                        "client_id": DEFAULT_CLIENT_IP,
                        "timestamp": "2026-07-21T12:00:00.000001+00:00",
                        "observation_source": "http_service",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    with (observations_dir / "http_observations.jsonl").open("w", encoding="utf-8") as output_file:
        output_file.write(
            json.dumps({
                "client_id": DEFAULT_CLIENT_IP,
                "client_ip": DEFAULT_CLIENT_IP,
                "timestamp": "2026-07-21T12:00:00.000001+00:00",
                "method": "GET",
                "path": "/admin",
                "status_code": 404,
                "user_agent": "gobuster/3.6",
                "service_name": "decoy_web",
                "observation_source": "http_service",
            }) + "\n"
        )
        output_file.write(
            json.dumps({
                "client_id": DEFAULT_CLIENT_IP,
                "client_ip": DEFAULT_CLIENT_IP,
                "timestamp": "2026-07-21T11:59:59.000000+00:00",
                "method": "GET",
                "path": "/admin",
                "status_code": 404,
                "user_agent": "gobuster/3.6",
                "service_name": "decoy_web",
                "observation_source": "http_service",
            }) + "\n"
        )

    status = collect_artifact_status(
        tmp_path,
        DEFAULT_CLIENT_IP,
        1,
        run_started_at=run_started_at,
        observation_source="http_service",
    )

    assert status["observations_written"] == 1
    assert status["observations_ingested"] == 1
    assert status["calibration_records"] == 1
    assert status["timeline_records"] == 1


def test_summarize_artifacts_uses_latest_http_service_state_and_ignores_stale_rows(tmp_path):
    debug_dir = tmp_path / "data" / "debug"
    calibration_dir = tmp_path / "data" / "calibration"
    observations_dir = tmp_path / "data" / "observations"
    debug_dir.mkdir(parents=True)
    calibration_dir.mkdir(parents=True)
    observations_dir.mkdir(parents=True)

    run_started_at = "2026-07-21T12:00:00.000000+00:00"
    with (debug_dir / "adaptive_decisions.csv").open("w", encoding="utf-8", newline="") as output_file:
        writer = csv.DictWriter(output_file, fieldnames=[
            "timestamp", "client", "runtime_mode", "observation_source", "risk", "policy",
            "visibility_profile", "planned_actions", "adapter_invoked", "enforcement_applied",
            "fallback_to_legacy", "fallback_reason",
        ])
        writer.writeheader()
        writer.writerow({
            "timestamp": "2026-07-21T11:59:59.000000+00:00",
            "client": DEFAULT_CLIENT_IP,
            "runtime_mode": "adaptive_passive",
            "observation_source": "packet",
            "risk": "0.00",
            "policy": "normal",
            "visibility_profile": "normal",
            "planned_actions": "[]",
            "adapter_invoked": "false",
            "enforcement_applied": "false",
            "fallback_to_legacy": "false",
            "fallback_reason": "",
        })
        writer.writerow({
            "timestamp": "2026-07-21T12:00:00.000001+00:00",
            "client": DEFAULT_CLIENT_IP,
            "runtime_mode": "adaptive_passive",
            "observation_source": "http_service",
            "risk": "29.33",
            "policy": "low_risk",
            "visibility_profile": "low_risk",
            "planned_actions": '["hide:admin"]',
            "adapter_invoked": "false",
            "enforcement_applied": "false",
            "fallback_to_legacy": "false",
            "fallback_reason": "",
        })

    with (debug_dir / "adaptive_timelines.json").open("w", encoding="utf-8") as output_file:
        json.dump(
            {
                "clients": {
                    DEFAULT_CLIENT_IP: {
                        "client_id": DEFAULT_CLIENT_IP,
                        "timeline": [
                            {
                                "timestamp": "2026-07-21T11:59:59.000000+00:00",
                                "observation_source": "packet",
                                "features_changed": {"sensitive_path": [0.0, 0.25]},
                            },
                            {
                                "timestamp": "2026-07-21T12:00:00.000001+00:00",
                                "observation_source": "http_service",
                                "features_changed": {"robots": [0.0, 1.0], "continued_probing": [0.0, 1.0]},
                            },
                        ],
                    }
                }
            },
            output_file,
        )

    (calibration_dir / "passive_calibration.json").write_text(
        json.dumps(
            {
                "summary": {"total_records": 2},
                "records": [
                    {
                        "client_id": DEFAULT_CLIENT_IP,
                        "timestamp": "2026-07-21T11:59:59.000000+00:00",
                        "observation_source": "packet",
                        "comparison_result": "not_comparable",
                    },
                    {
                        "client_id": DEFAULT_CLIENT_IP,
                        "timestamp": "2026-07-21T12:00:00.000001+00:00",
                        "observation_source": "http_service",
                        "comparison_result": "exact_match",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    (observations_dir / "http_observations.jsonl").write_text(
        json.dumps({
            "client_id": DEFAULT_CLIENT_IP,
            "client_ip": DEFAULT_CLIENT_IP,
            "timestamp": "2026-07-21T12:00:00.000001+00:00",
            "method": "GET",
            "path": "/admin",
            "status_code": 404,
            "user_agent": "gobuster/3.6",
            "service_name": "decoy_web",
            "observation_source": "http_service",
        }) + "\n",
        encoding="utf-8",
    )

    summary = summarize_artifacts(
        tmp_path,
        DEFAULT_CLIENT_IP,
        "adaptive_passive",
        run_started_at=run_started_at,
        observation_source="http_service",
    )

    assert summary["written_http_observations"] == 1
    assert summary["consumed_http_observations"] == 1
    assert summary["calibration_records"] == 1
    assert summary["timeline_records"] == 1
    assert summary["final_risk"] == 29.33
    assert summary["policy_sequence"] == ["low_risk"]
    assert summary["planned_actions"] == ["hide:admin"]
    assert summary["nonzero_behavior_features"] == {"robots": 1.0}
    assert summary["nonzero_temporal_features"] == {"continued_probing": 1.0}


def test_wait_for_artifact_sync_reports_missing_http_stages(tmp_path):
    status = wait_for_artifact_sync(
        tmp_path,
        DEFAULT_CLIENT_IP,
        7,
        timeout_seconds=0.0,
        poll_seconds=0.0,
        run_started_at="2026-07-21T12:00:00.000000+00:00",
        observation_source="http_service",
    )

    assert status["timed_out"] is True
    assert "written_http_observations" in status["missing_stages"]
    assert "consumed_http_observations" in status["missing_stages"]
    assert "calibration_records" in status["missing_stages"]
    assert "timeline_records" in status["missing_stages"]


def test_result_export_is_mode_specific(tmp_path):
    path = write_result(tmp_path, "adaptive_passive", {"summary": {"final_risk": 29.33}})

    assert path.name == "adaptive_defense_smoke_adaptive_passive.json"
    assert json.loads(path.read_text(encoding="utf-8"))["summary"]["final_risk"] == 29.33


def test_smoke_module_is_python_38_compatible_and_explicitly_defender_side():
    source_path = Path("experiments/adaptive_defense_smoke.py")
    source = source_path.read_text(encoding="utf-8")

    ast.parse(source, filename=str(source_path), feature_version=(3, 8))
    assert "not an attacker implementation" in source
    assert "does not model reconnaissance" in source
