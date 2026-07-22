from __future__ import annotations

import csv
import json
from pathlib import Path

from experiments.static_visibility import load_adaptive_summary


def _write_adaptive_decisions(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=[
                "timestamp",
                "client",
                "runtime_mode",
                "risk",
                "policy",
                "visibility_profile",
                "legacy_policy",
                "planned_actions",
                "features_changed",
                "visibility_actions",
                "adaptive_enabled",
                "adaptive_applied",
                "adapter_invoked",
                "enforcement_applied",
                "legacy_enforcement",
                "fallback_to_legacy",
                "fallback_reason",
                "fallback_used",
            ],
        )
        writer.writeheader()
        writer.writerow(
            {
                "timestamp": "2026-07-21T12:00:00Z",
                "client": "10.0.0.1",
                "runtime_mode": "adaptive_passive",
                "risk": "35.00",
                "policy": "low_risk",
                "visibility_profile": "low_risk",
                "legacy_policy": "normal",
                "planned_actions": json.dumps(["hide:admin"]),
                "features_changed": json.dumps({"directory_enum": [0.0, 0.25]}),
                "visibility_actions": json.dumps(["hide:admin"]),
                "adaptive_enabled": "true",
                "adaptive_applied": "false",
                "adapter_invoked": "false",
                "enforcement_applied": "false",
                "legacy_enforcement": "true",
                "fallback_to_legacy": "false",
                "fallback_reason": "",
                "fallback_used": "false",
            }
        )
        writer.writerow(
            {
                "timestamp": "2026-07-21T12:01:00Z",
                "client": "10.0.0.2",
                "runtime_mode": "adaptive_enforcing",
                "risk": "72.00",
                "policy": "high_risk",
                "visibility_profile": "high_risk",
                "legacy_policy": "suspicious",
                "planned_actions": json.dumps(["canary:admin"]),
                "features_changed": json.dumps({"continued_probing": [0.0, 0.5]}),
                "visibility_actions": json.dumps(["canary:admin"]),
                "adaptive_enabled": "true",
                "adaptive_applied": "true",
                "adapter_invoked": "true",
                "enforcement_applied": "true",
                "legacy_enforcement": "false",
                "fallback_to_legacy": "false",
                "fallback_reason": "",
                "fallback_used": "false",
            }
        )


def test_load_adaptive_summary_reads_runtime_mode_and_enforcement_artifacts(tmp_path):
    decisions_path = tmp_path / "data" / "debug" / "adaptive_decisions.csv"
    timelines_path = tmp_path / "data" / "debug" / "adaptive_timelines.json"
    _write_adaptive_decisions(decisions_path)
    timelines_path.parent.mkdir(parents=True, exist_ok=True)
    timelines_path.write_text(
        json.dumps({"clients": {"10.0.0.1": {}, "10.0.0.2": {}}}),
        encoding="utf-8",
    )

    summary = load_adaptive_summary(tmp_path)

    assert summary["available"] is True
    assert summary["total_records"] == 2
    assert summary["runtime_modes"] == {
        "adaptive_passive": 1,
        "adaptive_enforcing": 1,
    }
    assert summary["adapter_invoked"] == 1
    assert summary["enforcement_applied"] == 1
    assert summary["legacy_enforcement"] == 1
    assert summary["fallback_to_legacy"] == 0
    assert summary["fallback_reasons"] == {}
    assert summary["timeline_clients"] == ["10.0.0.1", "10.0.0.2"]
    assert summary["per_client"]["10.0.0.2"]["runtime_mode"] == "adaptive_enforcing"
    assert summary["per_client"]["10.0.0.2"]["planned_actions"] == ["canary:admin"]


def test_cleanup_script_mentions_generated_adaptive_artifacts():
    cleanup_script = Path("scripts/cleanup.sh").read_text(encoding="utf-8")

    assert "data/observations/http_observations.jsonl" in cleanup_script
    assert "data/debug/adaptive_decisions.csv" in cleanup_script
    assert "data/debug/adaptive_timelines.json" in cleanup_script
    assert "data/calibration/passive_calibration.json" in cleanup_script
    assert "data/adaptive_smoke/adaptive_defense_smoke_*.json" in cleanup_script
