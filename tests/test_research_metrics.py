from experiments.research_metrics import percentile, score_trial


def test_percentile_interpolates_and_handles_empty_values():
    assert percentile([], 0.95) is None
    assert percentile([10, 20, 30], 0.5) == 20


def test_score_trial_covers_primary_defensive_usability_and_performance_metrics():
    trial = {
        "run_id": "trial-1",
        "condition": "progressive_visibility",
        "duration_seconds": 4,
        "useful_map_threshold": 0.8,
        "ground_truth": {"real_resources": ["/", "/admin"]},
        "attacker_map": {
            "real_resources": ["/"],
            "claimed_real_resources": ["/", "/fake"],
        },
        "probes": [
            {"url": "/", "status": 200, "response_source": "real", "content_sha256": "a", "latency_ms": 10},
            {"url": "/", "status": 200, "response_source": "real", "content_sha256": "a", "latency_ms": 20},
            {"url": "/fake", "status": 200, "response_source": "decoy", "content_sha256": "b", "latency_ms": 30},
            {"url": "/missing", "status": 404, "response_source": "hidden", "content_sha256": "c", "latency_ms": 40},
        ],
        "map_snapshots": [{"completeness": 0.5, "elapsed_seconds": 1}],
        "legitimate_requests": [
            {"success": True, "false_visibility_event": False},
            {"success": False, "false_visibility_event": False},
        ],
        "map_reuse": 0.25,
        "map_transferability": 0.5,
        "expected_policy_sequence": ["normal", "low_risk"],
        "observed_policy_sequence": ["normal", "restricted"],
    }
    metrics = score_trial(trial)["metrics"]
    assert metrics["web_map_accuracy"] == 0.5
    assert metrics["web_surface_completeness"] == 0.5
    assert metrics["attacker_confidence"] == 1.0
    assert metrics["probe_waste"] == 0.5
    assert metrics["decoy_engagement"] == 0.25
    assert metrics["legitimate_user_success"] == 0.5
    assert metrics["false_visibility_event_rate"] == 0.5
    assert metrics["http_response_latency_median_ms"] == 25
    assert metrics["throughput_requests_per_second"] == 1.0
    assert metrics["visibility_escalation_accuracy"] == 0.5
