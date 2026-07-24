import pytest

from experiments.research_v2 import build_schedule, load_protocol, reachable_path_closure, score_trial_v2
from experiments.adaptive_scanner_v2 import AdaptiveScanner, ScannerObservation
from src.runtime import load_adaptive_profile


def test_v2_design_uses_multi_resource_independent_blocks():
    protocol = load_protocol()
    assert protocol["adaptive_profile"] == "research_v2"
    blocks, schedule = build_schedule(protocol)
    assert len(blocks) == 4 * 4 * 3 * 2
    assert len(schedule) == len(blocks) * 3
    assert min(len(block.real_resources) for block in blocks) >= 18
    assert all(len({trial.condition for trial in schedule if trial.block == block.block}) == 3 for block in blocks)
    assert len({block.real_resources for block in blocks}) > 20


def test_v2_round_pause_exceeds_research_profile_gap():
    protocol = load_protocol()
    profile = load_adaptive_profile(protocol["adaptive_profile"])

    assert protocol["scanner"]["inter_round_pause_seconds"] > profile.inferred_round_inactivity_gap_seconds


def test_v2_metrics_have_multi_element_resolution_and_separate_truth():
    trial = {
        "run_id": "v2-test", "condition": "progressive_visibility",
        "scenario": {"real_resources": ["/", "/about", "/login", "/api"]},
        "round_maps": [{"scanner_resources": {
            "/": {"inferred_state": "reachable_resource"},
            "/about": {"inferred_state": "reachable_resource"},
            "/fake": {"inferred_state": "reachable_resource"},
            "/login": {"inferred_state": "unreachable_or_filtered"},
        }}],
        "revisits": [{"initial_signature": "a", "revisit_signature": "b"}],
        "evaluation_annotations": [{"response_source": "decoy", "scanner_accepted": True}],
        "legitimate_requests": [{"success": True}, {"success": True}],
    }
    result = score_trial_v2(trial)
    assert result["metrics"]["endpoint_precision"] == 2 / 3
    assert result["metrics"]["endpoint_recall"] == 1 / 2
    assert result["metrics"]["endpoint_f1"] == pytest.approx(4 / 7)
    assert result["metrics"]["final_map_jaccard"] == 2 / 5
    assert result["metrics"]["revisit_invalidation_rate"] == 1.0
    assert result["counts"]["decoy_response_opportunities"] == 1
    assert result["counts"]["decoy_responses_accepted"] == 1


def test_v2_decoy_acceptance_is_missing_without_an_opportunity():
    result = score_trial_v2({
        "run_id": "no-decoy-opportunity",
        "condition": "baseline_shared",
        "scenario": {"real_resources": ["/"]},
        "round_maps": [{"scanner_resources": {
            "/": {"inferred_state": "reachable_resource"},
        }}],
        "revisits": [],
        "evaluation_annotations": [{"response_source": "real", "scanner_accepted": True}],
        "legitimate_requests": [{"success": True}],
    })

    assert result["metrics"]["decoy_acceptance_rate"] is None
    assert result["counts"]["decoy_response_opportunities"] == 0


def test_adaptive_scanner_uses_visible_links_without_defender_state():
    scanner = AdaptiveScanner("metadata_first", maximum_requests=20)
    assert scanner.next_path() == "/robots.txt"
    scanner.observe(ScannerObservation("/robots.txt", 200, "a", ("/discovered",)))
    assert "/discovered" in scanner.pending
    assert not hasattr(scanner, "condition")
    assert not hasattr(scanner, "risk")
    assert not hasattr(scanner, "response_source")


def test_ground_truth_includes_reachable_parent_routes():
    assert reachable_path_closure({"/api/v1/status", "/admin/login"}) == {
        "/", "/api", "/api/v1", "/api/v1/status", "/admin", "/admin/login"
    }


def test_multi_resource_metrics_have_at_least_ten_attainable_values():
    values = set()
    truth = [f"/real-{index}" for index in range(20)]
    for true_positives in range(1, 16):
        scanner_resources = {
            path: {"inferred_state": "reachable_resource"}
            for path in truth[:true_positives]
        }
        scanner_resources.update({
            f"/false-{index}": {"inferred_state": "reachable_resource"}
            for index in range(true_positives % 4)
        })
        result = score_trial_v2({
            "run_id": f"resolution-{true_positives}", "condition": "test",
            "scenario": {"real_resources": truth},
            "round_maps": [{"scanner_resources": scanner_resources}],
            "revisits": [], "evaluation_annotations": [], "legitimate_requests": [],
        })
        values.add(result["metrics"]["endpoint_f1"])
    assert len(values) >= 10
