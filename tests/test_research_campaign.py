from pathlib import Path

from experiments.research_campaign import build_schedule, load_protocol
from src.trust_manager import TrustManager


def test_research_protocol_covers_methodology_conditions_and_rounds():
    protocol = load_protocol(Path("config/research_experiment.yaml"))
    assert [item["id"] for item in protocol["conditions"]] == [
        "baseline_shared", "static_visibility", "progressive_visibility"
    ]
    assert len(protocol["rounds"]) == 5
    assert protocol["repetitions_per_condition"] == 30


def test_campaign_is_balanced_randomized_and_reproducible():
    protocol = load_protocol(Path("config/research_experiment.yaml"))
    first = build_schedule(protocol)
    second = build_schedule(protocol)
    assert first == second
    assert len(first) == 90
    for block in range(1, 31):
        trials = [trial for trial in first if trial.block == block]
        assert {trial.condition for trial in trials} == {
            "baseline_shared", "static_visibility", "progressive_visibility"
        }
    assert first[0].reconnaissance_host != first[0].transfer_peer_host


def test_experiment_static_profile_override_produces_shared_baseline(monkeypatch):
    manager = TrustManager()
    monkeypatch.setenv("REMORA_EXPERIMENT_STATIC_PROFILE", "normal")
    assert manager.get_level_for_ip("10.0.0.1") == "trusted"
    assert manager.get_level_for_ip("10.0.0.2") == "trusted"
    assert manager.get_level_for_ip("10.0.0.3") == "trusted"
