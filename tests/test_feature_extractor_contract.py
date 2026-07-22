from src.core.interfaces import FeatureExtractor
from src.core.models import ClientState, NormalizedFeatureSet, ReconObservation
from src.features.web_feature_extractor import WebFeatureExtractor
from src.risk.risk_engine import DefaultRiskEngine


def _observation(**metadata):
    return ReconObservation(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        protocol="http",
        raw_event_metadata=metadata,
    )


def test_web_feature_extractor_conforms_to_generic_feature_extractor_contract():
    extractor = WebFeatureExtractor()

    assert isinstance(extractor, FeatureExtractor)


def test_web_feature_extractor_accepts_recon_observation_and_returns_normalized_feature_set():
    extractor = WebFeatureExtractor()
    client_state = ClientState(client_id="client-a")
    observation = _observation(method="GET", path="/", status_code=200)

    features = extractor.extract(observation, client_state)

    assert isinstance(features, NormalizedFeatureSet)
    assert features.client_id == observation.client_id
    assert features.timestamp == observation.timestamp
    assert features.extractor_name == "web_feature_extractor"
    assert set(features.behavior_features) == {
        "sensitive_path",
        "directory_enum",
        "robots",
        "head_options",
        "user_agent",
        "ratio404",
    }
    assert set(features.temporal_features) == {
        "repeated_verification",
        "continued_probing",
    }


def test_risk_engine_accepts_generic_feature_output_without_http_specific_dependency():
    engine = DefaultRiskEngine()
    feature_set = NormalizedFeatureSet(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        extractor_name="generic",
        behavior_features={"sensitive_path": 1.0},
        temporal_features={"repeated_verification": 1.0},
        context_features={},
    )

    decision = engine.calculate(feature_set, ClientState(client_id="client-a"))

    assert decision.client_id == "client-a"
    assert decision.risk_score > 0.0
    assert decision.contributing_features["behavior_score"] > 0.0
