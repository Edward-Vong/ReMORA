"""HTTP-focused implementation of the generic feature-extraction contract.

This module is intentionally isolated from controller wiring, Mininet, Ryu,
OpenFlow, and experiment code. It converts ``ReconObservation`` values into a
normalized feature set for the risk engine and keeps the current HTTP-specific
temporal evidence state per client.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import re
from typing import Any, Optional, Tuple
from urllib.parse import urlparse

try:
    from core.interfaces import FeatureExtractor
    from core.models import ClientState, NormalizedFeatureSet, ReconObservation
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.core.interfaces import FeatureExtractor
    from src.core.models import ClientState, NormalizedFeatureSet, ReconObservation


def _clamp(value: float, lower: float, upper: float) -> float:
    if value < lower:
        return lower
    if value > upper:
        return upper
    return value


def _to_text(value: Any) -> str:
    if value is None:
        return ""
    return str(value)


def _normalize_path(raw_path: str) -> str:
    path = raw_path.strip()
    if not path:
        return "/"
    parsed = urlparse(path)
    if parsed.scheme or parsed.netloc:
        path = parsed.path or "/"
    if not path.startswith("/"):
        path = f"/{path}"
    return path


def _extract_string(metadata: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        value = metadata.get(key)
        if value is not None:
            return _to_text(value)
    return ""


def _extract_int(metadata: dict[str, Any], keys: tuple[str, ...]) -> Optional[int]:
    for key in keys:
        value = metadata.get(key)
        if value is None:
            continue
        try:
            return int(value)
        except (TypeError, ValueError):
            continue
    return None


def _extract_headers(metadata: dict[str, Any]) -> dict[str, Any]:
    headers = metadata.get("headers")
    return headers if isinstance(headers, dict) else {}


def _extract_user_agent(metadata: dict[str, Any]) -> str:
    headers = _extract_headers(metadata)
    for key in ("user_agent", "user-agent", "User-Agent"):
        value = metadata.get(key)
        if value is not None:
            return _to_text(value)
        header_value = headers.get(key)
        if header_value is not None:
            return _to_text(header_value)
    return ""


@dataclass
class _ClientTrackingState:
    request_count: int = 0
    status_404_count: int = 0
    sensitive_path_hits: int = 0
    head_options_hits: int = 0
    repeated_verification_hits: int = 0
    continued_probing_hits: int = 0
    path_counts: dict[str, int] = field(default_factory=dict)
    recent_paths: deque[str] = field(default_factory=deque)
    deception_seen: bool = False
    last_observation_signature: Optional[Tuple[Any, ...]] = None


HTTP_SERVICE_OBSERVATION_SOURCE = "http_service"
PACKET_OBSERVATION_SOURCE = "packet"


class WebFeatureExtractor(FeatureExtractor):
    """Extract normalized HTTP reconnaissance features from raw observation metadata."""

    DEFAULT_SENSITIVE_PATH_KEYWORDS: tuple[str, ...] = (
        "/admin",
        "/login",
        "/config",
        "/backup",
        "/secret",
        "/private",
        "/phpmyadmin",
        "/wp-admin",
        "/.git",
    )
    DEFAULT_ENUMERATION_USER_AGENTS: tuple[str, ...] = (
        "gobuster",
        "ffuf",
        "dirb",
        "dirbuster",
        "feroxbuster",
        "nikto",
        "wfuzz",
        "curl",
    )

    def __init__(
        self,
        *,
        sensitive_path_threshold: float = 3.0,
        directory_enum_window_size: int = 5,
        directory_enum_unique_threshold: float = 4.0,
        head_options_threshold: float = 2.0,
        ratio404_min_requests: int = 5,
        repeated_verification_threshold: float = 2.0,
        continued_probing_threshold: float = 2.0,
        sensitive_path_keywords: Optional[Tuple[str, ...]] = None,
        enumeration_user_agents: Optional[Tuple[str, ...]] = None,
    ) -> None:
        self.sensitive_path_threshold = float(sensitive_path_threshold)
        self.directory_enum_window_size = int(directory_enum_window_size)
        self.directory_enum_unique_threshold = float(directory_enum_unique_threshold)
        self.head_options_threshold = float(head_options_threshold)
        self.ratio404_min_requests = int(ratio404_min_requests)
        self.repeated_verification_threshold = float(repeated_verification_threshold)
        self.continued_probing_threshold = float(continued_probing_threshold)
        self.sensitive_path_keywords = tuple(
            sensitive_path_keywords if sensitive_path_keywords is not None else self.DEFAULT_SENSITIVE_PATH_KEYWORDS
        )
        self.enumeration_user_agents = tuple(
            enumeration_user_agents if enumeration_user_agents is not None else self.DEFAULT_ENUMERATION_USER_AGENTS
        )
        self._enumeration_user_agent_pattern = re.compile(
            "|".join(re.escape(token) for token in self.enumeration_user_agents),
            re.IGNORECASE,
        )
        self._client_states: dict[str, _ClientTrackingState] = {}

    def extract(
        self,
        observation: ReconObservation,
        client_state: ClientState,
    ) -> NormalizedFeatureSet:
        del client_state

        tracking_state = self._client_states.setdefault(observation.client_id, _ClientTrackingState())
        metadata = observation.raw_event_metadata or {}
        observation_source = self._observation_source(metadata)
        path = self._extract_path(metadata)
        method = self._extract_method(metadata)
        status_code = self._extract_status_code(metadata)
        user_agent = _extract_user_agent(metadata)
        deception_flag = self._has_deception_metadata(metadata)
        observation_signature = self._observation_signature(
            observation,
            path,
            method,
            status_code,
            user_agent,
            deception_flag,
            observation_source,
        )

        if tracking_state.last_observation_signature == observation_signature:
            return self._build_feature_set(
                observation,
                tracking_state,
                path,
                user_agent,
                observation_source,
            )

        tracking_state.last_observation_signature = observation_signature

        if observation_source != HTTP_SERVICE_OBSERVATION_SOURCE:
            return self._build_feature_set(
                observation,
                tracking_state,
                path,
                user_agent,
                observation_source,
            )

        tracking_state.request_count += 1
        tracking_state.recent_paths.append(path)
        while len(tracking_state.recent_paths) > self.directory_enum_window_size:
            tracking_state.recent_paths.popleft()

        if status_code == 404:
            tracking_state.status_404_count += 1

        if self._is_sensitive_path(path):
            tracking_state.sensitive_path_hits += 1

        if method in {"HEAD", "OPTIONS"}:
            tracking_state.head_options_hits += 1

        if self._is_known_enumeration_user_agent(user_agent):
            pass

        if self._is_suspicious_path(path) and tracking_state.path_counts.get(path, 0) > 0:
            tracking_state.repeated_verification_hits += 1

        tracking_state.path_counts[path] = tracking_state.path_counts.get(path, 0) + 1

        should_count_continued_probing = tracking_state.deception_seen
        if deception_flag:
            tracking_state.deception_seen = True
        if should_count_continued_probing:
            tracking_state.continued_probing_hits += 1

        return self._build_feature_set(
            observation,
            tracking_state,
            path,
            user_agent,
            observation_source,
        )

    def _extract_path(self, metadata: dict[str, Any]) -> str:
        raw_path = _extract_string(metadata, ("path", "request_path", "uri", "request_uri", "url"))
        if not raw_path:
            return "/"
        return _normalize_path(raw_path)

    def _extract_method(self, metadata: dict[str, Any]) -> str:
        return _extract_string(metadata, ("method", "http_method", "request_method")).upper()

    def _extract_status_code(self, metadata: dict[str, Any]) -> Optional[int]:
        return _extract_int(metadata, ("status_code", "http_status", "response_status"))

    def _observation_signature(
        self,
        observation: ReconObservation,
        path: str,
        method: str,
        status_code: Optional[int],
        user_agent: str,
        deception_flag: bool,
        observation_source: str,
    ) -> tuple[Any, ...]:
        return (
            observation.client_id,
            observation.timestamp,
            path,
            method,
            status_code,
            user_agent,
            deception_flag,
            observation_source,
            tuple(sorted((observation.raw_event_metadata or {}).items())),
        )

    def _observation_source(self, metadata: dict[str, Any]) -> str:
        source = _extract_string(metadata, ("observation_source", "source"))
        return source or HTTP_SERVICE_OBSERVATION_SOURCE

    def _is_sensitive_path(self, path: str) -> bool:
        path_lower = path.lower()
        return any(keyword in path_lower for keyword in self.sensitive_path_keywords)

    def _is_suspicious_path(self, path: str) -> bool:
        return self._is_sensitive_path(path) or self._is_robots_path(path)

    def _is_robots_path(self, path: str) -> bool:
        return path.lower().rstrip("/").endswith("/robots.txt") or path.lower().rstrip("/") == "/robots.txt"

    def _is_known_enumeration_user_agent(self, user_agent: str) -> bool:
        if not user_agent:
            return False
        return bool(self._enumeration_user_agent_pattern.search(user_agent))

    def _has_deception_metadata(self, metadata: dict[str, Any]) -> bool:
        if metadata.get("deception_observed") or metadata.get("is_deceptive") or metadata.get("is_canary"):
            return True
        visibility_action = _extract_string(metadata, ("visibility_action", "action_type", "policy"))
        return visibility_action.lower() in {"deceive", "canary"}

    def _normalize_count(self, count: int, threshold: float) -> float:
        if threshold <= 0:
            return 0.0
        return _clamp(count / threshold, 0.0, 1.0)

    def _normalize_directory_enum_score(self, recent_paths: deque[str]) -> float:
        unique_count = len(set(recent_paths))
        if unique_count <= 1:
            return 0.0
        denominator = max(1.0, self.directory_enum_unique_threshold - 1.0)
        return _clamp((unique_count - 1.0) / denominator, 0.0, 1.0)

    def _ratio_404(self, tracking_state: _ClientTrackingState) -> float:
        if tracking_state.request_count < self.ratio404_min_requests:
            return 0.0
        if tracking_state.request_count <= 0:
            return 0.0
        return _clamp(tracking_state.status_404_count / tracking_state.request_count, 0.0, 1.0)

    def _build_feature_set(
        self,
        observation: ReconObservation,
        tracking_state: _ClientTrackingState,
        path: str,
        user_agent: str,
        observation_source: str,
    ) -> NormalizedFeatureSet:
        is_http_service = observation_source == HTTP_SERVICE_OBSERVATION_SOURCE
        behavior_features = {
            "sensitive_path": self._normalize_count(
                tracking_state.sensitive_path_hits,
                self.sensitive_path_threshold,
            ),
            "directory_enum": self._normalize_directory_enum_score(tracking_state.recent_paths),
            "robots": 1.0 if is_http_service and self._is_robots_path(path) else 0.0,
            "head_options": self._normalize_count(
                tracking_state.head_options_hits,
                self.head_options_threshold,
            ),
            "user_agent": 1.0 if is_http_service and self._is_known_enumeration_user_agent(user_agent) else 0.0,
            "ratio404": self._ratio_404(tracking_state),
        }
        temporal_features = {
            "repeated_verification": self._normalize_count(
                tracking_state.repeated_verification_hits,
                self.repeated_verification_threshold,
            ),
            "continued_probing": self._normalize_count(
                tracking_state.continued_probing_hits,
                self.continued_probing_threshold,
            ),
        }

        return NormalizedFeatureSet(
            client_id=observation.client_id,
            timestamp=observation.timestamp,
            extractor_name="web_feature_extractor",
            behavior_features={key: _clamp(value, 0.0, 1.0) for key, value in behavior_features.items()},
            temporal_features={key: _clamp(value, 0.0, 1.0) for key, value in temporal_features.items()},
            context_features={},
        )
