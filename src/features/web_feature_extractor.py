"""HTTP-focused implementation of the generic feature-extraction contract.

This module is intentionally isolated from controller wiring, Mininet, Ryu,
OpenFlow, and experiment code. It converts ``ReconObservation`` values into a
normalized feature set for the risk engine and keeps the current HTTP-specific
temporal evidence state per client.
"""

from __future__ import annotations

import json
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import re
from typing import Any, Optional, Tuple
from urllib.parse import urlparse

try:
    from core.interfaces import FeatureExtractor
    from core.models import ClientState, NormalizedFeatureSet, ReconObservation
    from runtime.adaptive_config import (
        CONFIG_PATH as ADAPTIVE_PROFILE_CONFIG_PATH,
        DEFAULT_ADAPTIVE_PROFILE_NAME,
        AdaptiveProfile,
        load_adaptive_profile,
    )
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.core.interfaces import FeatureExtractor
    from src.core.models import ClientState, NormalizedFeatureSet, ReconObservation
    from src.runtime.adaptive_config import (
        CONFIG_PATH as ADAPTIVE_PROFILE_CONFIG_PATH,
        DEFAULT_ADAPTIVE_PROFILE_NAME,
        AdaptiveProfile,
        load_adaptive_profile,
    )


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


def _extract_service_name(metadata: dict[str, Any]) -> str:
    service_name = _extract_string(metadata, ("service_name", "service", "target_service"))
    return service_name.strip() or "unknown_service"


@dataclass
class _ClientTrackingState:
    behavior_events: list["_BehaviorEvent"] = field(default_factory=list)
    seen_event_signatures: set[Tuple[Any, ...]] = field(default_factory=set)
    request_count: int = 0
    status_404_count: int = 0
    sensitive_path_hits: int = 0
    head_options_hits: int = 0
    repeated_verification_hits: int = 0
    continued_probing_hits: int = 0
    path_counts: dict[str, int] = field(default_factory=dict)
    recent_paths: deque[str] = field(default_factory=deque)
    deception_seen: bool = False
    deception_active: bool = False
    deception_activated_at: Optional[datetime] = None
    most_recent_deceptive_resource: Optional[Tuple[str, str]] = None
    deception_expires_at: Optional[datetime] = None
    last_observation_signature: Optional[Tuple[Any, ...]] = None
    active_round: Optional["_InferredRound"] = None
    completed_rounds: list["_InferredRound"] = field(default_factory=list)
    discovered_resource_identities: set[Tuple[str, str]] = field(default_factory=set)
    resource_first_discovery_timestamps: dict[Tuple[str, str], datetime] = field(default_factory=dict)
    verification_events: list["_VerificationEvent"] = field(default_factory=list)


@dataclass
class _InferredRound:
    round_id: int
    started_at: datetime
    last_qualifying_timestamp: datetime
    completed_at: Optional[datetime] = None
    qualifying_observations: list[dict[str, Any]] = field(default_factory=list)
    external_metadata: dict[str, Any] = field(default_factory=dict)
    discovered_resource_identities: set[Tuple[str, str]] = field(default_factory=set)
    verification_resource_identities: set[Tuple[str, str]] = field(default_factory=set)
    counted_as_verification: bool = False
    verification_timestamp: Optional[datetime] = None
    verification_resource_identity: Optional[Tuple[str, str]] = None
    deception_active_at_start: bool = False
    deception_activated_at_start: Optional[datetime] = None
    deception_expires_at_start: Optional[datetime] = None
    observed_deception_timestamp: Optional[datetime] = None
    observed_deception_resource_identity: Optional[Tuple[str, str]] = None
    counted_as_continual_probing: bool = False
    continual_probing_timestamp: Optional[datetime] = None
    continual_probing_resource_identity: Optional[Tuple[str, str]] = None


@dataclass(frozen=True)
class _VerificationEvent:
    round_id: int
    timestamp: datetime
    resource_identity: Tuple[str, str]
    first_discovery_timestamp: datetime


@dataclass(frozen=True)
class _BehaviorEvent:
    timestamp: datetime
    sequence: int
    path: str
    service_name: str
    resource_identity: Tuple[str, str]
    method: str
    status_code: Optional[int]
    origin_status_code: Optional[int]
    client_visible_status_code: Optional[int]
    visibility_action: Optional[str]
    user_agent: str
    observation_source: str
    is_sensitive_path: bool
    is_robots_path: bool
    is_head_options: bool
    is_known_enumeration_user_agent: bool
    has_deception_metadata: bool
    external_round_metadata: dict[str, Any]
    signature: Tuple[Any, ...]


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
        "remora-adaptive-scanner",
    )

    def __init__(
        self,
        *,
        behavior_window_seconds: Optional[int] = None,
        sensitive_path_threshold: Optional[float] = None,
        directory_enum_window_size: Optional[int] = None,
        directory_enum_unique_threshold: Optional[float] = None,
        head_options_threshold: Optional[float] = None,
        ratio404_min_requests: Optional[int] = None,
        repeated_verification_threshold: Optional[float] = None,
        continued_probing_threshold: Optional[float] = None,
        sensitive_path_keywords: Optional[Tuple[str, ...]] = None,
        enumeration_user_agents: Optional[Tuple[str, ...]] = None,
        adaptive_profile: Optional[AdaptiveProfile] = None,
        adaptive_profile_name: Optional[str] = None,
        adaptive_profile_path: Optional[object] = ADAPTIVE_PROFILE_CONFIG_PATH,
    ) -> None:
        profile = adaptive_profile or load_adaptive_profile(
            adaptive_profile_name or DEFAULT_ADAPTIVE_PROFILE_NAME,
            config_path=adaptive_profile_path,
        )

        self.adaptive_profile = profile
        self.behavior_window_seconds = int(
            profile.behavior_window_seconds if behavior_window_seconds is None else behavior_window_seconds
        )
        self.sensitive_path_threshold = float(
            profile.sensitive_path_normalization_max if sensitive_path_threshold is None else sensitive_path_threshold
        )
        self._directory_enum_history_cap = (
            None if directory_enum_window_size is None else int(directory_enum_window_size)
        )
        self.directory_enum_window_size = int(
            profile.directory_enum_window_size if directory_enum_window_size is None else directory_enum_window_size
        )
        self.directory_enum_unique_threshold = float(
            profile.directory_enumeration_unique_path_max
            if directory_enum_unique_threshold is None
            else directory_enum_unique_threshold
        )
        self.head_options_threshold = float(
            profile.head_options_normalization_max if head_options_threshold is None else head_options_threshold
        )
        self.ratio404_min_requests = int(profile.ratio404_min_samples if ratio404_min_requests is None else ratio404_min_requests)
        self.repeated_verification_threshold = float(
            profile.repeated_verification_normalization_max
            if repeated_verification_threshold is None
            else repeated_verification_threshold
        )
        self.continued_probing_threshold = float(
            profile.continual_probing_normalization_max if continued_probing_threshold is None else continued_probing_threshold
        )
        self.sensitive_path_keywords = tuple(
            sensitive_path_keywords if sensitive_path_keywords is not None else self.DEFAULT_SENSITIVE_PATH_KEYWORDS
        )
        self.enumeration_user_agents = tuple(
            enumeration_user_agents if enumeration_user_agents is not None else self.DEFAULT_ENUMERATION_USER_AGENTS
        )
        self.static_resource_exclusions = tuple(profile.static_resource_exclusions)
        self._enumeration_user_agent_pattern = re.compile(
            "|".join(re.escape(token) for token in self.enumeration_user_agents),
            re.IGNORECASE,
        )
        self._client_states: dict[str, _ClientTrackingState] = {}
        self._sequence_by_client: dict[str, int] = {}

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
        origin_status_code = self._extract_origin_status_code(metadata)
        client_visible_status_code = self._extract_client_visible_status_code(metadata)
        visibility_action = self._extract_visibility_action(metadata)
        user_agent = _extract_user_agent(metadata)
        deception_flag = self._has_deception_metadata(metadata, visibility_action)
        observation_timestamp = self._parse_observation_timestamp(observation.timestamp)
        service_name = _extract_service_name(metadata)
        resource_identity = self._resource_identity(metadata, path)
        observation_signature = self._observation_signature(
            observation,
            observation_timestamp,
            path,
            service_name,
            resource_identity,
            method,
            status_code,
            origin_status_code,
            client_visible_status_code,
            visibility_action,
            user_agent,
            deception_flag,
            observation_source,
            metadata,
        )

        if observation_signature in tracking_state.seen_event_signatures:
            return self._build_feature_set(
                observation,
                tracking_state,
                observation_timestamp,
                path,
                user_agent,
                observation_source,
            )

        tracking_state.last_observation_signature = observation_signature

        if observation_source == HTTP_SERVICE_OBSERVATION_SOURCE:
            event = _BehaviorEvent(
                timestamp=observation_timestamp,
                sequence=self._next_sequence(observation.client_id),
                path=path,
                service_name=service_name,
                resource_identity=resource_identity,
                method=method,
                status_code=status_code,
                origin_status_code=origin_status_code,
                client_visible_status_code=client_visible_status_code,
                visibility_action=visibility_action,
                user_agent=user_agent,
                observation_source=observation_source,
                is_sensitive_path=self._is_sensitive_path(path),
                is_robots_path=self._is_robots_path(path),
                is_head_options=method in {"HEAD", "OPTIONS"},
                is_known_enumeration_user_agent=self._is_known_enumeration_user_agent(user_agent),
                has_deception_metadata=deception_flag,
                external_round_metadata=self._extract_external_round_metadata(metadata),
                signature=observation_signature,
            )
            tracking_state.behavior_events.append(event)
            tracking_state.seen_event_signatures.add(observation_signature)
            self._rebuild_compatibility_state(tracking_state)
            if self._directory_enum_history_cap is not None:
                tracking_state.recent_paths.append(path)
                while len(tracking_state.recent_paths) > self._directory_enum_history_cap:
                    tracking_state.recent_paths.popleft()
            else:
                tracking_state.recent_paths.append(path)

        return self._build_feature_set(
            observation,
            tracking_state,
            observation_timestamp,
            path,
            user_agent,
            observation_source,
        )

    def qualifies_for_reconnaissance(self, observation: ReconObservation) -> bool:
        """Return whether an observation would count as qualifying reconnaissance."""

        metadata = observation.raw_event_metadata or {}
        if not isinstance(metadata, dict):
            return False
        if self._observation_source(metadata) != HTTP_SERVICE_OBSERVATION_SOURCE:
            return False

        tracking_state = self._client_states.get(observation.client_id)
        seen_paths = {event.path for event in tracking_state.behavior_events} if tracking_state is not None else set()
        path = self._extract_path(metadata)
        method = self._extract_method(metadata)
        status_code = self._extract_status_code(metadata)
        origin_status_code = self._extract_origin_status_code(metadata)
        client_visible_status_code = self._extract_client_visible_status_code(metadata)
        visibility_action = self._extract_visibility_action(metadata)
        user_agent = _extract_user_agent(metadata)
        deception_flag = self._has_deception_metadata(metadata, visibility_action)
        observation_timestamp = self._parse_observation_timestamp(observation.timestamp)
        service_name = _extract_service_name(metadata)
        resource_identity = self._resource_identity(metadata, path)

        event = _BehaviorEvent(
            timestamp=observation_timestamp,
            sequence=0,
            path=path,
            service_name=service_name,
            resource_identity=resource_identity,
            method=method,
            status_code=status_code,
            origin_status_code=origin_status_code,
            client_visible_status_code=client_visible_status_code,
            visibility_action=visibility_action,
            user_agent=user_agent,
            observation_source=HTTP_SERVICE_OBSERVATION_SOURCE,
            is_sensitive_path=self._is_sensitive_path(path),
            is_robots_path=self._is_robots_path(path),
            is_head_options=method in {"HEAD", "OPTIONS"},
            is_known_enumeration_user_agent=self._is_known_enumeration_user_agent(user_agent),
            has_deception_metadata=deception_flag,
            external_round_metadata=self._extract_external_round_metadata(metadata),
            signature=(),
        )
        return self._qualifies_for_reconnaissance(event, seen_paths)

    def _extract_path(self, metadata: dict[str, Any]) -> str:
        raw_path = _extract_string(metadata, ("path", "request_path", "uri", "request_uri", "url"))
        if not raw_path:
            return "/"
        return _normalize_path(raw_path)

    def _extract_method(self, metadata: dict[str, Any]) -> str:
        return _extract_string(metadata, ("method", "http_method", "request_method")).upper()

    def _extract_status_code(self, metadata: dict[str, Any]) -> Optional[int]:
        return _extract_int(metadata, ("status_code", "http_status", "response_status"))

    def _extract_origin_status_code(self, metadata: dict[str, Any]) -> Optional[int]:
        origin_status_code = _extract_int(metadata, ("origin_status_code", "origin_http_status", "origin_response_status"))
        client_visible_status_code = _extract_int(
            metadata,
            ("client_visible_status_code", "visible_status_code", "client_http_status", "client_response_status"),
        )
        visibility_action = self._extract_visibility_action(metadata)
        if origin_status_code is not None:
            return origin_status_code
        if client_visible_status_code is None and visibility_action is None:
            return self._extract_status_code(metadata)
        return None

    def _extract_client_visible_status_code(self, metadata: dict[str, Any]) -> Optional[int]:
        return _extract_int(
            metadata,
            ("client_visible_status_code", "visible_status_code", "client_http_status", "client_response_status"),
        )

    def _extract_visibility_action(self, metadata: dict[str, Any]) -> Optional[str]:
        action = _extract_string(metadata, ("visibility_action", "action_type", "policy"))
        return action or None

    def _observation_signature(
        self,
        observation: ReconObservation,
        observation_timestamp: datetime,
        path: str,
        service_name: str,
        resource_identity: Tuple[str, str],
        method: str,
        status_code: Optional[int],
        origin_status_code: Optional[int],
        client_visible_status_code: Optional[int],
        visibility_action: Optional[str],
        user_agent: str,
        deception_flag: bool,
        observation_source: str,
        metadata: dict[str, Any],
    ) -> tuple[Any, ...]:
        event_identity = metadata.get("event_id") or metadata.get("observation_id") or metadata.get("request_id")
        metadata_fingerprint = json.dumps(metadata, sort_keys=True, default=str)
        return (
            observation.client_id,
            observation_timestamp.isoformat(),
            path,
            service_name,
            resource_identity,
            method,
            status_code,
            origin_status_code,
            client_visible_status_code,
            visibility_action,
            user_agent,
            deception_flag,
            observation_source,
            event_identity,
            metadata_fingerprint,
        )

    def _parse_observation_timestamp(self, timestamp: Any) -> datetime:
        if isinstance(timestamp, datetime):
            parsed = timestamp
        else:
            normalized = str(timestamp).strip()
            if not normalized:
                raise ValueError("observation timestamp must not be empty")
            normalized = normalized.replace("Z", "+00:00")
            try:
                parsed = datetime.fromisoformat(normalized)
            except ValueError as exc:
                raise ValueError(f"invalid observation timestamp: {timestamp!r}") from exc

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)

    def _next_sequence(self, client_id: str) -> int:
        next_sequence = self._sequence_by_client.get(client_id, 0) + 1
        self._sequence_by_client[client_id] = next_sequence
        return next_sequence

    def _rebuild_compatibility_state(self, tracking_state: _ClientTrackingState) -> None:
        ordered_history = sorted(tracking_state.behavior_events, key=lambda event: (event.timestamp, event.sequence))
        tracking_state.request_count = len(ordered_history)
        tracking_state.status_404_count = sum(1 for event in ordered_history if event.origin_status_code == 404)
        tracking_state.sensitive_path_hits = sum(1 for event in ordered_history if event.is_sensitive_path)
        tracking_state.head_options_hits = sum(1 for event in ordered_history if event.is_head_options)

        path_counts: dict[str, int] = {}
        repeated_verification_hits = 0
        for event in ordered_history:
            if event.is_sensitive_path or event.is_robots_path:
                repeated_verification_hits += 1 if event.path in path_counts else 0
            path_counts[event.path] = path_counts.get(event.path, 0) + 1

        tracking_state.path_counts = path_counts
        tracking_state.repeated_verification_hits = repeated_verification_hits
        tracking_state.deception_seen = any(event.has_deception_metadata for event in ordered_history)
        self._rebuild_round_state(tracking_state, ordered_history)

    def _observation_source(self, metadata: dict[str, Any]) -> str:
        source = _extract_string(metadata, ("observation_source", "source"))
        return source or HTTP_SERVICE_OBSERVATION_SOURCE

    def _resource_identity(self, metadata: dict[str, Any], path: str) -> tuple[str, str]:
        service_name = _extract_service_name(metadata)
        normalized_path = _normalize_path(path)
        return (service_name, normalized_path)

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

    def _has_deception_metadata(self, metadata: dict[str, Any], visibility_action: Optional[str] = None) -> bool:
        del visibility_action
        if metadata.get("deception_observed") or metadata.get("is_deceptive") or metadata.get("is_canary"):
            return True
        response_source = _extract_string(metadata, ("response_source", "response_role", "source"))
        if response_source.lower() in {"decoy", "canary", "deceptive", "fake"}:
            return True
        deception_metadata = metadata.get("deception_metadata")
        if isinstance(deception_metadata, dict):
            for key in ("service_role", "response_source", "role", "visibility_mode"):
                value = deception_metadata.get(key)
                if isinstance(value, str) and value.lower() in {"decoy", "canary", "deceptive", "fake"}:
                    return True
            if deception_metadata.get("deception_observed") or deception_metadata.get("is_deceptive") or deception_metadata.get(
                "is_canary"
            ):
                return True
        return False

    def _is_static_resource_path(self, path: str) -> bool:
        path_lower = path.lower().rstrip("/")
        if not path_lower:
            return False

        path_segments = [segment for segment in path_lower.split("/") if segment]
        for exclusion in self.static_resource_exclusions:
            token = exclusion.lower().strip().rstrip("/")
            if not token:
                continue
            if path_lower == token or path_lower.endswith(f"/{token}"):
                return True
            if token in path_segments:
                return True

            basename = path_lower.rsplit("/", 1)[-1]
            if basename == token or basename.startswith(f"{token}."):
                return True
        return False

    def _qualifies_for_reconnaissance(
        self,
        event: _BehaviorEvent,
        seen_paths: set[str],
    ) -> bool:
        if self._is_static_resource_path(event.path):
            return False
        if event.is_sensitive_path or event.is_robots_path:
            return True
        if event.is_head_options or event.is_known_enumeration_user_agent:
            return True
        if event.origin_status_code == 404:
            return True
        if event.path in {"", "/"}:
            return False
        return event.path not in seen_paths

    def _extract_external_round_metadata(self, metadata: dict[str, Any]) -> dict[str, Any]:
        external_metadata: dict[str, Any] = {}
        for key in ("round_id", "external_round_id", "round_label", "round_name"):
            value = metadata.get(key)
            if value is not None:
                external_metadata[key] = value
        return external_metadata

    def _rebuild_round_state(
        self,
        tracking_state: _ClientTrackingState,
        ordered_history: list[_BehaviorEvent],
    ) -> None:
        active_round: Optional[_InferredRound] = None
        completed_rounds: list[_InferredRound] = []
        verification_events: list[_VerificationEvent] = []
        discovered_resource_identities: set[Tuple[str, str]] = set()
        seen_paths: set[str] = set()
        latest_timestamp: Optional[datetime] = None
        next_round_id = 0
        deception_active = False
        deception_activated_at: Optional[datetime] = None
        most_recent_deceptive_resource: Optional[Tuple[str, str]] = None
        deception_expires_at: Optional[datetime] = None
        continual_probing_hits = 0

        def snapshot_deception_state() -> tuple[bool, Optional[datetime], Optional[datetime], Optional[Tuple[str, str]]]:
            return (
                deception_active,
                deception_activated_at,
                deception_expires_at,
                most_recent_deceptive_resource,
            )

        def register_deception(event: _BehaviorEvent) -> None:
            nonlocal deception_active, deception_activated_at, most_recent_deceptive_resource, deception_expires_at
            deception_active = True
            deception_activated_at = event.timestamp
            most_recent_deceptive_resource = event.resource_identity
            deception_expires_at = event.timestamp + timedelta(
                seconds=float(self.adaptive_profile.temporal_history_window_seconds)
            )

        def finalize_round(round_state: Optional[_InferredRound]) -> None:
            if round_state is None:
                return

            round_state.completed_at = round_state.last_qualifying_timestamp
            if round_state.counted_as_verification and round_state.verification_timestamp is not None:
                verification_resource_identity = round_state.verification_resource_identity
                if verification_resource_identity is None and round_state.verification_resource_identities:
                    verification_resource_identity = sorted(round_state.verification_resource_identities)[0]
                if verification_resource_identity is None and round_state.discovered_resource_identities:
                    verification_resource_identity = sorted(round_state.discovered_resource_identities)[0]
                if verification_resource_identity is not None:
                    first_discovery_timestamp = tracking_state.resource_first_discovery_timestamps.get(
                        verification_resource_identity,
                        round_state.started_at,
                    )
                    verification_events.append(
                        _VerificationEvent(
                            round_id=round_state.round_id,
                            timestamp=round_state.verification_timestamp,
                            resource_identity=verification_resource_identity,
                            first_discovery_timestamp=first_discovery_timestamp,
                        )
                    )
            discovered_resource_identities.update(round_state.discovered_resource_identities)
            completed_rounds.append(round_state)

        for event in ordered_history:
            latest_timestamp = event.timestamp
            qualifies = self._qualifies_for_reconnaissance(event, seen_paths)
            if qualifies:
                inactivity_seconds = None
                if active_round is not None:
                    inactivity_seconds = (event.timestamp - active_round.last_qualifying_timestamp).total_seconds()
                if active_round is None or (
                    inactivity_seconds is not None
                    and inactivity_seconds > float(self.adaptive_profile.inferred_round_inactivity_gap_seconds)
                ):
                    finalize_round(active_round)
                    next_round_id += 1
                    active_round = _InferredRound(
                        round_id=next_round_id,
                        started_at=event.timestamp,
                        last_qualifying_timestamp=event.timestamp,
                        qualifying_observations=[],
                        external_metadata=dict(event.external_round_metadata),
                        deception_active_at_start=snapshot_deception_state()[0],
                        deception_activated_at_start=snapshot_deception_state()[1],
                        deception_expires_at_start=snapshot_deception_state()[2],
                    )

                if active_round is None:
                    if event.has_deception_metadata:
                        register_deception(event)
                    seen_paths.add(event.path)
                    continue

                active_round.qualifying_observations.append(
                    {
                        "timestamp": event.timestamp.isoformat(),
                        "path": event.path,
                        "service_name": event.service_name,
                        "resource_identity": list(event.resource_identity),
                        "method": event.method,
                        "status_code": event.status_code,
                        "origin_status_code": event.origin_status_code,
                        "client_visible_status_code": event.client_visible_status_code,
                        "visibility_action": event.visibility_action,
                        "user_agent": event.user_agent,
                        "observation_source": event.observation_source,
                    }
                )
                if not active_round.external_metadata:
                    active_round.external_metadata = dict(event.external_round_metadata)
                if event.has_deception_metadata:
                    active_round.observed_deception_timestamp = event.timestamp
                    active_round.observed_deception_resource_identity = event.resource_identity

                if event.resource_identity not in active_round.discovered_resource_identities:
                    active_round.discovered_resource_identities.add(event.resource_identity)
                    tracking_state.resource_first_discovery_timestamps.setdefault(event.resource_identity, event.timestamp)
                    if event.resource_identity in discovered_resource_identities and not active_round.counted_as_verification:
                        active_round.counted_as_verification = True
                        active_round.verification_timestamp = event.timestamp
                        active_round.verification_resource_identity = event.resource_identity
                        active_round.verification_resource_identities.add(event.resource_identity)
                elif event.resource_identity in discovered_resource_identities and not active_round.counted_as_verification:
                    active_round.counted_as_verification = True
                    active_round.verification_timestamp = event.timestamp
                    active_round.verification_resource_identity = event.resource_identity
                    active_round.verification_resource_identities.add(event.resource_identity)

                if active_round.counted_as_verification and event.resource_identity in discovered_resource_identities:
                    active_round.verification_resource_identities.add(event.resource_identity)

                active_round.last_qualifying_timestamp = event.timestamp
                if event.has_deception_metadata:
                    register_deception(event)
            elif event.has_deception_metadata:
                register_deception(event)

            seen_paths.add(event.path)

        if active_round is not None and latest_timestamp is not None:
            inactivity_seconds = (latest_timestamp - active_round.last_qualifying_timestamp).total_seconds()
            if inactivity_seconds > float(self.adaptive_profile.inferred_round_inactivity_gap_seconds):
                finalize_round(active_round)
                active_round = None

        if active_round is not None and active_round.counted_as_verification and active_round.verification_timestamp is not None:
            verification_resource_identity = active_round.verification_resource_identity
            if verification_resource_identity is None and active_round.verification_resource_identities:
                verification_resource_identity = sorted(active_round.verification_resource_identities)[0]
            if verification_resource_identity is not None:
                verification_events.append(
                    _VerificationEvent(
                        round_id=active_round.round_id,
                        timestamp=active_round.verification_timestamp,
                        resource_identity=verification_resource_identity,
                        first_discovery_timestamp=tracking_state.resource_first_discovery_timestamps.get(
                            verification_resource_identity,
                            active_round.started_at,
                        ),
                    )
                )

        if latest_timestamp is not None:
            cutoff = latest_timestamp - timedelta(seconds=self.adaptive_profile.temporal_history_window_seconds)
            verification_events = [event for event in verification_events if event.timestamp >= cutoff]
            completed_rounds = [
                round_state
                for round_state in completed_rounds
                if round_state.last_qualifying_timestamp >= cutoff
                or (round_state.completed_at is not None and round_state.completed_at >= cutoff)
            ]

        if (
            deception_active
            and deception_expires_at is not None
            and latest_timestamp is not None
            and latest_timestamp > deception_expires_at
        ):
            deception_active = False

        considered_rounds = list(completed_rounds)
        if active_round is not None:
            considered_rounds.append(active_round)

        for round_state in considered_rounds:
            if (
                round_state.deception_active_at_start
                and round_state.deception_activated_at_start is not None
                and round_state.started_at > round_state.deception_activated_at_start
                and (
                    round_state.deception_expires_at_start is None
                    or round_state.started_at <= round_state.deception_expires_at_start
                )
            ):
                round_state.counted_as_continual_probing = True
                round_state.continual_probing_timestamp = round_state.started_at
                continual_probing_hits += 1

        current_discovered_resource_identities = set(discovered_resource_identities)
        if active_round is not None:
            current_discovered_resource_identities.update(active_round.discovered_resource_identities)

        tracking_state.discovered_resource_identities = current_discovered_resource_identities
        tracking_state.verification_events = verification_events
        tracking_state.repeated_verification_hits = len(verification_events)
        tracking_state.continued_probing_hits = continual_probing_hits
        tracking_state.deception_active = deception_active
        tracking_state.deception_activated_at = deception_activated_at
        tracking_state.most_recent_deceptive_resource = most_recent_deceptive_resource
        tracking_state.deception_expires_at = deception_expires_at
        tracking_state.active_round = active_round
        tracking_state.completed_rounds = completed_rounds

    def _normalize_count(self, count: int, threshold: float) -> float:
        if threshold <= 0:
            return 0.0
        return _clamp(count / threshold, 0.0, 1.0)

    def _normalize_directory_enum_score(self, events: list[_BehaviorEvent]) -> float:
        qualifying_paths = self._qualifying_paths(events)
        unique_count = len(set(qualifying_paths))
        if unique_count <= 0:
            return 0.0
        return _clamp(unique_count / max(1.0, self.directory_enum_unique_threshold), 0.0, 1.0)

    def _qualifying_paths(self, events: list[_BehaviorEvent]) -> list[str]:
        seen_paths: set[str] = set()
        qualifying_paths: list[str] = []
        for event in events:
            if self._qualifies_for_reconnaissance(event, seen_paths):
                qualifying_paths.append(event.path)
            seen_paths.add(event.path)
        return qualifying_paths

    def _ratio_404(self, events: list[_BehaviorEvent]) -> float:
        usable_events = [event for event in events if event.origin_status_code is not None]
        request_count = len(usable_events)
        if request_count < self.ratio404_min_requests or request_count <= 0:
            return 0.0
        status_404_count = sum(1 for event in usable_events if event.origin_status_code == 404)
        return _clamp(status_404_count / request_count, 0.0, 1.0)

    def _behavior_window_events(
        self,
        tracking_state: _ClientTrackingState,
        observation_timestamp: datetime,
    ) -> list[_BehaviorEvent]:
        cutoff = observation_timestamp - timedelta(seconds=self.behavior_window_seconds)
        return [
            event
            for event in sorted(tracking_state.behavior_events, key=lambda event: (event.timestamp, event.sequence))
            if cutoff <= event.timestamp <= observation_timestamp
        ]

    def _build_feature_set(
        self,
        observation: ReconObservation,
        tracking_state: _ClientTrackingState,
        observation_timestamp: datetime,
        path: str,
        user_agent: str,
        observation_source: str,
    ) -> NormalizedFeatureSet:
        window_events = self._behavior_window_events(tracking_state, observation_timestamp)
        is_http_service = observation_source == HTTP_SERVICE_OBSERVATION_SOURCE
        behavior_features = {
            "sensitive_path": self._normalize_count(
                sum(1 for event in window_events if event.is_sensitive_path),
                self.sensitive_path_threshold,
            ),
            "directory_enum": self._normalize_directory_enum_score(window_events),
            "robots": 1.0 if is_http_service and any(event.is_robots_path for event in window_events) else 0.0,
            "head_options": self._normalize_count(
                sum(1 for event in window_events if event.is_head_options),
                self.head_options_threshold,
            ),
            "user_agent": 1.0
            if is_http_service and any(event.is_known_enumeration_user_agent for event in window_events)
            else 0.0,
            "ratio404": self._ratio_404(window_events),
        }
        temporal_features = {
            "repeated_verification": self._normalize_count(tracking_state.repeated_verification_hits, self.repeated_verification_threshold),
            "continued_probing": self._normalize_count(tracking_state.continued_probing_hits, self.continued_probing_threshold),
        }

        return NormalizedFeatureSet(
            client_id=observation.client_id,
            timestamp=observation.timestamp,
            extractor_name="web_feature_extractor",
            behavior_features={key: _clamp(value, 0.0, 1.0) for key, value in behavior_features.items()},
            temporal_features={key: _clamp(value, 0.0, 1.0) for key, value in temporal_features.items()},
            context_features={},
        )
