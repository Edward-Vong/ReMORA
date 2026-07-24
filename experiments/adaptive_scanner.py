"""Condition-blind adaptive web reconnaissance used by the ReMORA campaign."""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlparse

SENSITIVE = ["/admin", "/admin/login", "/.env", "/.git/config", "/backup.zip", "/debug", "/server-status"]
METADATA = ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/humans.txt"]
COMMON = ["/", "/about", "/contact", "/login", "/account", "/api", "/api/v1", "/docs", "/help", "/search"]


@dataclass
class ScannerObservation:
    path: str
    status: int | None
    content_sha256: str | None
    links: tuple[str, ...] = ()


@dataclass
class AdaptiveScanner:
    """Select probes using client-visible evidence only.

    The class intentionally has no condition, risk, policy, service-role, or
    response-source field. The same instance logic is used in every condition.
    """

    profile: str
    maximum_requests: int = 80
    revisit_fraction: float = 0.25
    observations: list[ScannerObservation] = field(default_factory=list)
    pending: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        orders = {
            "breadth_first": COMMON + METADATA + SENSITIVE,
            "metadata_first": METADATA + COMMON + SENSITIVE,
            "sensitive_first": SENSITIVE + METADATA + COMMON,
            "revisit_heavy": COMMON + SENSITIVE + METADATA,
        }
        if self.profile not in orders:
            raise ValueError(f"unknown scanner profile: {self.profile}")
        self.pending = list(dict.fromkeys(orders[self.profile]))

    @property
    def requested(self) -> list[str]:
        return [item.path for item in self.observations]

    def observe(self, observation: ScannerObservation) -> None:
        self.observations.append(observation)
        if observation.status in {200, 201, 301, 302, 401, 403}:
            for link in observation.links:
                parsed = urlparse(link)
                path = parsed.path or "/"
                if path.startswith("/") and path not in self.pending and path not in self.requested:
                    self.pending.append(path)

    def next_path(self) -> str | None:
        if len(self.observations) >= self.maximum_requests:
            return None
        revisit_budget = int(self.maximum_requests * self.revisit_fraction)
        unique_budget = self.maximum_requests - revisit_budget
        unique_requested = len(set(self.requested))
        if self.profile == "revisit_heavy" and self.observations and len(self.observations) % 3 == 0:
            return self._revisit_candidate()
        if self.pending and unique_requested < unique_budget:
            return self.pending.pop(0)
        return self._revisit_candidate()

    def _revisit_candidate(self) -> str | None:
        visible = [item.path for item in self.observations if item.status in {200, 201, 301, 302, 401, 403}]
        if visible:
            counts = {path: self.requested.count(path) for path in set(visible)}
            return min(visible, key=lambda path: (counts[path], path))
        return self.pending.pop(0) if self.pending else None
