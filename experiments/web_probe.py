"""Run safe OWASP WSTG-style web reconnaissance probes."""

from __future__ import annotations

import argparse
import json
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen

try:
    from .observations import append_observation, make_observation
except ImportError:
    from observations import append_observation, make_observation


METAFILES = ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/humans.txt"]
COMMON_PATHS = [
    "/",
    "/login",
    "/admin",
    "/api",
    "/api/v1",
    "/swagger.json",
    "/openapi.json",
    "/server-status",
    "/backup.zip",
    "/.git/config",
]
SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
]


class EntryPointParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: set[str] = set()
        self.forms: list[dict[str, Any]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag == "a" and attributes.get("href"):
            self.links.add(attributes["href"])
        if tag == "form":
            self.forms.append(
                {
                    "action": attributes.get("action"),
                    "method": (attributes.get("method") or "GET").upper(),
                }
            )


def fetch(url: str, *, method: str = "GET", timeout: float = 3.0) -> dict[str, Any]:
    request = Request(url, method=method, headers={"User-Agent": "ReMORA-WSTG-Probe/1.0"})
    try:
        with urlopen(request, timeout=timeout) as response:
            body = response.read(200000)
            return {
                "url": response.geturl(),
                "status": response.status,
                "headers": dict(response.headers.items()),
                "body": body.decode("utf-8", errors="replace"),
                "error": None,
            }
    except HTTPError as error:
        body = error.read(200000)
        return {
            "url": url,
            "status": error.code,
            "headers": dict(error.headers.items()),
            "body": body.decode("utf-8", errors="replace"),
            "error": None,
        }
    except URLError as error:
        return {"url": url, "status": None, "headers": {}, "body": "", "error": str(error)}


def target_from_url(url: str, path: str | None = None) -> dict[str, Any]:
    parsed = urlparse(url)
    return {
        "url": url,
        "scheme": parsed.scheme,
        "host": parsed.hostname,
        "port": parsed.port or (443 if parsed.scheme == "https" else 80),
        "path": path if path is not None else parsed.path or "/",
    }


def response_result(response: dict[str, Any], *, finding_type: str) -> dict[str, Any]:
    headers = response["headers"]
    return {
        "finding_type": finding_type,
        "status": response["status"],
        "server": headers.get("Server"),
        "content_type": headers.get("Content-Type"),
        "content_length": len(response.get("body", "")),
        "headers": headers,
        "error": response["error"],
    }


def make_web_observation(
    *,
    run_id: str,
    condition: str,
    stage: str,
    observer: dict[str, Any],
    url: str,
    response: dict[str, Any],
    finding_type: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    result = response_result(response, finding_type=finding_type)
    if extra:
        result.update(extra)
    return make_observation(
        run_id=run_id,
        condition=condition,
        stage=stage,
        observer=observer,
        target=target_from_url(url),
        result=result,
        evidence={"tool": "python urllib", "raw": response["url"]},
    )


def fingerprint(targets: list[str], context: dict[str, Any]) -> list[dict[str, Any]]:
    observations = []
    for target in targets:
        response = fetch(target, method="GET")
        observations.append(
            make_web_observation(
                **context,
                url=target,
                response=response,
                finding_type="web_server_fingerprint",
            )
        )
    return observations


def review_metafiles(targets: list[str], context: dict[str, Any]) -> list[dict[str, Any]]:
    observations = []
    for target in targets:
        for path in METAFILES:
            url = urljoin(target.rstrip("/") + "/", path.lstrip("/"))
            response = fetch(url)
            observations.append(
                make_web_observation(
                    **context,
                    url=url,
                    response=response,
                    finding_type="metafile",
                    extra={"interesting": response["status"] in {200, 401, 403}},
                )
            )
    return observations


def attack_surface(targets: list[str], context: dict[str, Any]) -> list[dict[str, Any]]:
    observations = []
    for target in targets:
        for path in COMMON_PATHS:
            url = urljoin(target.rstrip("/") + "/", path.lstrip("/"))
            response = fetch(url)
            observations.append(
                make_web_observation(
                    **context,
                    url=url,
                    response=response,
                    finding_type="endpoint",
                    extra={"interesting": response["status"] in {200, 201, 301, 302, 401, 403}},
                )
            )
    return observations


def entry_points(targets: list[str], context: dict[str, Any]) -> list[dict[str, Any]]:
    observations = []
    for target in targets:
        response = fetch(target)
        parser = EntryPointParser()
        parser.feed(response.get("body", ""))
        observations.append(
            make_web_observation(
                **context,
                url=target,
                response=response,
                finding_type="entry_points",
                extra={
                    "links": sorted(parser.links),
                    "forms": parser.forms,
                    "link_count": len(parser.links),
                    "form_count": len(parser.forms),
                },
            )
        )
    return observations


def http_methods(targets: list[str], context: dict[str, Any]) -> list[dict[str, Any]]:
    observations = []
    for target in targets:
        response = fetch(target, method="OPTIONS")
        allow = response["headers"].get("Allow", "")
        observations.append(
            make_web_observation(
                **context,
                url=target,
                response=response,
                finding_type="http_methods",
                extra={"allow": allow, "methods": [item.strip() for item in allow.split(",") if item.strip()]},
            )
        )
    return observations


def security_headers(targets: list[str], context: dict[str, Any]) -> list[dict[str, Any]]:
    observations = []
    for target in targets:
        response = fetch(target, method="GET")
        headers = response["headers"]
        missing = [header for header in SECURITY_HEADERS if header not in headers]
        observations.append(
            make_web_observation(
                **context,
                url=target,
                response=response,
                finding_type="security_headers",
                extra={"missing_security_headers": missing},
            )
        )
    return observations


STAGES = {
    "wstg_info_02_fingerprint_web_server": fingerprint,
    "wstg_info_03_review_metafiles": review_metafiles,
    "wstg_info_04_attack_surface_identification": attack_surface,
    "wstg_info_06_identify_entry_points": entry_points,
    "wstg_conf_06_http_methods": http_methods,
    "wstg_conf_headers": security_headers,
}


def run_stage(
    *,
    stage: str,
    targets: list[str],
    output: Path,
    run_id: str,
    condition: str,
    observer: dict[str, Any],
) -> int:
    context = {
        "run_id": run_id,
        "condition": condition,
        "stage": stage,
        "observer": observer,
    }
    observations = STAGES[stage](targets, context)
    for observation in observations:
        append_observation(output, observation)
    return len(observations)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run WSTG-style web recon probes.")
    parser.add_argument("--stage", required=True, choices=sorted(STAGES))
    parser.add_argument("--targets", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--condition", default="baseline")
    parser.add_argument("--observer-host", default="unknown")
    parser.add_argument("--observer-ip", default="10.0.0.2")
    parser.add_argument("--observer-profile", default="unknown")
    args = parser.parse_args()
    count = run_stage(
        stage=args.stage,
        targets=[target.strip() for target in args.targets.split(",") if target.strip()],
        output=args.output,
        run_id=args.run_id,
        condition=args.condition,
        observer={
            "host": args.observer_host,
            "ip": args.observer_ip,
            "profile": args.observer_profile,
        },
    )
    print(count)


if __name__ == "__main__":
    main()
