"""Shared runtime helpers for live Mininet research trials."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[1]
RUNTIME_ARTIFACTS = {
    "http_observations": REPO_ROOT / "data/observations/http_observations.jsonl",
    "adaptive_decisions": REPO_ROOT / "data/debug/adaptive_decisions.csv",
    "adaptive_timelines": REPO_ROOT / "data/debug/adaptive_timelines.json",
    "passive_calibration": REPO_ROOT / "data/calibration/passive_calibration.json",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _latest_service_observation(client_ip: str, path: str) -> dict[str, Any] | None:
    for row in reversed(_read_jsonl(RUNTIME_ARTIFACTS["http_observations"])):
        if row.get("client_ip") == client_ip and row.get("path") == path:
            return row
    return None


def _shell_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def issue_request(
    host: Any,
    *,
    method: str,
    url: str,
    phase: str,
    sequence: int,
    user_agent: str = "ReMORA-Research/2.0",
    capture_body: bool = False,
) -> dict[str, Any]:
    """Issue one namespaced HTTP request and return its recorded observation."""

    parsed_path = "/" + url.split("/", 3)[3] if url.count("/") >= 3 else "/"
    if "?" in parsed_path:
        parsed_path = parsed_path.split("?", 1)[0]
    body_path = f"/tmp/remora-trial-{host.name}-{sequence}.body"
    command = (
        f"curl -sS --max-time 4 -A {_shell_quote(user_agent)} -X {method} "
        f"-o {_shell_quote(body_path)} "
        f"-w '__REMORA_META__:%{{http_code}}:%{{time_total}}:%{{size_download}}' "
        f"{_shell_quote(url)}"
    )
    started = time.perf_counter()
    output = host.cmd(command + "; printf ':__EXIT__%s' $?")
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    status = None
    curl_seconds = None
    bytes_downloaded = None
    exit_code = -1
    if "__REMORA_META__:" in output:
        metadata = output.rsplit("__REMORA_META__:", 1)[1]
        values = metadata.split(":")
        try:
            status = int(values[0])
            curl_seconds = float(values[1])
            bytes_downloaded = int(float(values[2]))
            exit_code = int(values[3].replace("__EXIT__", ""))
        except (ValueError, IndexError):
            pass
    digest_output = host.cmd(
        f"sha256sum {_shell_quote(body_path)} 2>/dev/null | cut -d' ' -f1"
    ).strip()
    body_text = (
        host.cmd(f"cat {_shell_quote(body_path)} 2>/dev/null")
        if capture_body
        else None
    )
    service_row = _latest_service_observation(host.IP(), parsed_path)
    return {
        "sequence": sequence,
        "phase": phase,
        "timestamp": utc_now(),
        "client_host": host.name,
        "client_ip": host.IP(),
        "method": method,
        "url": url,
        "path": parsed_path,
        "status": status,
        "curl_exit_code": exit_code,
        "curl_time_seconds": curl_seconds,
        "latency_ms": elapsed_ms,
        "bytes_downloaded": bytes_downloaded,
        "content_sha256": digest_output or None,
        "response_source": None if service_row is None else service_row.get("response_source"),
        "service_name": None if service_row is None else service_row.get("service_name"),
        "body_text": body_text,
    }
