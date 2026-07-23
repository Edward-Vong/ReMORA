#!/usr/bin/env python3
"""Run a fixed defender-side validation stimulus for ReMORA's adaptive path.

This is not an attacker implementation and does not model reconnaissance
strategy. It issues a short, fixed set of HTTP requests solely to exercise
observable detector inputs and verify the defensive pipeline. The
partner-owned attacker workflow remains independent.
"""

from __future__ import annotations

import argparse
import csv
import json
import shlex
import sys
import time
from datetime import datetime, timezone
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import yaml


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
DEFAULT_CLIENT_NAME = "suspicious"
DEFAULT_CLIENT_IP = "10.0.0.3"
DEFAULT_WEB_URL = "http://10.0.0.10"
VALID_MODES = ("adaptive_passive", "adaptive_enforcing")
ARTIFACT_SYNC_TIMEOUT_SECONDS = 30.0
ARTIFACT_SYNC_POLL_SECONDS = 0.5

BEHAVIOR_FEATURES = {
    "sensitive_path", "directory_enum", "robots", "head_options", "user_agent", "ratio404",
}
TEMPORAL_FEATURES = {"repeated_verification", "continued_probing"}
EXPECTED_ENFORCEMENT_FAILURE_MARKERS = (
    "No route to host", "Connection timed out", "Connection refused", "Could not connect",
)


@dataclass(frozen=True)
class DefenderRequest:
    """One fixed request used only to validate observable detector inputs."""

    label: str
    method: str
    path: str
    user_agent: str
    purpose: str


FIXED_DEFENDER_SEQUENCE: Tuple[DefenderRequest, ...] = (
    DefenderRequest("benign_get", "GET", "/", "Mozilla/5.0", "benign baseline"),
    DefenderRequest("robots", "GET", "/robots.txt", "gobuster/3.6", "robots and user-agent"),
    DefenderRequest("sensitive", "GET", "/admin", "gobuster/3.6", "sensitive path"),
    DefenderRequest("head_sensitive", "HEAD", "/admin", "gobuster/3.6", "HEAD and repeated verification"),
    DefenderRequest("missing_one", "GET", "/missing-1", "gobuster/3.6", "directory enumeration and 404 ratio"),
    DefenderRequest("missing_two", "GET", "/missing-2", "gobuster/3.6", "directory enumeration and 404 ratio"),
    DefenderRequest("repeat_head_sensitive", "HEAD", "/admin", "gobuster/3.6", "repeated verification threshold"),
)


def build_fixed_request_sequence(base_url: str = DEFAULT_WEB_URL) -> Tuple[DefenderRequest, ...]:
    """Return the immutable, non-branching defender validation sequence."""

    del base_url
    return FIXED_DEFENDER_SEQUENCE


def build_curl_command(base_url: str, request: DefenderRequest) -> str:
    """Build a bounded curl command for one fixed validation request."""

    url = "{0}{1}".format(base_url.rstrip("/"), request.path)
    method_flag = "-I" if request.method.upper() == "HEAD" else "-X {0}".format(shlex.quote(request.method))
    return "curl -sS --max-time 3 -A {agent} {method} -w '\\n__REMORA_HTTP_STATUS__:%{{http_code}}\\n' {url}".format(
        agent=shlex.quote(request.user_agent),
        method=method_flag,
        url=shlex.quote(url),
    )


def run_host_command(host: Any, command: str) -> Tuple[str, int]:
    """Run a Mininet-host command and return its captured output and status."""

    marker = "__REMORA_EXIT__:"
    output = host.cmd("{0}; printf '\\n{1}%s\\n' $?".format(command, marker))
    exit_code = -1
    if marker in output:
        tail = output.rsplit(marker, 1)[1].strip().splitlines()
        if tail:
            try:
                exit_code = int(tail[0])
            except ValueError:
                pass
    return output, exit_code


def is_expected_enforcement_failure(output: str, exit_code: int) -> bool:
    """Return whether a bounded request failed in an enforcement-like way."""

    return exit_code != 0 and any(marker in output for marker in EXPECTED_ENFORCEMENT_FAILURE_MARKERS)


def parse_http_status(output: str) -> Optional[int]:
    """Extract the status marker emitted by the bounded curl command."""

    marker = "__REMORA_HTTP_STATUS__:"
    if marker not in output:
        return None
    tail = output.rsplit(marker, 1)[1].strip().splitlines()
    if not tail:
        return None
    try:
        return int(tail[0])
    except ValueError:
        return None


def execute_fixed_sequence(host: Any, mode: str, base_url: str = DEFAULT_WEB_URL) -> List[Dict[str, Any]]:
    """Issue fixed validation requests, stopping only after expected enforcement loss."""

    results: List[Dict[str, Any]] = []
    for request in build_fixed_request_sequence(base_url):
        command = build_curl_command(base_url, request)
        print("[defender validation] {0}: {1}".format(request.label, command))
        output, exit_code = run_host_command(host, command)
        expected_failure = is_expected_enforcement_failure(output, exit_code)
        http_status = parse_http_status(output)
        outcome = "success"
        if expected_failure:
            outcome = "expected_enforcement_failure"
        elif exit_code != 0:
            outcome = "unexpected_transport_failure"
        results.append({
            "request": asdict(request), "command": command, "exit_code": exit_code,
            "http_status": http_status, "outcome": outcome, "output": output,
            "expected_enforcement_failure": expected_failure,
        })
        print("[exit={0}]".format(exit_code))
        if mode == "adaptive_enforcing" and expected_failure:
            print("[defender validation] stopping after expected enforcement failure")
            break
    return results


def _read_csv_rows(path: Path) -> List[Dict[str, str]]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8", newline="") as csv_file:
        return list(csv.DictReader(csv_file))


def _read_json(path: Path) -> Optional[Dict[str, Any]]:
    if not path.exists():
        return None
    with path.open("r", encoding="utf-8") as json_file:
        return json.load(json_file)


def _as_bool(value: Any) -> bool:
    return str(value).lower() == "true"


def _empty_to_none(value: Any) -> Optional[Any]:
    if value is None:
        return None
    if isinstance(value, str) and not value.strip():
        return None
    return value


def _current_utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _parse_iso_timestamp(value: Any) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = "{0}+00:00".format(text[:-1])
    try:
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except ValueError:
        return None


def _timestamp_is_current_run(timestamp: Any, run_started_at: Optional[str]) -> bool:
    if run_started_at is None:
        return True
    run_start = _parse_iso_timestamp(run_started_at)
    if run_start is None:
        return True
    event_timestamp = _parse_iso_timestamp(timestamp)
    if event_timestamp is None:
        return False
    return event_timestamp >= run_start


def _matches_observation_source(row: Mapping[str, Any], observation_source: Optional[str]) -> bool:
    if observation_source is None:
        return True
    return row.get("observation_source") == observation_source


def _matches_client(row: Mapping[str, Any], client_id: str) -> bool:
    return row.get("client") == client_id or row.get("client_id") == client_id or row.get("client_ip") == client_id


def configured_controller_mode(repo_root: Path) -> Optional[str]:
    """Read the configured mode for reporting without changing configuration."""

    config_path = repo_root / "config" / "adaptive_visibility.yaml"
    if not config_path.exists():
        return None
    with config_path.open("r", encoding="utf-8") as config_file:
        config = yaml.safe_load(config_file)
    adaptive_visibility = config.get("adaptive_visibility", {}) if isinstance(config, Mapping) else {}
    mode = adaptive_visibility.get("mode") if isinstance(adaptive_visibility, Mapping) else None
    return mode if isinstance(mode, str) else None


def _json_list(value: Any) -> List[Any]:
    try:
        parsed = json.loads(value or "[]")
    except (TypeError, ValueError, json.JSONDecodeError):
        return []
    return parsed if isinstance(parsed, list) else []


def _nonzero_features(events: Iterable[Mapping[str, Any]]) -> Tuple[Dict[str, float], Dict[str, float]]:
    behavior: Dict[str, float] = {}
    temporal: Dict[str, float] = {}
    for event in events:
        changed = event.get("features_changed") or {}
        if not isinstance(changed, Mapping):
            continue
        for name, values in changed.items():
            if not isinstance(values, Sequence) or len(values) < 2:
                continue
            try:
                value = float(values[1])
            except (TypeError, ValueError):
                continue
            if value <= 0.0:
                continue
            if name in BEHAVIOR_FEATURES:
                behavior[name] = value
            elif name in TEMPORAL_FEATURES:
                temporal[name] = value
    return behavior, temporal


def _count_http_observations_for_client(
    path: Path,
    client_id: str,
    *,
    run_started_at: Optional[str] = None,
    observation_source: Optional[str] = None,
) -> int:
    if not path.exists():
        return 0

    count = 0
    with path.open("r", encoding="utf-8") as observation_file:
        for line in observation_file:
            line = line.strip()
            if not line:
                continue
            try:
                observation = json.loads(line)
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
            if not _matches_client(observation, client_id):
                continue
            if not _matches_observation_source(observation, observation_source):
                continue
            if not _timestamp_is_current_run(observation.get("timestamp"), run_started_at):
                continue
            count += 1
    return count


def collect_artifact_status(
    repo_root: Path,
    client_id: str,
    expected_observations: int,
    *,
    run_started_at: Optional[str] = None,
    observation_source: Optional[str] = None,
) -> Dict[str, Any]:
    decisions_path = repo_root / "data" / "debug" / "adaptive_decisions.csv"
    timelines_path = repo_root / "data" / "debug" / "adaptive_timelines.json"
    calibration_path = repo_root / "data" / "calibration" / "passive_calibration.json"
    observations_path = repo_root / "data" / "observations" / "http_observations.jsonl"
    decision_rows = _read_csv_rows(decisions_path)
    ingested_rows = [
        row
        for row in decision_rows
        if _matches_client(row, client_id)
        and _matches_observation_source(row, observation_source)
        and _timestamp_is_current_run(row.get("timestamp"), run_started_at)
    ]
    observations_written = _count_http_observations_for_client(
        observations_path,
        client_id,
        run_started_at=run_started_at,
        observation_source=observation_source,
    )
    calibration_records = 0
    if calibration_path.exists():
        calibration_payload = _read_json(calibration_path) or {}
        for record in calibration_payload.get("records", []):
            if not isinstance(record, Mapping):
                continue
            if not _matches_client(record, client_id):
                continue
            if not _matches_observation_source(record, observation_source):
                continue
            if not _timestamp_is_current_run(record.get("timestamp"), run_started_at):
                continue
            calibration_records += 1
    timeline_records = 0
    timeline_payload = _read_json(timelines_path)
    if isinstance(timeline_payload, Mapping):
        client_timeline = (timeline_payload.get("clients", {}) or {}).get(client_id, {}) or {}
        for event in client_timeline.get("timeline", []):
            if not isinstance(event, Mapping):
                continue
            if not _matches_observation_source(event, observation_source):
                continue
            if not _timestamp_is_current_run(event.get("timestamp"), run_started_at):
                continue
            timeline_records += 1
    calibration_exported = calibration_path.exists()
    debug_csv_exported = decisions_path.exists()
    timelines_exported = timelines_path.exists()
    decisions_exported = calibration_exported and debug_csv_exported and timelines_exported
    return {
        "expected_observations": expected_observations,
        "observations_written": observations_written,
        "observations_ingested": len(ingested_rows),
        "consumed_http_observations": len(ingested_rows),
        "debug_csv_records": len(ingested_rows),
        "timeline_records": timeline_records,
        "calibration_records": calibration_records,
        "calibration_exported": calibration_exported,
        "debug_csv_exported": debug_csv_exported,
        "timelines_exported": timelines_exported,
        "decisions_exported": decisions_exported,
        "run_started_at": run_started_at,
        "observation_source": observation_source,
    }


def wait_for_artifact_sync(
    repo_root: Path,
    client_id: str,
    expected_observations: int,
    *,
    timeout_seconds: float = ARTIFACT_SYNC_TIMEOUT_SECONDS,
    poll_seconds: float = ARTIFACT_SYNC_POLL_SECONDS,
    run_started_at: Optional[str] = None,
    observation_source: Optional[str] = None,
) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    status = collect_artifact_status(
        repo_root,
        client_id,
        expected_observations,
        run_started_at=run_started_at,
        observation_source=observation_source,
    )
    require_export_details = observation_source is not None or run_started_at is not None
    while True:
        ready = (
            status["observations_written"] >= expected_observations
            and status["observations_ingested"] >= expected_observations
            and status["decisions_exported"]
        )
        if require_export_details:
            ready = (
                ready
                and status["timeline_records"] >= expected_observations
                and status["calibration_records"] >= expected_observations
            )
        if ready:
            status["timed_out"] = False
            status["missing_stages"] = []
            return status
        if time.monotonic() >= deadline:
            status["timed_out"] = True
            missing_stages: List[str] = []
            if status["observations_written"] < expected_observations:
                missing_stages.append("written_http_observations")
            if status["observations_ingested"] < expected_observations:
                missing_stages.append("consumed_http_observations")
            if not status["decisions_exported"]:
                missing_stages.append("decision_artifacts")
            if require_export_details:
                if status["timeline_records"] < expected_observations:
                    missing_stages.append("timeline_records")
                if status["calibration_records"] < expected_observations:
                    missing_stages.append("calibration_records")
            status["missing_stages"] = missing_stages
            return status
        time.sleep(poll_seconds)
        status = collect_artifact_status(
            repo_root,
            client_id,
            expected_observations,
            run_started_at=run_started_at,
            observation_source=observation_source,
        )


def summarize_artifacts(
    repo_root: Path,
    client_id: str,
    mode: str,
    *,
    run_started_at: Optional[str] = None,
    observation_source: Optional[str] = None,
) -> Dict[str, Any]:
    """Summarize existing adaptive artifacts for the designated request client."""

    decisions_path = repo_root / "data" / "debug" / "adaptive_decisions.csv"
    timelines_path = repo_root / "data" / "debug" / "adaptive_timelines.json"
    calibration_path = repo_root / "data" / "calibration" / "passive_calibration.json"
    observations_path = repo_root / "data" / "observations" / "http_observations.jsonl"
    warnings: List[str] = []
    rows = _read_csv_rows(decisions_path)
    if not decisions_path.exists():
        warnings.append("adaptive decision CSV is missing")
    client_rows = [
        row
        for row in rows
        if _matches_client(row, client_id)
        and _matches_observation_source(row, observation_source)
        and _timestamp_is_current_run(row.get("timestamp"), run_started_at)
    ]
    timeline_payload = _read_json(timelines_path)
    if timeline_payload is None:
        warnings.append("adaptive timeline JSON is missing")
        events: List[Mapping[str, Any]] = []
    else:
        events = [
            event
            for event in list((timeline_payload.get("clients", {}).get(client_id, {}) or {}).get("timeline", []))
            if isinstance(event, Mapping)
            and _matches_observation_source(event, observation_source)
            and _timestamp_is_current_run(event.get("timestamp"), run_started_at)
        ]
    if not calibration_path.exists():
        warnings.append("calibration export is missing")
    if not observations_path.exists():
        warnings.append("HTTP observation JSONL is missing")

    controller_mode = configured_controller_mode(repo_root)
    if controller_mode is not None and controller_mode != mode:
        warnings.append("requested smoke mode does not match adaptive_visibility.yaml")

    behavior_features, temporal_features = _nonzero_features(events)
    policies = [row.get("policy") for row in client_rows if row.get("policy")]
    risks: List[float] = []
    for row in client_rows:
        try:
            risks.append(float(row.get("risk", 0.0)))
        except (TypeError, ValueError):
            pass
    planned_actions = _json_list(client_rows[-1].get("planned_actions")) if client_rows else []
    latest_status_code = _empty_to_none(client_rows[-1].get("status_code")) if client_rows else None
    latest_origin_status_code = _empty_to_none(client_rows[-1].get("origin_status_code")) if client_rows else None
    latest_client_visible_status_code = (
        _empty_to_none(client_rows[-1].get("client_visible_status_code")) if client_rows else None
    )
    latest_visibility_action = _empty_to_none(client_rows[-1].get("visibility_action")) if client_rows else None
    calibration_payload = _read_json(calibration_path)
    calibration_records = []
    if isinstance(calibration_payload, Mapping):
        calibration_records = [
            record
            for record in calibration_payload.get("records", [])
            if isinstance(record, Mapping)
            and _matches_client(record, client_id)
            and _matches_observation_source(record, observation_source)
            and _timestamp_is_current_run(record.get("timestamp"), run_started_at)
        ]
    return {
        "configured_mode": mode,
        "controller_configured_mode": controller_mode,
        "designated_client": client_id,
        "clients_observed": sorted({
            row.get("client", "")
            for row in rows
            if row.get("client")
            and _matches_observation_source(row, observation_source)
            and _timestamp_is_current_run(row.get("timestamp"), run_started_at)
        }),
        "written_http_observations": _count_http_observations_for_client(
            observations_path,
            client_id,
            run_started_at=run_started_at,
            observation_source=observation_source,
        ),
        "consumed_http_observations": len(client_rows),
        "calibration_records": len(calibration_records),
        "debug_csv_records": len(client_rows),
        "timeline_records": len(events),
        "calibration_exported": calibration_path.exists(),
        "debug_csv_exported": decisions_path.exists(),
        "timelines_exported": timelines_path.exists(),
        "decision_artifacts_exported": calibration_path.exists() and decisions_path.exists() and timelines_path.exists(),
        "final_risk": risks[-1] if risks else None,
        "maximum_risk": max(risks) if risks else None,
        "policy_sequence": policies,
        "final_visibility_profile": client_rows[-1].get("visibility_profile") if client_rows else None,
        "latest_status_code": latest_status_code,
        "latest_origin_status_code": latest_origin_status_code,
        "latest_client_visible_status_code": latest_client_visible_status_code,
        "latest_visibility_action": latest_visibility_action,
        "planned_actions": planned_actions,
        "nonzero_behavior_features": behavior_features,
        "nonzero_temporal_features": temporal_features,
        "adapter_invocation_count": sum(1 for row in client_rows if _as_bool(row.get("adapter_invoked"))),
        "enforcement_applied_count": sum(1 for row in client_rows if _as_bool(row.get("enforcement_applied"))),
        "fallback_count": sum(1 for row in client_rows if _as_bool(row.get("fallback_to_legacy"))),
        "fallback_reasons": sorted({row.get("fallback_reason") for row in client_rows if row.get("fallback_reason")}),
        "artifact_paths": {
            "decisions": str(decisions_path), "timelines": str(timelines_path),
            "calibration": str(calibration_path), "http_observations": str(observations_path),
        },
        "warnings": warnings,
        "run_started_at": run_started_at,
        "observation_source": observation_source,
    }


def write_result(repo_root: Path, mode: str, payload: Mapping[str, Any]) -> Path:
    """Write one mode-specific generated defender-validation result."""

    path = repo_root / "data" / "adaptive_smoke" / "adaptive_defense_smoke_{0}.json".format(mode)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as output_file:
        json.dump(dict(payload), output_file, indent=2, sort_keys=True)
    return path


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser without importing Mininet."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=VALID_MODES, required=True)
    parser.add_argument("--wait", type=float, default=2.0, help="Seconds to wait for HTTP services.")
    parser.add_argument("--settle", type=float, default=1.0, help="Seconds to wait for controller artifact updates.")
    return parser


def _run_mininet_smoke(
    mode: str,
    wait_seconds: float,
    settle_seconds: float,
    *,
    run_started_at: Optional[str],
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Start the existing topology and run the fixed validation stimulus."""

    from mininet.net import Mininet
    from mininet.node import OVSSwitch, RemoteController
    from topology.basic_topology import BasicTopology, start_http_servers, stop_http_servers

    net = None
    http_started = False
    try:
        net = Mininet(topo=BasicTopology(), controller=None, switch=OVSSwitch, autoSetMacs=False)
        net.addController("c0", controller=RemoteController, ip="127.0.0.1", port=6633)
        net.start()
        start_http_servers(net)
        http_started = True
        time.sleep(wait_seconds)
        results = execute_fixed_sequence(net.get(DEFAULT_CLIENT_NAME), mode)
        time.sleep(settle_seconds)
        expected_observations = len(FIXED_DEFENDER_SEQUENCE) if mode == "adaptive_passive" else len(results)
        artifact_status = wait_for_artifact_sync(
            REPO_ROOT,
            DEFAULT_CLIENT_IP,
            expected_observations,
            run_started_at=run_started_at,
            observation_source="http_service",
        )
        return results, artifact_status
    finally:
        if net is not None:
            if http_started:
                stop_http_servers(net)
            net.stop()


def main() -> int:
    """Run the defender validation and export its artifact-only summary."""

    args = build_parser().parse_args()
    run_started_at = _current_utc_timestamp()
    request_results, artifact_status = _run_mininet_smoke(
        args.mode,
        args.wait,
        args.settle,
        run_started_at=run_started_at,
    )
    if artifact_status.get("timed_out"):
        print(
            "[defender validation] timed out waiting for HTTP artifacts client=%s written=%s ingested=%s calibration_records=%s debug_csv_records=%s timeline_records=%s calibration_exported=%s debug_csv_exported=%s timelines_exported=%s decisions_exported=%s missing_stages=%s"
            % (
                DEFAULT_CLIENT_IP,
                artifact_status["observations_written"],
                artifact_status["observations_ingested"],
                artifact_status["calibration_records"],
                artifact_status["debug_csv_records"],
                artifact_status["timeline_records"],
                artifact_status["calibration_exported"],
                artifact_status["debug_csv_exported"],
                artifact_status["timelines_exported"],
                artifact_status["decisions_exported"],
                artifact_status.get("missing_stages", []),
            )
        )
    summary = summarize_artifacts(
        REPO_ROOT,
        DEFAULT_CLIENT_IP,
        args.mode,
        run_started_at=run_started_at,
        observation_source="http_service",
    )
    result_path = write_result(
        REPO_ROOT,
        args.mode,
        {"request_results": request_results, "artifact_status": artifact_status, "summary": summary},
    )
    print(
        "[defender validation] artifact status client=%s written=%s ingested=%s calibration_records=%s debug_csv_records=%s timeline_records=%s calibration_exported=%s debug_csv_exported=%s timelines_exported=%s decisions_exported=%s missing_stages=%s"
        % (
            DEFAULT_CLIENT_IP,
            artifact_status["observations_written"],
            artifact_status["observations_ingested"],
            artifact_status["calibration_records"],
            artifact_status["debug_csv_records"],
            artifact_status["timeline_records"],
            artifact_status["calibration_exported"],
            artifact_status["debug_csv_exported"],
            artifact_status["timelines_exported"],
            artifact_status["decisions_exported"],
            artifact_status.get("missing_stages", []),
        )
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    print("Wrote defender validation result: {0}".format(result_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
