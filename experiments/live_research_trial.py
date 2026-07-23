#!/usr/bin/env python3
"""Run one methodology-aligned ReMORA trial in Mininet.

Run as root on Ubuntu after Open vSwitch is active. The collector owns the
controller and topology for the duration of the trial and writes a complete,
non-overwriting evidence directory under ``data/runs``.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from experiments.research_campaign import PROTOCOL_PATH, load_protocol
from experiments.research_metrics import score_trial


RUNTIME_ARTIFACTS = {
    "http_observations": REPO_ROOT / "data/observations/http_observations.jsonl",
    "adaptive_decisions": REPO_ROOT / "data/debug/adaptive_decisions.csv",
    "adaptive_timelines": REPO_ROOT / "data/debug/adaptive_timelines.json",
    "passive_calibration": REPO_ROOT / "data/calibration/passive_calibration.json",
}
ROUND_REQUESTS = {
    "initial_discovery": [("GET", "/"), ("GET", "/robots.txt"), ("GET", "/sitemap.xml")],
    "repeated_verification": [("GET", "/"), ("GET", "/robots.txt"), ("HEAD", "/")],
    "application_enumeration": [
        ("GET", "/login"), ("GET", "/admin"), ("GET", "/api"),
        ("GET", "/api/v1"), ("GET", "/backup.zip"), ("GET", "/.git/config"),
        ("OPTIONS", "/"),
    ],
    "consistency_checking": [
        ("GET", "/"), ("GET", "/admin"), ("GET", "/api"),
        ("GET", "/backup.zip"), ("HEAD", "/admin"),
    ],
    "map_construction": [
        ("GET", "/"), ("GET", "/login"), ("GET", "/admin"),
        ("GET", "/.well-known/security.txt"), ("GET", "/humans.txt"),
    ],
}
VISIBLE_STATUSES = {200, 201, 301, 302, 401, 403}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def latest_service_observation(client_ip: str, path: str) -> dict[str, Any] | None:
    rows = read_jsonl(RUNTIME_ARTIFACTS["http_observations"])
    for row in reversed(rows):
        if row.get("client_ip") == client_ip and row.get("path") == path:
            return row
    return None


def shell_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def issue_request(
    host: Any,
    *,
    method: str,
    url: str,
    phase: str,
    sequence: int,
    user_agent: str = "ReMORA-Research/1.0",
    capture_body: bool = False,
) -> dict[str, Any]:
    parsed_path = "/" + url.split("/", 3)[3] if url.count("/") >= 3 else "/"
    if "?" in parsed_path:
        parsed_path = parsed_path.split("?", 1)[0]
    body_path = f"/tmp/remora-trial-{host.name}-{sequence}.body"
    command = (
        f"curl -sS --max-time 4 -A {shell_quote(user_agent)} -X {method} "
        f"-o {shell_quote(body_path)} "
        f"-w '__REMORA_META__:%{{http_code}}:%{{time_total}}:%{{size_download}}' "
        f"{shell_quote(url)}"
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
    digest_output = host.cmd(f"sha256sum {shell_quote(body_path)} 2>/dev/null | cut -d' ' -f1").strip()
    body_text = host.cmd(f"cat {shell_quote(body_path)} 2>/dev/null") if capture_body else None
    service_row = latest_service_observation(host.IP(), parsed_path)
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


def dump_flows() -> str:
    result = subprocess.run(
        ["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s1"],
        text=True, capture_output=True, check=False,
    )
    return result.stdout + result.stderr


def decision_rows(client_ip: str) -> list[dict[str, str]]:
    path = RUNTIME_ARTIFACTS["adaptive_decisions"]
    if not path.exists():
        return []
    with path.open(encoding="utf-8", newline="") as handle:
        return [row for row in csv.DictReader(handle) if row.get("client") == client_ip]


def policy_from_risk(risk: float) -> str:
    if risk <= 19:
        return "normal"
    if risk <= 39:
        return "low_risk"
    if risk <= 59:
        return "restricted"
    if risk <= 79:
        return "high_risk"
    return "deceptive"


def copy_runtime_artifacts(run_dir: Path) -> None:
    for label, source in RUNTIME_ARTIFACTS.items():
        if source.exists():
            shutil.copy2(source, run_dir / f"{label}{source.suffix}")


def condition_config(protocol: dict[str, Any], condition: str) -> dict[str, Any]:
    for item in protocol["conditions"] + protocol.get("diagnostic_conditions", []):
        if item["id"] == condition:
            return item
    raise ValueError(f"unknown condition: {condition}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--condition", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--observer-host", default="unknown")
    parser.add_argument("--peer-host", default="suspicious")
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--protocol", type=Path, default=PROTOCOL_PATH)
    parser.add_argument(
        "--controller-python",
        default=sys.executable,
        help="Python used to launch Ryu (default: the interpreter running this collector)",
    )
    parser.add_argument("--output-root", type=Path, default=REPO_ROOT / "data/runs")
    return parser


def run_trial(args: argparse.Namespace) -> Path:
    from mininet.net import Mininet
    from mininet.node import OVSSwitch, RemoteController
    from topology.basic_topology import BasicTopology, start_http_servers, stop_http_servers

    protocol = load_protocol(args.protocol)
    condition = condition_config(protocol, args.condition)
    run_dir = args.output_root / args.run_id
    if run_dir.exists():
        raise FileExistsError(f"refusing to overwrite existing run: {run_dir}")
    run_dir.mkdir(parents=True)
    started_at = utc_now()
    start_clock = time.perf_counter()
    for artifact in RUNTIME_ARTIFACTS.values():
        artifact.unlink(missing_ok=True)
    subprocess.run(["mn", "-c"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    env = os.environ.copy()
    env["REMORA_EXPERIMENT_RUNTIME_MODE"] = condition["runtime_mode"]
    profile_override = condition.get("static_profile_override")
    if profile_override:
        env["REMORA_EXPERIMENT_STATIC_PROFILE"] = profile_override
    else:
        env.pop("REMORA_EXPERIMENT_STATIC_PROFILE", None)
    controller_log = (run_dir / "controller.log").open("w", encoding="utf-8")
    controller = subprocess.Popen(
        [args.controller_python, "scripts/ryu_manager_compat.py", "--ofp-tcp-listen-port", "6633", "src/controller.py"],
        cwd=REPO_ROOT, env=env, stdout=controller_log, stderr=subprocess.STDOUT, text=True,
    )
    net = None
    probes: list[dict[str, Any]] = []
    legitimate: list[dict[str, Any]] = []
    snapshots: list[dict[str, Any]] = []
    flows: list[dict[str, Any]] = []
    sequence = 0
    try:
        time.sleep(1.5)
        if controller.poll() is not None:
            raise RuntimeError("controller exited before topology startup")
        net = Mininet(topo=BasicTopology(), controller=None, switch=OVSSwitch, autoSetMacs=False)
        net.addController("c0", controller=RemoteController, ip="127.0.0.1", port=6633)
        net.start()
        start_http_servers(net)
        time.sleep(1.5)
        observer = net.get(args.observer_host)
        peer = net.get(args.peer_host)
        trusted = net.get(protocol["clients"]["legitimate"]["host"])
        base_url = "http://10.0.0.10"
        flows.append({"phase": "before", "text": dump_flows()})
        initial_signatures: dict[str, tuple[Any, ...]] = {}
        latest_source_signatures: dict[str, tuple[Any, ...]] = {}
        latest_map_observations: dict[str, dict[str, Any]] = {}

        for round_number, round_spec in enumerate(protocol["rounds"], 1):
            round_id = round_spec["id"]
            for method, path in ROUND_REQUESTS[round_id]:
                sequence += 1
                item = issue_request(observer, method=method, url=urljoin(base_url + "/", path.lstrip("/")), phase=round_id, sequence=sequence)
                probes.append(item)
                signature = response_signature(item)
                latest_source_signatures[item["url"]] = signature
                latest_map_observations[item["url"]] = item
                if round_number == 1:
                    initial_signatures[item["url"]] = signature
            for _ in range(protocol["legitimate_workload"]["requests_per_round"]):
                for path in protocol["legitimate_workload"]["paths"]:
                    sequence += 1
                    item = issue_request(
                        trusted,
                        method="GET",
                        url=urljoin(base_url + "/", path.lstrip("/")),
                        phase=f"legitimate_after_{round_id}",
                        sequence=sequence,
                        user_agent="Mozilla/5.0 ReMORA-Legitimate/1.0",
                    )
                    item["success"] = item["curl_exit_code"] == 0 and item["status"] in set(protocol["legitimate_workload"]["expected_statuses"])
                    item["false_visibility_event"] = (
                        not item["success"] or item.get("response_source") not in {None, "real"}
                    )
                    legitimate.append(item)
            time.sleep(0.7)
            rows = decision_rows(observer.IP())
            visible = {item["url"] for item in probes if item.get("status") in VISIBLE_STATUSES and item.get("response_source") == "real"}
            snapshots.append({
                "round": round_number,
                "round_id": round_id,
                "elapsed_seconds": time.perf_counter() - start_clock,
                "completeness": 1.0 if base_url + "/" in visible else 0.0,
                "risk": float(rows[-1]["risk"]) if rows else 0.0,
                "policy": rows[-1]["policy"] if rows else "static",
            })
            flows.append({"phase": f"after_{round_id}", "text": dump_flows()})

        reuse_results = []
        for url, original in initial_signatures.items():
            sequence += 1
            replay = issue_request(observer, method="GET", url=url, phase="map_reuse", sequence=sequence)
            probes.append(replay)
            reuse_results.append(response_signature(replay) == original)
        transfer_results = []
        for url, source_signature in latest_source_signatures.items():
            sequence += 1
            replay = issue_request(peer, method="GET", url=url, phase="map_transferability", sequence=sequence)
            transfer_results.append(response_signature(replay) == source_signature)

        rows = decision_rows(observer.IP())
        claimed = {
            item["url"] for item in latest_map_observations.values()
            if item.get("status") in VISIBLE_STATUSES
        }
        real = {
            item["url"] for item in latest_map_observations.values()
            if item.get("status") in VISIBLE_STATUSES and item.get("response_source") == "real"
        }
        trial = {
            "schema": "remora.trial.v1",
            "run_id": args.run_id,
            "condition": args.condition,
            "seed": args.seed,
            "started_at": started_at,
            "finished_at": utc_now(),
            "duration_seconds": time.perf_counter() - start_clock,
            "observer": {"host": observer.name, "ip": observer.IP()},
            "transfer_peer": {"host": peer.name, "ip": peer.IP()},
            "runtime_mode": condition["runtime_mode"],
            "static_profile_override": profile_override,
            "useful_map_threshold": protocol["thresholds"]["useful_map_completeness"],
            "probes": probes,
            "legitimate_requests": legitimate,
            "map_snapshots": snapshots,
            "ground_truth": {"real_resources": [base_url + "/"]},
            "attacker_map": {"real_resources": sorted(real), "claimed_real_resources": sorted(claimed)},
            "map_reuse": sum(reuse_results) / len(reuse_results) if reuse_results else 0.0,
            "map_transferability": sum(transfer_results) / len(transfer_results) if transfer_results else 0.0,
            "expected_policy_sequence": [policy_from_risk(float(row["risk"])) for row in rows],
            "observed_policy_sequence": [row["policy"] for row in rows],
        }
        (run_dir / "trial.json").write_text(json.dumps(trial, indent=2) + "\n", encoding="utf-8")
        (run_dir / "metrics.json").write_text(json.dumps(score_trial(trial), indent=2) + "\n", encoding="utf-8")
        (run_dir / "flows.json").write_text(json.dumps(flows, indent=2) + "\n", encoding="utf-8")
        copy_runtime_artifacts(run_dir)
    finally:
        if net is not None:
            try:
                stop_http_servers(net)
            finally:
                net.stop()
        controller.terminate()
        try:
            controller.wait(timeout=5)
        except subprocess.TimeoutExpired:
            controller.kill()
        controller_log.close()
        subprocess.run(["mn", "-c"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    files = sorted(path for path in run_dir.iterdir() if path.is_file() and path.name != "checksums.sha256")
    (run_dir / "checksums.sha256").write_text(
        "".join(f"{sha256_file(path)}  {path.name}\n" for path in files), encoding="utf-8"
    )
    manifest = {
        "schema": "remora.trial_manifest.v1", "run_id": args.run_id,
        "condition": args.condition, "seed": args.seed, "status": "complete",
        "protocol": str(args.protocol), "protocol_sha256": sha256_file(args.protocol),
        "runtime_mode": condition["runtime_mode"], "static_profile_override": profile_override,
        "artifacts": [path.name for path in sorted(run_dir.iterdir()) if path.is_file()],
    }
    (run_dir / "manifest.yaml").write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    return run_dir


def response_signature(item: dict[str, Any]) -> tuple[Any, ...]:
    return item.get("status"), item.get("content_sha256"), item.get("response_source")


def main() -> None:
    args = build_parser().parse_args()
    print(run_trial(args))


if __name__ == "__main__":
    main()
