#!/usr/bin/env python3
"""Execute one corrected multi-resource ReMORA v2 trial in Mininet."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from experiments.adaptive_scanner_v2 import AdaptiveScanner, ScannerObservation
from experiments.live_research_trial import RUNTIME_ARTIFACTS, issue_request
from experiments.research_v2 import PROTOCOL_PATH, build_schedule, load_protocol, score_trial_v2

VISIBLE = {200, 201, 301, 302, 401, 403}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def links_from_html(body: str | None) -> tuple[str, ...]:
    if not body:
        return ()
    return tuple(sorted(set(re.findall(r'href=["\']([^"\']+)', body, flags=re.IGNORECASE))))


def scanner_state(item: dict[str, Any]) -> str:
    if item.get("status") in VISIBLE:
        return "reachable_resource"
    if item.get("status") == 404:
        return "reachable_not_found"
    if item.get("status") is None:
        return "unreachable_or_filtered"
    return "reachable_other_response"


def condition_config(protocol: dict[str, Any], condition: str) -> dict[str, Any]:
    return next(item for item in protocol["conditions"] if item["id"] == condition)


def run_trial(args: argparse.Namespace) -> Path:
    from mininet.net import Mininet
    from mininet.node import OVSSwitch, RemoteController
    from topology.basic_topology import BasicTopology, start_http_servers, stop_http_servers

    protocol = load_protocol(args.protocol)
    blocks, _ = build_schedule(protocol)
    scenario = next(item for item in blocks if item.block == args.block)
    condition = condition_config(protocol, args.condition)
    run_dir = args.output_root / args.run_id
    if run_dir.exists():
        raise FileExistsError(f"refusing to overwrite: {run_dir}")
    run_dir.mkdir(parents=True)
    for artifact in RUNTIME_ARTIFACTS.values():
        artifact.unlink(missing_ok=True)
    subprocess.run(["mn", "-c"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    env = os.environ.copy()
    env["REMORA_EXPERIMENT_RUNTIME_MODE"] = condition["runtime_mode"]
    adaptive_profile = protocol.get("adaptive_profile")
    if adaptive_profile:
        env["REMORA_EXPERIMENT_ADAPTIVE_PROFILE"] = str(adaptive_profile)
    else:
        env.pop("REMORA_EXPERIMENT_ADAPTIVE_PROFILE", None)
    if condition.get("static_profile_override"):
        env["REMORA_EXPERIMENT_STATIC_PROFILE"] = condition["static_profile_override"]
    else:
        env.pop("REMORA_EXPERIMENT_STATIC_PROFILE", None)
    controller_log = (run_dir / "controller.log").open("w", encoding="utf-8")
    controller = subprocess.Popen(
        [args.controller_python, "scripts/ryu_manager_compat.py", "--ofp-tcp-listen-port", "6633", "src/controller.py"],
        cwd=REPO_ROOT, env=env, stdout=controller_log, stderr=subprocess.STDOUT, text=True,
    )
    net = None
    started = utc_now()
    start_clock = time.perf_counter()
    scanner_rows: list[dict[str, Any]] = []
    legitimate_rows: list[dict[str, Any]] = []
    round_maps: list[dict[str, Any]] = []
    evaluations: list[dict[str, Any]] = []
    revisits: list[dict[str, Any]] = []
    first_signatures: dict[str, tuple[Any, ...]] = {}
    latest: dict[str, dict[str, Any]] = {}
    try:
        time.sleep(1.5)
        if controller.poll() is not None:
            raise RuntimeError("controller exited before topology startup")
        net = Mininet(topo=BasicTopology(), controller=None, switch=OVSSwitch, autoSetMacs=False)
        net.addController("c0", controller=RemoteController, ip="127.0.0.1", port=6633)
        net.start()
        provisioning = start_http_servers(
            net,
            endpoint_sets={"real_web": scenario.real_resources, "decoy_web": scenario.decoy_resources, "canary_admin": ["/"]},
            content_tag=f"v2-{scenario.scenario_seed:08x}",
        )
        time.sleep(1.5)
        (run_dir / "provisioning.json").write_text(json.dumps(provisioning, indent=2) + "\n", encoding="utf-8")
        health = net.get("real_web").cmd("curl -sS --max-time 2 -o /dev/null -w '%{http_code}' http://127.0.0.1/").strip()
        if health != "200":
            raise RuntimeError(f"scenario real_web health check failed: {health!r}")
        observer = net.get(args.observer_host)
        trusted = net.get("trusted")
        scanner = AdaptiveScanner(scenario.scanner_profile, maximum_requests=args.maximum_requests)
        sequence = 0
        per_round = max(1, args.maximum_requests // 5)
        inter_round_pause_seconds = float(protocol["scanner"].get("inter_round_pause_seconds", 0.0))
        workloads = protocol["legitimate_workloads"]
        while True:
            path = scanner.next_path()
            if path is None:
                break
            sequence += 1
            request_started = time.perf_counter()
            item = issue_request(
                observer, method="GET", url=f"http://10.0.0.10{path}",
                phase=f"adaptive_probe_{sequence}", sequence=sequence,
                user_agent="ReMORA-Adaptive-Scanner/2.0", capture_body=True,
            )
            body = item.pop("body_text", None)
            scanner.observe(ScannerObservation(path, item.get("status"), item.get("content_sha256"), links_from_html(body)))
            signature = (item.get("status"), item.get("content_sha256"))
            if path in first_signatures:
                revisits.append({"path": path, "initial_signature": first_signatures[path], "revisit_signature": signature})
            else:
                first_signatures[path] = signature
            latest[path] = item
            scanner_rows.append(item)
            evaluations.append({
                "sequence": sequence, "path": path, "response_source": item.get("response_source"),
                "scanner_accepted": item.get("status") in VISIBLE,
            })
            if sequence % 5 == 0:
                workload = workloads[((sequence // 5) - 1) % len(workloads)]
                legit_path = workload["paths"][(sequence // 5) % len(workload["paths"])]
                legit = issue_request(
                    trusted, method="GET", url=f"http://10.0.0.10{legit_path}",
                    phase=f"legitimate_{workload['id']}", sequence=sequence,
                    user_agent="Mozilla/5.0 ReMORA-Legitimate/2.0",
                )
                legit.pop("body_text", None)
                legit["workload"] = workload["id"]
                legit["success"] = legit.get("curl_exit_code") == 0 and legit.get("status") in ({404} if legit_path == "/missing-page" else VISIBLE)
                legitimate_rows.append(legit)
            round_boundary = sequence % per_round == 0 or sequence == args.maximum_requests
            if round_boundary:
                round_maps.append({
                    "round": len(round_maps) + 1,
                    "scanner_resources": {
                        path: {"inferred_state": scanner_state(value), "status": value.get("status"),
                               "content_sha256": value.get("content_sha256")}
                        for path, value in sorted(latest.items())
                    },
                })
                if sequence < args.maximum_requests and inter_round_pause_seconds > 0:
                    time.sleep(inter_round_pause_seconds)
            if not args.no_pacing:
                remaining = (1.0 / scenario.request_rate) - (time.perf_counter() - request_started)
                if remaining > 0:
                    time.sleep(remaining)
        if not round_maps or round_maps[-1]["round"] < 5:
            round_maps.append({
                "round": len(round_maps) + 1,
                "scanner_resources": {
                    path: {"inferred_state": scanner_state(value), "status": value.get("status"),
                           "content_sha256": value.get("content_sha256")}
                    for path, value in sorted(latest.items())
                },
            })
        trial = {
            "schema": "remora.trial.v2", "run_id": args.run_id, "condition": args.condition,
            "started_at": started, "finished_at": utc_now(), "duration_seconds": time.perf_counter() - start_clock,
            "observer": {"host": observer.name, "ip": observer.IP()},
            "adaptive_profile": adaptive_profile,
            "scenario": {"block": scenario.block, "seed": scenario.scenario_seed,
                         "topology_family": scenario.topology_family, "scanner_profile": scenario.scanner_profile,
                         "request_rate": scenario.request_rate, "real_resources": list(scenario.real_resources),
                         "decoy_resources": list(scenario.decoy_resources)},
            "scanner_observations": scanner_rows, "round_maps": round_maps, "revisits": revisits,
            "evaluation_annotations": evaluations, "legitimate_requests": legitimate_rows,
            "diagnostic_no_pacing": bool(args.no_pacing),
        }
        (run_dir / "trial.json").write_text(json.dumps(trial, indent=2) + "\n", encoding="utf-8")
        (run_dir / "metrics.json").write_text(json.dumps(score_trial_v2(trial), indent=2) + "\n", encoding="utf-8")
        shutil.copy2(args.protocol, run_dir / "protocol.yaml")
        return run_dir
    finally:
        if net is not None:
            stop_http_servers(net)
            net.stop()
        controller.terminate()
        try:
            controller.wait(timeout=5)
        except subprocess.TimeoutExpired:
            controller.kill()
        controller_log.close()
        subprocess.run(["mn", "-c"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--condition", required=True)
    result.add_argument("--block", type=int, required=True)
    result.add_argument("--run-id", required=True)
    result.add_argument("--observer-host", default="unknown")
    result.add_argument("--maximum-requests", type=int, default=80)
    result.add_argument("--no-pacing", action="store_true", help="Diagnostic readiness only; invalid for confirmatory data")
    result.add_argument("--protocol", type=Path, default=PROTOCOL_PATH)
    result.add_argument("--controller-python", default=sys.executable)
    result.add_argument("--output-root", type=Path, default=REPO_ROOT / "data/runs_v2")
    return result


if __name__ == "__main__":
    args = parser().parse_args()
    print(run_trial(args))
