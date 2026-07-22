#!/usr/bin/env python3
"""Phase 2 validation runner for static client-specific visibility.

This script assumes the Ryu controller is already running. It starts the
Mininet topology, executes a small set of client-specific reachability checks,
and saves a JSON summary under ``data/``.

Scope split:
- Web recon now: trusted, unknown, and suspicious HTTP visibility validation
- Future work starts here: SSH, database, and admin validation runs once the
  web surface study expands
"""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
import time
import shutil
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from experiments.static_visibility_validation import (
    LEGACY_MODE,
    METHODOLOGY_MODE,
    build_validation_scenarios,
    get_default_output_path,
    get_mode_host_map,
    get_output_paths,
)


def cleanup_experiment_artifacts():
    """Remove stale ReMORA experiment artifacts without killing the controller."""

    subprocess.run(
        [
            "pkill",
            "-f",
            "python3 -m http.server .*--directory /tmp/remora-",
        ],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    tmp_dir = Path("/tmp")
    for path in tmp_dir.glob("remora-*"):
        if path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
        else:
            try:
                path.unlink()
            except FileNotFoundError:
                pass

    subprocess.run(
        ["ovs-vsctl", "--if-exists", "del-br", "s1"],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def print_system_command(label, command):
    """Run a host system command and print its output for diagnostics."""

    print(f"\n=== {label} ===")
    result = subprocess.run(
        command,
        check=False,
        capture_output=True,
        text=True,
    )
    stdout = result.stdout.rstrip()
    stderr = result.stderr.rstrip()
    if stdout:
        print(stdout)
    if stderr:
        print(stderr, file=sys.stderr)
    print(f"[exit={result.returncode}]")
    return result


def run_host_command(host, command):
    """Run a command in a Mininet host and capture the exit code and output."""

    marker = "__EXIT__:"
    output = host.cmd(f"{command}; printf '\\n{marker}%s\\n' $?")
    exit_code = None
    if marker in output:
        tail = output.rsplit(marker, 1)[1].strip().splitlines()[0]
        try:
            exit_code = int(tail)
        except ValueError:
            exit_code = -1
    return output, exit_code


def curl_check(host, url, expected_text=None, expect_success=True):
    """Run a curl check from one host and validate the result."""

    output, exit_code = run_host_command(
        host,
        f"curl -fsS --max-time 3 {url}",
    )
    success = exit_code == 0
    if expected_text is not None:
        success = success and expected_text in output
    if not expect_success:
        success = not success
    return {
        "url": url,
        "exit_code": exit_code,
        "output": output,
        "passed": success,
    }


def print_host_command(label, host, command):
    """Run a Mininet host command and print the output for diagnostics."""

    print(f"\n=== {label} ===")
    output, exit_code = run_host_command(host, command)
    if output.rstrip():
        print(output.rstrip())
    print(f"[exit={exit_code}]")
    return output, exit_code


def inspect_canary_runtime(net):
    """Emit runtime diagnostics for the canary connectivity path."""

    canary_admin = net.get("canary_admin")
    trusted = net.get("trusted")
    suspicious = net.get("suspicious")

    print_host_command("canary_admin ip addr", canary_admin, "ip addr")
    print_host_command("canary_admin ip route", canary_admin, "ip route")
    print_host_command(
        "canary_admin curl -v --max-time 3 http://127.0.0.1:8080/",
        canary_admin,
        "curl -v --max-time 3 http://127.0.0.1:8080/",
    )
    print_host_command(
        "canary_admin curl -v --max-time 3 http://10.0.0.140:8080/",
        canary_admin,
        "curl -v --max-time 3 http://10.0.0.140:8080/",
    )
    print_host_command(
        "canary_admin ss -ltnp",
        canary_admin,
        "ss -ltnp",
    )

    print_host_command(
        "trusted ip neigh before canary curl",
        trusted,
        "ip neigh show",
    )
    print_host_command(
        "suspicious ip neigh before canary curl",
        suspicious,
        "ip neigh show",
    )

    print_host_command(
        "trusted curl http://10.0.0.140:8080/",
        trusted,
        "curl -fsS --max-time 3 http://10.0.0.140:8080/",
    )
    print_host_command(
        "suspicious curl http://10.0.0.140:8080/",
        suspicious,
        "curl -fsS --max-time 3 http://10.0.0.140:8080/",
    )

    print_host_command(
        "trusted ip neigh after canary curl",
        trusted,
        "ip neigh show",
    )
    print_host_command(
        "suspicious ip neigh after canary curl",
        suspicious,
        "ip neigh show",
    )

    print_system_command(
        "ovs-ofctl -O OpenFlow13 show s1",
        ["ovs-ofctl", "-O", "OpenFlow13", "show", "s1"],
    )
    print_system_command(
        "ovs-ofctl -O OpenFlow13 dump-flows s1",
        ["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s1"],
    )


def validate_service_health(net):
    """Confirm the canary HTTP service is listening before policy checks."""

    canary_admin = net.get("canary_admin")
    return [
        {
            "service": "canary_admin",
            "check": curl_check(
                canary_admin,
                "http://127.0.0.1:8080/",
                expected_text="canary_admin",
            ),
        }
    ]


def validate_mode(net, mode):
    """Run the static visibility checks for one validation mode."""

    host_map = get_mode_host_map(mode)
    results = []
    for scenario in build_validation_scenarios(mode):
        host = net.get(host_map[scenario.profile])
        results.append(
            {
                "profile": scenario.profile,
                "host": host_map[scenario.profile],
                "service": scenario.service,
                "check": curl_check(
                    host,
                    scenario.url,
                    expected_text=scenario.expected_text,
                    expect_success=scenario.expect_success,
                ),
            }
        )
    return results


def _read_adaptive_decision_rows(repo_root):
    decisions_path = repo_root / "data" / "debug" / "adaptive_decisions.csv"
    if not decisions_path.exists():
        return decisions_path, []

    with decisions_path.open(encoding="utf-8", newline="") as csv_file:
        return decisions_path, list(csv.DictReader(csv_file))


def load_adaptive_summary(repo_root):
    """Summarize passive/adaptive runtime artifacts for experiment reports."""

    decisions_path, rows = _read_adaptive_decision_rows(repo_root)
    timelines_path = repo_root / "data" / "debug" / "adaptive_timelines.json"
    summary = {
        "available": False,
        "decision_log_path": str(decisions_path),
        "timeline_path": str(timelines_path),
        "total_records": 0,
        "runtime_modes": {},
        "adapter_invoked": 0,
        "enforcement_applied": 0,
        "legacy_enforcement": 0,
        "fallback_to_legacy": 0,
        "fallback_reasons": {},
        "per_client": {},
    }

    if not rows:
        return summary

    runtime_modes = Counter()
    fallback_reasons = Counter()
    per_client = {}
    adapter_invoked = 0
    enforcement_applied = 0
    legacy_enforcement = 0
    fallback_to_legacy = 0

    for row in rows:
        client_id = row.get("client") or row.get("client_id") or "unknown"
        runtime_mode = row.get("runtime_mode") or "unknown"
        runtime_modes[runtime_mode] += 1

        if row.get("adapter_invoked", "").lower() == "true":
            adapter_invoked += 1
        if row.get("enforcement_applied", "").lower() == "true":
            enforcement_applied += 1
        if row.get("legacy_enforcement", "").lower() == "true":
            legacy_enforcement += 1
        if row.get("fallback_to_legacy", "").lower() == "true":
            fallback_to_legacy += 1
        fallback_reason = row.get("fallback_reason") or None
        if fallback_reason:
            fallback_reasons[fallback_reason] += 1

        per_client[client_id] = {
            "timestamp": row.get("timestamp"),
            "runtime_mode": runtime_mode,
            "risk": row.get("risk"),
            "policy": row.get("policy"),
            "visibility_profile": row.get("visibility_profile"),
            "planned_actions": json.loads(row.get("planned_actions") or "[]"),
            "adapter_invoked": row.get("adapter_invoked", "").lower() == "true",
            "enforcement_applied": row.get("enforcement_applied", "").lower() == "true",
            "legacy_enforcement": row.get("legacy_enforcement", "").lower() == "true",
            "fallback_to_legacy": row.get("fallback_to_legacy", "").lower() == "true",
            "fallback_reason": fallback_reason,
        }

    timeline_payload = {}
    if timelines_path.exists():
        with timelines_path.open(encoding="utf-8") as timeline_file:
            timeline_payload = json.load(timeline_file)

    summary.update(
        {
            "available": True,
            "total_records": len(rows),
            "runtime_modes": dict(runtime_modes),
            "adapter_invoked": adapter_invoked,
            "enforcement_applied": enforcement_applied,
            "legacy_enforcement": legacy_enforcement,
            "fallback_to_legacy": fallback_to_legacy,
            "fallback_reasons": dict(fallback_reasons),
            "per_client": per_client,
        }
    )
    if isinstance(timeline_payload, dict) and "clients" in timeline_payload:
        summary["timeline_clients"] = sorted(timeline_payload["clients"].keys())
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode",
        choices=(LEGACY_MODE, METHODOLOGY_MODE),
        default=LEGACY_MODE,
        help="Validation profile set to run.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Path to write the JSON validation summary.",
    )
    parser.add_argument(
        "--wait",
        type=float,
        default=2.0,
        help="Seconds to wait after starting services before running checks.",
    )
    args = parser.parse_args()

    from mininet.net import Mininet
    from mininet.node import OVSSwitch, RemoteController
    from topology.basic_topology import (
        BasicTopology,
        start_http_servers,
        stop_http_servers,
    )

    net = None
    http_started = False
    summary = {"passed": False, "results": []}
    prechecks = []

    try:
        cleanup_experiment_artifacts()
        topology = BasicTopology()
        net = Mininet(
            topo=topology,
            controller=None,
            switch=OVSSwitch,
            autoSetMacs=False,
        )

        net.addController(
            "c0",
            controller=RemoteController,
            ip="127.0.0.1",
            port=6633,
        )

        net.start()
        start_http_servers(net)
        http_started = True
        time.sleep(args.wait)

        inspect_canary_runtime(net)
        prechecks = validate_service_health(net)
        summary["results"] = validate_mode(net, args.mode)
        summary["passed"] = all(
            item["check"]["passed"] for item in prechecks + summary["results"]
        )
    finally:
        if net is not None:
            if http_started:
                stop_http_servers(net)
            net.stop()
        cleanup_experiment_artifacts()

    output = dict(summary)
    output["mode"] = args.mode
    output["prechecks"] = prechecks
    output["host_map"] = get_mode_host_map(args.mode)
    output["adaptive_summary"] = load_adaptive_summary(REPO_ROOT)
    output_paths = get_output_paths(REPO_ROOT, args.mode, args.output)
    for output_path in output_paths:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(output, indent=2), encoding="utf-8")

    for item in prechecks:
        check = item["check"]
        status = "PASS" if check["passed"] else "FAIL"
        print(f"{status}: precheck -> {item['service']} -> {check['url']}")

    for item in summary["results"]:
        check = item["check"]
        status = "PASS" if check["passed"] else "FAIL"
        print(f"{status}: {item['profile']} -> {item['service']} -> {check['url']}")

    adaptive_summary = output["adaptive_summary"]
    if adaptive_summary.get("available"):
        print(
            "Adaptive summary: records={records} runtime_modes={runtime_modes} adapter_invoked={adapter_invoked} enforcement_applied={enforcement_applied} fallback_to_legacy={fallback_to_legacy}".format(
                records=adaptive_summary["total_records"],
                runtime_modes=adaptive_summary["runtime_modes"],
                adapter_invoked=adaptive_summary["adapter_invoked"],
                enforcement_applied=adaptive_summary["enforcement_applied"],
                fallback_to_legacy=adaptive_summary["fallback_to_legacy"],
            )
        )

    if len(output_paths) == 1:
        print(f"Summary written to {output_paths[0]}")
    else:
        print(f"Summary written to {output_paths[0]} and {output_paths[1]}")
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
