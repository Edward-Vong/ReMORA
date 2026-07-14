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
import json
import subprocess
import sys
import time
import shutil
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController

from topology.basic_topology import BasicTopology, start_http_servers, stop_http_servers

DEFAULT_OUTPUT = REPO_ROOT / "data" / "static_visibility" / "static_visibility_validation.json"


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


def validate_phase_2(net):
    """Run the static visibility checks for each trust level."""

    trusted = net.get("trusted")
    unknown = net.get("unknown")
    suspicious = net.get("suspicious")

    results = []

    results.append(
        {
            "client": "trusted",
            "service": "real_web",
            "check": curl_check(
                trusted,
                "http://10.0.0.10/",
                expected_text="real_web",
            ),
        }
    )
    results.append(
        {
            "client": "trusted",
            "service": "real_db",
            "check": curl_check(
                trusted,
                "http://10.0.0.30:3306/",
                expected_text="real_db",
            ),
        }
    )
    results.append(
        {
            "client": "unknown",
            "service": "real_web",
            "check": curl_check(
                unknown,
                "http://10.0.0.10/",
                expected_text="real_web",
            ),
        }
    )
    results.append(
        {
            "client": "unknown",
            "service": "real_db",
            "check": curl_check(
                unknown,
                "http://10.0.0.30:3306/",
                expect_success=False,
            ),
        }
    )
    results.append(
        {
            "client": "suspicious",
            "service": "real_web",
            "check": curl_check(
                suspicious,
                "http://10.0.0.10/",
                expected_text="decoy_web",
            ),
        }
    )
    results.append(
        {
            "client": "suspicious",
            "service": "real_db",
            "check": curl_check(
                suspicious,
                "http://10.0.0.30:3306/",
                expected_text="decoy_db",
            ),
        }
    )
    results.append(
        {
            "client": "suspicious",
            "service": "admin",
            "check": curl_check(
                suspicious,
                "http://10.0.0.140:8080/",
                expected_text="canary_admin",
            ),
        }
    )

    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="Path to write the JSON validation summary.",
    )
    parser.add_argument(
        "--wait",
        type=float,
        default=2.0,
        help="Seconds to wait after starting services before running checks.",
    )
    args = parser.parse_args()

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
        summary["results"] = validate_phase_2(net)
        summary["passed"] = all(
            item["check"]["passed"] for item in prechecks + summary["results"]
        )
    finally:
        if net is not None:
            if http_started:
                stop_http_servers(net)
            net.stop()
        cleanup_experiment_artifacts()

    args.output.parent.mkdir(parents=True, exist_ok=True)
    output = dict(summary)
    output["prechecks"] = prechecks
    args.output.write_text(json.dumps(output, indent=2), encoding="utf-8")

    for item in prechecks:
        check = item["check"]
        status = "PASS" if check["passed"] else "FAIL"
        print(f"{status}: precheck -> {item['service']} -> {check['url']}")

    for item in summary["results"]:
        check = item["check"]
        status = "PASS" if check["passed"] else "FAIL"
        print(f"{status}: {item['client']} -> {item['service']} -> {check['url']}")

    print(f"Summary written to {args.output}")
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
