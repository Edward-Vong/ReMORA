"""Legacy Nmap XML translator for the original network reconnaissance scope.

The active experiment has shifted to OWASP WSTG web-service reconnaissance.
This module is intentionally retained for older host/port scan artifacts and
for comparison with the earlier broader experiment design.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

try:
    from .observations import append_observation, make_observation
except ImportError:
    from observations import append_observation, make_observation


def host_ip(host: ElementTree.Element) -> str | None:
    for address in host.findall("address"):
        if address.get("addrtype") == "ipv4":
            return address.get("addr")
    return None


def hostname(host: ElementTree.Element) -> str | None:
    element = host.find("hostnames/hostname")
    return None if element is None else element.get("name")


def parse_xml(
    xml_path: Path,
    *,
    run_id: str,
    condition: str,
    observer: dict[str, Any],
    stage: str,
) -> list[dict[str, Any]]:
    root = ElementTree.parse(xml_path).getroot()
    observations = []

    for host in root.findall("host"):
        ip = host_ip(host)
        if ip is None:
            continue

        status = host.find("status")
        host_state = "unknown" if status is None else status.get("state", "unknown")
        host_name = hostname(host)
        observations.append(
            make_observation(
                run_id=run_id,
                condition=condition,
                stage=stage,
                observer=observer,
                target={"ip": ip, "hostname": host_name, "port": None, "protocol": "tcp"},
                result={"host_state": host_state, "port_state": None, "service": None},
                evidence={"tool": "nmap", "raw": str(xml_path)},
            )
        )

        for port in host.findall("ports/port"):
            state = port.find("state")
            service = port.find("service")
            observations.append(
                make_observation(
                    run_id=run_id,
                    condition=condition,
                    stage=stage,
                    observer=observer,
                    target={
                        "ip": ip,
                        "hostname": host_name,
                        "port": int(port.get("portid", "0")),
                        "protocol": port.get("protocol", "tcp"),
                    },
                    result={
                        "host_state": host_state,
                        "port_state": "unknown" if state is None else state.get("state"),
                        "service": None if service is None else service.get("name"),
                        "product": None if service is None else service.get("product"),
                        "version": None if service is None else service.get("version"),
                    },
                    evidence={"tool": "nmap", "raw": str(xml_path)},
                )
            )

    return observations


def parse_to_jsonl(
    xml_path: Path,
    output: Path,
    *,
    run_id: str,
    condition: str,
    observer: dict[str, Any],
    stage: str,
) -> int:
    observations = parse_xml(
        xml_path,
        run_id=run_id,
        condition=condition,
        observer=observer,
        stage=stage,
    )
    for observation in observations:
        append_observation(output, observation)
    return len(observations)


def main() -> None:
    parser = argparse.ArgumentParser(description="Parse Nmap XML to observations.jsonl.")
    parser.add_argument("xml", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--condition", default="baseline")
    parser.add_argument("--stage", required=True)
    parser.add_argument("--observer-host", default="unknown")
    parser.add_argument("--observer-ip", default="10.0.0.2")
    parser.add_argument("--observer-profile", default="unknown")
    args = parser.parse_args()
    count = parse_to_jsonl(
        args.xml,
        args.output,
        run_id=args.run_id,
        condition=args.condition,
        stage=args.stage,
        observer={
            "host": args.observer_host,
            "ip": args.observer_ip,
            "profile": args.observer_profile,
        },
    )
    print(count)


if __name__ == "__main__":
    main()
