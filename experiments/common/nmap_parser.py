"""Parse Nmap XML output into normalized ReMORA observations."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

try:
    from .observations import (
        append_observation,
        make_classification,
        make_evidence,
        make_observation,
        make_observer,
        make_result,
        make_target,
    )
except ImportError:
    from observations import (
        append_observation,
        make_classification,
        make_evidence,
        make_observation,
        make_observer,
        make_result,
        make_target,
    )


PARSER_NAME = "nmap_xml_v1"


def first_ipv4_address(host_element: ElementTree.Element) -> str | None:
    for address in host_element.findall("address"):
        if address.get("addrtype") == "ipv4":
            return address.get("addr")
    for address in host_element.findall("address"):
        if address.get("addr"):
            return address.get("addr")
    return None


def first_hostname(host_element: ElementTree.Element) -> str | None:
    hostname = host_element.find("hostnames/hostname")
    if hostname is None:
        return None
    return hostname.get("name")


def host_state(host_element: ElementTree.Element) -> str:
    status = host_element.find("status")
    if status is None:
        return "unknown"
    state = status.get("state", "unknown")
    return state if state in {"up", "down", "unknown"} else "unknown"


def service_fields(port_element: ElementTree.Element) -> dict[str, str | None]:
    service = port_element.find("service")
    if service is None:
        return {
            "service": None,
            "product": None,
            "version": None,
        }
    return {
        "service": service.get("name"),
        "product": service.get("product"),
        "version": service.get("version"),
    }


def port_state(port_element: ElementTree.Element) -> str:
    state = port_element.find("state")
    if state is None:
        return "unknown"
    return state.get("state", "unknown")


def confidence_for_port(state: str, service_name: str | None) -> float:
    if state == "open" and service_name:
        return 0.75
    if state == "open":
        return 0.65
    if state in {"closed", "filtered", "closed|filtered", "open|filtered"}:
        return 0.35
    return 0.1


def make_host_observation(
    *,
    run_id: str,
    condition: str,
    round_number: int,
    stage: str,
    observer: dict[str, Any],
    target_ip: str,
    hostname: str | None,
    host_state_value: str,
    command: str | None,
    raw_output_path: str | None,
) -> dict[str, Any]:
    confidence = 0.6 if host_state_value == "up" else 0.25
    return make_observation(
        run_id=run_id,
        condition=condition,
        round_number=round_number,
        stage=stage,
        observer=observer,
        target=make_target(ip=target_ip, hostname=hostname),
        result=make_result(host_state=host_state_value),
        classification=make_classification(confidence=confidence),
        evidence=make_evidence(
            tool="nmap",
            command=command,
            raw_output_path=raw_output_path,
            parser=PARSER_NAME,
        ),
    )


def make_port_observation(
    *,
    run_id: str,
    condition: str,
    round_number: int,
    stage: str,
    observer: dict[str, Any],
    target_ip: str,
    hostname: str | None,
    host_state_value: str,
    port_element: ElementTree.Element,
    command: str | None,
    raw_output_path: str | None,
) -> dict[str, Any]:
    protocol = port_element.get("protocol", "tcp")
    port_id = port_element.get("portid")
    if port_id is None:
        raise ValueError("Nmap port element is missing portid")

    service = service_fields(port_element)
    state = port_state(port_element)
    return make_observation(
        run_id=run_id,
        condition=condition,
        round_number=round_number,
        stage=stage,
        observer=observer,
        target=make_target(
            ip=target_ip,
            hostname=hostname,
            port=int(port_id),
            protocol=protocol,
        ),
        result=make_result(
            host_state=host_state_value,
            port_state=state,
            service=service["service"],
            product=service["product"],
            version=service["version"],
        ),
        classification=make_classification(
            confidence=confidence_for_port(state, service["service"])
        ),
        evidence=make_evidence(
            tool="nmap",
            command=command,
            raw_output_path=raw_output_path,
            parser=PARSER_NAME,
        ),
    )


def parse_nmap_xml_text(
    xml_text: str,
    *,
    run_id: str,
    condition: str,
    round_number: int,
    stage: str,
    observer: dict[str, Any],
    command: str | None = None,
    raw_output_path: str | None = None,
    include_host_observations: bool = True,
) -> list[dict[str, Any]]:
    root = ElementTree.fromstring(xml_text)
    observations: list[dict[str, Any]] = []

    for host in root.findall("host"):
        target_ip = first_ipv4_address(host)
        if target_ip is None:
            continue

        hostname = first_hostname(host)
        host_state_value = host_state(host)
        ports = host.findall("ports/port")

        if include_host_observations or not ports:
            observations.append(
                make_host_observation(
                    run_id=run_id,
                    condition=condition,
                    round_number=round_number,
                    stage=stage,
                    observer=observer,
                    target_ip=target_ip,
                    hostname=hostname,
                    host_state_value=host_state_value,
                    command=command,
                    raw_output_path=raw_output_path,
                )
            )

        for port in ports:
            observations.append(
                make_port_observation(
                    run_id=run_id,
                    condition=condition,
                    round_number=round_number,
                    stage=stage,
                    observer=observer,
                    target_ip=target_ip,
                    hostname=hostname,
                    host_state_value=host_state_value,
                    port_element=port,
                    command=command,
                    raw_output_path=raw_output_path,
                )
            )

    return observations


def parse_nmap_xml_file(
    xml_path: Path,
    *,
    run_id: str,
    condition: str,
    round_number: int,
    stage: str,
    observer: dict[str, Any],
    command: str | None = None,
    include_host_observations: bool = True,
) -> list[dict[str, Any]]:
    xml_text = xml_path.read_text(encoding="utf-8")
    return parse_nmap_xml_text(
        xml_text,
        run_id=run_id,
        condition=condition,
        round_number=round_number,
        stage=stage,
        observer=observer,
        command=command,
        raw_output_path=str(xml_path),
        include_host_observations=include_host_observations,
    )


def write_nmap_observations(
    *,
    xml_path: Path,
    output_path: Path,
    run_id: str,
    condition: str,
    round_number: int,
    stage: str,
    observer_host: str,
    observer_ip: str,
    observer_profile: str,
    command: str | None = None,
) -> int:
    observer = make_observer(
        host=observer_host,
        ip=observer_ip,
        profile=observer_profile,
    )
    observations = parse_nmap_xml_file(
        xml_path,
        run_id=run_id,
        condition=condition,
        round_number=round_number,
        stage=stage,
        observer=observer,
        command=command,
    )
    for observation in observations:
        append_observation(output_path, observation)
    return len(observations)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Parse Nmap XML into ReMORA observations.jsonl records."
    )
    parser.add_argument("xml_path", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--condition", required=True)
    parser.add_argument("--round", required=True, dest="round_number", type=int)
    parser.add_argument("--stage", required=True)
    parser.add_argument("--observer-host", required=True)
    parser.add_argument("--observer-ip", required=True)
    parser.add_argument("--observer-profile", required=True)
    parser.add_argument("--command")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    count = write_nmap_observations(
        xml_path=args.xml_path,
        output_path=args.output,
        run_id=args.run_id,
        condition=args.condition,
        round_number=args.round_number,
        stage=args.stage,
        observer_host=args.observer_host,
        observer_ip=args.observer_ip,
        observer_profile=args.observer_profile,
        command=args.command,
    )
    print(count)


if __name__ == "__main__":
    main()
