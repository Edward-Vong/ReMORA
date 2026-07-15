"""Commented-out historical Nmap parser.

This file is intentionally non-executable.

What it stood for:
    The original experiment scope measured broad network reconnaissance:
    host discovery, port discovery, service identification, and Nmap XML
    parsing into normalized observations.

Why it is commented out:
    The experiment scope has narrowed to OWASP WSTG web-service reconnaissance.
    Keeping a callable Nmap fallback would add unnecessary code paths and
    ambiguity. The active implementation now lives in ``web_probe.py`` and is
    driven by WSTG web checks.
"""

# Historical implementation outline:
#
# from xml.etree import ElementTree
# from observations import append_observation, make_observation
#
#
# def host_ip(host: ElementTree.Element) -> str | None:
#     for address in host.findall("address"):
#         if address.get("addrtype") == "ipv4":
#             return address.get("addr")
#     return None
#
#
# def parse_xml(xml_path, *, run_id, condition, observer, stage):
#     root = ElementTree.parse(xml_path).getroot()
#     observations = []
#     for host in root.findall("host"):
#         ip = host_ip(host)
#         status = host.find("status")
#         host_state = "unknown" if status is None else status.get("state", "unknown")
#         observations.append(
#             make_observation(
#                 run_id=run_id,
#                 condition=condition,
#                 stage=stage,
#                 observer=observer,
#                 target={"ip": ip, "port": None, "protocol": "tcp"},
#                 result={"host_state": host_state, "port_state": None},
#                 evidence={"tool": "nmap", "raw": str(xml_path)},
#             )
#         )
#         for port in host.findall("ports/port"):
#             service = port.find("service")
#             observations.append(
#                 make_observation(
#                     run_id=run_id,
#                     condition=condition,
#                     stage=stage,
#                     observer=observer,
#                     target={
#                         "ip": ip,
#                         "port": int(port.get("portid", "0")),
#                         "protocol": port.get("protocol", "tcp"),
#                     },
#                     result={
#                         "host_state": host_state,
#                         "port_state": port.find("state").get("state"),
#                         "service": None if service is None else service.get("name"),
#                     },
#                     evidence={"tool": "nmap", "raw": str(xml_path)},
#                 )
#             )
#     return observations
#
#
# def parse_to_jsonl(xml_path, output, *, run_id, condition, observer, stage):
#     for observation in parse_xml(
#         xml_path,
#         run_id=run_id,
#         condition=condition,
#         observer=observer,
#         stage=stage,
#     ):
#         append_observation(output, observation)
