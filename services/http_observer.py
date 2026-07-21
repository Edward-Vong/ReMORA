#!/usr/bin/env python3
"""Instrumented HTTP service used by ReMORA Mininet hosts.

This module serves static files from a configured directory and records
structured request/response observations for ReMORA. It attaches service
metadata to each observation, but it does not calculate risk, select policies,
or make visibility decisions.
"""

from __future__ import annotations

import argparse
import json
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Type

from src.http_observations import append_http_observation, build_http_observation


def build_handler_class(
    *,
    observation_log: Path,
    service_name: str,
    service_role: str,
    service_type: str,
    response_source: Optional[str] = None,
    deception_metadata: Optional[Dict[str, Any]] = None,
) -> Type[SimpleHTTPRequestHandler]:
    """Build a request handler that records observations for one service."""
    resolved_response_source = response_source or service_role
    resolved_deception_metadata = deception_metadata or {
        "service_name": service_name,
        "service_role": service_role,
        "service_type": service_type,
    }

    class InstrumentedSimpleHTTPRequestHandler(SimpleHTTPRequestHandler):
        """HTTP handler that logs each request as a structured observation."""

        def log_request(self, code="-", size="-"):
            status_code = 0
            try:
                status_code = int(code)
            except (TypeError, ValueError):
                status_code = 0
            observation = build_http_observation(
                client_id=self.client_address[0] if self.client_address else None,
                client_ip=self.client_address[0] if self.client_address else None,
                timestamp=None,
                method=self.command,
                path=self.path,
                status_code=status_code,
                user_agent=self.headers.get("User-Agent"),
                service_name=service_name,
                observation_source="http_service",
                response_source=resolved_response_source,
                deception_metadata=resolved_deception_metadata,
            )
            append_http_observation(observation_log, observation)
            return super().log_request(code, size)

    return InstrumentedSimpleHTTPRequestHandler


def create_http_server(
    *,
    bind: str,
    port: int,
    directory: Path,
    observation_log: Path,
    service_name: str,
    service_role: str,
    service_type: str,
    response_source: Optional[str] = None,
    deception_metadata: Optional[Dict[str, Any]] = None,
) -> ThreadingHTTPServer:
    """Create a threaded HTTP server that serves files and logs observations."""
    handler_class = build_handler_class(
        observation_log=observation_log,
        service_name=service_name,
        service_role=service_role,
        service_type=service_type,
        response_source=response_source,
        deception_metadata=deception_metadata,
    )

    class DirectoryAwareHandler(handler_class):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(directory), **kwargs)

    httpd = ThreadingHTTPServer((bind, port), DirectoryAwareHandler)
    httpd.daemon_threads = True
    return httpd


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI parser for the instrumented HTTP service."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--observation-log", required=True, type=Path)
    parser.add_argument("--service-name", required=True)
    parser.add_argument("--service-role", required=True)
    parser.add_argument("--service-type", required=True)
    parser.add_argument("--response-source", default=None)
    parser.add_argument("--deception-metadata", default=None)
    return parser


def parse_deception_metadata(raw_metadata: Optional[str]) -> Optional[Dict[str, Any]]:
    """Parse JSON metadata passed through the CLI, if provided."""

    if not raw_metadata:
        return None
    return json.loads(raw_metadata)


def run() -> int:
    """Run the instrumented HTTP service CLI."""

    args = build_parser().parse_args()

    httpd = create_http_server(
        bind=args.bind,
        port=args.port,
        directory=args.directory,
        observation_log=args.observation_log,
        service_name=args.service_name,
        service_role=args.service_role,
        service_type=args.service_type,
        response_source=args.response_source,
        deception_metadata=parse_deception_metadata(args.deception_metadata),
    )
    print(f"serving {args.service_name} on {args.bind}:{args.port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:  # pragma: no cover - CLI convenience
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
