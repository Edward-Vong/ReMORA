from __future__ import annotations

import ast
import json
import threading
from http.client import HTTPConnection
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from services.http_observer import build_parser, create_http_server, parse_deception_metadata
from src.http_observations import (
    HTTP_OBSERVATION_SCHEMA,
    build_http_observation,
    append_http_observation,
    convert_http_observation_to_recon_observation,
    read_http_observations,
    now_utc,
)


def _start_server(tmp_path, *, response_source=None, deception_metadata=None):
    content_dir = tmp_path / "www"
    content_dir.mkdir()
    (content_dir / "index.html").write_text("<html><body>real_web</body></html>\n", encoding="utf-8")
    observation_log = tmp_path / "data" / "observations" / "http_observations.jsonl"
    server = create_http_server(
        bind="127.0.0.1",
        port=0,
        directory=content_dir,
        observation_log=observation_log,
        service_name="real_web",
        service_role="real",
        service_type="web",
        response_source=response_source,
        deception_metadata=deception_metadata,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, observation_log


def test_observation_json_shape_and_request_metadata_capture(tmp_path):
    server, thread, observation_log = _start_server(tmp_path)
    try:
        port = server.server_address[1]
        request = Request(
            f"http://127.0.0.1:{port}/",
            headers={"User-Agent": "ReMORA-Test/1.0"},
        )
        with urlopen(request, timeout=5) as response:
            assert response.status == 200
        observations = read_http_observations(Path(observation_log))
        assert len(observations) == 1
        observation = observations[0]
        assert observation["schema"] == HTTP_OBSERVATION_SCHEMA
        assert observation["client_id"] == "127.0.0.1"
        assert observation["client_ip"] == "127.0.0.1"
        assert observation["method"] == "GET"
        assert observation["path"] == "/"
        assert observation["status_code"] == 200
        assert observation["origin_status_code"] == 200
        assert observation["user_agent"] == "ReMORA-Test/1.0"
        assert observation["service_name"] == "real_web"
        assert observation["observation_source"] == "http_service"
        assert observation["response_source"] == "real"
        assert observation["deception_metadata"]["service_role"] == "real"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_http_observer_cli_parser_parses_expected_arguments():
    args = build_parser().parse_args(
        [
            "--port",
            "8080",
            "--directory",
            "www",
            "--observation-log",
            "observations.jsonl",
            "--service-name",
            "real_web",
            "--service-role",
            "real",
            "--service-type",
            "web",
        ]
    )

    assert args.bind == "0.0.0.0"
    assert args.port == 8080
    assert args.directory == Path("www")
    assert args.observation_log == Path("observations.jsonl")
    assert args.service_name == "real_web"
    assert args.service_role == "real"
    assert args.service_type == "web"
    assert args.response_source is None
    assert args.deception_metadata is None


def test_parse_deception_metadata_handles_json_and_empty_values():
    assert parse_deception_metadata(None) is None
    assert parse_deception_metadata("") is None
    assert parse_deception_metadata('{"service_role":"decoy"}') == {"service_role": "decoy"}


def test_now_utc_uses_microsecond_precision():
    timestamp = now_utc()

    assert timestamp.endswith("+00:00")
    assert "." in timestamp


def test_request_path_and_status_code_capture_for_missing_path(tmp_path):
    server, thread, observation_log = _start_server(tmp_path)
    try:
        port = server.server_address[1]
        request = Request(
            f"http://127.0.0.1:{port}/missing",
            headers={"User-Agent": "PathProbe/1.0"},
        )
        try:
            urlopen(request, timeout=5)
        except HTTPError as error:
            try:
                assert error.code == 404
            finally:
                error.close()
        observations = read_http_observations(Path(observation_log))
        assert observations[-1]["method"] == "GET"
        assert observations[-1]["path"] == "/missing"
        assert observations[-1]["status_code"] == 404
        assert observations[-1]["origin_status_code"] == 404
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_head_request_is_logged_with_method_capture(tmp_path):
    server, thread, observation_log = _start_server(tmp_path)
    try:
        connection = HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        connection.request("HEAD", "/", headers={"User-Agent": "HeadProbe/1.0"})
        response = connection.getresponse()
        assert response.status == 200
        response.read()
        connection.close()
        observations = read_http_observations(Path(observation_log))
        assert observations[-1]["method"] == "HEAD"
        assert observations[-1]["user_agent"] == "HeadProbe/1.0"
        assert observations[-1]["status_code"] == 200
        assert observations[-1]["origin_status_code"] == 200
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_explicit_response_source_and_deception_metadata_are_preserved(tmp_path):
    server, thread, observation_log = _start_server(
        tmp_path,
        response_source="deceptive",
        deception_metadata={
            "service_name": "real_web",
            "service_role": "real",
            "service_type": "web",
            "note": "custom",
        },
    )
    try:
        port = server.server_address[1]
        request = Request(
            f"http://127.0.0.1:{port}/",
            headers={"User-Agent": "MetadataProbe/1.0"},
        )
        with urlopen(request, timeout=5) as response:
            assert response.status == 200
        observations = read_http_observations(Path(observation_log))
        assert observations[-1]["response_source"] == "deceptive"
        assert observations[-1]["deception_metadata"]["service_name"] == "real_web"
        assert observations[-1]["deception_metadata"]["service_role"] == "real"
        assert observations[-1]["deception_metadata"]["service_type"] == "web"
        assert observations[-1]["deception_metadata"]["note"] == "custom"
        assert observations[-1]["service_name"] == "real_web"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_explicit_response_source_and_deception_metadata_are_preserved(tmp_path):
    server, thread, observation_log = _start_server(
        tmp_path,
        response_source="deceptive",
        deception_metadata={
            "service_name": "real_web",
            "service_role": "real",
            "service_type": "web",
            "note": "custom",
        },
    )
    try:
        port = server.server_address[1]
        request = Request(
            f"http://127.0.0.1:{port}/",
            headers={"User-Agent": "MetadataProbe/1.0"},
        )
        with urlopen(request, timeout=5) as response:
            assert response.status == 200
        observations = read_http_observations(Path(observation_log))
        assert observations[-1]["response_source"] == "deceptive"
        assert observations[-1]["deception_metadata"]["service_name"] == "real_web"
        assert observations[-1]["deception_metadata"]["service_role"] == "real"
        assert observations[-1]["deception_metadata"]["service_type"] == "web"
        assert observations[-1]["deception_metadata"]["note"] == "custom"
        assert observations[-1]["service_name"] == "real_web"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_convert_http_observation_to_recon_observation():
    observation = build_http_observation(
        client_id="10.0.0.2",
        client_ip="10.0.0.2",
        timestamp="2026-07-17T12:00:00+00:00",
        method="GET",
        path="/admin",
        status_code=403,
        user_agent="gobuster/3.6",
        service_name="decoy_web",
        response_source="decoy",
        deception_metadata={"service_role": "decoy"},
    )

    recon = convert_http_observation_to_recon_observation(observation)

    assert recon.client_id == "10.0.0.2"
    assert recon.timestamp == "2026-07-17T12:00:00+00:00"
    assert recon.protocol == "http"
    assert recon.raw_event_metadata["method"] == "GET"
    assert recon.raw_event_metadata["path"] == "/admin"
    assert recon.raw_event_metadata["status_code"] == 403
    assert recon.raw_event_metadata["origin_status_code"] == 403
    assert recon.raw_event_metadata["client_visible_status_code"] is None
    assert recon.raw_event_metadata["user_agent"] == "gobuster/3.6"
    assert recon.raw_event_metadata["observation_source"] == "http_service"
    assert recon.raw_event_metadata["response_source"] == "decoy"
    assert recon.raw_event_metadata["deception_metadata"] == {"service_role": "decoy"}


def test_append_and_read_http_observations_round_trip(tmp_path):
    observation_path = tmp_path / "observations.jsonl"
    observation = build_http_observation(
        client_id=None,
        client_ip="10.0.0.4",
        timestamp=None,
        method="GET",
        path="/status",
        status_code=200,
        user_agent=None,
        service_name="real_web",
        response_source=None,
        deception_metadata=None,
    )

    append_http_observation(observation_path, observation)

    observations = read_http_observations(observation_path)
    assert len(observations) == 1
    assert observations[0]["client_id"] == "10.0.0.4"
    assert observations[0]["client_ip"] == "10.0.0.4"
    assert observations[0]["path"] == "/status"
    assert observations[0]["origin_status_code"] == 200
    assert observations[0]["user_agent"] is None
    assert "response_source" not in observations[0]


def test_origin_and_client_visible_status_provenance_are_preserved(tmp_path):
    observation = build_http_observation(
        client_id="10.0.0.6",
        client_ip="10.0.0.6",
        timestamp="2026-07-17T12:00:00+00:00",
        method="GET",
        path="/admin",
        status_code=200,
        origin_status_code=200,
        client_visible_status_code=404,
        user_agent="Mozilla/5.0",
        service_name="real_web",
        response_source="real",
        deception_metadata={"service_role": "real"},
        visibility_action="hidden",
    )

    recon = convert_http_observation_to_recon_observation(observation)

    assert recon.raw_event_metadata["status_code"] == 200
    assert recon.raw_event_metadata["origin_status_code"] == 200
    assert recon.raw_event_metadata["client_visible_status_code"] == 404
    assert recon.raw_event_metadata["visibility_action"] == "hidden"


def test_legacy_status_code_only_records_remain_compatible():
    legacy_observation = {
        "client_id": "10.0.0.7",
        "client_ip": "10.0.0.7",
        "timestamp": "2026-07-17T12:00:00+00:00",
        "method": "GET",
        "path": "/missing",
        "status_code": 404,
        "user_agent": "Mozilla/5.0",
        "service_name": "real_web",
        "observation_source": "http_service",
    }

    recon = convert_http_observation_to_recon_observation(legacy_observation)

    assert recon.raw_event_metadata["status_code"] == 404
    assert recon.raw_event_metadata["origin_status_code"] == 404
    assert recon.raw_event_metadata["client_visible_status_code"] is None
    assert "visibility_action" not in recon.raw_event_metadata


def test_convert_http_observation_to_recon_observation_ignores_unknown_fields():
    observation = build_http_observation(
        client_id="10.0.0.5",
        client_ip="10.0.0.5",
        timestamp="2026-07-17T12:00:00+00:00",
        method="GET",
        path="/extra",
        status_code=200,
        user_agent="Mozilla/5.0",
        service_name="real_web",
        response_source="real",
        deception_metadata={"service_role": "real"},
    )
    observation["unknown_field"] = "ignored"

    recon = convert_http_observation_to_recon_observation(observation)

    assert recon.client_id == "10.0.0.5"
    assert recon.raw_event_metadata["path"] == "/extra"
    assert "unknown_field" not in recon.raw_event_metadata


def test_read_http_observations_raises_for_malformed_json(tmp_path):
    observation_path = tmp_path / "broken.jsonl"
    observation_path.write_text("{not-json}\n", encoding="utf-8")

    with pytest.raises(json.JSONDecodeError):
        read_http_observations(observation_path)


def test_python_38_compatible_syntax_for_http_modules():
    for module_path in (
        Path("src/http_observations.py"),
        Path("services/http_observer.py"),
    ):
        source = module_path.read_text(encoding="utf-8")
        ast.parse(source, filename=str(module_path), feature_version=(3, 8))
