"""Tests for the main APIScanner orchestrator and CLI."""

import json

import responses as resp_mock

from apinur.models import APIType
from apinur.scanner import APIScanner


# ---------------------------------------------------------------------------
# Tests – auto-detection
# ---------------------------------------------------------------------------


def test_auto_detect_rest():
    scanner = APIScanner()
    assert scanner._auto_detect("https://api.example.com/v1") == APIType.REST


def test_auto_detect_graphql():
    scanner = APIScanner()
    assert scanner._auto_detect("https://api.example.com/graphql") == APIType.GRAPHQL


def test_auto_detect_grpc():
    scanner = APIScanner()
    assert scanner._auto_detect("grpc://api.example.com:50051") == APIType.GRPC


def test_auto_detect_grpcs():
    scanner = APIScanner()
    assert scanner._auto_detect("grpcs://api.example.com:443") == APIType.GRPC


# ---------------------------------------------------------------------------
# Tests – scan_many
# ---------------------------------------------------------------------------


@resp_mock.activate
def test_scan_many_returns_list():
    resp_mock.add(resp_mock.GET, "https://a.example.com", json={}, status=200, headers={})
    resp_mock.add("TRACE", "https://a.example.com", status=405)
    resp_mock.add(resp_mock.GET, "https://b.example.com", json={}, status=200, headers={})
    resp_mock.add("TRACE", "https://b.example.com", status=405)

    scanner = APIScanner(timeout=5, verify_ssl=False)
    results = scanner.scan_many([
        "https://a.example.com",
        ("https://b.example.com", "rest"),
    ])
    assert len(results) == 2
    assert results[0].api_type == APIType.REST
    assert results[1].api_type == APIType.REST


# ---------------------------------------------------------------------------
# Tests – report formats
# ---------------------------------------------------------------------------


@resp_mock.activate
def test_report_text_format():
    resp_mock.add(resp_mock.GET, "https://api.example.com", json={}, status=200, headers={})
    resp_mock.add("TRACE", "https://api.example.com", status=405)
    scanner = APIScanner(timeout=5, verify_ssl=False)
    results = scanner.scan_many(["https://api.example.com"])
    report = scanner.report(results, fmt="text")
    assert "Target" in report
    assert "REST" in report


@resp_mock.activate
def test_report_json_format():
    resp_mock.add(resp_mock.GET, "https://api.example.com", json={}, status=200, headers={})
    resp_mock.add("TRACE", "https://api.example.com", status=405)
    scanner = APIScanner(timeout=5, verify_ssl=False)
    results = scanner.scan_many(["https://api.example.com"])
    report = scanner.report(results, fmt="json")
    parsed = json.loads(report)
    assert isinstance(parsed, list)
    assert parsed[0]["api_type"] == "rest"


# ---------------------------------------------------------------------------
# Tests – CLI
# ---------------------------------------------------------------------------


@resp_mock.activate
def test_cli_main_exits_0_no_high_findings():
    from apinur.cli import main

    resp_mock.add(
        resp_mock.GET,
        "https://safe.example.com",
        json={},
        status=200,
        headers={
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-XSS-Protection": "1; mode=block",
            "Referrer-Policy": "no-referrer",
        },
    )
    resp_mock.add("TRACE", "https://safe.example.com", status=405)

    exit_code = main(["https://safe.example.com", "--type", "rest"])
    assert exit_code == 0


@resp_mock.activate
def test_cli_main_exits_1_with_high_finding():
    from apinur.cli import main

    resp_mock.add(
        resp_mock.GET,
        "http://insecure.example.com",
        json={},
        status=200,
        headers={},
    )
    resp_mock.add("TRACE", "http://insecure.example.com", status=405)

    exit_code = main(["http://insecure.example.com", "--type", "rest"])
    assert exit_code == 1


@resp_mock.activate
def test_cli_json_output(capsys):
    from apinur.cli import main

    resp_mock.add(
        resp_mock.GET,
        "https://api.example.com",
        json={},
        status=200,
        headers={},
    )
    resp_mock.add("TRACE", "https://api.example.com", status=405)

    main(["https://api.example.com", "--type", "rest", "--output", "json"])
    captured = capsys.readouterr()
    parsed = json.loads(captured.out)
    assert isinstance(parsed, list)
    assert parsed[0]["api_type"] == "rest"
