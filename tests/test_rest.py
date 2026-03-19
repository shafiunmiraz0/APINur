"""Tests for the REST API scanner."""

import responses as resp_mock

from apinur.models import APIType, Severity
from apinur.scanners.rest import RESTScanner


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

BASE_URL = "https://api.example.com"


def _make_scanner(**kwargs) -> RESTScanner:
    return RESTScanner(timeout=5, verify_ssl=False, **kwargs)


# ---------------------------------------------------------------------------
# Tests – security headers
# ---------------------------------------------------------------------------


@resp_mock.activate
def test_missing_security_headers_reported():
    """All SECURITY_HEADERS that are absent should generate MEDIUM findings."""
    resp_mock.add(resp_mock.GET, BASE_URL, json={"ok": True}, status=200, headers={})
    # Mock TRACE to 405 so we don't get an extra finding
    resp_mock.add("TRACE", BASE_URL, status=405)
    scanner = _make_scanner()
    result = scanner.scan(BASE_URL)

    header_titles = [f.title for f in result.findings]
    assert any("Missing security header" in t for t in header_titles)
    for finding in result.findings:
        if "Missing security header" in finding.title:
            assert finding.severity == Severity.MEDIUM
            assert finding.api_type == APIType.REST


@resp_mock.activate
def test_all_security_headers_present_no_header_findings():
    """When all expected security headers are present there should be no
    'Missing security header' findings."""
    resp_mock.add(
        resp_mock.GET,
        BASE_URL,
        json={"ok": True},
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
    resp_mock.add("TRACE", BASE_URL, status=405)
    scanner = _make_scanner()
    result = scanner.scan(BASE_URL)

    for finding in result.findings:
        assert "Missing security header" not in finding.title


# ---------------------------------------------------------------------------
# Tests – HTTPS enforcement
# ---------------------------------------------------------------------------


@resp_mock.activate
def test_http_target_raises_high_finding():
    http_url = "http://api.example.com"
    resp_mock.add(resp_mock.GET, http_url, json={}, status=200, headers={})
    resp_mock.add("TRACE", http_url, status=405)
    scanner = _make_scanner()
    result = scanner.scan(http_url)

    titles = [f.title for f in result.findings]
    assert any("Unencrypted HTTP" in t for t in titles)
    http_finding = next(f for f in result.findings if "Unencrypted HTTP" in f.title)
    assert http_finding.severity == Severity.HIGH


# ---------------------------------------------------------------------------
# Tests – CORS
# ---------------------------------------------------------------------------


@resp_mock.activate
def test_wildcard_cors_medium_finding():
    resp_mock.add(
        resp_mock.GET,
        BASE_URL,
        json={},
        status=200,
        headers={"Access-Control-Allow-Origin": "*"},
    )
    resp_mock.add("TRACE", BASE_URL, status=405)
    scanner = _make_scanner()
    result = scanner.scan(BASE_URL)

    cors_findings = [f for f in result.findings if "CORS" in f.title]
    assert len(cors_findings) == 1
    assert cors_findings[0].severity == Severity.MEDIUM


@resp_mock.activate
def test_specific_cors_no_finding():
    resp_mock.add(
        resp_mock.GET,
        BASE_URL,
        json={},
        status=200,
        headers={"Access-Control-Allow-Origin": "https://app.example.com"},
    )
    resp_mock.add("TRACE", BASE_URL, status=405)
    scanner = _make_scanner()
    result = scanner.scan(BASE_URL)

    cors_findings = [f for f in result.findings if "CORS" in f.title]
    assert len(cors_findings) == 0


# ---------------------------------------------------------------------------
# Tests – Server disclosure
# ---------------------------------------------------------------------------


@resp_mock.activate
def test_server_header_disclosure():
    resp_mock.add(
        resp_mock.GET,
        BASE_URL,
        json={},
        status=200,
        headers={"Server": "Apache/2.4.51"},
    )
    resp_mock.add("TRACE", BASE_URL, status=405)
    scanner = _make_scanner()
    result = scanner.scan(BASE_URL)

    disclosure = [f for f in result.findings if "Server version disclosure" in f.title]
    assert len(disclosure) == 1
    assert disclosure[0].severity == Severity.LOW
    assert "Apache/2.4.51" in disclosure[0].details["Server"]


# ---------------------------------------------------------------------------
# Tests – TRACE method
# ---------------------------------------------------------------------------


@resp_mock.activate
def test_trace_method_enabled_medium_finding():
    resp_mock.add(resp_mock.GET, BASE_URL, json={}, status=200, headers={})
    resp_mock.add("TRACE", BASE_URL, status=200)
    scanner = _make_scanner()
    result = scanner.scan(BASE_URL)

    trace_findings = [f for f in result.findings if "TRACE" in f.title]
    assert len(trace_findings) == 1
    assert trace_findings[0].severity == Severity.MEDIUM


# ---------------------------------------------------------------------------
# Tests – Invalid URL
# ---------------------------------------------------------------------------


def test_invalid_url_returns_error():
    scanner = _make_scanner()
    result = scanner.scan("not-a-valid-url")
    assert result.error is not None
    assert "Invalid target URL" in result.error


# ---------------------------------------------------------------------------
# Tests – Metadata collected
# ---------------------------------------------------------------------------


@resp_mock.activate
def test_metadata_collected():
    resp_mock.add(
        resp_mock.GET,
        BASE_URL,
        json={"status": "ok"},
        status=200,
        headers={"Content-Type": "application/json"},
    )
    resp_mock.add("TRACE", BASE_URL, status=405)
    scanner = _make_scanner()
    result = scanner.scan(BASE_URL)

    assert result.metadata.get("status_code") == 200
    assert "application/json" in result.metadata.get("content_type", "")


# ---------------------------------------------------------------------------
# Tests – to_dict
# ---------------------------------------------------------------------------


@resp_mock.activate
def test_scan_result_to_dict_structure():
    resp_mock.add(resp_mock.GET, BASE_URL, json={}, status=200, headers={})
    resp_mock.add("TRACE", BASE_URL, status=405)
    scanner = _make_scanner()
    result = scanner.scan(BASE_URL)
    d = result.to_dict()

    assert "target" in d
    assert "api_type" in d
    assert "findings" in d
    assert "summary" in d
    assert set(d["summary"].keys()) == {
        "total", "critical", "high", "medium", "low", "info"
    }
