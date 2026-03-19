"""Tests for the gRPC API scanner."""

from unittest.mock import patch

from apinur.models import APIType, Severity
from apinur.scanners.grpc import GRPCScanner


def _make_scanner(**kwargs) -> GRPCScanner:
    return GRPCScanner(timeout=3, verify_ssl=False, **kwargs)


# ---------------------------------------------------------------------------
# Tests – Target parsing
# ---------------------------------------------------------------------------


def test_parse_grpc_uri():
    scanner = _make_scanner()
    host, port, use_tls = scanner._parse_target("grpc://localhost:50051")
    assert host == "localhost"
    assert port == 50051
    assert use_tls is False


def test_parse_grpcs_uri():
    scanner = _make_scanner()
    host, port, use_tls = scanner._parse_target("grpcs://api.example.com:443")
    assert host == "api.example.com"
    assert port == 443
    assert use_tls is True


def test_parse_host_port():
    scanner = _make_scanner()
    host, port, use_tls = scanner._parse_target("localhost:50051")
    assert host == "localhost"
    assert port == 50051
    assert use_tls is False


def test_parse_invalid_returns_none():
    scanner = _make_scanner()
    host, port, use_tls = scanner._parse_target("not valid")
    assert host is None


# ---------------------------------------------------------------------------
# Tests – Plaintext channel finding
# ---------------------------------------------------------------------------


@patch("apinur.scanners.grpc.GRPCScanner._check_reflection_raw")
@patch("apinur.scanners.grpc.GRPCScanner._check_connectivity")
def test_plaintext_grpc_high_finding(mock_conn, mock_reflect):
    scanner = _make_scanner()
    result = scanner.scan("grpc://localhost:50051")

    titles = [f.title for f in result.findings]
    assert any("plaintext" in t.lower() for t in titles)
    plaintext_finding = next(
        f for f in result.findings if "plaintext" in f.title.lower()
    )
    assert plaintext_finding.severity == Severity.HIGH


# ---------------------------------------------------------------------------
# Tests – Invalid target
# ---------------------------------------------------------------------------


def test_invalid_target_returns_error():
    scanner = _make_scanner()
    result = scanner.scan("not a valid target")
    assert result.error is not None
    assert "Invalid gRPC target" in result.error


# ---------------------------------------------------------------------------
# Tests – Connectivity unreachable
# ---------------------------------------------------------------------------


@patch("apinur.scanners.grpc.GRPCScanner._check_reflection_raw")
@patch("apinur.scanners.grpc.socket.create_connection")
def test_unreachable_info_finding(mock_create_conn, mock_reflect):
    mock_create_conn.side_effect = ConnectionRefusedError("Connection refused")
    scanner = _make_scanner()
    result = scanner.scan("grpc://localhost:50051")

    reachable_meta = result.metadata.get("tcp_reachable")
    assert reachable_meta is False
    unreachable_findings = [
        f for f in result.findings if "unreachable" in f.title.lower()
    ]
    assert len(unreachable_findings) == 1
    assert unreachable_findings[0].severity == Severity.INFO


# ---------------------------------------------------------------------------
# Tests – grpcio not available fallback
# ---------------------------------------------------------------------------


def test_grpc_available_check():
    """_check_grpc_available should return a boolean."""
    result = GRPCScanner._check_grpc_available()
    assert isinstance(result, bool)


# ---------------------------------------------------------------------------
# Tests – ScanResult structure
# ---------------------------------------------------------------------------


@patch("apinur.scanners.grpc.GRPCScanner._check_reflection_raw")
@patch("apinur.scanners.grpc.GRPCScanner._check_connectivity")
def test_scan_result_api_type(mock_conn, mock_reflect):
    scanner = _make_scanner()
    result = scanner.scan("grpc://localhost:50051")
    assert result.api_type == APIType.GRPC
    assert result.target == "grpc://localhost:50051"
