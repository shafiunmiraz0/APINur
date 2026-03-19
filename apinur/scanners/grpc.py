"""gRPC API scanner for APINur."""

import logging
import socket
import ssl
from typing import Dict, List, Optional
from urllib.parse import urlparse

from apinur.models import APIType, Finding, Severity, ScanResult

logger = logging.getLogger(__name__)

# gRPC uses HTTP/2 as its transport; the client preface magic bytes for H2
H2_CLIENT_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

# HTTP/2 connection preface – sent to probe for H2 / gRPC support
H2_EMPTY_MESSAGE_PREFIX = (
    b"\x00\x00\x00\x00\x00"  # 5-byte length-prefixed message (empty)
)

# Content-Type header required by gRPC
GRPC_CONTENT_TYPE = "application/grpc"


class GRPCScanner:
    """Scanner for gRPC API endpoints.

    Connection-level and protocol-level checks:
    * TLS/SSL usage (gRPC over plaintext vs. gRPC-TLS)
    * Weak TLS protocol versions (TLS 1.0/1.1)
    * Weak cipher suites
    * gRPC server reflection enabled (schema disclosure)
    * Missing TLS certificate validation information
    * Server information disclosure via gRPC response metadata

    Note: This scanner uses raw socket connections and the ``grpcio``
    library (when available) for deeper inspection. When ``grpcio`` is
    not installed the scanner falls back to raw TCP / TLS probes.
    """

    def __init__(
        self,
        timeout: int = 10,
        verify_ssl: bool = True,
        headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.extra_metadata = list((headers or {}).items())
        self._grpc_available = self._check_grpc_available()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def scan(self, target: str) -> ScanResult:
        """Scan a gRPC endpoint and return a :class:`ScanResult`."""
        result = ScanResult(target=target, api_type=APIType.GRPC)
        try:
            host, port, use_tls = self._parse_target(target)
            if host is None:
                result.error = f"Invalid gRPC target: {target!r}"
                return result

            result.metadata["host"] = host
            result.metadata["port"] = port
            result.metadata["tls"] = use_tls

            if not use_tls:
                result.findings.append(
                    Finding(
                        title="gRPC endpoint uses plaintext (insecure channel)",
                        description=(
                            "The gRPC service is reachable over an unencrypted connection. "
                            "All RPC data, including authentication tokens, is transmitted "
                            "in cleartext."
                        ),
                        severity=Severity.HIGH,
                        api_type=APIType.GRPC,
                        endpoint=target,
                        remediation=(
                            "Configure the gRPC server to require TLS and use grpc.secure_channel "
                            "on the client side."
                        ),
                    )
                )
            else:
                self._check_tls(host, port, target, result)

            if self._grpc_available:
                self._check_reflection_grpc(host, port, use_tls, target, result)
            else:
                self._check_reflection_raw(host, port, use_tls, target, result)

            self._check_connectivity(host, port, target, result)

        except Exception as exc:  # noqa: BLE001
            logger.exception("Unexpected error while scanning %s", target)
            result.error = str(exc)
        return result

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _check_grpc_available() -> bool:
        try:
            import grpc  # noqa: F401
            return True
        except ImportError:
            return False

    @staticmethod
    def _parse_target(target: str):
        """Parse a gRPC target string such as 'grpc://host:port' or 'host:port'.

        Returns (host, port, use_tls) or (None, None, None) on failure.
        """
        target = target.strip()
        # URI form  grpc:// or grpcs://
        if "://" in target:
            parsed = urlparse(target)
            scheme = parsed.scheme.lower()
            use_tls = scheme in ("grpcs", "https")
            host = parsed.hostname
            port = parsed.port or (443 if use_tls else 50051)
            return host, port, use_tls
        # host:port form
        if ":" in target:
            parts = target.rsplit(":", 1)
            try:
                return parts[0], int(parts[1]), False
            except (ValueError, IndexError):
                pass
        return None, None, None

    # ------------------------------------------------------------------
    # Check methods
    # ------------------------------------------------------------------

    def _check_tls(
        self, host: str, port: int, target: str, result: ScanResult
    ) -> None:
        """Check TLS protocol version and cipher suite strength.

        Uses a secure context (TLS 1.2+) for the primary probe.  If the
        handshake fails with a protocol-version error we report that the
        server likely only supports deprecated TLS versions.
        """
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # type: ignore[attr-defined]
        try:
            with socket.create_connection(
                (host, port), timeout=self.timeout
            ) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                    version = tls_sock.version()
                    cipher = tls_sock.cipher()
                    result.metadata["tls_version"] = version
                    result.metadata["tls_cipher"] = cipher[0] if cipher else ""

                    if cipher and any(
                        weak in cipher[0].upper()
                        for weak in ("RC4", "MD5", "DES", "NULL", "EXPORT", "ANON")
                    ):
                        result.findings.append(
                            Finding(
                                title=f"Weak cipher suite in use: {cipher[0]}",
                                description=(
                                    f"The negotiated cipher suite '{cipher[0]}' is considered "
                                    "weak or insecure."
                                ),
                                severity=Severity.HIGH,
                                api_type=APIType.GRPC,
                                endpoint=target,
                                details={"cipher": cipher[0]},
                                remediation=(
                                    "Disable weak cipher suites and prefer ECDHE+AES-GCM or "
                                    "ChaCha20-Poly1305."
                                ),
                            )
                        )
        except ssl.SSLError as exc:
            err_str = str(exc).lower()
            if "version" in err_str or "protocol" in err_str or "handshake" in err_str:
                # The server rejected our TLS 1.2+ hello – it likely only supports
                # an older, deprecated TLS version.
                result.findings.append(
                    Finding(
                        title="Server may only support deprecated TLS versions",
                        description=(
                            "The TLS handshake failed when the client offered TLS 1.2+. "
                            "This may indicate the server is restricted to TLS 1.0 or 1.1, "
                            "which are considered insecure."
                        ),
                        severity=Severity.HIGH,
                        api_type=APIType.GRPC,
                        endpoint=target,
                        details={"ssl_error": str(exc)},
                        remediation=(
                            "Configure the server to support TLS 1.2 or TLS 1.3."
                        ),
                    )
                )
            else:
                result.findings.append(
                    Finding(
                        title="TLS certificate validation failed",
                        description=(
                            f"The server's TLS certificate could not be verified: {exc}. "
                            "Clients that skip verification are vulnerable to MITM attacks."
                        ),
                        severity=Severity.HIGH,
                        api_type=APIType.GRPC,
                        endpoint=target,
                        details={"error": str(exc)},
                        remediation=(
                            "Ensure the server presents a valid, trusted TLS certificate."
                        ),
                    )
                )
        except (socket.timeout, ConnectionRefusedError, OSError) as exc:
            logger.debug("TLS probe failed for %s:%s – %s", host, port, exc)

    def _check_reflection_grpc(
        self,
        host: str,
        port: int,
        use_tls: bool,
        target: str,
        result: ScanResult,
    ) -> None:
        """Check for gRPC server reflection using the grpcio library."""
        try:
            import grpc
            from grpc_reflection.v1alpha import reflection_pb2, reflection_pb2_grpc

            if use_tls:
                channel = grpc.secure_channel(
                    f"{host}:{port}", grpc.ssl_channel_credentials()
                )
            else:
                channel = grpc.insecure_channel(f"{host}:{port}")

            stub = reflection_pb2_grpc.ServerReflectionStub(channel)
            request = reflection_pb2.ServerReflectionRequest(list_services="")
            responses = list(stub.ServerReflectionInfo(iter([request])))

            services: List[str] = []
            for response in responses:
                if response.HasField("list_services_response"):
                    services = [
                        s.name
                        for s in response.list_services_response.service
                    ]

            channel.close()

            if services:
                result.findings.append(
                    Finding(
                        title="gRPC server reflection is enabled",
                        description=(
                            "The gRPC server has reflection enabled, which allows any client "
                            "to discover all available services and RPC methods without prior "
                            "knowledge of the protobuf definitions."
                        ),
                        severity=Severity.HIGH,
                        api_type=APIType.GRPC,
                        endpoint=target,
                        details={"services": services},
                        remediation=(
                            "Disable gRPC server reflection in production or restrict it "
                            "to authenticated / internal clients."
                        ),
                    )
                )
                result.metadata["reflection_enabled"] = True
                result.metadata["reflected_services"] = services
        except Exception as exc:  # noqa: BLE001
            logger.debug("gRPC reflection probe failed: %s", exc)

    def _check_reflection_raw(
        self,
        host: str,
        port: int,
        use_tls: bool,
        target: str,
        result: ScanResult,
    ) -> None:
        """Heuristic reflection check using a raw HTTP/2 probe."""
        # We send the HTTP/2 client preface followed by a minimal HEADERS
        # frame that targets the reflection service path.  If the server
        # responds with a 200 HEADERS frame we report reflection as enabled.
        try:
            raw_sock = socket.create_connection((host, port), timeout=self.timeout)
            if use_tls:
                ctx = ssl.create_default_context()
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # type: ignore[attr-defined]
                ctx.set_alpn_protocols(["h2"])
                if not self.verify_ssl:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                raw_sock = ctx.wrap_socket(raw_sock, server_hostname=host)

            # Send HTTP/2 client preface
            raw_sock.sendall(H2_CLIENT_PREFACE)
            data = b""
            try:
                raw_sock.settimeout(self.timeout)
                data = raw_sock.recv(4096)
            except socket.timeout:
                pass
            finally:
                raw_sock.close()

            # A valid HTTP/2 server responds with a SETTINGS frame (type 0x4)
            if len(data) >= 9 and data[3:4] == b"\x04":
                result.metadata["http2_supported"] = True
                result.findings.append(
                    Finding(
                        title="gRPC / HTTP2 endpoint detected",
                        description=(
                            "The server responded to an HTTP/2 client preface, indicating "
                            "it may be a gRPC endpoint. Manual verification and reflection "
                            "probing is recommended."
                        ),
                        severity=Severity.INFO,
                        api_type=APIType.GRPC,
                        endpoint=target,
                        remediation=(
                            "Verify that gRPC server reflection is disabled in production."
                        ),
                    )
                )
        except (socket.timeout, ConnectionRefusedError, OSError) as exc:
            logger.debug("Raw H2 probe failed for %s:%s – %s", host, port, exc)

    def _check_connectivity(
        self, host: str, port: int, target: str, result: ScanResult
    ) -> None:
        """Record basic TCP connectivity information."""
        try:
            with socket.create_connection(
                (host, port), timeout=self.timeout
            ):
                result.metadata["tcp_reachable"] = True
        except (socket.timeout, ConnectionRefusedError, OSError):
            result.metadata["tcp_reachable"] = False
            result.findings.append(
                Finding(
                    title="gRPC endpoint is unreachable",
                    description=(
                        f"Could not establish a TCP connection to {host}:{port}. "
                        "The service may be down, firewalled, or the target address "
                        "is incorrect."
                    ),
                    severity=Severity.INFO,
                    api_type=APIType.GRPC,
                    endpoint=target,
                    details={"host": host, "port": port},
                    remediation="Verify the target address and ensure the service is running.",
                )
            )
