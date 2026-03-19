"""REST API scanner for APINur."""

import logging
from typing import Any, Dict, Optional
from urllib.parse import urlparse, urljoin

import requests

from apinur.models import APIType, Finding, Severity, ScanResult

logger = logging.getLogger(__name__)

# Common sensitive HTTP response headers that should be present
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": None,
    "Strict-Transport-Security": None,
    "Content-Security-Policy": None,
    "X-XSS-Protection": None,
    "Referrer-Policy": None,
}

# HTTP methods to probe for unintended access
PROBE_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "TRACE"]

# Paths commonly associated with sensitive REST endpoints or debug interfaces
SENSITIVE_PATHS = [
    "/api",
    "/api/v1",
    "/api/v2",
    "/health",
    "/metrics",
    "/actuator",
    "/actuator/health",
    "/actuator/env",
    "/actuator/beans",
    "/swagger",
    "/swagger-ui",
    "/swagger-ui.html",
    "/swagger.json",
    "/openapi.json",
    "/api-docs",
    "/v2/api-docs",
    "/v3/api-docs",
    "/debug",
    "/admin",
    "/.env",
    "/config",
    "/server-status",
    "/server-info",
]


class RESTScanner:
    """Scanner for REST API endpoints.

    Performs the following checks:
    * Missing / misconfigured security headers
    * Exposed API documentation (Swagger / OpenAPI)
    * Overly permissive CORS configuration
    * HTTP TRACE method enabled
    * Unauthenticated access to sensitive paths
    * Server information disclosure via response headers
    * HTTP used instead of HTTPS
    """

    def __init__(
        self,
        timeout: int = 10,
        verify_ssl: bool = True,
        headers: Optional[Dict[str, str]] = None,
        proxy: Optional[str] = None,
    ) -> None:
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.extra_headers = headers or {}
        self.proxy = proxy
        self._session = self._build_session()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def scan(self, target: str) -> ScanResult:
        """Scan a REST API target URL and return a :class:`ScanResult`."""
        result = ScanResult(target=target, api_type=APIType.REST)
        try:
            parsed = urlparse(target)
            if not parsed.scheme or not parsed.netloc:
                result.error = f"Invalid target URL: {target}"
                return result

            self._check_https(target, result)
            base_response = self._fetch(target)
            if base_response is not None:
                self._check_security_headers(target, base_response, result)
                self._check_cors(target, base_response, result)
                self._check_server_disclosure(target, base_response, result)
            self._check_trace_method(target, result)
            self._check_sensitive_paths(target, result)
            self._collect_metadata(target, base_response, result)
        except Exception as exc:  # noqa: BLE001
            logger.exception("Unexpected error while scanning %s", target)
            result.error = str(exc)
        return result

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _build_session(self) -> requests.Session:
        session = requests.Session()
        session.headers.update({"User-Agent": "APINur/1.0 REST-Scanner"})
        session.headers.update(self.extra_headers)
        if self.proxy:
            session.proxies = {"http": self.proxy, "https": self.proxy}
        return session

    def _fetch(
        self,
        url: str,
        method: str = "GET",
        allow_redirects: bool = True,
        **kwargs: Any,
    ) -> Optional[requests.Response]:
        try:
            response = self._session.request(
                method,
                url,
                timeout=self.timeout,
                verify=self.verify_ssl,
                allow_redirects=allow_redirects,
                **kwargs,
            )
            return response
        except requests.exceptions.SSLError as exc:
            logger.warning("SSL error for %s: %s", url, exc)
        except requests.exceptions.ConnectionError as exc:
            logger.warning("Connection error for %s: %s", url, exc)
        except requests.exceptions.Timeout:
            logger.warning("Timeout while connecting to %s", url)
        except requests.exceptions.RequestException as exc:
            logger.warning("Request error for %s: %s", url, exc)
        return None

    # ------------------------------------------------------------------
    # Check methods
    # ------------------------------------------------------------------

    def _check_https(self, target: str, result: ScanResult) -> None:
        parsed = urlparse(target)
        if parsed.scheme == "http":
            result.findings.append(
                Finding(
                    title="Unencrypted HTTP connection",
                    description=(
                        "The API is served over plain HTTP. "
                        "All traffic is transmitted in cleartext."
                    ),
                    severity=Severity.HIGH,
                    api_type=APIType.REST,
                    endpoint=target,
                    remediation=(
                        "Serve the API exclusively over HTTPS and redirect "
                        "all HTTP requests to the HTTPS equivalent."
                    ),
                )
            )

    def _check_security_headers(
        self, target: str, response: requests.Response, result: ScanResult
    ) -> None:
        for header, expected_value in SECURITY_HEADERS.items():
            actual_value = response.headers.get(header)
            if actual_value is None:
                result.findings.append(
                    Finding(
                        title=f"Missing security header: {header}",
                        description=(
                            f"The response does not include the '{header}' header, "
                            "which helps protect against common web vulnerabilities."
                        ),
                        severity=Severity.MEDIUM,
                        api_type=APIType.REST,
                        endpoint=target,
                        details={"missing_header": header},
                        remediation=(
                            f"Add the '{header}' response header with an appropriate value."
                        ),
                    )
                )
            elif expected_value and actual_value.lower() != expected_value.lower():
                result.findings.append(
                    Finding(
                        title=f"Misconfigured security header: {header}",
                        description=(
                            f"The '{header}' header is present but has an unexpected value "
                            f"('{actual_value}'). Expected '{expected_value}'."
                        ),
                        severity=Severity.LOW,
                        api_type=APIType.REST,
                        endpoint=target,
                        details={
                            "header": header,
                            "actual": actual_value,
                            "expected": expected_value,
                        },
                        remediation=(
                            f"Set '{header}' to '{expected_value}'."
                        ),
                    )
                )

    def _check_cors(
        self, target: str, response: requests.Response, result: ScanResult
    ) -> None:
        acao = response.headers.get("Access-Control-Allow-Origin", "")
        if acao == "*":
            result.findings.append(
                Finding(
                    title="Overly permissive CORS policy (wildcard origin)",
                    description=(
                        "The API responds with 'Access-Control-Allow-Origin: *', "
                        "allowing any origin to make cross-origin requests."
                    ),
                    severity=Severity.MEDIUM,
                    api_type=APIType.REST,
                    endpoint=target,
                    details={"Access-Control-Allow-Origin": acao},
                    remediation=(
                        "Restrict the 'Access-Control-Allow-Origin' header to a specific "
                        "list of trusted origins instead of using a wildcard."
                    ),
                )
            )

    def _check_server_disclosure(
        self, target: str, response: requests.Response, result: ScanResult
    ) -> None:
        server = response.headers.get("Server", "")
        x_powered_by = response.headers.get("X-Powered-By", "")
        if server:
            result.findings.append(
                Finding(
                    title="Server version disclosure",
                    description=(
                        f"The 'Server' response header reveals server information: '{server}'. "
                        "This can help attackers identify vulnerable software versions."
                    ),
                    severity=Severity.LOW,
                    api_type=APIType.REST,
                    endpoint=target,
                    details={"Server": server},
                    remediation=(
                        "Remove or obfuscate the 'Server' response header."
                    ),
                )
            )
        if x_powered_by:
            result.findings.append(
                Finding(
                    title="Technology disclosure via X-Powered-By",
                    description=(
                        f"The 'X-Powered-By' header exposes technology information: "
                        f"'{x_powered_by}'."
                    ),
                    severity=Severity.LOW,
                    api_type=APIType.REST,
                    endpoint=target,
                    details={"X-Powered-By": x_powered_by},
                    remediation="Remove the 'X-Powered-By' response header.",
                )
            )

    def _check_trace_method(self, target: str, result: ScanResult) -> None:
        response = self._fetch(target, method="TRACE")
        if response is not None and response.status_code == 200:
            result.findings.append(
                Finding(
                    title="HTTP TRACE method enabled",
                    description=(
                        "The server accepts HTTP TRACE requests. This can be abused in "
                        "Cross-Site Tracing (XST) attacks to steal cookies or credentials."
                    ),
                    severity=Severity.MEDIUM,
                    api_type=APIType.REST,
                    endpoint=target,
                    details={"status_code": response.status_code},
                    remediation="Disable the HTTP TRACE method on your web server.",
                )
            )

    def _check_sensitive_paths(self, target: str, result: ScanResult) -> None:
        parsed = urlparse(target)
        base = f"{parsed.scheme}://{parsed.netloc}"
        for path in SENSITIVE_PATHS:
            url = urljoin(base, path)
            response = self._fetch(url, allow_redirects=False)
            if response is None:
                continue
            if response.status_code in (200, 201, 202, 204):
                severity = (
                    Severity.HIGH
                    if any(
                        kw in path
                        for kw in ("/admin", "/.env", "/actuator/env", "/debug")
                    )
                    else Severity.MEDIUM
                )
                result.findings.append(
                    Finding(
                        title=f"Sensitive path accessible: {path}",
                        description=(
                            f"The endpoint '{url}' returned HTTP {response.status_code}, "
                            "indicating that it is publicly accessible."
                        ),
                        severity=severity,
                        api_type=APIType.REST,
                        endpoint=url,
                        details={
                            "path": path,
                            "status_code": response.status_code,
                        },
                        remediation=(
                            "Restrict access to this endpoint using authentication "
                            "or firewall rules."
                        ),
                    )
                )

    def _collect_metadata(
        self,
        target: str,
        response: Optional[requests.Response],
        result: ScanResult,
    ) -> None:
        if response is None:
            return
        result.metadata.update(
            {
                "status_code": response.status_code,
                "content_type": response.headers.get("Content-Type", ""),
                "server": response.headers.get("Server", ""),
                "response_time_ms": int(response.elapsed.total_seconds() * 1000),
            }
        )
