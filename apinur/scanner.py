"""Main orchestrator for APINur – Comprehensive API Scanner."""

import json
import logging
from typing import Any, Dict, List, Optional

from apinur.models import APIType, ScanResult
from apinur.scanners.graphql import GraphQLScanner
from apinur.scanners.grpc import GRPCScanner
from apinur.scanners.rest import RESTScanner

logger = logging.getLogger(__name__)


class APIScanner:
    """High-level scanner that dispatches to the appropriate sub-scanner.

    Supports REST, GraphQL, and gRPC endpoints.  The API type is either
    specified explicitly or auto-detected from the target URL.

    Usage::

        scanner = APIScanner()

        # Auto-detect
        result = scanner.scan("https://api.example.com/graphql")

        # Explicit type
        result = scanner.scan("https://api.example.com/v1", api_type="rest")

        # Scan multiple targets at once
        results = scanner.scan_many([
            ("https://api.example.com/v1", "rest"),
            ("https://api.example.com/graphql", "graphql"),
            ("grpcs://api.example.com:443", "grpc"),
        ])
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
        self.headers = headers or {}
        self.proxy = proxy

        self._rest = RESTScanner(
            timeout=timeout,
            verify_ssl=verify_ssl,
            headers=headers,
            proxy=proxy,
        )
        self._graphql = GraphQLScanner(
            timeout=timeout,
            verify_ssl=verify_ssl,
            headers=headers,
            proxy=proxy,
        )
        self._grpc = GRPCScanner(
            timeout=timeout,
            verify_ssl=verify_ssl,
            headers=headers,
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def scan(
        self, target: str, api_type: Optional[str] = None
    ) -> ScanResult:
        """Scan a single API endpoint.

        :param target: URL or host:port of the API endpoint.
        :param api_type: One of ``'rest'``, ``'graphql'``, or ``'grpc'``.
                         When *None* the type is auto-detected.
        :returns: A populated :class:`~apinur.models.ScanResult`.
        """
        resolved = self._resolve_type(target, api_type)
        logger.info("Scanning %s as %s", target, resolved.value)
        if resolved == APIType.GRAPHQL:
            return self._graphql.scan(target)
        if resolved == APIType.GRPC:
            return self._grpc.scan(target)
        return self._rest.scan(target)

    def scan_many(
        self,
        targets: List[Any],
    ) -> List[ScanResult]:
        """Scan multiple API endpoints sequentially.

        :param targets: An iterable of either:
                        * plain target strings (auto-detection)
                        * ``(target, api_type)`` tuples
        :returns: A list of :class:`~apinur.models.ScanResult` objects
                  in the same order as *targets*.
        """
        results: List[ScanResult] = []
        for item in targets:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                target, api_type = item
            else:
                target, api_type = item, None
            results.append(self.scan(target, api_type))
        return results

    def report(self, results: List[ScanResult], fmt: str = "text") -> str:
        """Format scan results for output.

        :param results: List of :class:`~apinur.models.ScanResult` objects.
        :param fmt: Output format – ``'text'`` or ``'json'``.
        :returns: Formatted report string.
        """
        if fmt == "json":
            return json.dumps(
                [r.to_dict() for r in results], indent=2, default=str
            )
        return self._text_report(results)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _resolve_type(self, target: str, api_type: Optional[str]) -> APIType:
        if api_type:
            try:
                return APIType(api_type.lower())
            except ValueError:
                logger.warning(
                    "Unknown api_type '%s', falling back to auto-detect", api_type
                )
        return self._auto_detect(target)

    @staticmethod
    def _auto_detect(target: str) -> APIType:
        lower = target.lower()
        if lower.startswith("grpc"):
            return APIType.GRPC
        if any(
            kw in lower
            for kw in ("/graphql", "graphql.", "gql.", "/gql")
        ):
            return APIType.GRAPHQL
        return APIType.REST

    @staticmethod
    def _text_report(results: List[ScanResult]) -> str:
        lines: List[str] = []
        sep = "=" * 70
        for result in results:
            lines.append(sep)
            lines.append(f"Target  : {result.target}")
            lines.append(f"API Type: {result.api_type.value.upper()}")
            if result.error:
                lines.append(f"Error   : {result.error}")
            else:
                d = result.to_dict()
                summary = d["summary"]
                lines.append(
                    f"Findings: {summary['total']} total  "
                    f"[critical={summary['critical']}  high={summary['high']}  "
                    f"medium={summary['medium']}  low={summary['low']}  "
                    f"info={summary['info']}]"
                )
                for finding in result.findings:
                    lines.append("")
                    lines.append(
                        f"  [{finding.severity.value.upper()}] {finding.title}"
                    )
                    lines.append(f"  Endpoint   : {finding.endpoint}")
                    lines.append(f"  Description: {finding.description}")
                    if finding.remediation:
                        lines.append(f"  Remediation: {finding.remediation}")
            lines.append("")
        lines.append(sep)
        return "\n".join(lines)
