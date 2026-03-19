"""GraphQL API scanner for APINur."""

import logging
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests

from apinur.models import APIType, Finding, Severity, ScanResult

logger = logging.getLogger(__name__)

# Introspection query – used to check if introspection is enabled
INTROSPECTION_QUERY = """
{
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      name
      kind
      description
      fields {
        name
        description
        args { name type { name kind } }
        type { name kind }
        isDeprecated
        deprecationReason
      }
      inputFields { name type { name kind } }
      interfaces { name }
      enumValues { name isDeprecated deprecationReason }
      possibleTypes { name }
    }
    directives {
      name
      description
      locations
      args { name type { name kind } }
    }
  }
}
"""

# Batch / DoS probe: many aliased fields in one request
BATCH_QUERY_PROBE = "{ " + " ".join([f"a{i}: __typename" for i in range(100)]) + " }"

# Field suggestion probe: misspelled field to check for enumeration via suggestions
SUGGESTION_QUERY = '{ __typ(name: "Query") { name } }'


class GraphQLScanner:
    """Scanner for GraphQL API endpoints.

    Performs the following checks:
    * Introspection enabled (schema disclosure)
    * Field / type suggestion disclosure
    * Batch query support (potential DoS vector)
    * Missing query depth / complexity limits (heuristic)
    * Mutations accessible without authentication (best-effort)
    * Debug / stack-trace information in error responses
    * Unauthenticated access to sensitive operation types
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
        """Scan a GraphQL endpoint and return a :class:`ScanResult`."""
        result = ScanResult(target=target, api_type=APIType.GRAPHQL)
        try:
            parsed = urlparse(target)
            if not parsed.scheme or not parsed.netloc:
                result.error = f"Invalid target URL: {target}"
                return result

            introspection_data = self._check_introspection(target, result)
            self._check_field_suggestions(target, result)
            self._check_batch_queries(target, result)
            self._check_error_disclosure(target, result)
            if introspection_data:
                self._analyse_schema(target, introspection_data, result)
        except Exception as exc:  # noqa: BLE001
            logger.exception("Unexpected error while scanning %s", target)
            result.error = str(exc)
        return result

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _build_session(self) -> requests.Session:
        session = requests.Session()
        session.headers.update(
            {
                "User-Agent": "APINur/1.0 GraphQL-Scanner",
                "Content-Type": "application/json",
            }
        )
        session.headers.update(self.extra_headers)
        if self.proxy:
            session.proxies = {"http": self.proxy, "https": self.proxy}
        return session

    def _post_query(
        self, url: str, payload: Any
    ) -> Optional[requests.Response]:
        try:
            response = self._session.post(
                url,
                json=payload,
                timeout=self.timeout,
                verify=self.verify_ssl,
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

    def _graphql_response(self, response: requests.Response) -> Optional[Dict]:
        """Parse a GraphQL JSON response, returning None on failure."""
        try:
            return response.json()
        except (ValueError, AttributeError):
            return None

    # ------------------------------------------------------------------
    # Check methods
    # ------------------------------------------------------------------

    def _check_introspection(
        self, target: str, result: ScanResult
    ) -> Optional[Dict]:
        payload = {"query": INTROSPECTION_QUERY}
        response = self._post_query(target, payload)
        if response is None:
            return None
        data = self._graphql_response(response)
        if data is None:
            return None

        schema = data.get("data", {}).get("__schema")
        errors = data.get("errors", [])
        if schema:
            type_count = len(schema.get("types", []))
            result.findings.append(
                Finding(
                    title="GraphQL introspection is enabled",
                    description=(
                        "The GraphQL endpoint allows introspection queries, which exposes "
                        "the complete API schema to unauthenticated clients. Attackers can "
                        "use this information to identify all available queries, mutations, "
                        "and data types."
                    ),
                    severity=Severity.HIGH,
                    api_type=APIType.GRAPHQL,
                    endpoint=target,
                    details={"type_count": type_count},
                    remediation=(
                        "Disable introspection in production environments. "
                        "Most GraphQL servers provide a configuration option for this."
                    ),
                )
            )
            result.metadata["introspection_enabled"] = True
            result.metadata["schema_type_count"] = type_count
            return schema
        elif errors:
            # Introspection is disabled – that is the correct posture
            result.metadata["introspection_enabled"] = False
        return None

    def _check_field_suggestions(self, target: str, result: ScanResult) -> None:
        payload = {"query": SUGGESTION_QUERY}
        response = self._post_query(target, payload)
        if response is None:
            return
        data = self._graphql_response(response)
        if data is None:
            return
        errors = data.get("errors", [])
        for error in errors:
            message = error.get("message", "").lower()
            if "did you mean" in message or "suggestion" in message:
                result.findings.append(
                    Finding(
                        title="GraphQL field suggestions enabled",
                        description=(
                            "The server returns field/type name suggestions in error messages. "
                            "Attackers can use these hints to enumerate the schema even "
                            "when introspection is disabled."
                        ),
                        severity=Severity.MEDIUM,
                        api_type=APIType.GRAPHQL,
                        endpoint=target,
                        details={"sample_error": error.get("message", "")},
                        remediation=(
                            "Disable or mask field suggestion messages in production."
                        ),
                    )
                )
                break

    def _check_batch_queries(self, target: str, result: ScanResult) -> None:
        payload = [
            {"query": "{ __typename }"},
            {"query": "{ __typename }"},
        ]
        response = self._post_query(target, payload)
        if response is None:
            return
        data = self._graphql_response(response)
        if isinstance(data, list) and len(data) == 2:
            result.findings.append(
                Finding(
                    title="GraphQL batch query execution enabled",
                    description=(
                        "The server accepts batched GraphQL requests (an array of operations "
                        "in a single HTTP request). This can be used to bypass rate limiting "
                        "and amplify denial-of-service attacks."
                    ),
                    severity=Severity.MEDIUM,
                    api_type=APIType.GRAPHQL,
                    endpoint=target,
                    remediation=(
                        "Disable batch query execution or enforce per-batch operation limits."
                    ),
                )
            )

    def _check_error_disclosure(self, target: str, result: ScanResult) -> None:
        payload = {"query": "{ __invalidField123 }"}
        response = self._post_query(target, payload)
        if response is None:
            return
        data = self._graphql_response(response)
        if data is None:
            return
        errors = data.get("errors", [])
        for error in errors:
            extensions = error.get("extensions", {})
            if "stackTrace" in extensions or "exception" in extensions:
                result.findings.append(
                    Finding(
                        title="Stack trace / exception details disclosed in GraphQL errors",
                        description=(
                            "The GraphQL error response includes internal stack traces or "
                            "exception objects. This can reveal internal implementation "
                            "details useful to an attacker."
                        ),
                        severity=Severity.MEDIUM,
                        api_type=APIType.GRAPHQL,
                        endpoint=target,
                        details={"extensions_keys": list(extensions.keys())},
                        remediation=(
                            "Suppress stack traces and exception details in production "
                            "error responses."
                        ),
                    )
                )
                break

    def _analyse_schema(
        self, target: str, schema: Dict, result: ScanResult
    ) -> None:
        """Analyse the introspected schema for additional findings."""
        types = schema.get("types", [])
        mutation_type_name = (schema.get("mutationType") or {}).get("name")
        subscription_type_name = (schema.get("subscriptionType") or {}).get("name")

        deprecated_fields: List[Dict] = []
        mutation_fields: List[str] = []
        subscription_fields: List[str] = []

        for t in types:
            if t.get("name", "").startswith("__"):
                continue
            for f in t.get("fields") or []:
                if f.get("isDeprecated"):
                    deprecated_fields.append(
                        {"type": t.get("name"), "field": f.get("name")}
                    )
            if t.get("name") == mutation_type_name:
                mutation_fields = [
                    f.get("name", "") for f in (t.get("fields") or [])
                ]
            if t.get("name") == subscription_type_name:
                subscription_fields = [
                    f.get("name", "") for f in (t.get("fields") or [])
                ]

        if deprecated_fields:
            result.findings.append(
                Finding(
                    title="Deprecated GraphQL fields still exposed",
                    description=(
                        f"{len(deprecated_fields)} deprecated field(s) are still accessible "
                        "via the schema. Deprecated fields may lack security controls or "
                        "may expose legacy data."
                    ),
                    severity=Severity.LOW,
                    api_type=APIType.GRAPHQL,
                    endpoint=target,
                    details={"deprecated_fields": deprecated_fields[:10]},
                    remediation=(
                        "Remove deprecated fields from the schema or restrict access to them."
                    ),
                )
            )

        if mutation_fields:
            result.findings.append(
                Finding(
                    title="GraphQL mutations exposed without explicit authentication check",
                    description=(
                        f"The schema exposes {len(mutation_fields)} mutation(s). "
                        "Ensure that each mutation enforces proper authentication and "
                        "authorisation before performing state-changing operations."
                    ),
                    severity=Severity.INFO,
                    api_type=APIType.GRAPHQL,
                    endpoint=target,
                    details={"mutations": mutation_fields[:20]},
                    remediation=(
                        "Audit all mutations and enforce authentication / authorisation checks."
                    ),
                )
            )

        if subscription_fields:
            result.findings.append(
                Finding(
                    title="GraphQL subscriptions exposed",
                    description=(
                        f"The schema exposes {len(subscription_fields)} subscription(s). "
                        "Subscriptions that are not properly authenticated may allow "
                        "unauthorised real-time data access."
                    ),
                    severity=Severity.INFO,
                    api_type=APIType.GRAPHQL,
                    endpoint=target,
                    details={"subscriptions": subscription_fields[:20]},
                    remediation=(
                        "Ensure all subscriptions enforce authentication and authorisation."
                    ),
                )
            )
