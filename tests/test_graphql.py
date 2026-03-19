"""Tests for the GraphQL API scanner."""

import json

import responses as resp_mock

from apinur.models import Severity
from apinur.scanners.graphql import GraphQLScanner

GQL_URL = "https://api.example.com/graphql"


def _make_scanner(**kwargs) -> GraphQLScanner:
    return GraphQLScanner(timeout=5, verify_ssl=False, **kwargs)


def _gql_body(data=None, errors=None):
    body = {}
    if data is not None:
        body["data"] = data
    if errors is not None:
        body["errors"] = errors
    return json.dumps(body)


# ---------------------------------------------------------------------------
# Tests – Introspection
# ---------------------------------------------------------------------------


@resp_mock.activate
def test_introspection_enabled_high_finding():
    introspection_response = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "mutationType": None,
                "subscriptionType": None,
                "types": [
                    {
                        "name": "Query", "kind": "OBJECT", "description": None,
                        "fields": [], "inputFields": None,
                        "interfaces": [], "enumValues": None,
                        "possibleTypes": None,
                    }
                ],
                "directives": [],
            }
        }
    }
    resp_mock.add(
        resp_mock.POST,
        GQL_URL,
        body=json.dumps(introspection_response),
        status=200,
        content_type="application/json",
    )
    # Additional probes return empty errors
    resp_mock.add(
        resp_mock.POST, GQL_URL,
        body=_gql_body(errors=[{"message": "Unknown field"}]),
        status=200, content_type="application/json",
    )
    resp_mock.add(
        resp_mock.POST, GQL_URL,
        body=_gql_body(data=None),
        status=200, content_type="application/json",
    )
    resp_mock.add(
        resp_mock.POST, GQL_URL,
        body=_gql_body(errors=[{"message": "Unknown field"}]),
        status=200, content_type="application/json",
    )

    scanner = _make_scanner()
    result = scanner.scan(GQL_URL)

    introspection_findings = [
        f for f in result.findings if "introspection" in f.title.lower()
    ]
    assert len(introspection_findings) == 1
    assert introspection_findings[0].severity == Severity.HIGH
    assert result.metadata.get("introspection_enabled") is True


@resp_mock.activate
def test_introspection_disabled_no_finding():
    resp_mock.add(
        resp_mock.POST,
        GQL_URL,
        body=_gql_body(errors=[{"message": "GraphQL introspection is not allowed"}]),
        status=200,
        content_type="application/json",
    )
    # Field suggestion probe
    resp_mock.add(
        resp_mock.POST, GQL_URL,
        body=_gql_body(errors=[{"message": "Unknown field"}]),
        status=200, content_type="application/json",
    )
    # Batch probe – returns single error (not a list)
    resp_mock.add(
        resp_mock.POST, GQL_URL,
        body=_gql_body(errors=[]),
        status=200, content_type="application/json",
    )
    # Error disclosure probe
    resp_mock.add(
        resp_mock.POST, GQL_URL,
        body=_gql_body(errors=[{"message": "field not found", "extensions": {}}]),
        status=200, content_type="application/json",
    )

    scanner = _make_scanner()
    result = scanner.scan(GQL_URL)

    introspection_findings = [
        f for f in result.findings if "introspection" in f.title.lower()
    ]
    assert len(introspection_findings) == 0
    assert result.metadata.get("introspection_enabled") is False


# ---------------------------------------------------------------------------
# Tests – Field suggestions
# ---------------------------------------------------------------------------


@resp_mock.activate
def test_field_suggestions_medium_finding():
    # Introspection disabled
    resp_mock.add(
        resp_mock.POST, GQL_URL,
        body=_gql_body(errors=[{"message": "introspection not allowed"}]),
        status=200, content_type="application/json",
    )
    # Suggestion hint
    resp_mock.add(
        resp_mock.POST, GQL_URL,
        body=_gql_body(
            errors=[{"message": "Did you mean '__type' instead of '__typ'?"}]
        ),
        status=200, content_type="application/json",
    )
    # Batch probe
    resp_mock.add(
        resp_mock.POST, GQL_URL,
        body=_gql_body(),
        status=200, content_type="application/json",
    )
    # Error disclosure probe
    resp_mock.add(
        resp_mock.POST, GQL_URL,
        body=_gql_body(errors=[{"message": "bad field"}]),
        status=200, content_type="application/json",
    )

    scanner = _make_scanner()
    result = scanner.scan(GQL_URL)

    suggestion_findings = [
        f for f in result.findings if "suggestion" in f.title.lower()
    ]
    assert len(suggestion_findings) == 1
    assert suggestion_findings[0].severity == Severity.MEDIUM


# ---------------------------------------------------------------------------
# Tests – Batch queries
# ---------------------------------------------------------------------------


@resp_mock.activate
def test_batch_queries_medium_finding():
    # Introspection disabled
    resp_mock.add(
        resp_mock.POST, GQL_URL,
        body=_gql_body(errors=[{"message": "introspection not allowed"}]),
        status=200, content_type="application/json",
    )
    # Suggestion probe – no suggestion
    resp_mock.add(
        resp_mock.POST, GQL_URL,
        body=_gql_body(errors=[{"message": "field not found"}]),
        status=200, content_type="application/json",
    )
    # Batch probe – returns a list of two responses
    resp_mock.add(
        resp_mock.POST, GQL_URL,
        body=json.dumps([{"data": {"__typename": "Query"}},
                         {"data": {"__typename": "Query"}}]),
        status=200, content_type="application/json",
    )
    # Error disclosure probe
    resp_mock.add(
        resp_mock.POST, GQL_URL,
        body=_gql_body(errors=[{"message": "bad field"}]),
        status=200, content_type="application/json",
    )

    scanner = _make_scanner()
    result = scanner.scan(GQL_URL)

    batch_findings = [f for f in result.findings if "batch" in f.title.lower()]
    assert len(batch_findings) == 1
    assert batch_findings[0].severity == Severity.MEDIUM


# ---------------------------------------------------------------------------
# Tests – Stack trace disclosure
# ---------------------------------------------------------------------------


@resp_mock.activate
def test_stack_trace_disclosure_medium_finding():
    resp_mock.add(
        resp_mock.POST, GQL_URL,
        body=_gql_body(errors=[{"message": "introspection not allowed"}]),
        status=200, content_type="application/json",
    )
    resp_mock.add(
        resp_mock.POST, GQL_URL,
        body=_gql_body(errors=[{"message": "field not found"}]),
        status=200, content_type="application/json",
    )
    # No batch
    resp_mock.add(
        resp_mock.POST, GQL_URL,
        body=_gql_body(),
        status=200, content_type="application/json",
    )
    # Stack trace in error
    resp_mock.add(
        resp_mock.POST, GQL_URL,
        body=_gql_body(errors=[{
            "message": "bad field",
            "extensions": {
                "stackTrace": ["at line 1", "at line 2"],
            },
        }]),
        status=200, content_type="application/json",
    )

    scanner = _make_scanner()
    result = scanner.scan(GQL_URL)

    trace_findings = [f for f in result.findings if "stack trace" in f.title.lower()]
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
# Tests – Schema analysis: deprecated fields
# ---------------------------------------------------------------------------


@resp_mock.activate
def test_deprecated_fields_low_finding():
    introspection_response = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "mutationType": None,
                "subscriptionType": None,
                "types": [
                    {
                        "name": "Query",
                        "kind": "OBJECT",
                        "description": None,
                        "fields": [
                            {
                                "name": "oldField",
                                "description": None,
                                "args": [],
                                "type": {"name": "String", "kind": "SCALAR"},
                                "isDeprecated": True,
                                "deprecationReason": "use newField instead",
                            }
                        ],
                        "inputFields": None,
                        "interfaces": [],
                        "enumValues": None,
                        "possibleTypes": None,
                    }
                ],
                "directives": [],
            }
        }
    }
    resp_mock.add(
        resp_mock.POST, GQL_URL,
        body=json.dumps(introspection_response),
        status=200, content_type="application/json",
    )
    # Remaining probes
    for _ in range(3):
        resp_mock.add(
            resp_mock.POST, GQL_URL,
            body=_gql_body(errors=[{"message": "field not found"}]),
            status=200, content_type="application/json",
        )

    scanner = _make_scanner()
    result = scanner.scan(GQL_URL)

    deprecated_findings = [f for f in result.findings if "deprecated" in f.title.lower()]
    assert len(deprecated_findings) == 1
    assert deprecated_findings[0].severity == Severity.LOW
