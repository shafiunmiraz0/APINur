# APINur

**APINur** is a comprehensive API security scanner that covers **REST**, **GraphQL**, and **gRPC** endpoints. It identifies common misconfigurations and vulnerabilities and generates structured findings with severity ratings and remediation guidance.

---

## Features

### REST API Scanning
- Missing or misconfigured security response headers (`X-Content-Type-Options`, `Strict-Transport-Security`, `Content-Security-Policy`, etc.)
- Unencrypted HTTP connections
- Overly permissive CORS policies (wildcard `Access-Control-Allow-Origin`)
- HTTP `TRACE` method enabled (Cross-Site Tracing risk)
- Sensitive path exposure (`/swagger`, `/actuator`, `/admin`, `/.env`, etc.)
- Server version and technology disclosure (`Server`, `X-Powered-By` headers)

### GraphQL API Scanning
- Introspection enabled (full schema disclosure)
- Field/type name suggestions in error messages (schema enumeration even without introspection)
- Batch query execution enabled (DoS amplification / rate-limit bypass)
- Stack trace or exception details in error responses
- Deprecated fields still accessible
- Unauthenticated mutations and subscriptions (informational)

### gRPC API Scanning
- Plaintext (insecure) channels
- Weak TLS protocol versions (TLS 1.0/1.1 or earlier)
- Weak cipher suites (RC4, MD5, DES, NULL, EXPORT, ANON)
- TLS certificate validation failures
- gRPC server reflection enabled (service / method enumeration)
- Endpoint reachability

---

## Installation

```bash
# Basic installation (REST + GraphQL scanning)
pip install .

# With gRPC support
pip install ".[grpc]"

# Development (includes testing tools)
pip install ".[dev]"
```

---

## Quick Start

### Python API

```python
from apinur import APIScanner

scanner = APIScanner()

# Scan a REST endpoint (auto-detected)
result = scanner.scan("https://api.example.com/v1")
print(scanner.report([result]))

# Scan a GraphQL endpoint (auto-detected by URL keyword)
result = scanner.scan("https://api.example.com/graphql")

# Scan a gRPC endpoint
result = scanner.scan("grpcs://api.example.com:443", api_type="grpc")

# Scan multiple endpoints at once
results = scanner.scan_many([
    ("https://api.example.com/v1", "rest"),
    ("https://api.example.com/graphql", "graphql"),
    ("grpcs://api.example.com:443", "grpc"),
])

# JSON report
print(scanner.report(results, fmt="json"))
```

### Command-Line Interface

```bash
# Auto-detect API type
apinur https://api.example.com/v1

# Explicit API type
apinur https://api.example.com/graphql --type graphql

# gRPC endpoint
apinur grpcs://api.example.com:443 --type grpc

# Multiple targets
apinur https://api1.example.com https://api2.example.com

# JSON output
apinur https://api.example.com --output json

# Custom headers (e.g., authentication)
apinur https://api.example.com -H "Authorization: Bearer <token>"

# Through a proxy
apinur https://api.example.com --proxy http://127.0.0.1:8080

# Disable TLS verification (for testing only)
apinur https://api.example.com --no-verify-ssl

# Verbose logging
apinur https://api.example.com --verbose
```

---

## Output

### Text format (default)

```
======================================================================
Target  : https://api.example.com
API Type: REST
Findings: 3 total  [critical=0  high=1  medium=1  low=1  info=0]

  [HIGH] Unencrypted HTTP connection
  Endpoint   : http://api.example.com
  Description: The API is served over plain HTTP. All traffic is transmitted in cleartext.
  Remediation: Serve the API exclusively over HTTPS and redirect all HTTP requests to the HTTPS equivalent.

  ...
======================================================================
```

### JSON format (`--output json`)

```json
[
  {
    "target": "https://api.example.com",
    "api_type": "rest",
    "findings": [
      {
        "title": "Missing security header: X-Content-Type-Options",
        "severity": "medium",
        "api_type": "rest",
        "endpoint": "https://api.example.com",
        "description": "...",
        "remediation": "...",
        "details": {"missing_header": "X-Content-Type-Options"}
      }
    ],
    "summary": {
      "total": 1,
      "critical": 0,
      "high": 0,
      "medium": 1,
      "low": 0,
      "info": 0
    },
    "metadata": {"status_code": 200, ...},
    "error": null
  }
]
```

---

## Exit Codes

| Code | Meaning |
|------|---------|
| `0`  | Scan completed; no critical or high severity findings |
| `1`  | Scan completed; one or more critical or high findings detected |

---

## Running Tests

```bash
pip install ".[dev]"
pytest tests/ -v
```

---

## Project Structure

```
apinur/
├── __init__.py          # Public package API
├── cli.py               # Command-line interface
├── models.py            # Data models (Finding, ScanResult, Severity, APIType)
├── scanner.py           # High-level APIScanner orchestrator
└── scanners/
    ├── __init__.py
    ├── rest.py          # REST scanner
    ├── graphql.py       # GraphQL scanner
    └── grpc.py          # gRPC scanner
tests/
├── test_rest.py
├── test_graphql.py
├── test_grpc.py
└── test_scanner.py
```

---

## License

[MIT](LICENSE)
