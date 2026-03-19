"""Command-line interface for APINur."""

import argparse
import logging
import sys

from apinur.scanner import APIScanner


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apinur",
        description="APINur – Comprehensive API Security Scanner (REST, GraphQL, gRPC)",
    )
    parser.add_argument("target", nargs="+", help="Target URL(s) or host:port to scan.")
    parser.add_argument(
        "--type",
        "-t",
        choices=["rest", "graphql", "grpc"],
        default=None,
        dest="api_type",
        help="API type to scan. Auto-detected when not specified.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="Connection timeout in seconds (default: 10).",
    )
    parser.add_argument(
        "--no-verify-ssl",
        action="store_false",
        dest="verify_ssl",
        default=True,
        help="Disable TLS certificate verification.",
    )
    parser.add_argument(
        "--header",
        "-H",
        metavar="NAME:VALUE",
        action="append",
        default=[],
        dest="headers",
        help="Custom request header (may be repeated).",
    )
    parser.add_argument(
        "--proxy",
        default=None,
        help="HTTP/HTTPS proxy URL (e.g., http://127.0.0.1:8080).",
    )
    parser.add_argument(
        "--output",
        "-o",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Enable verbose logging.",
    )
    return parser


def _parse_headers(raw_headers):
    headers = {}
    for raw in raw_headers:
        if ":" not in raw:
            print(f"Warning: ignoring malformed header '{raw}' (expected 'Name:Value')")
            continue
        name, _, value = raw.partition(":")
        headers[name.strip()] = value.strip()
    return headers


def main(argv=None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )

    headers = _parse_headers(args.headers)
    scanner = APIScanner(
        timeout=args.timeout,
        verify_ssl=args.verify_ssl,
        headers=headers,
        proxy=args.proxy,
    )

    targets = [(t, args.api_type) for t in args.target]
    results = scanner.scan_many(targets)
    print(scanner.report(results, fmt=args.output))

    # Exit 1 if any critical or high findings were found
    for result in results:
        if result.critical_count > 0 or result.high_count > 0:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
