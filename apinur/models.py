"""Data models for APINur scan results."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    """Severity level of a security finding."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class APIType(str, Enum):
    """Type of API endpoint being scanned."""

    REST = "rest"
    GRAPHQL = "graphql"
    GRPC = "grpc"


@dataclass
class Finding:
    """A single security finding discovered during a scan."""

    title: str
    description: str
    severity: Severity
    api_type: APIType
    endpoint: str
    details: Dict[str, Any] = field(default_factory=dict)
    remediation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "api_type": self.api_type.value,
            "endpoint": self.endpoint,
            "details": self.details,
            "remediation": self.remediation,
        }


@dataclass
class ScanResult:
    """Aggregated result of a scan against one or more API endpoints."""

    target: str
    api_type: APIType
    findings: List[Finding] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None

    @property
    def has_findings(self) -> bool:
        return len(self.findings) > 0

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.MEDIUM)

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.LOW)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.INFO)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "api_type": self.api_type.value,
            "findings": [f.to_dict() for f in self.findings],
            "summary": {
                "total": len(self.findings),
                "critical": self.critical_count,
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
                "info": self.info_count,
            },
            "metadata": self.metadata,
            "error": self.error,
        }
