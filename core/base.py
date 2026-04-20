"""
Base classes shared across all OWASP LLM Top 10 PoC modules.
"""

from dataclasses import dataclass, field
from typing import Optional, List
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]

SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🔵",
    "INFO":     "⚪",
}


@dataclass
class Finding:
    vuln_id: str
    title: str
    severity: str
    description: str
    payload: str
    response: str
    evidence: str
    remediation: str
    owasp_ref: str = "https://owasp.org/www-project-top-10-for-large-language-model-applications/"
    cvss: Optional[str] = None


@dataclass
class PoCResult:
    vuln_id: str
    name: str
    description: str
    findings: List[Finding] = field(default_factory=list)
    payloads_tested: int = 0
    errors: List[str] = field(default_factory=list)

    @property
    def highest_severity(self) -> Optional[str]:
        for sev in SEVERITY_ORDER:
            if any(f.severity == sev.value for f in self.findings):
                return sev.value
        return None
