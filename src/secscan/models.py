"""The data every check returns."""

from __future__ import annotations

from dataclasses import dataclass, field

HIGH, MEDIUM, LOW = "HIGH", "MEDIUM", "LOW"
SEVERITY_ORDER = {HIGH: 0, MEDIUM: 1, LOW: 2}


@dataclass
class Finding:
    check_id: str
    resource_type: str
    resource_id: str
    region: str
    severity: str
    title: str
    details: dict = field(default_factory=dict)
    auto_fixable: bool = False

    @property
    def key(self) -> str:
        return f"{self.check_id}#{self.resource_id}"


@dataclass
class CheckResult:
    findings: list[Finding] = field(default_factory=list)
    suppressed: list[str] = field(default_factory=list)  # resource IDs skipped by tag
    errors: list[str] = field(default_factory=list)  # per-resource problems, scan continues


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.check_id, f.resource_id))
