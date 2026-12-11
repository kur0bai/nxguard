from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        return cls[value.strip().upper()]


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    confidence: str  # "high" | "medium" | "low"
    file: str
    line: int
    message: str
    remediation: str
    cwe: str = ""
    snippet: str = ""
    references: list[str] = field(default_factory=list)
    status: str = "active"
    ai_verdict: str | None = None
    ai_analysis: str | None = None
    ai_recommendation: str | None = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.name.lower()
        for key in ("ai_verdict", "ai_analysis", "ai_recommendation"):
            if d[key] is None:
                del d[key]
        return d


@dataclass
class Rule:
    id: str
    title: str
    severity: Severity
    cwe: str
    framework: str  # "nextjs" | "nestjs" | "common"
