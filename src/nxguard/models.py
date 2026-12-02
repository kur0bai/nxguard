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

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.name.lower()
        return d


@dataclass
class Rule:
    id: str
    title: str
    severity: Severity
    cwe: str
    framework: str  # "nextjs" | "nestjs" | "common"
