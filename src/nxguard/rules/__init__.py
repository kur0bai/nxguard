"""Rule registry. Each rule is a function(project) -> list[Finding]."""
from __future__ import annotations

from typing import Callable

from ..context import Project
from ..models import Finding

RuleFn = Callable[[Project], list[Finding]]
REGISTRY: list[tuple[str, str, RuleFn]] = []  # (rule_id, framework, fn)


def rule(rule_id: str, framework: str):
    def deco(fn: RuleFn) -> RuleFn:
        REGISTRY.append((rule_id, framework, fn))
        return fn

    return deco


def load_all() -> None:
    from . import common, nestjs, nextjs  # noqa: F401  (import registers rules)
