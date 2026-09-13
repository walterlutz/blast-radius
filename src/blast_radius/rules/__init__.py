"""Rule classes.

Each rule class is a function taking the full list of Rules and returning
Findings. They receive every rule, not just allow rules, because some checks
need to know what was denied in order to stay quiet.

Registration is explicit. A rule class that is designed but not implemented
does not get a placeholder module here: an empty file that looks like a check
is worse than an absent one, because the report reads as complete.
"""

from __future__ import annotations

from collections.abc import Callable

from ..model import Finding, Rule

RuleClass = Callable[[list[Rule]], list[Finding]]

_REGISTRY: list[RuleClass] = []


def register(fn: RuleClass) -> RuleClass:
    _REGISTRY.append(fn)
    return fn


def all_rule_classes() -> list[RuleClass]:
    return list(_REGISTRY)


def run_rules(rules: list[Rule]) -> list[Finding]:
    """Run every registered rule class and return findings, worst first."""
    findings: list[Finding] = []
    for rule_class in _REGISTRY:
        findings.extend(rule_class(rules))
    return sorted(findings, key=lambda f: f.sort_key())


# Imported for side effect: each module registers its rule class on import.
# The registry has to exist before these run, so the imports sit at the bottom.
# Order here is report order, and it is alphabetical by coincidence, not design.
from . import (  # noqa: E402, F401
    interpreters,
    subsumption,
)
