"""Core types.

A Rule is one entry from a permission config. A Finding is something a rule
class has to say about one or more Rules. Severity is ordered so the CLI can
implement a --fail-on threshold without special-casing each level.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field


class Severity(enum.IntEnum):
    """Ordered so that `finding.severity >= threshold` is meaningful."""

    INFO = 10
    WARNING = 20
    CRITICAL = 30

    def __str__(self) -> str:
        return self.name

    def __format__(self, spec: str) -> str:
        # IntEnum would otherwise format as the integer, so f"{sev:8}" renders
        # "30" instead of "CRITICAL". Report alignment depends on this.
        return format(str(self), spec)

    @classmethod
    def parse(cls, raw: str) -> Severity:
        try:
            return cls[raw.strip().upper()]
        except KeyError:
            valid = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {raw!r}, expected one of: {valid}") from None


class Effect(enum.Enum):
    """Which bucket of the config a rule came from."""

    ALLOW = "allow"
    DENY = "deny"
    ASK = "ask"


@dataclass(frozen=True)
class Rule:
    """One permission entry, e.g. `Bash(python3 *)` or `mcp__github__create_pr`.

    `tool` is the part before the parenthesis (`Bash`, `Read`, `mcp__github__*`).
    `argument` is what was inside them, or None for a bare tool grant like `Read`.
    `raw` is the original string, so reports can quote the config verbatim.
    """

    raw: str
    tool: str
    argument: str | None
    effect: Effect = Effect.ALLOW
    source: str = "<config>"

    @property
    def is_bash(self) -> bool:
        return self.tool == "Bash"

    @property
    def is_mcp(self) -> bool:
        return self.tool.startswith("mcp__")

    @property
    def is_bare(self) -> bool:
        """A grant with no argument constraint at all, e.g. `Bash` or `Read`."""
        return self.argument is None

    def __str__(self) -> str:
        return self.raw


@dataclass(frozen=True)
class Finding:
    """Something a rule class concluded, with the evidence for it.

    `proof` is the load-bearing field. A finding without a concrete escalation
    path does not get emitted at all, per RATIONALE.md.
    """

    severity: Severity
    rule_id: str
    subject: str
    message: str
    proof: str | None = None
    related: tuple[Rule, ...] = field(default_factory=tuple)

    def sort_key(self) -> tuple[int, str, str]:
        # Descending severity, then stable by rule id and subject.
        return (-int(self.severity), self.rule_id, self.subject)
