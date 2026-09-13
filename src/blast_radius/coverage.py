"""What one rule covers, and what a deny entry takes back.

Both rule classes need these two questions answered, and they need the same
answer to each. Keeping them here rather than in one rule class avoids the
import cycle that would otherwise appear the moment the interpreter check
needs to know what was denied.
"""

from __future__ import annotations

import fnmatch

from .model import Effect, Rule


def covers(broad: Rule, narrow: Rule) -> bool:
    """True when `broad` textually permits everything `narrow` permits."""
    if broad.raw == narrow.raw:
        return False
    if broad.tool != narrow.tool:
        return False
    if broad.is_bare:
        # A bare `Bash` grant covers every argument of the same tool.
        return not narrow.is_bare
    if narrow.is_bare:
        return False

    broad_arg = broad.argument or ""
    narrow_arg = narrow.argument or ""
    if "*" not in broad_arg and "?" not in broad_arg:
        # An exact rule covers nothing but itself.
        return False
    return fnmatch.fnmatchcase(narrow_arg, broad_arg)


def _same_grant(a: Rule, b: Rule) -> bool:
    """Same tool and same argument, ignoring which bucket the rule came from."""
    return a.tool == b.tool and a.argument == b.argument


def is_denied(rule: Rule, rules: list[Rule]) -> bool:
    """True when a deny entry already blocks this rule.

    Denying `Bash(python *)` is the remediation this tool recommends. Reporting
    it afterwards would mean reporting a hardened config as broken, which is
    the failure RATIONALE.md calls the fastest way to lose the reader's trust.

    A deny entry counts when it names the same grant or when its glob covers
    the rule, so that denying `Bash(python *)` also settles a narrower
    `Bash(python -c *)` sitting in allow.

    `ask` is not neutralising. It interrupts the grant, it does not remove it.
    """
    return any(
        other.effect is Effect.DENY and (_same_grant(other, rule) or covers(other, rule))
        for other in rules
    )


def effective_allow(rules: list[Rule]) -> list[Rule]:
    """The allow rules that are actually in force, deny taking precedence."""
    return [r for r in rules if r.effect is Effect.ALLOW and not is_denied(r, rules)]
