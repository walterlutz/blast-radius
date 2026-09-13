"""Rule class 2: subsumption.

A broad allow rule can make narrower ones decorative. This is the highest
signal check in the tool because it quantifies wasted effort rather than
merely flagging risk: thirty carefully scoped AWS read verbs sitting beside
one `Bash(python3 *)` represent real least-privilege work that buys nothing.

Two kinds of coverage are reported, and they are different claims:

  textual   The broad rule's glob literally matches the narrow rule's argument.
            `Bash(aws *)` covers `Bash(aws s3 ls *)`.

  semantic  The broad rule is arbitrary code execution, so it reaches anything
            another Bash rule could have run. `Bash(python3 *)` covers
            `Bash(aws s3 ls *)` even though the strings share no prefix.

Semantic coverage is deliberately limited to other Bash rules. An interpreter
escape plainly reaches every shell command. Whether it reaches a `Read` or an
MCP grant depends on how the harness mediates those tools, and asserting it
without checking would be the kind of overreach this tool exists to criticise.
"""

from __future__ import annotations

import fnmatch

from ..model import Effect, Finding, Rule, Severity
from . import register
from .interpreters import RULE_ID as INTERPRETER_RULE_ID
from .interpreters import interpreter_escape

RULE_ID = "subsumption"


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


def _escaping_rules(rules: list[Rule]) -> set[str]:
    """Raw text of every allow rule that rule class 1 calls an escape."""
    return {f.subject for f in interpreter_escape(rules) if f.rule_id == INTERPRETER_RULE_ID}


def _is_shadowed(candidate: Rule, allow: list[Rule]) -> bool:
    """True when another allow rule already covers this one strictly.

    Without this, `Bash(python3 *)` and `Bash(python3 -c *)` each report their
    own subsumption count and the same problem is billed twice. Only the widest
    gate is worth reporting: closing it closes the narrower one by construction.

    Mutual coverage, which glob patterns can produce, suppresses neither. Two
    findings are noisy; zero findings is a hole.
    """
    return any(
        covers(other, candidate) and not covers(candidate, other)
        for other in allow
        if other.raw != candidate.raw
    )


@register
def subsumption(rules: list[Rule]) -> list[Finding]:
    allow = [r for r in rules if r.effect is Effect.ALLOW]
    escapes = _escaping_rules(rules)
    findings: list[Finding] = []

    for broad in allow:
        if _is_shadowed(broad, allow):
            continue
        textual = [n for n in allow if covers(broad, n)]

        semantic: list[Rule] = []
        if broad.raw in escapes and broad.is_bash:
            textual_raw = {n.raw for n in textual}
            semantic = [
                n for n in allow if n.is_bash and n.raw != broad.raw and n.raw not in textual_raw
            ]

        covered = textual + semantic
        if not covered:
            continue

        is_escape = broad.raw in escapes
        detail = _describe(covered)
        if is_escape:
            message = (
                f"Subsumes {len(covered)} other allow rules, which arbitrary code "
                f"execution reaches regardless of how they are scoped. {detail}"
            )
        else:
            message = f"Subsumes {len(covered)} narrower allow rules. {detail}"

        findings.append(
            Finding(
                severity=Severity.CRITICAL if is_escape else Severity.WARNING,
                rule_id=RULE_ID,
                subject=broad.raw,
                message=message,
                proof=_proof(broad, covered[0]),
                related=tuple(covered),
            )
        )
    return findings


def _describe(covered: list[Rule]) -> str:
    """A short, honest summary of what got covered."""
    prefixes: dict[str, int] = {}
    for rule in covered:
        head = (rule.argument or rule.tool).split(maxsplit=1)[0]
        prefixes[head] = prefixes.get(head, 0) + 1
    ranked = sorted(prefixes.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
    parts = [f"{count} x {head}" for head, count in ranked]
    return "Includes " + ", ".join(parts) + "."


def _proof(broad: Rule, example: Rule) -> str:
    example_cmd = (example.argument or example.tool).replace("*", "").strip()
    return f"{broad.raw} already permits: {example_cmd}"
