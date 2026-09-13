"""Text rendering.

Findings are grouped by subject so that one offending rule produces one block,
even when several rule classes have something to say about it. The escalation
path is always shown: it is what makes the output a tool rather than a
checklist, and it is what lets a reader decide the finding is real without
trusting the tool.
"""

from __future__ import annotations

import textwrap

from .model import Finding, Severity

_INDENT = " " * 10
_WIDTH = 88


def _wrap(text: str) -> list[str]:
    return textwrap.wrap(text, width=_WIDTH - len(_INDENT)) or [""]


def render(findings: list[Finding], source: str) -> str:
    lines: list[str] = [f"blast-radius check {source}", ""]

    if not findings:
        lines.append("No findings.")
        lines.append("")
        lines.append(
            "This means the rule classes that shipped in v0 found nothing, not that "
            "the config is safe. See the limitations section of the README."
        )
        return "\n".join(lines)

    # Group by subject, preserving worst-first order.
    order: list[str] = []
    grouped: dict[str, list[Finding]] = {}
    for finding in findings:
        if finding.subject not in grouped:
            grouped[finding.subject] = []
            order.append(finding.subject)
        grouped[finding.subject].append(finding)

    for subject in order:
        group = grouped[subject]
        head = group[0]
        lines.append(f"{head.severity:<9} {head.rule_id:<22} {subject}")
        for finding in group:
            if finding is not head:
                lines.append(f"{_INDENT}[{finding.severity}] {finding.rule_id}")
            for line in _wrap(finding.message):
                lines.append(_INDENT + line)
            if finding.proof:
                lines.append(f"{_INDENT}Proof: {finding.proof}")
        lines.append("")

    lines.append(summarise(findings))
    return "\n".join(lines)


def summarise(findings: list[Finding]) -> str:
    counts = {severity: 0 for severity in Severity}
    for finding in findings:
        counts[finding.severity] += 1
    parts = [
        f"{counts[severity]} {severity.name.lower()}"
        for severity in sorted(Severity, reverse=True)
        if counts[severity]
    ]
    total = len(findings)
    noun = "finding" if total == 1 else "findings"
    return f"{total} {noun} ({', '.join(parts)})"
