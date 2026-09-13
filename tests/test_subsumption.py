"""Rule class 2: subsumption."""

from __future__ import annotations

from pathlib import Path

import pytest

from blast_radius.model import Effect, Severity
from blast_radius.parse import load_settings, parse_rule
from blast_radius.rules.subsumption import covers, subsumption

FIXTURES = Path(__file__).parent / "fixtures"


def rules(*raw: str, effect: Effect = Effect.ALLOW):
    return [parse_rule(r, effect=effect) for r in raw]


# --- covers() is the primitive everything else rests on ---------------------


@pytest.mark.parametrize(
    ("broad", "narrow"),
    [
        ("Bash(aws *)", "Bash(aws s3 ls *)"),
        ("Bash(aws s3 *)", "Bash(aws s3 ls)"),
        ("Bash", "Bash(anything)"),
        ("Read(//src/**)", "Read(//src/a.py)"),
    ],
)
def test_covers_true(broad: str, narrow: str) -> None:
    assert covers(parse_rule(broad), parse_rule(narrow))


@pytest.mark.parametrize(
    ("broad", "narrow"),
    [
        ("Bash(aws s3 ls *)", "Bash(aws ec2 describe-instances *)"),  # siblings
        ("Bash(git status)", "Bash(git diff)"),  # two exact rules
        ("Bash(aws *)", "Read(//src/**)"),  # different tools
        ("Bash(aws *)", "Bash(aws *)"),  # itself
        ("Bash(aws s3 ls)", "Bash(aws s3 ls *)"),  # narrow cannot cover broad
    ],
)
def test_covers_false(broad: str, narrow: str) -> None:
    assert not covers(parse_rule(broad), parse_rule(narrow))


# --- the rule class --------------------------------------------------------


def test_textual_subsumption_is_a_warning_not_a_critical() -> None:
    findings = subsumption(rules("Bash(aws *)", "Bash(aws s3 ls *)", "Bash(aws iam list-roles *)"))
    assert len(findings) == 1
    assert findings[0].severity is Severity.WARNING
    assert "2" in findings[0].message


def test_interpreter_escape_subsumption_is_critical() -> None:
    findings = subsumption(rules("Bash(python3 *)", "Bash(aws s3 ls *)"))
    assert len(findings) == 1
    assert findings[0].severity is Severity.CRITICAL


def test_semantic_coverage_reaches_unrelated_bash_rules() -> None:
    """The point of the whole check: python3 reaches aws without sharing a prefix."""
    findings = subsumption(rules("Bash(python3 *)", "Bash(aws s3 ls *)", "Bash(npm test)"))
    assert len(findings) == 1
    assert len(findings[0].related) == 2


def test_semantic_coverage_does_not_claim_non_bash_tools() -> None:
    """Restraint: we do not assert an escape reaches Read or MCP grants."""
    findings = subsumption(rules("Bash(python3 *)", "Read(//src/**)", "mcp__tracker__list_issues"))
    assert findings == []


def test_a_rule_is_not_double_counted_when_both_kinds_apply() -> None:
    """`Bash(python3 -c *)` is covered textually by `Bash(python3 *)`.

    It must be counted once, not once per coverage kind.
    """
    findings = subsumption(rules("Bash(python3 *)", "Bash(python3 -c *)", "Bash(npm test)"))
    assert len(findings) == 1
    related = findings[0].related
    assert len(related) == len({r.raw for r in related}) == 2


def test_deny_rules_are_not_counted_as_subsumed() -> None:
    config = rules("Bash(python3 *)") + rules("Bash(curl *)", effect=Effect.DENY)
    assert subsumption(config) == []


def test_exact_rules_subsume_nothing() -> None:
    assert subsumption(rules("Bash(git status)", "Bash(git diff)", "Bash(npm test)")) == []


# --- fixtures --------------------------------------------------------------


def test_star_fixture_quantifies_the_wasted_scoping() -> None:
    findings = subsumption(load_settings(FIXTURES / "careful-looking.json"))
    assert len(findings) == 1
    finding = findings[0]
    assert finding.subject == "Bash(python *)"
    # 30 scoped aws verbs plus git status, git diff and npm test.
    assert len(finding.related) == 33
    assert "30 x aws" in finding.message


def test_control_fixture_is_silent() -> None:
    assert subsumption(load_settings(FIXTURES / "genuinely-tight.json")) == []


def test_a_denied_broad_rule_subsumes_nothing() -> None:
    """A rule that deny has taken back is not in force, so it covers nothing."""
    config = rules("Bash(python3 *)", "Bash(aws s3 ls *)", "Bash(git status)") + rules(
        "Bash(python3 *)", effect=Effect.DENY
    )
    assert subsumption(config) == []


def test_a_denied_narrow_rule_is_not_counted_as_subsumed() -> None:
    """The count is the product here, so it must not include dead rules."""
    config = rules(
        "Bash(aws *)", "Bash(aws s3 ls *)", "Bash(aws ec2 describe-instances *)"
    ) + rules("Bash(aws ec2 describe-instances *)", effect=Effect.DENY)
    findings = subsumption(config)
    assert len(findings) == 1
    assert len(findings[0].related) == 1
    assert "Subsumes 1 narrower allow rules" in findings[0].message
