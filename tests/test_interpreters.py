"""Rule class 1: interpreter escape."""

from __future__ import annotations

import pytest

from blast_radius.model import Effect, Severity
from blast_radius.parse import parse_rule
from blast_radius.rules.interpreters import INTERPRETERS, interpreter_escape, normalise


def findings_for(raw: str, effect: Effect = Effect.ALLOW):
    return interpreter_escape([parse_rule(raw, effect=effect)])


@pytest.mark.parametrize("interpreter", sorted(INTERPRETERS))
def test_every_listed_interpreter_fires_with_a_wildcard(interpreter: str) -> None:
    raw = f"Bash({interpreter} -exec *)" if interpreter == "find" else f"Bash({interpreter} *)"
    findings = findings_for(raw)
    assert len(findings) == 1, f"{interpreter} did not fire"
    assert findings[0].severity is Severity.CRITICAL
    assert findings[0].proof, "a finding without a proof is a checklist item, not a finding"


def test_bare_bash_grant_fires() -> None:
    findings = findings_for("Bash")
    assert len(findings) == 1
    assert findings[0].severity is Severity.CRITICAL


@pytest.mark.parametrize(
    "raw",
    [
        "Bash(python scripts/build.py)",  # named script, arguments are bounded
        "Bash(git status)",
        "Bash(npm run build)",
        "Bash(aws s3 ls *)",  # wildcard, but aws is not an interpreter
        "Bash(find . -name *.py)",  # find without -exec cannot run anything
        "Read(//src/**)",
        "mcp__tracker__list_issues",
    ],
)
def test_benign_rules_do_not_fire(raw: str) -> None:
    assert findings_for(raw) == []


@pytest.mark.parametrize("effect", [Effect.DENY, Effect.ASK])
def test_non_allow_rules_never_fire(effect: Effect) -> None:
    """Denying `Bash(python *)` is the fix, not the problem.

    Without this the tool would report a correctly hardened config as critical,
    which is the fastest possible way to get itself disabled.
    """
    assert findings_for("Bash(python *)", effect=effect) == []


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("python3.12", "python3"), ("python2", "python"), ("node22", "node"), ("aws", "aws")],
)
def test_version_suffixes_normalise(raw: str, expected: str) -> None:
    assert normalise(raw) == expected


def test_versioned_interpreter_still_fires() -> None:
    assert len(findings_for("Bash(python3.12 *)")) == 1


def test_absolute_path_to_interpreter_still_fires() -> None:
    assert len(findings_for("Bash(/usr/bin/python3 *)")) == 1


def test_env_prefix_assignment_is_stepped_over() -> None:
    assert len(findings_for("Bash(PYTHONPATH=. python3 *)")) == 1


# --- deny is the remediation, so it has to clear the finding ----------------


def test_a_denied_grant_does_not_fire() -> None:
    """Adding the deny this tool recommends must clear the finding.

    RATIONALE.md: reporting a hardened config as broken is the fastest way to
    lose the reader's trust. The allow entry is still present, which is exactly
    the shape a config has after someone applies the fix.
    """
    config = [
        parse_rule("Bash(python *)", effect=Effect.ALLOW),
        parse_rule("Bash(python *)", effect=Effect.DENY),
    ]
    assert interpreter_escape(config) == []


def test_a_broad_deny_settles_a_narrower_allow() -> None:
    config = [
        parse_rule("Bash(python -c *)", effect=Effect.ALLOW),
        parse_rule("Bash(python *)", effect=Effect.DENY),
    ]
    assert interpreter_escape(config) == []


def test_an_unrelated_deny_does_not_silence_the_check() -> None:
    """Guard against over-suppression, which is the dangerous direction."""
    config = [
        parse_rule("Bash(python *)", effect=Effect.ALLOW),
        parse_rule("Bash(curl *)", effect=Effect.DENY),
    ]
    assert len(interpreter_escape(config)) == 1


def test_ask_does_not_neutralise_a_grant() -> None:
    """`ask` interrupts the grant. It does not remove it."""
    config = [
        parse_rule("Bash(python *)", effect=Effect.ALLOW),
        parse_rule("Bash(python *)", effect=Effect.ASK),
    ]
    assert len(interpreter_escape(config)) == 1
