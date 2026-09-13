"""Parsing an --allowedTools list.

The separator is the whole problem here. Commas and whitespace both separate
rules, and both also appear inside a rule's argument, so every case below is
one where choosing a single separator up front gets it wrong.
"""

from __future__ import annotations

import pytest

from blast_radius.parse import ParseError, load_allowed_tools, split_entries
from blast_radius.rules import run_rules


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        # A single rule whose argument holds spaces. Whitespace splitting
        # shatters this one, and there is no comma to fall back to.
        ("Bash(git add -A)", ["Bash(git add -A)"]),
        ("Bash(python *)", ["Bash(python *)"]),
        # A single rule whose argument holds a comma.
        (
            "Bash(aws ec2 describe-instances --filters a,b)",
            ["Bash(aws ec2 describe-instances --filters a,b)"],
        ),
        # Both separators, at depth zero, still separate.
        ("Bash(git status), Bash(node *)", ["Bash(git status)", "Bash(node *)"]),
        ("Bash(git status),Bash(node *)", ["Bash(git status)", "Bash(node *)"]),
        ("Bash(git status) Bash(node *)", ["Bash(git status)", "Bash(node *)"]),
        # Bare grants, which have no parentheses to track.
        ("Read", ["Read"]),
        ("Read Write", ["Read", "Write"]),
        # Nested parentheses in the argument survive.
        ("Bash(echo $(id))", ["Bash(echo $(id))"]),
    ],
)
def test_entries_split_only_outside_parentheses(spec: str, expected: list[str]) -> None:
    assert split_entries(spec) == expected
    assert [rule.raw for rule in load_allowed_tools(spec)] == expected


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        # A literal parenthesis inside quotes is not nesting. If it were, the
        # comma after it would sit at depth one, the next grant would fold into
        # this rule's argument, and the folded text still parses as one valid
        # looking rule.
        ("Bash(printf '('), Bash(node *)", ["Bash(printf '(')", "Bash(node *)"]),
        ('Bash(printf "("), Bash(node *)', ['Bash(printf "(")', "Bash(node *)"]),
        ("Bash(printf ')'), Bash(node *)", ["Bash(printf ')')", "Bash(node *)"]),
        # A quoted separator is a literal too.
        ('Bash(echo "a,b"), Bash(node *)', ['Bash(echo "a,b")', "Bash(node *)"]),
        # Quote kinds nest without confusing each other.
        ("Bash(awk 'BEGIN{system(\"id\")}')", ["Bash(awk 'BEGIN{system(\"id\")}')"]),
    ],
)
def test_quoted_parentheses_do_not_fold_the_next_rule(spec: str, expected: list[str]) -> None:
    assert split_entries(spec) == expected


@pytest.mark.parametrize(
    "spec",
    [
        "Bash(printf '('), Bash(node *)",
        'Bash(printf "("), Bash(node *)',
        "Bash(printf ')'), Bash(node *)",
        'Bash(echo "a,b"), Bash(node *)',
    ],
)
def test_a_grant_after_a_literal_parenthesis_is_still_analysed(spec: str) -> None:
    """The failure this guards against is silence, not an error.

    A folded rule list still parses, so the escape in the swallowed grant is
    never examined and the run reports no findings. A security tool returning a
    clean report for a config it did not fully read is the one outcome worse
    than crashing.
    """
    findings = run_rules(load_allowed_tools(spec))
    assert [f.rule_id for f in findings] == ["interpreter-escape", "subsumption"]


@pytest.mark.parametrize(
    "spec",
    [
        "Bash(git add -A",  # never closed
        "Bash(x))",  # closed twice
        "Read)",  # closed without opening
        "Bash(echo 'unclosed)",  # quote never closed
    ],
)
def test_unfinished_input_is_refused_rather_than_folded(spec: str) -> None:
    """Refusing is the safe direction: folding hides whatever came next."""
    with pytest.raises(ParseError):
        split_entries(spec)


def test_json_array_form_still_works() -> None:
    assert [r.raw for r in load_allowed_tools('["Bash(python *)"]')] == ["Bash(python *)"]


def test_empty_spec_is_empty_not_an_error() -> None:
    assert load_allowed_tools("   ") == []


def test_unbalanced_parentheses_are_reported_not_repaired() -> None:
    """A half-written rule must fail loudly.

    Silently dropping it would hand back a clean report for a config that was
    never fully read, which is the failure this parser exists to avoid.
    """
    with pytest.raises(ParseError):
        load_allowed_tools("Bash(git add -A")
