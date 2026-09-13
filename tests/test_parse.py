"""Parsing an --allowedTools list.

The separator is the whole problem here. Commas and whitespace both separate
rules, and both also appear inside a rule's argument, so every case below is
one where choosing a single separator up front gets it wrong.
"""

from __future__ import annotations

import pytest

from blast_radius.parse import ParseError, load_allowed_tools, split_entries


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
