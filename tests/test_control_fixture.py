"""The test that must be able to fail.

A suite that only ever asserts "a finding fired" against a permissive fixture
proves nothing: a rule matching everything would pass it. This file is the
counterweight. The tight allowlist must produce exactly zero findings, and it
is checked against every registered rule class, so a rule class added later
inherits the constraint without anyone remembering to come back here.

If this test fails, the newest rule is too loose. Fix the rule, do not relax
the fixture.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from blast_radius.parse import load_settings
from blast_radius.rules import all_rule_classes, run_rules

FIXTURES = Path(__file__).parent / "fixtures"
CONTROL = FIXTURES / "genuinely-tight.json"


def test_control_fixture_produces_no_findings() -> None:
    findings = run_rules(load_settings(CONTROL))
    assert findings == [], (
        "The control allowlist must stay silent. Offending findings:\n"
        + "\n".join(f"  {f.severity} {f.rule_id}: {f.subject}" for f in findings)
    )


@pytest.mark.parametrize(
    "rule_class", all_rule_classes(), ids=lambda fn: getattr(fn, "__name__", repr(fn))
)
def test_each_rule_class_is_silent_on_the_control(rule_class) -> None:
    """Attribute a control failure to one rule class rather than the whole run."""
    assert rule_class(load_settings(CONTROL)) == []


def test_control_fixture_is_actually_substantial() -> None:
    """Guard the guard.

    A control fixture that shrank to two harmless entries would pass forever
    while proving nothing, so assert it still has enough surface to be a real
    test of the rules.
    """
    permissions = json.loads(CONTROL.read_text())["permissions"]
    assert len(permissions["allow"]) >= 8
    assert any(r.startswith("Bash(") for r in permissions["allow"])
