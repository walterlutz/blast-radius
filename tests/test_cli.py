"""CLI behaviour, especially exit codes.

Exit codes are the contract a CI step depends on, so they get their own tests.
The important distinction is 2 (could not analyse) versus 1 (analysed, found
problems). A tool that returns 1 for a mistyped path lets a broken CI step
look like a passing security gate.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blast_radius.cli import main

FIXTURES = Path(__file__).parent / "fixtures"
STAR = str(FIXTURES / "careful-looking.json")
CONTROL = str(FIXTURES / "genuinely-tight.json")


def test_control_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", CONTROL]) == 0
    assert "No findings." in capsys.readouterr().out


def test_control_output_refuses_to_claim_safety(capsys: pytest.CaptureFixture[str]) -> None:
    """A clean run must not read as an all clear."""
    main(["check", CONTROL])
    out = capsys.readouterr().out
    assert "not that the config is safe" in out


def test_star_fixture_exits_one(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", STAR]) == 1
    out = capsys.readouterr().out
    assert "CRITICAL" in out
    assert "Proof:" in out


def test_unreadable_input_exits_two_not_one(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", str(FIXTURES / "does-not-exist.json")]) == 2
    assert "no such file" in capsys.readouterr().err


def test_invalid_json_exits_two(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert main(["check", str(bad)]) == 2
    assert "not valid JSON" in capsys.readouterr().err


def test_config_without_permissions_key_exits_two(tmp_path: Path) -> None:
    empty = tmp_path / "empty.json"
    empty.write_text("{}")
    assert main(["check", str(empty)]) == 2


def test_fail_on_never_still_reports(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", STAR, "--fail-on", "never"]) == 0
    assert "2 findings" in capsys.readouterr().out


def test_fail_on_warning_catches_warning_only_config(capsys: pytest.CaptureFixture[str]) -> None:
    spec = "Bash(aws *), Bash(aws s3 ls *)"
    assert main(["check", "--allowed-tools", spec, "--fail-on", "warning"]) == 1
    capsys.readouterr()
    assert main(["check", "--allowed-tools", spec, "--fail-on", "critical"]) == 0


def test_allowed_tools_accepts_json_array(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", "--allowed-tools", '["Bash(python3 *)"]']) == 1
    assert "interpreter-escape" in capsys.readouterr().out


def test_bad_fail_on_level_is_a_usage_error() -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["check", CONTROL, "--fail-on", "catastrophic"])
    assert excinfo.value.code == 2
