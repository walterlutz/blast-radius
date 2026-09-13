"""Turn permission config into Rule objects.

Two input shapes are supported in v0:

  1. A Claude Code `settings.json`, read from `permissions.allow` / `.deny` / `.ask`.
  2. A plain allowed-tools list, as passed to `--allowedTools`: either a JSON
     array or a comma/whitespace separated string.

Anything this module cannot understand is surfaced as a ParseError rather than
silently dropped. A permission linter that quietly ignores half a config is
worse than no linter, because the clean report is read as an all clear.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .model import Effect, Rule

# `Tool(argument)` or a bare `Tool`. The argument is taken between the first
# `(` and the final `)` so that nested parens survive, e.g. Bash(echo $(id)).
_RULE_RE = re.compile(r"^\s*(?P<tool>[A-Za-z_][A-Za-z0-9_]*)\s*(?:\((?P<arg>.*)\)\s*)?$", re.DOTALL)


class ParseError(ValueError):
    """Raised when input cannot be read as a permission config."""


def parse_rule(raw: str, effect: Effect = Effect.ALLOW, source: str = "<config>") -> Rule:
    """Parse one permission string into a Rule."""
    text = raw.strip()
    if not text:
        raise ParseError("empty permission rule")

    match = _RULE_RE.match(text)
    if not match:
        raise ParseError(f"could not parse permission rule: {raw!r}")

    tool = match.group("tool")
    arg = match.group("arg")
    if arg is not None:
        arg = arg.strip()
    return Rule(raw=text, tool=tool, argument=arg, effect=effect, source=source)


def parse_rules(entries: list[str], effect: Effect, source: str) -> list[Rule]:
    return [parse_rule(entry, effect=effect, source=source) for entry in entries]


def _require_list_of_str(value: object, where: str) -> list[str]:
    if not isinstance(value, list):
        raise ParseError(f"{where} must be a list, got {type(value).__name__}")
    for item in value:
        if not isinstance(item, str):
            raise ParseError(f"{where} must contain only strings, found {type(item).__name__}")
    return list(value)


def load_settings(path: str | Path) -> list[Rule]:
    """Load rules from a Claude Code settings.json."""
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ParseError(f"no such file: {path}") from None
    except json.JSONDecodeError as exc:
        raise ParseError(f"{path} is not valid JSON: {exc}") from None

    if not isinstance(data, dict):
        raise ParseError(f"{path}: expected a JSON object at the top level")

    permissions = data.get("permissions")
    if permissions is None:
        raise ParseError(f"{path}: no `permissions` key, so there is nothing to analyse")
    if not isinstance(permissions, dict):
        raise ParseError(f"{path}: `permissions` must be an object")

    rules: list[Rule] = []
    for effect in Effect:
        entries = permissions.get(effect.value, [])
        if entries is None:
            continue
        checked = _require_list_of_str(entries, f"{path}: permissions.{effect.value}")
        rules.extend(parse_rules(checked, effect=effect, source=str(path)))
    return rules


_QUOTES = ("'", '"')


def split_entries(text: str) -> list[str]:
    """Split a rule list on commas and whitespace, but only outside parentheses.

    Both separators are in use in the wild, and both also occur inside a rule's
    argument: `Bash(git add -A)` contains spaces and
    `Bash(aws ec2 describe-instances --filters a,b)` contains a comma. Choosing
    one separator for the whole string shatters whichever rule uses the other,
    so depth is tracked instead and a separator only splits at depth zero.

    A parenthesis inside quotes is a literal, not nesting. `Bash(printf '(')`
    closes at its own `)`, and the rule after it stays a rule of its own. This
    matters more than it looks: an unpaired literal `(` that counted as nesting
    would swallow the following comma, fold the next grant into this one's
    argument, and the folded text still parses as a single valid-looking rule.
    The result is not a loud error but a silent clean report for a config that
    was never fully read, which is the one failure this tool must not have.

    Anything still open at the end of the string is refused rather than folded,
    for the same reason. Callers holding a rule too strange to survive this can
    pass a JSON array instead, which skips splitting entirely.
    """
    entries: list[str] = []
    current: list[str] = []
    depth = 0
    quote: str | None = None

    for char in text:
        if quote is not None:
            current.append(char)
            if char == quote:
                quote = None
            continue

        if char in _QUOTES:
            quote = char
            current.append(char)
            continue

        if char == "(":
            depth += 1
        elif char == ")":
            if depth == 0:
                raise ParseError(f"unbalanced parenthesis in rule list: {text!r}")
            depth -= 1
        elif depth == 0 and (char == "," or char.isspace()):
            if current:
                entries.append("".join(current).strip())
                current = []
            continue
        current.append(char)

    if quote is not None:
        raise ParseError(f"unclosed quote in rule list: {text!r}")
    if depth != 0:
        raise ParseError(f"unbalanced parenthesis in rule list: {text!r}")

    if current:
        entries.append("".join(current).strip())
    return [entry for entry in entries if entry]


def load_allowed_tools(spec: str, source: str = "--allowedTools") -> list[Rule]:
    """Load rules from an --allowedTools style list.

    Accepts a JSON array, or a comma or whitespace separated string. See
    split_entries for why the separator cannot be chosen up front.
    """
    text = spec.strip()
    if not text:
        return []

    if text.startswith("["):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ParseError(f"{source}: looks like JSON but does not parse: {exc}") from None
        entries = _require_list_of_str(data, source)
    else:
        entries = split_entries(text)

    return parse_rules(entries, effect=Effect.ALLOW, source=source)
