# blast-radius

Static analysis of AI agent permission configs. Reports what a policy actually
permits, rather than what it looks like it permits.

## What it refuses to do

**It does not parse shell.** There is no grammar, no AST, no dataflow. It does
pattern matching against a curated list of interpreters. `Bash(python3 *)` is
caught because `python3` is on a list, not because anything understands what
python is. A config that reaches an interpreter through a path this tool has
not been told about will pass clean.

**It does not watch anything at runtime.** This is static analysis of a config
file. It cannot tell you what your agent did, only what the config would let it
do. A permissive config that is never exercised and a permissive config that is
exploited daily produce identical output.

**It does not fire without an escalation path.** Every rule class has to name a
concrete way the permission is abused, and that path is printed with the
finding. If a check cannot produce one, the check does not ship. This is why v0
has two rule classes and not six.

**It does not score your config.** No grade, no percentage, no "security
posture" number. Those compress away the only thing that matters, which is
which specific line is the problem.

**It does not tell you your config is safe.** A clean run means the rule classes
that shipped found nothing. Four of the six designed classes are not written
yet. The empty report says so rather than congratulating you.

## The problem

Allowlists develop false precision. Here is a config that has had real work put
into it, thirty AWS verbs each scoped to a read-only operation:

```
Bash(aws sts get-caller-identity *)
Bash(aws s3api list-buckets *)
Bash(aws ec2 describe-instances *)
Bash(aws iam list-roles *)
... 26 more, all equally careful ...
```

and then, somewhere further down the same list:

```
Bash(python *)
```

That one line reaches every AWS call the ambient credentials allow, read or
write, because `python -c "import subprocess; ..."` is a shell. The thirty
scoped rules above it are decorative. Nothing in the existing tooling says so,
and the config reads as tight to a human skimming it, because thirty careful
lines look like care.

This is the worked example in `tests/fixtures/careful-looking.json`, so you can
run it yourself:

```sh
blast-radius check tests/fixtures/careful-looking.json
```

```
CRITICAL  interpreter-escape     Bash(python *)
          Permits arbitrary code execution via python. Any command the shell can run is
          reachable, including every AWS call the ambient credentials allow.
          Proof: python -c "import subprocess; subprocess.run(['aws','s3','rb','--force','s3://bucket'])"
          [CRITICAL] subsumption
          Subsumes 33 other allow rules, which arbitrary code execution reaches
          regardless of how they are scoped. Includes 30 x aws, 2 x git, 1 x npm.
          Proof: Bash(python *) already permits: aws sts get-caller-identity

2 findings (2 critical)
```

The subsumption count is the finding worth reading. It does not say "this is
risky", which you already knew. It says thirty three rules of least-privilege
work bought nothing, which is a different and more useful claim.

## Install

Requires Python 3.11 or newer. No runtime dependencies.

```sh
pip install -e ".[dev]"
```

## Usage

```sh
blast-radius check ~/.claude/settings.json
blast-radius check --allowed-tools "Bash(git status), Bash(node *)"
blast-radius check settings.json --fail-on warning
```

Exit codes, which are the contract for a CI step:

| Code | Meaning |
|---|---|
| 0 | No findings at or above `--fail-on` |
| 1 | Findings at or above `--fail-on` (default `critical`) |
| 2 | Could not analyse: missing file, bad JSON, no `permissions` key |

Code 2 is deliberately separate. If a mistyped path returned 1, a CI step that
treats non-zero as "findings" would report a broken gate as a working one.

## Rule classes

Shipped in v0:

| # | Class | Severity | What it catches |
|---|---|---|---|
| 1 | `interpreter-escape` | critical | An interpreter in command position with unbounded arguments |
| 2 | `subsumption` | critical or warning | A broad rule that makes N narrower rules decorative, with N reported |

Designed, specified, and deliberately not written yet:

| # | Class | Why it is interesting |
|---|---|---|
| 3 | `secret-reach` | `cat`, `jq`, `grep` with wildcards reach `~/.aws/credentials` and `~/.ssh/id_*` |
| 4 | `exfiltration-path` | `curl` or `gh` is moderate alone. Paired with a secret-reach finding it is a complete path, and the pair is the finding, not the halves |
| 5 | `no-deny-floor` | Zero deny rules means nothing is explicitly forbidden |
| 6 | `mcp-wildcard` | `mcp__server__*` grants every tool that server exposes today **and every tool a later release adds**, with no config change and no prompt. The permission grows silently while the file stays identical |

Class 6 is the most underappreciated of the six and it is the one I would write
next. It is listed here rather than implemented because shipping four empty
modules that look like checks would make the report read as complete when it is
not. See `RATIONALE.md`.

## Limitations

Stated plainly, because a security tool that oversells its coverage is worse
than no tool.

- **The interpreter list is curated and therefore incomplete.** `python`,
  `node`, `ruby`, `perl`, `sh`, `bash`, `zsh`, `awk`, `xargs`, `env` and `find`
  with `-exec`. Not on it: `make`, `docker run`, `ssh`, `git` with a configured
  `core.pager` or hook, `vim -c`, and every language runtime nobody has added.
  Each of those is a real escape this tool will pass clean.
- **Glob matching is not the harness's matching.** Subsumption uses `fnmatch`,
  and so does the check for whether a deny entry covers an allow entry. Claude
  Code's own matcher may differ at the edges, so a subsumption claim is a strong
  hint rather than a proof, and a deny whose glob only nearly covers an allow
  rule may silence a finding this tool would otherwise raise. An exact deny of
  the same grant does not depend on glob behaviour.
- **Semantic subsumption stops at `Bash`.** An interpreter escape obviously
  reaches other shell commands. Whether it reaches a `Read` or an MCP grant
  depends on harness mediation that has not been tested here, so it is not
  claimed.
- **The `--allowed-tools` string form respects quotes, not shell escaping.**
  A parenthesis or separator inside `'` or `"` is treated as a literal, so
  `Bash(printf '('), Bash(node *)` is two rules. A backslash-escaped one is not
  understood, and any list left unbalanced at the end is refused rather than
  guessed at, because folding two rules into one would hide whatever the second
  rule granted. Pass a JSON array for anything stranger than that.
- **Only Claude Code's format is supported.** The `--allowedTools` path is
  generic enough to be useful elsewhere, but there are no adapters for other
  agent frameworks.
- **No measurement of false positive rate in the wild.** The control fixture
  proves the rules are silent on one tight config. That is one config, not a
  rate. Nothing here has been run against a corpus of real-world settings files,
  because no such corpus exists publicly and the ones I have access to are not
  mine to publish.

## Tests

```sh
pytest
```

The suite that matters is `tests/test_control_fixture.py`. It asserts that a
genuinely tight allowlist produces exactly zero findings, and it is
parametrised over the rule registry so every rule class added later inherits
the constraint. If it fails, the newest rule is too loose. Fix the rule, not
the fixture.

All fixtures are synthetic. No real configuration file is used as test data.

## License

Apache-2.0.
