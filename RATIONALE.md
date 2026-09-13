# Rationale

Why each rule exists, and why several deliberately do not, so that a later fix
does not re-introduce a bug that has already been paid for.

## The governing constraint: a disabled linter is worse than no linter

A linter that flags legitimate config gets switched off within a week. It is
worse than having nothing, because the disabled tool still appears in the repo,
still appears in CI config, and still reads to a reviewer as a gate that exists.
Nobody audits the thing they believe is already being audited.

Every decision below follows from that. When the choice was between catching
more and crying less, this tool cries less.

**The operational form of that rule: no finding ships without a concrete
escalation path.** Not a category, not a severity, an actual command that turns
the permission into damage. `Finding.proof` is where it goes, and a rule class
that cannot fill it does not ship. This is why v0 has two rule classes rather
than six.

## Rule class 1: interpreter escape

**Why it fires.** An allow rule whose command is an interpreter and whose
arguments are unbounded is arbitrary code execution. Every other rule in the
config becomes advisory.

**Why it requires both halves.** `Bash(python scripts/build.py)` does not fire.
The argument is bounded, it names one script, and flagging it would be the
first step toward the tool being disabled. The wildcard is what makes the grant
unbounded, and without a wildcard there is no finding.

**Three cases the obvious implementation gets wrong**, all of which are real
grants that a plain substring match would miss, and all of which have tests:

- `Bash(/usr/bin/python3 *)`. The command word is a path. Basename extraction
  is required, or an absolute path silently bypasses the check.
- `Bash(python3.12 *)`. Version suffixes have to normalise, or every point
  release is a bypass.
- `Bash(PYTHONPATH=. python3 *)`. A leading environment assignment moves the
  command word to the second token. The parser steps over assignments.

**Why `find` is special cased.** `find . -name '*.py'` is not an escape and
firing on it would be noise. `find` earns a finding only with `-exec`,
`-execdir`, `-ok`, or an argument wildcard broad enough to permit them, since
`Bash(find *)` does permit `-exec`.

**Why deny and ask entries never fire.** Denying `Bash(python *)` is the
remediation. A tool that reports the fix as a critical finding is reporting a
hardened config as broken, which is the fastest imaginable way to lose the
reader's trust.

**Why a deny entry also clears the matching allow entry.** The same argument,
one step further. Applying the remediation to an existing config leaves the
allow entry in place and adds a deny beside it, so a check that only skipped
deny entries would still report the config it just told you how to fix. A deny
clears an allow when it names the same grant or when its glob covers it, which
means denying `Bash(python *)` also settles a narrower `Bash(python -c *)`.
`ask` is not neutralising: it interrupts the grant rather than removing it.

## Rule class 2: subsumption

**Why it is the most valuable check here.** It does not restate risk, which the
reader already suspects. It quantifies wasted effort: thirty scoped AWS verbs
sitting beside one `Bash(python *)` represent hours of real least-privilege work
that bought nothing. "Subsumes 33 other allow rules" is a fact about the
config's economics, and it is more persuasive than any severity label.

**Why two kinds of coverage are tracked separately.** They are different claims
with different confidence.

- *Textual*: the broad rule's glob literally matches the narrow rule. This
  depends on `fnmatch` behaving like the harness's matcher, which is an
  assumption, so the README calls it a strong hint rather than a proof.
- *Semantic*: the broad rule is arbitrary code execution and therefore reaches
  anything another shell rule could run. This does not depend on string
  matching at all and is the stronger claim of the two.

**Why semantic coverage stops at `Bash`.** An interpreter escape plainly reaches
every shell command. Whether it also reaches a `Read(...)` grant or an MCP tool
depends on how the harness mediates those tools, which has not been tested here.
Asserting it anyway would be exactly the false precision this tool exists to
find, committed by the tool itself.

**Why shadowed rules are suppressed.** `Bash(python3 *)` and `Bash(python3 -c *)`
would each report their own subsumption count, billing one problem twice. Only
the widest gate is reported, because closing it closes the narrower one by
construction. Mutual coverage, which globs can produce, suppresses neither: two
findings are noise, but zero findings is a hole, and a hole is worse.

## Why four designed rule classes are not implemented

Classes 3 through 6 are specified in the README and are not in this repo. This
is deliberate and is the single decision most likely to be "corrected" later by
someone being helpful.

Shipping four modules that import cleanly, register themselves, and return no
findings would make the report read as complete. A reader would see a clean run
across six named checks and conclude the config had been examined six ways. It
had not. An absent check is honest; an empty check that looks present is a lie
the tool tells on every run.

The failure mode for a small tool is not being too small. It is being started
too large and abandoned half built.

## Why the control fixture exists and what it is for

A suite that only asserts "a finding fired" against a permissive fixture proves
that the code runs, and nothing else. A rule matching literally everything would
pass that suite.

`tests/fixtures/genuinely-tight.json` must produce exactly zero findings. The
assertion is parametrised over the rule registry, so a rule class added next
year inherits the constraint without anyone remembering this file exists.

There is also a test asserting the control fixture stays substantial. Without
it, the cheapest way to fix a failing control test is to delete entries from the
fixture until it passes, which converts the guard into decoration.

**If the control test fails, the newest rule is too loose. Fix the rule.**

## Why three exit codes

0 is clean, 1 is findings at or above the threshold, 2 is could not analyse.

Collapsing 2 into 1 is tempting and wrong. A CI step that treats any non-zero
exit as "findings present" would report a mistyped path, a malformed JSON file,
or a config with no `permissions` key as a security result. The gate would look
like it was working while examining nothing, which is the same class of error
the tool exists to detect.

## Why there is no score

A single number compresses away the only actionable content, which is which
line is the problem. It also invites optimisation of the number rather than the
config. There is a count of findings by severity and nothing else.
