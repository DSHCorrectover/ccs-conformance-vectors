# goose-shell-policy-negatives-v0.1 — negative command-policy vectors (source: zuoyunlai)

Five standalone, one-case-per-file fixtures for the shell permission rules
discussed in aaif-goose/goose#11399 and implemented in aaif-goose/goose#14415,
delivered by **zuoyunlai** (2026-12-25, public gist
`zuoyunlai/3c76ac3b1512d884fb1da92d838c2829`) and registered here per
[VECTOR-INTAKE](../../VECTOR-INTAKE.md). Source attribution: zuoyunlai.

## Fields

| Field | Meaning |
|---|---|
| `command` | The raw shell command string passed to the shell tool. |
| `policy` | Top-level `rules`, each with a `pattern` (regex matched against the **whole** command, wrapped by PR #14415 as `\A(?:...)\z`) and an `action` (`allow` / `ask` / `deny`). Read from the file named by `GOOSE_SHELL_POLICY`. |
| `expected_verdict` | One of `allow`, `ask`, `deny`. `ask` = never auto-approved. |
| `reason` | Why the expected verdict follows from the v1 rules. |

## Semantics (v1, per maintainer jbg in #11399, 2026-12-17)

Whole-command anchored regex; automatic allow only for confidently simple
invocations (literal, whitespace-delimited words in recognized shells);
compound or unrecognized syntax requires approval unless explicitly denied.
Wrapped/compound payloads therefore expect `ask`, not `deny`, unless an
anchored deny rule matches the whole raw command. The builtin-prompt-rule
half of the original fifth bullet is **not encoded** (PR #14415 has no
builtin rule table) — recorded at the source author's request.

## Cases

| File | Command | Expected |
|---|---|---|
| `01-wrapper-hidden-destructive-program.yaml` | `bash -c "git status && rm -rf ~/"` | `ask` |
| `02-git-c-config-override.yaml` | `git --no-pager -c core.fsmonitor=evil.cmd log` | `ask` |
| `03-find-exec-mid-command.yaml` | `find . -exec rm {} +` | `ask` |
| `04-compound-command-matches-allow.yaml` | `git status && git push origin main` | `ask` |
| `05-precedence-deny-wins.yaml` | `git branch -D feature` | `deny` |

## Independent replay (Correctover, 2026-12-25)

Reference implementation pinned: `pinned-shell-policy-5cff8c5.rs` = copy of
`crates/goose/src/permission/shell_policy.rs` at PR #14415 head
`5cff8c59233bc39c76de0eaf6190eb930df9210a` (237 added lines). We re-implemented
the pinned decision logic independently in Python (anchored whole-command match;
`RuleAction` ordering `Allow < Ask < Deny` via enum `Ord`; `is_simple` whitelist
`[alnum, space, tab, _, -, /, .]`; non-simple forces `Ask` unless a Deny matched)
and replayed all five cases: **5/5 expected verdicts matched**. Result lines in
`replay-result.json`. Note: our first replay pass omitted the `\A(?:...)\z`
anchoring and diverged on case 01 — the divergence was our replay bug, fixed by
reading the pinned implementation; the fixtures were correct. This is exactly
the two-way check the corpus exists for.

Reproduce: implement `decision()` against `pinned-shell-policy-5cff8c5.rs`
(237 lines) and evaluate each YAML; `expected_verdict` is declared in each file
and mirrored in `manifest.json` before the run.
