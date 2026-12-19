# ir-playbooks

Incident response playbooks written as Markdown, plus a validator that stops them decaying
into prose. Front matter carries the metadata an auditor asks for; a fixed section list
enforces the life-cycle order; placeholders, missing steps, and stale review dates fail CI.

No third-party dependencies — a playbook pack that needs a package installed before an
incident is a playbook pack nobody opens at 03:00.

```
4 playbook(s) checked as of 2026-12-19: 0 error(s), 0 warning(s)
```

## Why validation, not just Markdown

Playbooks rot silently. Six months after approval a document typically has a placeholder
owner, a section someone deleted, and a review date long past — and nobody notices until the
incident. This tooling makes each of those a build failure:

| Code | Rule | Level |
| --- | --- | --- |
| PB001 | Front matter missing, unclosed, or not `key: value` | error |
| PB002 | Required metadata key missing or empty | error |
| PB003 | `id` not of the form `IR-000` | error |
| PB004 | Filename does not start with the playbook id | error |
| PB005–PB007 | Severity, status, or CSF 2.0 function outside the allowed set | error |
| PB008–PB009 | `last_reviewed` not an ISO date; `review_cycle_days` not a positive integer | error |
| PB010 | Required section missing or empty | error |
| PB011 | Duplicate section heading | error |
| PB012 | Unresolved placeholder (`TBD`, `TODO`, `{{ }}`, `lorem ipsum`, …) | error |
| PB013 | Fewer than 8 task-list items — a procedure, not an essay | error |
| PB017 | Duplicate playbook id across the pack | error |
| PB018 | `[[IR-00X]]` cross-reference that resolves to nothing | error |
| PB016 | Sections out of life-cycle order | warning |
| PB014 | Review overdue | warning |
| PB015 | Review due within 30 days | warning |
| PB019 | `last_reviewed` in the future | warning |

Warnings become failures with `--strict`, which is how a pack graduates from "good enough"
to "gated in CI".

## The pack

| ID | Playbook | Severity | CSF 2.0 |
| --- | --- | --- | --- |
| IR-001 | Suspicious Email or Phishing Report | medium | DE, RS, RC |
| IR-002 | Ransomware or Destructive Malware | critical | GV, DE, RS, RC |
| IR-003 | Lost or Stolen Endpoint | high | ID, PR, RS |
| IR-004 | Compromised Credentials | high | PR, DE, RS |

`playbooks/_template.md` is scaffolding: files whose name starts with an underscore are
skipped by the loader, so the template can hold placeholders without failing the build.

## Playbook schema

```markdown
---
id: IR-005
title: Credential Stuffing on a Public Portal
owner: Security Operations
severity: high
status: approved
csf: PR,DE,RS
last_reviewed: 2026-12-19
review_cycle_days: 180
version: 1.0.0
---

# IR-005 — Credential Stuffing on a Public Portal

## Purpose
…
```

All ten sections are required, in this order: **Purpose, Scope, Roles and Responsibilities,
Detection, Triage, Containment, Eradication, Recovery, Post-Incident Activity, References.**
Sections end the moment the next `## ` heading appears, so `###` subsections are free-form.

## Install and use

```bash
pip install -r requirements-dev.txt

python -m ir_playbooks validate playbooks/ --as-of 2026-12-19
python -m ir_playbooks index playbooks/ -o docs/INDEX.md
python -m ir_playbooks index playbooks/ -o docs/INDEX.md --check   # CI: fail if stale
```

| Command | Flags | Purpose |
| --- | --- | --- |
| `validate` | `--as-of`, `--strict`, `--quiet` | Schema, content, and freshness checks |
| `index` | `-o`, `--check` | Deterministic Markdown index of the pack |

Exit codes: `0` clean, `1` findings (or `--check` mismatch), `2` usage or IO error.

`--as-of` exists on `validate` because review freshness must be reproducible: a test or a CI
run should not change its verdict depending on the day it runs. `index` deliberately has no
date flag — its output depends only on the playbooks.

## Design notes

- **The index is byte-stable.** Output depends only on the playbooks, so the same input
  produces identical bytes on any day — which is what makes `--check` usable as a CI gate.
  An index carrying a live timestamp cannot be diffed.
- **Front matter is parsed by hand.** Flat `key: value` only; nested YAML is rejected with a
  line number rather than silently flattened.
- **Line numbers stay useful.** Parse errors name the file and the offending line, so fixing
  a broken playbook does not require opening the parser.

## Tests

```bash
python -m pytest      # 49 tests
python -m ruff check .
```

The suite builds malformed playbooks in temporary directories and asserts the exact finding
code for each rule, including placeholder variants, section-order drift, stale and
future-dated reviews, duplicate ids, and unresolved cross-references. It also validates the
shipped pack itself, so the repository cannot ship a playbook its own validator would reject.

## Limitations

- **Structure is not quality.** The validator can prove a playbook is complete and current;
  it cannot prove the containment steps are correct for your environment. Technical review by
  the owning team is still required.
- **No PDF or DOCX export.** The index and playbooks are Markdown only.
- **One flat front matter format.** No nested keys, lists, or anchors.
- **CSF 2.0 mapping is a claim, not a derivation.** The `csf` field records which functions a
  playbook supports; nothing verifies the mapping against NIST's community profile.
- **`review_cycle_days` is self-declared.** A team that sets 3650 days gets no freshness
  pressure from this tool.
- **Not a case-management system.** There is no tracking of open incidents, no tickets, and no
  timestamps of real response actions.

## References

- NIST SP 800-61r3, *Incident Response Recommendations and Considerations for Cybersecurity
  Risk Management: A CSF 2.0 Community Profile* (April 2025) — https://doi.org/10.6028/NIST.SP.800-61r3
- NIST CSF 2.0 (CSWP 29, February 2024) — https://doi.org/10.6028/NIST.CSWP.29

## License

MIT — see [LICENSE](LICENSE).
