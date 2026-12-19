---
id: IR-000
title: <short title of the incident type>
owner: <team that owns this playbook>
severity: medium
status: draft
csf: DE,RS,RC
last_reviewed: 2026-12-14
review_cycle_days: 180
version: 1.0.0
---

# IR-000 â€” <short title>

> Template. The validator skips files whose name starts with an underscore, so this file
> is scaffolding only. Copy it to `IR-005-your-incident-type.md`, fill every section, and
> make sure no placeholder text survives before changing `status` to `approved`.

## Purpose

One paragraph: what decision or outcome this playbook exists to produce.

## Scope

What is in scope, what is explicitly out of scope, and where responsibility hands off
to another playbook (use `[[IR-00X]]` cross-references so the validator can check them).

## Roles and Responsibilities

| Role | Responsibility |
| --- | --- |
| <role> | <decision it owns> |

## Detection

- [ ] <how the incident is confirmed>

## Triage

- [ ] <how severity is decided>

## Containment

- [ ] <the actions that stop the bleeding>

## Eradication

- [ ] <how the cause is removed>

## Recovery

- [ ] <how service is restored safely>

## Post-Incident Activity

- [ ] <what is reviewed and fed back>

## References

- <internal document or standard>

Rules enforced by `ir-playbooks validate`:

- All nine metadata keys above must be present and non-empty, and `id` must be `IR-` followed by three digits.
- The filename must start with the playbook id.
- All ten sections above must exist and be non-empty, in the order shown.
- No unresolved placeholders: no `TBD`, `TODO`, `FIXME`, or template variables.
- At least eight task-list items (`- [ ]`) in total, so the playbook is a procedure rather than prose.
- `csf` is a comma-separated subset of `GV, ID, PR, DE, RS, RC`.
- Every `[[IR-00X]]` cross-reference must resolve to a playbook in the pack.
