# Security testing methods — consultant reference

Methods only. Findings for any engagement go in a separate document; this file is
the reusable procedure. Applies to local labs and to client work after scope and
written authorization are confirmed.

## 0. Gate: scope and authorization (before anything else)

- [ ] Written authorization naming the owner, in-scope assets, and prohibited actions
- [ ] Default to non-destructive validation: no DoS, no destructive payloads, no
      persistence, no data exfiltration without explicit approval + rollback plan
- [ ] Stop and ask if ownership or scope is ambiguous; test only in-scope assets
- [ ] Redact credentials, tokens, and PII in every note, log, and screenshot

## 1. Verify before you clone

1. `git ls-remote <url> HEAD` — the repo must exist at that exact URL today.
   Repos move (org renames, redirects); a stub README is not the project.
2. Record upstream HEAD SHA so the tested revision is reproducible.
3. Prefer `--depth 1 --single-branch` shallow clones for review; note the SHA.

## 2. Inventory (one deterministic pass)

1. File counts by extension; size; top-level layout.
2. Dependency manifests present (`package.json`, `pom.xml`, `composer.json`,
   `requirements.txt`, `go.mod`, lockfiles, `Dockerfile`, compose files).
3. Host capability check before promising dynamic tests
   (`node/java/php/docker --version`). Missing runtime = static-only pass,
   stated explicitly — never silently install heavy stacks.

## 3. Static triage scan (pattern counts are hypotheses, not findings)

Run one saved, re-runnable script (example: `local_scan.py` in the labs folder)
counting, per repo:

- secret assignments and private-key blocks (values redacted in output)
- code execution sinks: `eval/exec`, shell with `shell=True`, `os.system`
- unsafe deserialization: `pickle`, `yaml.load`, `ObjectInputStream`, `unserialize`
- weak hashes (`md5`, `sha1`), DOM sinks (`innerHTML`, `document.write`)
- SQL construction by concatenation; PHP superglobals; legacy `mysql_query`

Output: JSON evidence file with `file:line` examples. Counts only prioritise
reading — intentional training code will light up by design.

## 4. Sample validation (the step that separates findings from noise)

For each pattern class, open representative hits and classify:

| Class | Typical examples | Verdict |
| --- | --- | --- |
| Real secret | Live key/token for a real system | Finding — severity by exposure |
| Fixture | Seeded lab users, test passwords in `test/`, demo keys | Not a finding |
| Intentional vuln | Lab app's planted challenge code | Expected — document, don't escalate |
| Public payload | Exploit template keys in a security tool's repo | Sensitive material, not a leak |
| False positive | SQL containing the word `password`, PEM header string | Not a finding |

Record `file:line` + verdict per sample. State plainly what fraction was sampled
and what was not verified.

## 5. Tool-capability review (before running any scanner)

Offensive tools execute code on *your* host and generate traffic/egress by design.
Check: scripting/hook loaders, `--eval`-style flags and their env gates,
auto-update fetch-and-exec, outbound callbacks (e.g. interactsh-style OOB),
file-read templates, REST APIs (bind address + auth), unpinned build-time
downloads. Record blast radius in the findings document.

## 6. Dynamic testing (only with runtime present + loopback scope)

- Bind labs to `127.0.0.1` / isolated network only; never expose a deliberately
  vulnerable app beyond the host.
- Point tools (ZAP, sqlmap, nuclei) only at the local instance; confirm rules of
  engagement, rate limits, and destructive flags (`--os-shell`, `--file-write`)
  are off unless explicitly in scope.
- Capture request/response or command + output evidence for every claim.

## 7. Reporting

- Executive summary in business language; findings table with ID, severity
  (CVSS v3.1/v4.0 **with vector string**), asset, evidence (`file:line` or
  request/response), impact, remediation, references.
- Separate **confirmed**, **suspected**, and **not verified** — never invent
  CVE IDs, statistics, or tool output.
- Prioritised roadmap: quick wins vs structural fixes; retest criteria per fix.

## 8. Model routing (this engagement's practice, 2026-12-15)

- Coordination/reporting: main session model.
- Bulk code review and testing passes: coding/testing subagent model
  (`opencode-go/deepseek-v4.1-flash`), read-only `security-review` agents where
  possible; hard debugging/review escalates to the Pro tier.
- Model choice never changes scope rules above.
