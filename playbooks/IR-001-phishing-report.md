---
id: IR-001
title: Suspicious Email or Phishing Report
owner: Security Operations
severity: medium
status: approved
csf: DE,RS,RC
last_reviewed: 2026-12-14
review_cycle_days: 180
version: 1.0.0
---

# IR-001 â€” Suspicious Email or Phishing Report

## Purpose

Provide a repeatable path from "a user reported an email" to a defensible verdict: benign,
phishing that was contained, or phishing that led to compromise â€” in which case this playbook
hands off to [[IR-004]] (compromised credentials) or IR-002 (ransomware).

## Scope

Applies to reports arriving through the phishing mailbox, the helpdesk, or a chat message to
the security team. Covers delivered, quarantined, and blocked messages, and the clicks and
credential entry that may have followed. Excludes bulk spam with no credential-harvesting or
attachment payload, which is handled by the mail filter tuning queue.

## Roles and Responsibilities

| Role | Responsibility |
| --- | --- |
| SOC analyst (L1) | Triage the report, extract indicators, decide containment |
| SOC lead (L2) | Confirm scope, approve mailbox-wide purge, own communications |
| Identity administrator | Revoke sessions and reset credentials if the user interacted |
| Endpoint administrator | Isolate or reimage a host that executed an attachment |
| Communications | Approve any user-facing or external statement |

## Detection

- [ ] Record the report time, reporter, and the message identifiers (Message-ID, sender IP, subject).
- [ ] Retrieve the full message as `.eml` from the mail gateway or the user's mailbox.
- [ ] Hash every attachment (SHA-256) and submit to the malware sandbox before opening anything.
- [ ] Extract URLs; submit to a URL reputation service and detonate in an isolated browser.
- [ ] Search mail logs for the same sender, subject, and attachment hash across all mailboxes.
- [ ] Check whether any recipient clicked, replied, or submitted credentials.

## Triage

- [ ] Classify as: benign, phishing contained by the filter, phishing delivered, or phishing with interaction.
- [ ] If credentials were entered, open [[IR-004]] immediately and treat the account as compromised.
- [ ] If an attachment was opened, check endpoint telemetry for child processes within five minutes of the file write.
- [ ] Determine the number of affected recipients from the mail log search.
- [ ] Decide the severity: one delivered message is low, a campaign across a department is medium, any credential submission is high.

## Containment

- [ ] Purge the message from all mailboxes using the mail gateway's campaign removal tool.
- [ ] Block the sender address, sending IP, and â€” where legitimate â€” the sending domain at the gateway.
- [ ] Block the extracted URLs and attachment hashes on web proxy, DNS, and endpoint controls.
- [ ] Reset the password and revoke refresh tokens for every account that submitted credentials.
- [ ] Isolate any endpoint that executed an attachment.
- [ ] Do not delete the original message from the evidence mailbox until the case is closed.

## Eradication

- [ ] Remove residual copies of the message from shared mailboxes and recovery folders.
- [ ] Remove any mailbox rule, forwarding address, or OAuth grant the attacker created.
- [ ] Remove the malicious attachment from user endpoints and the file share if it was saved.
- [ ] Confirm the sending infrastructure is no longer reachable from the organisation.

## Recovery

- [ ] Return the user's mailbox and endpoint to service once the password reset and session revocation are confirmed.
- [ ] Re-enable any blocked legitimate domain only after verifying with the domain owner.
- [ ] Confirm normal mail flow for the affected users with a test message.
- [ ] Notify the reporter that the report was actioned and what to look for next time.

## Post-Incident Activity

- [ ] Tune the mail filter with the confirmed indicators and record the rule that now blocks them.
- [ ] Update awareness guidance if the lure used a technique users have not seen before.
- [ ] Request a short summary from the SOC lead, or escalate to a formal review if any credential was captured.
- [ ] Record the outcome and the time to containment, so the playbook review can use real numbers.

## References

- NIST SP 800-61r3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile (April 2025)
- Organization email acceptable-use policy and user awareness guidance
- Mail gateway campaign-purge and indicator-blocking runbook
