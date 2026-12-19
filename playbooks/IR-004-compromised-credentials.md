---
id: IR-004
title: Compromised Credentials
owner: Security Operations
severity: high
status: approved
csf: PR,DE,RS
last_reviewed: 2026-12-14
review_cycle_days: 180
version: 1.0.0
---

# IR-004 â€” Compromised Credentials

## Purpose

Respond to evidence that an account's credentials are known to another party â€” from a
credential-stuffing alert, a phishing submission, a breach notification, or suspicious
successful authentication â€” by revoking access, checking what the account touched, and
closing the attacker's persistence.

## Scope

Applies to single user accounts, service accounts, administrator accounts, and API keys or
tokens found in public code or breach data. Excludes shared generic accounts that cannot
be attributed to a user, which need the privileged-access procedure.

## Roles and Responsibilities

| Role | Responsibility |
| --- | --- |
| SOC analyst | Confirms the compromise, gathers the activity timeline, starts containment |
| Identity administrator | Resets credentials, revokes sessions, enforces MFA re-registration |
| Application owner | Reviews application-level activity and tokens belonging to the account |
| SOC lead | Approves the scope of the response and any forced sign-out across the tenant |
| Communications | Handles user and management notification where required |

## Detection

- [ ] Confirm which evidence triggered the case: alert, phishing report, breach notice, or user report.
- [ ] Pull the sign-in or authentication log for the account for the last 30 days, including failures.
- [ ] Identify unusual source IPs, countries, user agents, and sign-in times relative to the user's baseline.
- [ ] Check for MFA changes, new authenticators, and device registrations made by the account.
- [ ] Check for mailbox rules, forwarding addresses, OAuth application consents, and app passwords created recently.
- [ ] If the account is privileged, check for new accounts, role assignments, or credential changes it made.

## Triage

- [ ] Decide whether the compromise is confirmed, suspected, or a false positive, and record why.
- [ ] Identify the initial access vector: phishing (see [[IR-001]]), password reuse, infostealer malware, or leaked secret.
- [ ] Determine the scope: was only the account touched, or other systems through it?
- [ ] Check whether the user still has an active session that has not yet expired.
- [ ] If an administrator account is involved, treat the incident as critical and involve the SOC lead.

## Containment

- [ ] Reset the password to a unique, strong value generated for this incident.
- [ ] Revoke all refresh tokens and active sessions for the account.
- [ ] Re-register MFA for the user and remove any authenticator the attacker added.
- [ ] Remove any mailbox rule, forwarding address, or OAuth consent the attacker created.
- [ ] Disable the account temporarily if the attacker appears to still be active.
- [ ] Reset any API key or token issued to the account and rotate its secrets.
- [ ] Record the containment actions with timestamps in the incident record.

## Eradication

- [ ] Remove the malware or infostealer that captured the credential, if the endpoint is implicated.
- [ ] Confirm the attacker no longer has a valid credential or token for the account.
- [ ] Review whether the same password was used elsewhere in the organisation, and reset those accounts too.
- [ ] If the credential was committed to a public repository, revoke it and check the repository history.

## Recovery

- [ ] Return the account to the user with a new password and re-registered MFA; verify sign-in works.
- [ ] Monitor the account's sign-ins for 30 days for renewed suspicious activity.
- [ ] Confirm that applications and mail flow the account depends on still work after token revocation.
- [ ] Release any hold on the account once the user has confirmed normal access.

## Post-Incident Activity

- [ ] Record the initial access vector and whether detection was possible earlier.
- [ ] Raise a change if password reuse or missing MFA made the compromise possible.
- [ ] Update the phishing or endpoint controls that failed to prevent the credential theft.
- [ ] Feed the indicators back to detection engineering so the next occurrence is caught faster.

## References

- NIST SP 800-61r3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile (April 2025)
- NIST SP 800-63B, Digital Identity Guidelines: Authentication and Lifecycle Management
- Identity provider runbook for session revocation and MFA re-registration
