---
id: IR-003
title: Lost or Stolen Endpoint
owner: IT Security
severity: high
status: approved
csf: ID,PR,RS
last_reviewed: 2026-12-14
review_cycle_days: 180
version: 1.0.0
---

# IR-003 â€” Lost or Stolen Endpoint

## Purpose

Limit the exposure of an endpoint that is no longer in the organisation's physical control,
establish whether data on it was protected, and decide whether containment can be achieved
remotely before recovery becomes the main task.

## Scope

Applies to organisation-managed laptops, tablets, and phones reported lost, stolen, or out
of service for an unexplained period. For an endpoint that is still under control but is
showing signs of compromise, use the relevant intrusion playbook instead.

## Roles and Responsibilities

| Role | Responsibility |
| --- | --- |
| Service desk | Receives the report, opens the incident, records the device serial and last known location |
| Endpoint administrator | Runs remote lock and wipe, confirms encryption status and last check-in |
| Security analyst | Assesses the data on the device and whether the risk is contained |
| Data owner | Confirms the sensitivity of the data that was present on the device |
| Legal or privacy | Determines whether the event is a reportable data breach |

## Detection

- [ ] Record the device serial, asset tag, assigned user, and the time and place it was last seen.
- [ ] Confirm whether the device is managed, encrypted, and has a recent management check-in.
- [ ] Check whether the device is still online or has reported to the management console since the loss.
- [ ] Identify the data that was stored locally, including cached mail and synced cloud folders.
- [ ] Check whether the user's credentials allow access from the device without re-authentication.

## Triage

- [ ] Classify by data exposure: encrypted with no plausible access, encrypted with credentials stored, or unencrypted.
- [ ] If the device cannot be reached remotely and is encrypted, treat the data as protected and the risk as low.
- [ ] If the device is unencrypted, or encryption keys are stored on it, escalate to high and notify the data owner.
- [ ] Determine whether the device held regulated or personal data to decide the privacy question early.
- [ ] Record the initial assessment and the decision in the incident record.

## Containment

- [ ] Issue a remote lock immediately, then a remote wipe only after the device is confirmed lost and not merely misplaced.
- [ ] Disable the device identity in the management console so it can no longer receive management commands.
- [ ] Reset the user's password and revoke their sessions if the device might have cached credentials.
- [ ] Disable any tokens, VPN profiles, or certificates stored on the device.
- [ ] Remove the device from any certificate authority or privileged-access group it belonged to.
- [ ] File the police report if the incident is a theft, and record the reference number.

## Eradication

- [ ] Confirm the remote wipe command has executed or that the device has been offline beyond its wipe timeout.
- [ ] Remove the device record from asset inventory and finish the retirement process.
- [ ] Verify no other device in the estate shares credentials or certificates with the lost device.

## Recovery

- [ ] Issue a replacement endpoint through the standard provisioning process.
- [ ] Restore the user's data from the enterprise backup or cloud sync, if it was available.
- [ ] Have the user confirm that their access works and nothing is missing before the incident is closed.
- [ ] Confirm that any VPN or remote-access session is re-established only through the new device.

## Post-Incident Activity

- [ ] Check whether full-disk encryption was actually enforced on the device; if not, raise a remediation.
- [ ] Review whether the data on the device was minimised as policy requires; update the data-handling guidance if not.
- [ ] If the device held regulated data, confirm the privacy or legal decision in writing.
- [ ] Record the time to containment and to replacement, and give feedback to the reporter.

## References

- NIST SP 800-61r3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile (April 2025)
- Organization endpoint encryption and mobile device management standards
- Organization data classification policy
