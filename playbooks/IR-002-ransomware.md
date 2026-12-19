---
id: IR-002
title: Ransomware or Destructive Malware
owner: Incident Response Team
severity: critical
status: approved
csf: GV,DE,RS,RC
last_reviewed: 2026-12-14
review_cycle_days: 180
version: 1.0.0
---

# IR-002 â€” Ransomware or Destructive Malware

## Purpose

Contain a ransomware or wiper event before it spreads, establish whether backups are intact,
and make decisions about restoration versus rebuild under a documented, reviewed process.
This playbook assumes the attacker already has a foothold; finding the initial access is a
parallel task, not a precondition.

## Scope

Applies to mass file encryption, ransom notes, boot or MBR tampering, hypervisor or backup
destruction, and any destructive wiper. Covers servers, endpoints, virtual machines, and
cloud-hosted file storage. Does not cover single-file corruption from a hardware fault.

## Roles and Responsibilities

| Role | Responsibility |
| --- | --- |
| IC on duty | Declares the incident, runs the bridge, owns the timeline |
| SOC lead | Scopes spread, confirms affected hosts, owns the evidence log |
| Platform and network | Isolates segments, disables account access, protects backups |
| Backup administrator | Verifies backup integrity and holds the restore decision |
| Executive sponsor | Authorises shutdowns, communicates, and owns any ransom policy decision |

## Detection

- [ ] Confirm the signal without touching the host: EDR alert, ransom note by filename or extension, or file-server share going read-only.
- [ ] Record the first observed timestamp and the affected host or share list from telemetry, not from users walking the floor.
- [ ] Check the backup system: are the last restore points present and unaltered?
- [ ] Check for the same extension or note across all monitored file servers and cloud storage.
- [ ] Look for the precursors: unusual service creation, remote execution tools, mass delete or shadow-copy deletion.
- [ ] Identify the patient-zero host as precisely as telemetry allows.

## Triage

- [ ] Declare a critical incident and open the bridge; assign the incident commander by role, not by seniority.
- [ ] Decide whether disaster recovery should be activated; record the decision and the time.
- [ ] Determine the blast radius: number of hosts, number of shares, whether backups are affected.
- [ ] Check whether the attacker is still active by reviewing recent authentication and service activity.
- [ ] Preserve volatile evidence on the first-responder host only where it can be done without worsening spread.

## Containment

- [ ] Disconnect affected hosts from the network at the switch or via EDR isolation; do not power them off, which destroys volatile memory.
- [ ] Disable compromised accounts and revoke their sessions; if an identity store is involved, follow the break-glass procedure.
- [ ] Restrict file-server shares to read-only for everyone while scope is unresolved.
- [ ] Confirm the backup system is isolated from the compromised network and that credentials it uses are rotated.
- [ ] Rescind any remote-access session that is not required for the response.
- [ ] Record every containment action with a timestamp in the incident log.

## Eradication

- [ ] Identify the persistence mechanism: scheduled task, service, startup key, or domain policy.
- [ ] Confirm the initial access path â€” reuse of stolen credentials, exposed remote access, or an unpatched service.
- [ ] Reimage affected hosts rather than cleaning them, unless the host holds evidence needed for an investigation.
- [ ] Rotate credentials that were exposed on any affected host, including service accounts and application secrets.

## Recovery

- [ ] Restore from the most recent verified backup and validate the restored data against a known-good checksum or sample.
- [ ] Bring up a non-critical host first and monitor for re-infection before restoring in bulk.
- [ ] Re-enable network access in stages, verifying detection telemetry at each stage.
- [ ] Confirm ransomware indicators are still blocked by endpoint and mail controls before handing the environment back.
- [ ] Keep the backup isolation in place until the post-incident review agrees it can be lifted.

## Post-Incident Activity

- [ ] Hold a lessons-learned session within five business days, with the timeline as the agenda.
- [ ] Update this playbook with what actually worked, especially any step that relied on a specific person.
- [ ] Record the recovery time objectives actually achieved against the documented targets.
- [ ] Raise changes for the root cause fix (patching, segmentation, MFA, backup isolation) with owners and dates.

## References

- NIST SP 800-61r3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile (April 2025)
- NIST SP 800-34 Rev. 1, Contingency Planning Guide for Federal Information Systems
- Organization backup and restore runbook, and the crisis-communications plan
