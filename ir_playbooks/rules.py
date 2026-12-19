"""Validation rules for the playbook pack.

Every rule has a stable code so a CI log or an audit finding can point at exactly
one thing. Errors block publication; warnings are advisory unless ``--strict`` is
used, which is how a mature pack graduates from "good enough" to "gated".
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, timedelta

from .model import Playbook

REQUIRED_METADATA: tuple[str, ...] = (
    "id",
    "title",
    "owner",
    "severity",
    "status",
    "csf",
    "last_reviewed",
    "review_cycle_days",
    "version",
)

#: Section order follows the incident response life cycle: prepare, find, decide,
#: act, restore, learn. Deviation is a warning because some playbooks legitimately
#: add sections, but the ten below must all be present.
REQUIRED_SECTIONS: tuple[str, ...] = (
    "Purpose",
    "Scope",
    "Roles and Responsibilities",
    "Detection",
    "Triage",
    "Containment",
    "Eradication",
    "Recovery",
    "Post-Incident Activity",
    "References",
)

SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")
STATUSES: tuple[str, ...] = ("draft", "in_review", "approved", "retired")
CSF_FUNCTIONS: tuple[str, ...] = ("GV", "ID", "PR", "DE", "RS", "RC")

#: A playbook with fewer than this many task-list entries is prose, not a procedure.
MIN_ACTION_ITEMS = 8
REVIEW_DUE_SOON_DAYS = 30

ID_PATTERN = re.compile(r"^IR-\d{3}$")
CROSS_REFERENCE = re.compile(r"\[\[(IR-\d{3})\]\]")
PLACEHOLDERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("<TBD>", re.compile(r"<\s*TBD\s*>", re.IGNORECASE)),
    ("{{ }} template variable", re.compile(r"\{\{[^}]*\}\}")),
    ("TODO", re.compile(r"\bTODO\b")),
    ("FIXME", re.compile(r"\bFIXME\b")),
    ("XXX", re.compile(r"\bXXX\b")),
    ("lorem ipsum", re.compile(r"lorem\s+ipsum", re.IGNORECASE)),
    ("<insert ...>", re.compile(r"<\s*insert[^>]*>", re.IGNORECASE)),
)


@dataclass(frozen=True, slots=True)
class Finding:
    """One validation result."""

    code: str
    severity: str  # "error" | "warning"
    where: str
    message: str

    @property
    def is_error(self) -> bool:
        return self.severity == "error"

    def __str__(self) -> str:
        return f"{self.severity.upper():7} {self.code} {self.where}: {self.message}"


def _error(code: str, playbook: Playbook, message: str) -> Finding:
    return Finding(code, "error", playbook.name, message)


def _warning(code: str, playbook: Playbook, message: str) -> Finding:
    return Finding(code, "warning", playbook.name, message)


def _parse_date(value: str) -> date | None:
    try:
        return date.fromisoformat(value.strip())
    except ValueError:
        return None


def _check_metadata(playbook: Playbook) -> list[Finding]:
    findings: list[Finding] = []

    for key in REQUIRED_METADATA:
        if not playbook.meta(key).strip():
            findings.append(
                _error("PB002", playbook, f"missing required metadata key '{key}'")
            )

    rule_id = playbook.meta("id").strip()
    if rule_id and not ID_PATTERN.match(rule_id):
        findings.append(
            _error("PB003", playbook, f"id {rule_id!r} must match IR-000 (three digits)")
        )
    elif rule_id and not playbook.name.startswith(rule_id):
        findings.append(
            _error(
                "PB004",
                playbook,
                f"filename must start with the playbook id {rule_id!r} "
                f"so the file is findable by id",
            )
        )

    severity = playbook.meta("severity").strip().lower()
    if severity and severity not in SEVERITIES:
        findings.append(
            _error(
                "PB005",
                playbook,
                f"severity {severity!r} is not one of {', '.join(SEVERITIES)}",
            )
        )

    status = playbook.meta("status").strip().lower()
    if status and status not in STATUSES:
        findings.append(
            _error("PB006", playbook, f"status {status!r} is not one of {', '.join(STATUSES)}")
        )

    raw_csf = playbook.meta("csf").strip()
    if raw_csf:
        functions = [part.strip().upper() for part in raw_csf.split(",") if part.strip()]
        unknown = [item for item in functions if item not in CSF_FUNCTIONS]
        if unknown:
            findings.append(
                _error(
                    "PB007",
                    playbook,
                    f"unknown CSF 2.0 function(s) {unknown}; "
                    f"expected any of {', '.join(CSF_FUNCTIONS)}",
                )
            )
        if not functions:
            findings.append(_error("PB007", playbook, "'csf' lists no functions"))

    reviewed = playbook.meta("last_reviewed").strip()
    if reviewed and _parse_date(reviewed) is None:
        findings.append(
            _error("PB008", playbook, f"last_reviewed {reviewed!r} is not an ISO date (YYYY-MM-DD)")
        )

    cycle = playbook.meta("review_cycle_days").strip()
    if cycle:
        if not cycle.isdigit() or int(cycle) <= 0:
            findings.append(
                _error("PB009", playbook, f"review_cycle_days {cycle!r} must be a positive integer")
            )

    return findings


def _check_sections(playbook: Playbook) -> list[Finding]:
    findings: list[Finding] = []
    present = {heading.lower() for heading in playbook.headings}

    for required in REQUIRED_SECTIONS:
        if required.lower() not in present:
            findings.append(
                _error("PB010", playbook, f"missing required section '## {required}'")
            )

    if len(playbook.headings) != len(present):
        seen: set[str] = set()
        duplicates: list[str] = []
        for heading in playbook.headings:
            key = heading.lower()
            if key in seen and heading not in duplicates:
                duplicates.append(heading)
            seen.add(key)
        findings.append(
            _error("PB011", playbook, f"duplicate section heading(s): {', '.join(duplicates)}")
        )

    for required in REQUIRED_SECTIONS:
        section = playbook.section(required)
        if section is not None and not section.body.strip():
            findings.append(_error("PB010", playbook, f"section '## {required}' is empty"))

    order = [heading.lower() for heading in playbook.headings]
    positions = [
        order.index(required.lower())
        for required in REQUIRED_SECTIONS
        if required.lower() in order
    ]
    if positions != sorted(positions):
        findings.append(
            _warning(
                "PB016",
                playbook,
                "sections are not in the canonical life-cycle order "
                "(Purpose, Scope, Roles, Detection, Triage, Containment, Eradication, "
                "Recovery, Post-Incident, References)",
            )
        )

    return findings


def _check_content(playbook: Playbook) -> list[Finding]:
    findings: list[Finding] = []

    for label, pattern in PLACEHOLDERS:
        if pattern.search(playbook.body):
            findings.append(
                _error(
                    "PB012",
                    playbook,
                    f"unresolved placeholder {label} in body; "
                    "a playbook with placeholders is a template, not a procedure",
                )
            )

    if playbook.action_items < MIN_ACTION_ITEMS:
        findings.append(
            _error(
                "PB013",
                playbook,
                f"only {playbook.action_items} task-list item(s); at least {MIN_ACTION_ITEMS} "
                "are required so the playbook is executable under pressure",
            )
        )

    return findings


def _check_freshness(playbook: Playbook, as_of: date) -> list[Finding]:
    reviewed = _parse_date(playbook.meta("last_reviewed"))
    cycle = playbook.meta("review_cycle_days").strip()
    if reviewed is None or not cycle.isdigit():
        return []

    if reviewed > as_of:
        return [
            _warning(
                "PB019",
                playbook,
                f"last_reviewed {reviewed.isoformat()} is in the future relative to "
                f"{as_of.isoformat()}",
            )
        ]

    due = reviewed + timedelta(days=int(cycle))
    if as_of > due:
        overdue = (as_of - due).days
        return [
            _warning(
                "PB014",
                playbook,
                f"review overdue by {overdue} day(s) (due {due.isoformat()})",
            )
        ]
    if (due - as_of).days <= REVIEW_DUE_SOON_DAYS:
        return [
            _warning(
                "PB015",
                playbook,
                f"review due {(due - as_of).days} day(s) from {as_of.isoformat()}",
            )
        ]
    return []


def validate_playbook(playbook: Playbook, *, as_of: date | None = None) -> list[Finding]:
    """Validate one playbook against every per-file rule."""
    findings = _check_metadata(playbook)
    findings.extend(_check_sections(playbook))
    findings.extend(_check_content(playbook))
    if as_of is not None:
        findings.extend(_check_freshness(playbook, as_of))
    return findings


def validate_pack(
    playbooks: Iterable[Playbook],
    *,
    as_of: date | None = None,
) -> list[Finding]:
    """Validate the whole pack: per-file rules plus cross-file integrity."""
    items = list(playbooks)
    findings: list[Finding] = []

    for playbook in items:
        findings.extend(validate_playbook(playbook, as_of=as_of))

    known: dict[str, list[str]] = {}
    for playbook in items:
        rule_id = playbook.meta("id").strip()
        if rule_id:
            known.setdefault(rule_id, []).append(playbook.name)

    for rule_id, filenames in sorted(known.items()):
        if len(filenames) > 1:
            findings.append(
                Finding(
                    "PB017",
                    "error",
                    ", ".join(sorted(filenames)),
                    f"duplicate playbook id {rule_id}",
                )
            )

    for playbook in items:
        for target in sorted(set(CROSS_REFERENCE.findall(playbook.body))):
            if target not in known:
                findings.append(
                    _error(
                        "PB018",
                        playbook,
                        f"cross-reference [[{target}]] does not resolve to a playbook in this pack",
                    )
                )

    return findings


def summarise(findings: Iterable[Finding]) -> tuple[int, int]:
    """Return ``(error_count, warning_count)``."""
    errors = warnings = 0
    for finding in findings:
        if finding.is_error:
            errors += 1
        else:
            warnings += 1
    return errors, warnings
