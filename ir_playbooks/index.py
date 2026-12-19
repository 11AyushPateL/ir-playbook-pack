"""Generate a deterministic index of the playbook pack.

The output must be byte-stable for a given ``as_of`` date so ``--check`` can be used
in CI: an index that changes on every run is an index nobody trusts.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import date, timedelta

from .model import Playbook
from .rules import CSF_FUNCTIONS, SEVERITIES, STATUSES

HEADER = """# Incident Response Playbook Index

Generated from the playbook front matter by `ir-playbooks index`. Do not edit by hand:
change the playbook and regenerate, or CI will fail the `--check` step.

"""

TABLE_HEADER = (
    "| ID | Playbook | Severity | Status | Owner | CSF 2.0 "
    "| Last reviewed | Review due |"
)
ROW_TEMPLATE = (
    "| {id} | {title} | {severity} | {status} | {owner} | {csf} "
    "| {reviewed} | {due} |"
)


def _review_due(playbook: Playbook) -> str:
    reviewed = playbook.meta("last_reviewed").strip()
    cycle = playbook.meta("review_cycle_days").strip()
    if not cycle.isdigit():
        return "unknown"
    try:
        due = date.fromisoformat(reviewed) + timedelta(days=int(cycle))
    except ValueError:
        return "unknown"
    return due.isoformat()


def _cell(value: str) -> str:
    """Escape a Markdown table cell."""
    return value.replace("|", "\\|").strip() or "-"


def build_index(playbooks: Iterable[Playbook]) -> str:
    """Render the full index as Markdown.

    Deliberately date-free: the output depends only on the playbooks, so ``--check``
    produces the same verdict on any day of the year.
    """
    items = sorted(playbooks, key=lambda item: item.meta("id") or item.name)

    lines = [HEADER.rstrip("\n"), ""]
    lines.append(f"**Playbooks:** {len(items)}")
    lines.append("")

    lines.append(TABLE_HEADER)
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for playbook in items:
        lines.append(
            ROW_TEMPLATE.format(
                id=_cell(playbook.meta("id")),
                title=_cell(playbook.meta("title")),
                severity=_cell(playbook.meta("severity")),
                status=_cell(playbook.meta("status")),
                owner=_cell(playbook.meta("owner")),
                csf=_cell(playbook.meta("csf")),
                reviewed=_cell(playbook.meta("last_reviewed")),
                due=_review_due(playbook),
            )
        )

    lines.extend(["", "## Coverage", ""])

    severity_counts = {level: 0 for level in SEVERITIES}
    for playbook in items:
        key = playbook.meta("severity").strip().lower()
        if key in severity_counts:
            severity_counts[key] += 1
    lines.append("**By severity:** " + ", ".join(f"{k} {v}" for k, v in severity_counts.items()))

    status_counts = {name: 0 for name in STATUSES}
    for playbook in items:
        key = playbook.meta("status").strip().lower()
        if key in status_counts:
            status_counts[key] += 1
    lines.append("**By status:** " + ", ".join(f"{k} {v}" for k, v in status_counts.items()))

    covered: set[str] = set()
    for playbook in items:
        for part in playbook.meta("csf").split(","):
            function = part.strip().upper()
            if function:
                covered.add(function)
    missing = [function for function in CSF_FUNCTIONS if function not in covered]
    lines.append(
        "**CSF 2.0 functions referenced:** "
        + (", ".join(sorted(covered)) if covered else "none")
    )
    lines.append(
        "**CSF 2.0 functions with no playbook:** "
        + (", ".join(missing) if missing else "none")
    )
    lines.append("")
    return "\n".join(lines)
