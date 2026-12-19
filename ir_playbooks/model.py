"""Parse Markdown incident response playbooks with a flat front matter block.

Deliberately dependency free: a playbook pack that needs a YAML library installed
before an incident is a playbook pack nobody opens at 03:00. The front matter is
therefore a strict ``key: value`` subset, and anything fancier is rejected with a
line number instead of being silently misparsed.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

FRONT_MATTER_DELIMITER = "---"
CHECKBOX = re.compile(r"^\s*[-*] \[[ xX]\] ")


class PlaybookError(ValueError):
    """Raised when a playbook cannot be parsed at all."""


@dataclass(frozen=True, slots=True)
class Section:
    """One ``## Heading`` block and everything under it."""

    heading: str
    body: str


@dataclass(frozen=True, slots=True)
class Playbook:
    """A parsed playbook: metadata, ordered sections, and the raw body."""

    path: Path
    metadata: Mapping[str, str]
    sections: tuple[Section, ...]
    body: str

    @property
    def name(self) -> str:
        return self.path.name

    def meta(self, key: str, default: str = "") -> str:
        return self.metadata.get(key, default)

    def section(self, heading: str) -> Section | None:
        wanted = heading.strip().lower()
        for item in self.sections:
            if item.heading.lower() == wanted:
                return item
        return None

    @property
    def headings(self) -> tuple[str, ...]:
        return tuple(item.heading for item in self.sections)

    @property
    def action_items(self) -> int:
        """Count unchecked/checked task-list entries: the playbook's actionable surface."""
        return sum(1 for line in self.body.splitlines() if CHECKBOX.match(line))


def _parse_sections(body: str) -> tuple[Section, ...]:
    sections: list[Section] = []
    heading: str | None = None
    buffer: list[str] = []

    for line in body.splitlines():
        if line.startswith("## "):
            if heading is not None:
                sections.append(Section(heading, "\n".join(buffer).strip()))
            heading = line[3:].strip()
            buffer = []
        elif heading is not None:
            buffer.append(line)

    if heading is not None:
        sections.append(Section(heading, "\n".join(buffer).strip()))
    return tuple(sections)


def _parse_front_matter(path: Path, lines: list[str]) -> tuple[dict[str, str], int]:
    metadata: dict[str, str] = {}
    index = 1
    while index < len(lines) and lines[index].strip() != FRONT_MATTER_DELIMITER:
        raw = lines[index].strip()
        index += 1
        if not raw or raw.startswith("#"):
            continue
        if ":" not in raw:
            raise PlaybookError(
                f"{path.name}: front matter line {index} is not 'key: value': {raw!r}"
            )
        key, _, value = raw.partition(":")
        key = key.strip()
        value = value.strip()
        if not key:
            raise PlaybookError(f"{path.name}: front matter line {index} has an empty key")
        if key in metadata:
            raise PlaybookError(f"{path.name}: duplicate front matter key {key!r}")
        metadata[key] = value

    if index >= len(lines):
        raise PlaybookError(
            f"{path.name}: front matter block is never closed with '{FRONT_MATTER_DELIMITER}'"
        )
    return metadata, index


def load_playbook(path: str | Path) -> Playbook:
    """Load one playbook. Raises ``PlaybookError`` when the file cannot be parsed."""
    playbook_path = Path(path)
    try:
        text = playbook_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise PlaybookError(f"{playbook_path}: cannot read file ({exc})") from None

    lines = text.splitlines()
    if not lines or lines[0].strip() != FRONT_MATTER_DELIMITER:
        raise PlaybookError(
            f"{playbook_path.name}: missing front matter block "
            f"(the first line must be '{FRONT_MATTER_DELIMITER}')"
        )

    metadata, closing = _parse_front_matter(playbook_path, lines)
    body = "\n".join(lines[closing + 1 :])
    return Playbook(
        path=playbook_path,
        metadata=metadata,
        sections=_parse_sections(body),
        body=body,
    )


def discover(paths: list[str | Path]) -> list[Path]:
    """Expand files and directories into a sorted list of Markdown files."""
    files: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            files.extend(sorted(p for p in path.iterdir() if p.suffix.lower() == ".md"))
        elif path.is_file():
            files.append(path)
        else:
            raise FileNotFoundError(f"path not found: {path}")
    return files


def load_pack(paths: list[str | Path]) -> tuple[list[Playbook], list[PlaybookError]]:
    """Load every playbook, returning successes and parse failures separately.

    Templates (``_*.md``) are skipped: they are scaffolding, not deployable guidance.
    """
    playbooks: list[Playbook] = []
    errors: list[PlaybookError] = []
    for file in discover(paths):
        if file.name.startswith("_"):
            continue
        try:
            playbooks.append(load_playbook(file))
        except PlaybookError as exc:
            errors.append(exc)
    return playbooks, errors
