"""Tests for playbook parsing, validation rules, indexing, and the CLI."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from ir_playbooks.cli import main
from ir_playbooks.index import build_index
from ir_playbooks.model import PlaybookError, load_pack, load_playbook
from ir_playbooks.rules import (
    MIN_ACTION_ITEMS,
    REQUIRED_SECTIONS,
    summarise,
    validate_pack,
    validate_playbook,
)

PACK = Path(__file__).resolve().parents[1] / "playbooks"
AS_OF = date(2026, 12, 19)

DEFAULT_META = {
    "id": "IR-005",
    "title": "Test playbook",
    "owner": "Security Operations",
    "severity": "medium",
    "status": "approved",
    "csf": "DE,RS",
    "last_reviewed": "2026-12-19",
    "review_cycle_days": "180",
    "version": "1.0.0",
}


def make_text(
    *,
    meta: dict | None = None,
    omit: tuple[str, ...] = (),
    sections: tuple[str, ...] = REQUIRED_SECTIONS,
    action_items: int = MIN_ACTION_ITEMS,
    extra_body: str = "",
) -> str:
    merged = dict(DEFAULT_META)
    merged.update(meta or {})

    lines = ["---"]
    for key, value in merged.items():
        if value is None or key in omit:
            continue
        lines.append(f"{key}: {value}")
    lines.append("---")
    lines.append("")
    lines.append("# Test playbook")

    for heading in sections:
        lines.append("")
        lines.append(f"## {heading}")
        lines.append("")
        if heading == "Containment":
            lines.extend(f"- [ ] containment step {index}" for index in range(1, action_items + 1))
            if not action_items:
                lines.append("Some prose instead of steps.")
        else:
            lines.append("Meaningful body text for this section.")

    if extra_body:
        lines.extend(["", extra_body])
    return "\n".join(lines) + "\n"


def write(tmp_path: Path, text: str, name: str = "IR-005-test.md") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def codes(findings) -> set[str]:
    return {finding.code for finding in findings}


# --------------------------------------------------------------- shipped pack


def test_shipped_pack_loads_and_skips_template():
    playbooks, errors = load_pack([PACK])
    assert errors == []
    assert len(playbooks) == 4
    assert all(playbook.name.startswith("IR-") for playbook in playbooks)


def test_shipped_pack_is_clean():
    playbooks, _ = load_pack([PACK])
    findings = validate_pack(playbooks, as_of=AS_OF)
    errors, warnings = summarise(findings)
    assert errors == 0, [str(f) for f in findings if f.is_error]
    assert warnings == 0, [str(f) for f in findings if not f.is_error]


def test_shipped_playbooks_cover_all_csf_functions():
    playbooks, _ = load_pack([PACK])
    covered: set[str] = set()
    for playbook in playbooks:
        covered.update(part.strip() for part in playbook.meta("csf").split(","))
    assert {"GV", "ID", "PR", "DE", "RS", "RC"} <= covered


# -------------------------------------------------------------------- parsing


def test_metadata_and_sections_are_parsed():
    playbook = load_playbook(PACK / "IR-001-phishing-report.md")
    assert playbook.meta("id") == "IR-001"
    assert playbook.meta("severity") == "medium"
    assert playbook.headings[0] == "Purpose"
    assert playbook.headings[-1] == "References"
    assert playbook.section("Purpose") is not None


def test_action_items_are_counted():
    playbook = load_playbook(PACK / "IR-002-ransomware.md")
    assert playbook.action_items >= MIN_ACTION_ITEMS


def test_missing_front_matter_is_rejected(tmp_path: Path):
    path = write(tmp_path, "# No front matter\n")
    with pytest.raises(PlaybookError, match="missing front matter"):
        load_playbook(path)


def test_unclosed_front_matter_is_rejected(tmp_path: Path):
    path = write(tmp_path, "---\nid: IR-005\ntitle: t\n")
    with pytest.raises(PlaybookError, match="never closed"):
        load_playbook(path)


def test_duplicate_metadata_key_is_rejected(tmp_path: Path):
    path = write(tmp_path, "---\nid: IR-005\nid: IR-006\n---\nbody\n")
    with pytest.raises(PlaybookError, match="duplicate front matter key"):
        load_playbook(path)


def test_non_key_value_front_matter_line_is_rejected(tmp_path: Path):
    path = write(tmp_path, "---\njust a line\n---\nbody\n")
    with pytest.raises(PlaybookError, match="not 'key: value'"):
        load_playbook(path)


def test_pack_reports_broken_file_without_blocking_others(tmp_path: Path):
    write(tmp_path, make_text())
    write(tmp_path, "# broken, no front matter\n", name="IR-006-broken.md")
    playbooks, errors = load_pack([tmp_path])
    assert len(playbooks) == 1
    assert len(errors) == 1


# ------------------------------------------------------------------ validation


def _findings(tmp_path: Path, text: str, *, name: str = "IR-005-test.md", as_of=AS_OF):
    return validate_playbook(load_playbook(write(tmp_path, text, name)), as_of=as_of)


def test_valid_fixture_has_no_findings(tmp_path: Path):
    findings = _findings(tmp_path, make_text())
    assert findings == []


def test_missing_metadata_key_is_an_error(tmp_path: Path):
    findings = _findings(tmp_path, make_text(omit=("owner",)))
    assert "PB002" in codes(findings)
    assert any("owner" in finding.message for finding in findings)


@pytest.mark.parametrize("bad_id", ["IR-05", "ir-005", "IR-0005", "005"])
def test_bad_id_format_is_an_error(tmp_path: Path, bad_id: str):
    findings = _findings(tmp_path, make_text(meta={"id": bad_id}), name=f"{bad_id}-test.md")
    assert "PB003" in codes(findings)


def test_filename_must_start_with_id(tmp_path: Path):
    findings = _findings(tmp_path, make_text(), name="something-else.md")
    assert "PB004" in codes(findings)


def test_bad_severity_is_an_error(tmp_path: Path):
    findings = _findings(tmp_path, make_text(meta={"severity": "urgent"}))
    assert "PB005" in codes(findings)


def test_bad_status_is_an_error(tmp_path: Path):
    findings = _findings(tmp_path, make_text(meta={"status": "published"}))
    assert "PB006" in codes(findings)


def test_unknown_csf_function_is_an_error(tmp_path: Path):
    findings = _findings(tmp_path, make_text(meta={"csf": "DE,RS,XY"}))
    assert "PB007" in codes(findings)


def test_bad_review_date_is_an_error(tmp_path: Path):
    findings = _findings(tmp_path, make_text(meta={"last_reviewed": "19/12/2026"}))
    assert "PB008" in codes(findings)


def test_non_numeric_review_cycle_is_an_error(tmp_path: Path):
    findings = _findings(tmp_path, make_text(meta={"review_cycle_days": "180 days"}))
    assert "PB009" in codes(findings)


def test_missing_section_is_an_error(tmp_path: Path):
    sections = tuple(item for item in REQUIRED_SECTIONS if item != "Eradication")
    findings = _findings(tmp_path, make_text(sections=sections))
    assert "PB010" in codes(findings)
    assert any("Eradication" in finding.message for finding in findings)


def test_duplicate_section_is_an_error(tmp_path: Path):
    sections = list(REQUIRED_SECTIONS) + ["Scope"]
    findings = _findings(tmp_path, make_text(sections=tuple(sections)))
    assert "PB011" in codes(findings)


def test_out_of_order_sections_warn(tmp_path: Path):
    reordered = list(REQUIRED_SECTIONS)
    reordered[0], reordered[1] = reordered[1], reordered[0]
    findings = _findings(tmp_path, make_text(sections=tuple(reordered)))
    assert "PB016" in codes(findings)
    assert all(not finding.is_error for finding in findings)


@pytest.mark.parametrize(
    "token",
    ["<TBD>", "{{ owner }}", "TODO: fill this in", "FIXME later", "XXX", "Lorem ipsum dolor"],
)
def test_placeholders_are_errors(tmp_path: Path, token: str):
    findings = _findings(tmp_path, make_text(extra_body=token))
    assert "PB012" in codes(findings)


def test_too_few_action_items_is_an_error(tmp_path: Path):
    findings = _findings(tmp_path, make_text(action_items=3))
    assert "PB013" in codes(findings)


def test_overdue_review_warns(tmp_path: Path):
    findings = _findings(
        tmp_path,
        make_text(meta={"last_reviewed": "2025-01-01", "review_cycle_days": "180"}),
    )
    assert "PB014" in codes(findings)
    assert all(not finding.is_error for finding in findings)


def test_review_due_soon_warns(tmp_path: Path):
    findings = _findings(
        tmp_path,
        make_text(meta={"last_reviewed": "2026-07-01", "review_cycle_days": "180"}),
    )
    assert "PB015" in codes(findings)


def test_future_review_date_warns(tmp_path: Path):
    findings = _findings(tmp_path, make_text(meta={"last_reviewed": "2027-01-01"}))
    assert "PB019" in codes(findings)


# ----------------------------------------------------------- cross-file rules


def test_duplicate_id_across_pack_is_an_error(tmp_path: Path):
    write(tmp_path, make_text(), name="IR-005-a.md")
    write(tmp_path, make_text(), name="IR-005-b.md")
    playbooks, _ = load_pack([tmp_path])
    findings = validate_pack(playbooks, as_of=AS_OF)
    assert "PB017" in codes(findings)


def test_unresolved_cross_reference_is_an_error(tmp_path: Path):
    write(tmp_path, make_text(extra_body="Escalate per [[IR-999]]."))
    playbooks, _ = load_pack([tmp_path])
    findings = validate_pack(playbooks, as_of=AS_OF)
    assert "PB018" in codes(findings)


def test_resolved_cross_reference_is_accepted(tmp_path: Path):
    write(tmp_path, make_text(extra_body="Escalate per [[IR-006]]."), name="IR-005-a.md")
    write(tmp_path, make_text(meta={"id": "IR-006"}), name="IR-006-b.md")
    playbooks, _ = load_pack([tmp_path])
    findings = validate_pack(playbooks, as_of=AS_OF)
    assert "PB018" not in codes(findings)


# ----------------------------------------------------------------------- index


def test_index_contains_every_playbook():
    playbooks, _ = load_pack([PACK])
    document = build_index(playbooks)
    for playbook in playbooks:
        assert f"| {playbook.meta('id')} |" in document
    assert "**Playbooks:** 4" in document


def test_index_is_deterministic():
    playbooks, _ = load_pack([PACK])
    first = build_index(playbooks)
    second = build_index(list(reversed(playbooks)))
    assert first == second


def test_index_reports_csf_coverage():
    playbooks, _ = load_pack([PACK])
    document = build_index(playbooks)
    assert "**CSF 2.0 functions with no playbook:** none" in document


def test_index_escapes_pipes_in_titles(tmp_path: Path):
    write(tmp_path, make_text(meta={"title": "Mail | Web | Endpoint"}))
    playbooks, _ = load_pack([tmp_path])
    document = build_index(playbooks)
    assert "Mail \\| Web \\| Endpoint" in document


# ------------------------------------------------------------------------- CLI


def test_cli_validate_clean_pack_returns_zero(capsys):
    assert main(["validate", str(PACK), "--as-of", "2026-12-19"]) == 0
    assert "4 playbook(s) checked" in capsys.readouterr().out


def test_cli_validate_broken_pack_returns_one(tmp_path: Path):
    write(tmp_path, make_text(extra_body="TODO"))
    assert main(["validate", str(tmp_path), "--as-of", "2026-12-19"]) == 1


def test_cli_strict_turns_warnings_into_failure(tmp_path: Path):
    write(tmp_path, make_text(meta={"last_reviewed": "2025-01-01"}))
    assert main(["validate", str(tmp_path), "--as-of", "2026-12-19"]) == 0
    assert main(["validate", str(tmp_path), "--as-of", "2026-12-19", "--strict"]) == 1


def test_cli_validate_missing_path_returns_two(tmp_path: Path):
    assert main(["validate", str(tmp_path / "nope")]) == 2


def test_cli_index_writes_and_check_passes(tmp_path: Path):
    output = tmp_path / "docs" / "INDEX.md"
    assert main(["index", str(PACK), "-o", str(output)]) == 0
    assert output.exists()
    assert main(["index", str(PACK), "-o", str(output), "--check"]) == 0


def test_cli_index_check_detects_stale_file(tmp_path: Path):
    output = tmp_path / "INDEX.md"
    main(["index", str(PACK), "-o", str(output)])
    output.write_text("stale content\n", encoding="utf-8")
    assert main(["index", str(PACK), "-o", str(output), "--check"]) == 1


def test_cli_index_refuses_invalid_pack(tmp_path: Path):
    write(tmp_path, make_text(extra_body="TODO"))
    output = tmp_path / "INDEX.md"
    assert main(["index", str(tmp_path), "-o", str(output)]) == 1
    assert not output.exists()
