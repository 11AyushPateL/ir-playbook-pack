"""Command line interface for the incident response playbook pack."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from datetime import date
from pathlib import Path

from .index import build_index
from .model import PlaybookError, load_pack
from .rules import summarise, validate_pack

EPILOG = (
    "Exit codes: 0 = clean, 1 = errors found (or --check mismatch), 2 = usage or IO error."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ir-playbooks",
        description=(
            "Validate incident response playbooks against a fixed schema and generate "
            "a deterministic index. No third-party dependencies."
        ),
        epilog=EPILOG,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    validate = sub.add_parser("validate", help="Check playbooks against the schema.")
    validate.add_argument("paths", nargs="+", help="Playbook files or directories.")
    validate.add_argument(
        "--as-of",
        dest="as_of",
        default=None,
        help="Evaluate review freshness as of this date (YYYY-MM-DD, default: today).",
    )
    validate.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings as errors (use this once the pack is mature).",
    )
    validate.add_argument("--quiet", action="store_true", help="Print errors only.")

    index = sub.add_parser("index", help="Generate the Markdown index.")
    index.add_argument("paths", nargs="+", help="Playbook files or directories.")
    index.add_argument("-o", "--output", required=True, help="Where to write the index.")
    index.add_argument(
        "--check",
        action="store_true",
        help="Do not write; exit 1 if the existing index is out of date.",
    )
    return parser


def _resolve_date(raw: str | None) -> date:
    if raw is None:
        return date.today()
    return date.fromisoformat(raw)


def _run_validate(args: argparse.Namespace) -> int:
    try:
        as_of = _resolve_date(args.as_of)
        playbooks, parse_errors = load_pack(args.paths)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    for error in parse_errors:
        print(f"ERROR   PB001 {error}", file=sys.stderr)

    findings = validate_pack(playbooks, as_of=as_of)
    for finding in findings:
        if args.quiet and not finding.is_error:
            continue
        stream = sys.stderr if finding.is_error else sys.stdout
        print(finding, file=stream)

    errors, warnings = summarise(findings)
    errors += len(parse_errors)

    print(
        f"{len(playbooks)} playbook(s) checked as of {as_of.isoformat()}: "
        f"{errors} error(s), {warnings} warning(s)"
    )

    if errors:
        return 1
    if args.strict and warnings:
        return 1
    return 0


def _run_index(args: argparse.Namespace) -> int:
    try:
        playbooks, parse_errors = load_pack(args.paths)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if parse_errors:
        for error in parse_errors:
            print(f"error: {error}", file=sys.stderr)
        print("error: refusing to index a pack with unparseable playbooks", file=sys.stderr)
        return 2

    findings = validate_pack(playbooks)
    errors, _ = summarise(findings)
    if errors:
        print(
            f"error: {errors} validation error(s); fix them before generating the index",
            file=sys.stderr,
        )
        return 1

    document = build_index(playbooks)
    output = Path(args.output)

    if args.check:
        if not output.exists():
            print(f"error: {output} does not exist; run without --check", file=sys.stderr)
            return 1
        existing = output.read_text(encoding="utf-8")
        if existing != document:
            print(
                f"error: {output} is out of date; regenerate it with 'ir-playbooks index'",
                file=sys.stderr,
            )
            return 1
        print(f"{output} is up to date ({len(playbooks)} playbook(s))")
        return 0

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(document, encoding="utf-8")
    print(f"wrote {output} ({len(playbooks)} playbook(s))")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "validate":
            return _run_validate(args)
        return _run_index(args)
    except PlaybookError as exc:  # pragma: no cover - defensive
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
