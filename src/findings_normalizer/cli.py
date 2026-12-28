"""CLI entrypoint for `koality-normalizer`.

Exit codes:
  0 — success (normalized output written, or envelope passed validation)
  2 — usage error (bad arguments, unsupported dialect, invalid timestamp, missing file)
  3 — malformed or unparseable input (or envelope schema validation failure)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from findings_normalizer import __version__
from findings_normalizer.packs import PackError
from findings_normalizer.parsers.checkov import CHECKOV_DIALECT, parse_checkov_text
from findings_normalizer.parsers.sarif import (
    SARIF_DIALECT,
    ParseError,
    parse_sarif_text,
)
from findings_normalizer.parsers.semgrep import SEMGREP_DIALECT, parse_semgrep_text
from findings_normalizer.parsers.trivy import TRIVY_DIALECT, parse_trivy_text
from findings_normalizer.schema import (
    normalize_rfc3339_utc,
    serialize_envelope,
    strict_json_loads,
    validate_envelope,
)

EXIT_OK = 0
EXIT_USAGE_ERROR = 2
EXIT_INPUT_ERROR = 3

_PARSERS = {
    SARIF_DIALECT: parse_sarif_text,
    SEMGREP_DIALECT: parse_semgrep_text,
    TRIVY_DIALECT: parse_trivy_text,
    CHECKOV_DIALECT: parse_checkov_text,
}
SUPPORTED_DIALECTS = tuple(_PARSERS.keys())


def _read_input(path_arg: str) -> str:
    """Read UTF-8 input from file path or stdin ('-')."""
    if path_arg == "-":
        return sys.stdin.read()
    path = Path(path_arg)
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Input file not found: {path_arg}")
    return path.read_text(encoding="utf-8")


def _write_output(path_arg: str | None, content: str) -> None:
    """Write deterministic LF UTF-8 output to file path or stdout."""
    if path_arg is None or path_arg == "-":
        sys.stdout.write(content)
        return
    out_path = Path(path_arg)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)


def _cmd_validate(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="koality-normalizer validate",
        description="Validate an envelope JSON file against the frozen v0 schema.",
    )
    parser.add_argument(
        "input_file",
        help="Path to envelope JSON file to validate ('-' for stdin).",
    )
    args = parser.parse_args(argv)

    try:
        raw_text = _read_input(args.input_file)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR
    except (OSError, UnicodeDecodeError) as exc:
        print(f"error: failed to read input: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    try:
        data = strict_json_loads(raw_text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        print(f"error: invalid JSON: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    errors = validate_envelope(data)
    if errors:
        for err in errors:
            print(f"schema error: {err}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    return EXIT_OK


def _cmd_normalize(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="koality-normalizer",
        description=(
            "Normalize scanner output into deterministic findings envelope v0 JSON. "
            "Use 'koality-normalizer validate <file>' to validate an envelope against the frozen v0 schema."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--in",
        dest="dialect",
        required=True,
        choices=SUPPORTED_DIALECTS,
        help="Input scanner output dialect.",
    )
    parser.add_argument(
        "input_pos",
        nargs="?",
        help="Path to scanner output file ('-' for stdin).",
    )
    parser.add_argument(
        "--in-file",
        dest="input_flag",
        default=None,
        help="Alternative flag to specify input file path ('-' for stdin).",
    )
    parser.add_argument(
        "--out",
        dest="output_file",
        default=None,
        help="Path to write envelope v0 JSON (defaults to stdout; '-' for stdout).",
    )
    parser.add_argument(
        "--repo-root",
        dest="repo_root",
        default=None,
        help="Absolute repository root prefix to strip from absolute file URIs/paths.",
    )
    parser.add_argument(
        "--ingested-at",
        dest="ingested_at",
        default=None,
        help=(
            "Explicit RFC 3339 UTC timestamp for timestamps.ingested_at. "
            "When omitted, derived deterministically from run scan_time or 1970-01-01T00:00:00Z."
        ),
    )
    args = parser.parse_args(argv)

    if args.input_pos and args.input_flag:
        print(
            "error: specify input file either positionally or via --in-file, not both",
            file=sys.stderr,
        )
        return EXIT_USAGE_ERROR

    input_path = args.input_pos if args.input_pos is not None else args.input_flag
    if input_path is None:
        print("error: missing input file (use '-' for stdin)", file=sys.stderr)
        return EXIT_USAGE_ERROR

    ingested_at: str | None = None
    if args.ingested_at is not None:
        try:
            ingested_at = normalize_rfc3339_utc(args.ingested_at)
        except ValueError as exc:
            print(f"error: invalid --ingested-at timestamp: {exc}", file=sys.stderr)
            return EXIT_USAGE_ERROR

    try:
        raw_text = _read_input(input_path)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR
    except (OSError, UnicodeDecodeError) as exc:
        print(f"error: failed to read input: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    parse_fn = _PARSERS[args.dialect]
    try:
        envelope = parse_fn(
            raw_text,
            repo_root=args.repo_root,
            ingested_at=ingested_at,
        )
    except (ParseError, PackError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    schema_errors = validate_envelope(envelope)
    if schema_errors:
        for err in schema_errors:
            print(f"internal schema error: {err}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    try:
        serialized = serialize_envelope(envelope)
    except ValueError as exc:
        print(f"internal serialization error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    try:
        _write_output(args.output_file, serialized)
    except OSError as exc:
        print(f"error: failed to write output: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    """Main CLI dispatcher."""
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "validate":
        return _cmd_validate(args[1:])
    return _cmd_normalize(args)


if __name__ == "__main__":
    sys.exit(main())
