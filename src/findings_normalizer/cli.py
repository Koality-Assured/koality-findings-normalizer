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
from typing import Any, Sequence

from findings_normalizer import __version__
from findings_normalizer.dedupe import dedupe_envelope_with_stats
from findings_normalizer.packs import PackError
from findings_normalizer.parsers.checkov import CHECKOV_DIALECT, parse_checkov_text
from findings_normalizer.parsers.grype import GRYPE_DIALECT, parse_grype_text
from findings_normalizer.parsers.noir import NOIR_DIALECT, parse_noir_text
from findings_normalizer.parsers.sarif import (
    SARIF_DIALECT,
    ParseError,
    parse_sarif_text,
)
from findings_normalizer.parsers.semgrep import SEMGREP_DIALECT, parse_semgrep_text
from findings_normalizer.parsers.trivy import TRIVY_DIALECT, parse_trivy_text
from findings_normalizer.schema import (
    build_envelope,
    normalize_rfc3339_utc,
    serialize_envelope,
    strict_json_loads,
    validate_envelope,
)

EXIT_OK = 0
EXIT_USAGE_ERROR = 2
EXIT_INPUT_ERROR = 3
MULTI_PACK_NAME = "multi"
MULTI_PACK_VERSION = "0.1.0"
EXT_NORMALIZER_PACKS = "ext_normalizer_packs"

_PARSERS = {
    SARIF_DIALECT: parse_sarif_text,
    SEMGREP_DIALECT: parse_semgrep_text,
    TRIVY_DIALECT: parse_trivy_text,
    CHECKOV_DIALECT: parse_checkov_text,
    GRYPE_DIALECT: parse_grype_text,
    NOIR_DIALECT: parse_noir_text,
}
SUPPORTED_DIALECTS = tuple(_PARSERS.keys())


def _read_input(path_arg: str) -> str:
    """Read UTF-8 input from file path or binary stdin ('-')."""
    if path_arg == "-":
        buf = getattr(sys.stdin, "buffer", None)
        if buf is not None:
            return buf.read().decode("utf-8")
        return sys.stdin.read()
    path = Path(path_arg)
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Input file not found: {path_arg}")
    return path.read_text(encoding="utf-8")


def _write_output(path_arg: str | None, content: str) -> None:
    """Write deterministic raw UTF-8 LF output to file path or binary stdout."""
    normalized = content.replace("\r\n", "\n")
    if path_arg is None or path_arg == "-":
        buf = getattr(sys.stdout, "buffer", None)
        if buf is not None:
            buf.write(normalized.encode("utf-8"))
            buf.flush()
        else:
            sys.stdout.write(normalized)
            sys.stdout.flush()
        return
    out_path = Path(path_arg)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(normalized)


def _is_option_token(token: str) -> bool:
    """Return True if token looks like a CLI option rather than a file path or '-'."""
    return token != "-" and token.startswith("-")


def _extract_in_specs(
    argv: Sequence[str],
) -> tuple[list[tuple[str, str | None]], list[str], str | None]:
    """Extract repeatable ``--in <dialect> [file]`` specs while preserving remaining args."""
    in_specs: list[tuple[str, str | None]] = []
    remaining: list[str] = []
    idx = 0
    total = len(argv)
    while idx < total:
        token = argv[idx]
        if token == "--":
            remaining.extend(argv[idx:])
            break
        if token == "--in":
            if idx + 1 >= total or _is_option_token(argv[idx + 1]):
                return [], [], "option --in requires a dialect argument"
            dialect = argv[idx + 1]
            idx += 2
            paired_path: str | None = None
            if idx < total and not _is_option_token(argv[idx]):
                paired_path = argv[idx]
                idx += 1
            in_specs.append((dialect, paired_path))
            continue
        if token.startswith("--in="):
            dialect = token.split("=", 1)[1]
            idx += 1
            paired_path = None
            if idx < total and not _is_option_token(argv[idx]):
                paired_path = argv[idx]
                idx += 1
            in_specs.append((dialect, paired_path))
            continue
        remaining.append(token)
        idx += 1
    return in_specs, remaining, None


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
            "Normalize one or more scanner outputs into deterministic findings envelope v0 JSON. "
            "Pass multiple '--in <dialect> <file>' pairs to merge into a single envelope. "
            "Use 'koality-normalizer validate <file>' to validate an envelope against the frozen v0 schema."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "input_pos",
        nargs="?",
        help="Path to scanner output file ('-' for stdin) for single-input mode.",
    )
    parser.add_argument(
        "--in-file",
        dest="input_flag",
        default=None,
        help="Alternative flag to specify input file path ('-' for stdin) for single-input mode.",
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
    parser.add_argument(
        "--dedupe",
        dest="dedupe",
        action="store_true",
        help=(
            "Collapse exact within-run duplicates keyed on "
            "(scanner.name, rule_id, rule_version, normalized location, evidence_hash). "
            "Cross-scanner dedupe is strictly off at v0."
        ),
    )
    in_specs, remaining_argv, extract_error = _extract_in_specs(argv)
    if extract_error is not None:
        parser.error(extract_error)

    args = parser.parse_args(remaining_argv)

    if not in_specs:
        parser.error("the following arguments are required: --in")

    for dialect, _ in in_specs:
        if dialect not in _PARSERS:
            choices = ", ".join(repr(d) for d in SUPPORTED_DIALECTS)
            parser.error(
                f"argument --in: invalid choice: {dialect!r} (choose from {choices})"
            )

    resolved_inputs: list[tuple[str, str]] = []
    if len(in_specs) == 1:
        dialect, paired_path = in_specs[0]
        if paired_path is not None and (args.input_pos or args.input_flag):
            print(
                "error: specify input file once per --in (do not combine with extra positional or --in-file)",
                file=sys.stderr,
            )
            return EXIT_USAGE_ERROR
        if args.input_pos and args.input_flag:
            print(
                "error: specify input file either positionally or via --in-file, not both",
                file=sys.stderr,
            )
            return EXIT_USAGE_ERROR
        input_path = (
            paired_path
            if paired_path is not None
            else (args.input_pos if args.input_pos is not None else args.input_flag)
        )
        if input_path is None:
            print("error: missing input file (use '-' for stdin)", file=sys.stderr)
            return EXIT_USAGE_ERROR
        resolved_inputs.append((dialect, input_path))
    else:
        if args.input_pos or args.input_flag:
            print(
                "error: when passing multiple --in flags, pair each --in with its own input file",
                file=sys.stderr,
            )
            return EXIT_USAGE_ERROR
        stdin_count = 0
        for dialect, paired_path in in_specs:
            if paired_path is None:
                print(
                    f"error: missing input file for '--in {dialect}'",
                    file=sys.stderr,
                )
                return EXIT_USAGE_ERROR
            if paired_path == "-":
                stdin_count += 1
            resolved_inputs.append((dialect, paired_path))
        if stdin_count > 1:
            print("error: stdin ('-') may only be used once", file=sys.stderr)
            return EXIT_USAGE_ERROR

    ingested_at: str | None = None
    if args.ingested_at is not None:
        try:
            ingested_at = normalize_rfc3339_utc(args.ingested_at)
        except ValueError as exc:
            print(f"error: invalid --ingested-at timestamp: {exc}", file=sys.stderr)
            return EXIT_USAGE_ERROR

    parsed_envelopes: list[dict[str, Any]] = []
    for dialect, input_path in resolved_inputs:
        try:
            raw_text = _read_input(input_path)
        except FileNotFoundError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_USAGE_ERROR
        except (OSError, UnicodeDecodeError) as exc:
            print(f"error: failed to read input: {exc}", file=sys.stderr)
            return EXIT_INPUT_ERROR

        parse_fn = _PARSERS[dialect]
        try:
            parsed_envelopes.append(
                parse_fn(
                    raw_text,
                    repo_root=args.repo_root,
                    ingested_at=ingested_at,
                )
            )
        except (ParseError, PackError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_INPUT_ERROR

    if len(parsed_envelopes) == 1:
        envelope = parsed_envelopes[0]
    else:
        merged_findings: list[dict[str, Any]] = []
        packs_seen: dict[tuple[str, str], dict[str, str]] = {}
        for env in parsed_envelopes:
            merged_findings.extend(env["findings"])
            pack_info = env["pack"]
            pack_key = (pack_info["name"], pack_info["version"])
            packs_seen[pack_key] = {
                "name": pack_info["name"],
                "version": pack_info["version"],
            }
        envelope = build_envelope(
            pack_name=MULTI_PACK_NAME,
            pack_version=MULTI_PACK_VERSION,
            findings=merged_findings,
        )
        envelope[EXT_NORMALIZER_PACKS] = [packs_seen[key] for key in sorted(packs_seen)]

    if args.dedupe:
        try:
            envelope, stats = dedupe_envelope_with_stats(
                envelope,
                repo_root=args.repo_root,
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_INPUT_ERROR
        print(
            f"dedupe: input={stats.input_count} removed={stats.removed} kept={stats.kept}",
            file=sys.stderr,
        )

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
