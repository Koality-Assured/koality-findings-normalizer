"""CLI tests: determinism, golden file match, validate subcommand, and exit codes."""

from __future__ import annotations

import io
import json
from pathlib import Path

from findings_normalizer.cli import (
    EXIT_INPUT_ERROR,
    EXIT_OK,
    EXIT_USAGE_ERROR,
    main,
)

TESTS_DIR = Path(__file__).resolve().parent
FIXTURES = TESTS_DIR / "fixtures"
GOLDEN = TESTS_DIR / "golden"


def test_cli_determinism_and_golden_file(tmp_path: Path) -> None:
    sarif_in = FIXTURES / "sarif_basic.sarif.json"
    out1 = tmp_path / "run1.json"
    out2 = tmp_path / "run2.json"

    rc1 = main(
        [
            "--in",
            "sarif-2.1.0",
            str(sarif_in),
            "--out",
            str(out1),
            "--repo-root",
            "/workspace",
        ]
    )
    rc2 = main(
        [
            "--in",
            "sarif-2.1.0",
            str(sarif_in),
            "--out",
            str(out2),
            "--repo-root",
            "/workspace",
        ]
    )
    assert rc1 == EXIT_OK
    assert rc2 == EXIT_OK

    bytes1 = out1.read_bytes()
    bytes2 = out2.read_bytes()
    assert bytes1 == bytes2
    assert b"\r\n" not in bytes1
    assert bytes1.endswith(b"\n")

    golden_path = GOLDEN / "sarif_basic.envelope.json"
    assert bytes1 == golden_path.read_bytes()

    # F8: all findings in the single run share the same run-level ingested_at.
    parsed = json.loads(bytes1.decode("utf-8"))
    ingested_values = {f["timestamps"]["ingested_at"] for f in parsed["findings"]}
    assert ingested_values == {"2026-12-28T12:01:30Z"}

    assert main(["validate", str(out1)]) == EXIT_OK


def test_cli_ingested_at_override_and_stdin_stdout(monkeypatch, capsys) -> None:
    sarif_text = (FIXTURES / "sarif_multirun.sarif.json").read_text(encoding="utf-8")
    monkeypatch.setattr("sys.stdin", io.StringIO(sarif_text))

    rc = main(
        [
            "--in",
            "sarif-2.1.0",
            "-",
            "--out",
            "-",
            "--ingested-at",
            "2026-12-28T15:00:00-05:00",
        ]
    )
    assert rc == EXIT_OK
    out = capsys.readouterr().out
    parsed = json.loads(out)
    assert len(parsed["findings"]) == 3
    for finding in parsed["findings"]:
        assert finding["timestamps"]["ingested_at"] == "2026-12-28T20:00:00Z"


def test_cli_in_file_flag(tmp_path: Path) -> None:
    out_path = tmp_path / "out.json"
    rc = main(
        [
            "--in",
            "sarif-2.1.0",
            "--in-file",
            str(FIXTURES / "sarif_uris.sarif.json"),
            "--repo-root",
            "/workspace",
            "--out",
            str(out_path),
        ]
    )
    assert rc == EXIT_OK
    assert main(["validate", str(out_path)]) == EXIT_OK


def test_cli_exit_code_3_on_malformed_and_strict_json_input(
    tmp_path: Path, capsys
) -> None:
    rc = main(
        [
            "--in",
            "sarif-2.1.0",
            str(FIXTURES / "sarif_malformed.sarif.json"),
            "--out",
            str(tmp_path / "unused.json"),
        ]
    )
    assert rc == EXIT_INPUT_ERROR
    assert capsys.readouterr().err

    # F6: NaN rejected on both normalize and validate.
    nan_env = tmp_path / "nan_envelope.json"
    nan_env.write_text('{"envelope_version": "0", "x": NaN}\n', encoding="utf-8")
    assert main(["validate", str(nan_env)]) == EXIT_INPUT_ERROR

    # F7: deeply nested JSON returns exit code 3 (RecursionError caught).
    deep_file = tmp_path / "deep.json"
    deep_file.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    assert main(["--in", "sarif-2.1.0", str(deep_file)]) == EXIT_INPUT_ERROR
    assert main(["validate", str(deep_file)]) == EXIT_INPUT_ERROR

    # F11: relative --repo-root returns exit code 3.
    assert (
        main(
            [
                "--in",
                "sarif-2.1.0",
                str(FIXTURES / "sarif_basic.sarif.json"),
                "--repo-root",
                "relative/path",
            ]
        )
        == EXIT_INPUT_ERROR
    )

    bad_env = tmp_path / "bad_envelope.json"
    bad_env.write_text('{"envelope_version": "0", "unexpected": 1}\n', encoding="utf-8")
    assert main(["validate", str(bad_env)]) == EXIT_INPUT_ERROR


def test_cli_exit_code_2_on_usage_errors(tmp_path: Path) -> None:
    assert (
        main(["--in", "sarif-2.1.0", str(tmp_path / "nope.sarif")]) == EXIT_USAGE_ERROR
    )
    assert main(["--in", "sarif-2.1.0"]) == EXIT_USAGE_ERROR
    sarif_in = str(FIXTURES / "sarif_basic.sarif.json")
    assert (
        main(["--in", "sarif-2.1.0", sarif_in, "--in-file", sarif_in])
        == EXIT_USAGE_ERROR
    )
    assert (
        main(["--in", "sarif-2.1.0", sarif_in, "--ingested-at", "not-a-timestamp"])
        == EXIT_USAGE_ERROR
    )
    try:
        main(["--in", "unknown-dialect", sarif_in])
        raise AssertionError("Expected SystemExit(2)")
    except SystemExit as exc:
        assert exc.code == EXIT_USAGE_ERROR
    assert main(["validate", str(tmp_path / "missing.json")]) == EXIT_USAGE_ERROR
