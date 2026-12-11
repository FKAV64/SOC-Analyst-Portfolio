"""Unit tests for logan CLI flag parsing and rule wiring."""

import json
from pathlib import Path

from logan.cli import build_parser, main, run_analysis
from logan.parser import parse_log


def test_cli_default_thresholds_match_rules() -> None:
    """Verify default CLI flag values match the rule defaults."""
    parser = build_parser()
    args = parser.parse_args(["analyze", "dummy.log"])

    assert args.command == "analyze"
    assert args.logfile == Path("dummy.log")
    assert args.brute_threshold == 5
    assert args.brute_window == 600
    assert args.saf_threshold == 3
    assert args.saf_window == 900
    assert args.spray_threshold == 5
    assert args.spray_window == 600
    assert args.root_threshold == 3
    assert args.start_hour == 6
    assert args.end_hour == 20
    assert args.output is None


def test_cli_flags_override_rule_thresholds(tmp_path: Path) -> None:
    """Positive & negative check: 2 failures miss default R1=5, but trigger --brute-threshold 2."""
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "\n".join(
            [
                "Jan 15 10:00:00 server sshd[100]: Failed password for analyst from 192.0.2.10 port 22 ssh2",
                "Jan 15 10:01:00 server sshd[101]: Failed password for analyst from 192.0.2.10 port 22 ssh2",
            ]
        ),
        encoding="utf-8",
    )

    with log_file.open("r", encoding="utf-8") as fh:
        events, _ = parse_log(fh)

    parser = build_parser()

    default_args = parser.parse_args(["analyze", str(log_file)])
    assert [a.rule_id for a in run_analysis(events, default_args)] == []

    custom_args = parser.parse_args(["analyze", str(log_file), "--brute-threshold", "2"])
    custom_alerts = run_analysis(events, custom_args)
    assert [a.rule_id for a in custom_alerts] == ["R1"]


def test_cli_spray_and_off_hours_flags_override_defaults(tmp_path: Path)-> None: # tmp_path provides a temporary directory for test files
    """Verify --spray-threshold and --start-hour/--end-hour flags control R3 and R5."""
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "\n".join(
            [
                "Jan 15 07:15:00 server sshd[100]: Failed password for user1 from 192.0.2.50 port 22 ssh2",
                "Jan 15 07:16:00 server sshd[101]: Failed password for user2 from 192.0.2.50 port 22 ssh2",
                "Jan 15 07:17:00 server sshd[102]: Accepted password for analyst from 192.0.2.99 port 22 ssh2",
            ]
        ),
        encoding="utf-8",
    )

    with log_file.open("r", encoding="utf-8") as fh:
        events, _ = parse_log(fh)

    parser = build_parser()

    default_args = parser.parse_args(["analyze", str(log_file)])
    assert run_analysis(events, default_args) == []

    custom_args = parser.parse_args(
        ["analyze", str(log_file), "--spray-threshold", "2", "--start-hour", "8", "--end-hour", "17"]
    )
    alerts = run_analysis(events, custom_args)
    assert sorted(a.rule_id for a in alerts) == ["R3", "R5"]


def test_main_missing_file_returns_nonzero(tmp_path: Path, capsys) -> None:# capsys fixture captures stdout/stderr for testing
    """Negative test: missing log file exits cleanly with status 1."""
    missing = tmp_path / "missing.log"
    exit_code = main(["analyze", str(missing)])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "not found" in captured.err


def test_main_analyzes_sample_file_successfully(tmp_path: Path, capsys) -> None:
    """Positive test: main() runs end-to-end on a valid log file and prints alerts."""
    log_file = tmp_path / "sample.log"
    log_file.write_text(
        "\n".join(
            [
                "Jan 15 03:00:00 server sshd[1]: Failed password for root from 192.0.2.15 port 22 ssh2",
                "Jan 15 03:01:00 server sshd[2]: Failed password for root from 192.0.2.15 port 22 ssh2",
                "Jan 15 03:02:00 server sshd[3]: Failed password for root from 192.0.2.15 port 22 ssh2",
            ]
        ),
        encoding="utf-8",
    )

    exit_code = main(["analyze", str(log_file), "--root-threshold", "3"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "Parsed events: 3" in captured.out
    assert "R4" in captured.out


def test_main_json_output_file(tmp_path: Path) -> None:
    """Verify a .json output path writes a parseable JSON report."""
    log_file = tmp_path / "sample.log"
    log_file.write_text(
        "\n".join(
            [
                "Jan 15 03:00:00 server sshd[1]: Failed password for root from 192.0.2.15 port 22 ssh2",
                "Jan 15 03:01:00 server sshd[2]: Failed password for root from 192.0.2.15 port 22 ssh2",
                "Jan 15 03:02:00 server sshd[3]: Failed password for root from 192.0.2.15 port 22 ssh2",
            ]
        ),
        encoding="utf-8",
    )

    out_file = tmp_path / "report.json"
    exit_code = main(["analyze", str(log_file), "--output", str(out_file)])

    assert exit_code == 0
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["summary"]["total_alerts"] == 1
    assert payload["alerts"][0]["rule_id"] == "R4"


def test_main_html_output_file(tmp_path: Path) -> None:
    """Verify a .html output path writes a complete HTML report file."""
    log_file = tmp_path / "sample.log"
    out_file = tmp_path / "reports" / "report.html"
    log_file.write_text(
        "\n".join(
            [
                "Jan 15 03:00:00 server sshd[1]: Failed password for root from 192.0.2.15 port 22 ssh2",
                "Jan 15 03:01:00 server sshd[2]: Failed password for root from 192.0.2.15 port 22 ssh2",
                "Jan 15 03:02:00 server sshd[3]: Failed password for root from 192.0.2.15 port 22 ssh2",
            ]
        ),
        encoding="utf-8",
    )

    exit_code = main(["analyze", str(log_file), "--output", str(out_file)])

    assert exit_code == 0
    assert out_file.is_file()
    html_content = out_file.read_text(encoding="utf-8")
    assert "T1110" in html_content
    assert "Per-IP Timeline" in html_content


def test_main_text_output_file(tmp_path: Path) -> None:
    """Verify a .txt output path writes the summarized text report."""
    log_file = tmp_path / "sample.log"
    out_file = tmp_path / "report.txt"
    log_file.write_text(
        "Jan 15 03:00:00 server sshd[1]: Failed password for root from 192.0.2.15 port 22 ssh2",
        encoding="utf-8",
    )

    exit_code = main(["analyze", str(log_file), "--output", str(out_file)])

    assert exit_code == 0
    assert "Parsed events: 1" in out_file.read_text(encoding="utf-8")


def test_main_output_extension_is_case_insensitive(tmp_path: Path) -> None:
    """Verify output format inference accepts uppercase extensions."""
    log_file = tmp_path / "sample.log"
    out_file = tmp_path / "report.JSON"
    log_file.write_text(
        "Jan 15 03:00:00 server sshd[1]: Failed password for root from 192.0.2.15 port 22 ssh2",
        encoding="utf-8",
    )

    exit_code = main(["analyze", str(log_file), "--output", str(out_file)])

    assert exit_code == 0
    assert json.loads(out_file.read_text(encoding="utf-8"))["summary"]["parsed_events"] == 1


def test_main_rejects_missing_or_unsupported_output_extension(tmp_path: Path, capsys) -> None:
    """Verify missing and unsupported output extensions return a clear error."""
    log_file = tmp_path / "sample.log"
    log_file.write_text(
        "Jan 15 03:00:00 server sshd[1]: Failed password for root from 192.0.2.15 port 22 ssh2",
        encoding="utf-8",
    )

    for output_name in ("report", "report.md"):
        exit_code = main(["analyze", str(log_file), "--output", str(tmp_path / output_name)])
        captured = capsys.readouterr()

        assert exit_code == 1
        assert "unsupported output extension" in captured.err
        assert "expected .txt, .json, or .html" in captured.err
