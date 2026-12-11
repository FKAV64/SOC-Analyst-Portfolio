"""Command-line interface for logan."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Sequence

from logan.parser import LogEvent, parse_log
from logan.report import (
    format_text_report,
    generate_html_report,
    generate_json_report,
)
from logan.rules import (
    Alert,
    check_brute_force,
    check_off_hours_login,
    check_password_spray,
    check_root_or_invalid_user,
    check_success_after_failure,
)


def build_parser() -> argparse.ArgumentParser:
    """Build and return the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="logan",
        description="Analyze Linux OpenSSH auth.log files for suspicious activity.",
    )
    # deine subcommands for the CLI
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Parse an auth.log file and run all detection rules.",
    )
    analyze_parser.add_argument(
        "logfile",
        type=Path,
        help="Path to the auth.log file to analyze.",
    )
    analyze_parser.add_argument(
        "--brute-threshold",
        type=int,
        default=5,
        help="R1: failures from one IP to trigger brute-force alert (default: %(default)s).",
    )
    analyze_parser.add_argument(
        "--brute-window",
        type=int,
        default=600,
        help="R1: sliding window in seconds for brute force (default: %(default)s).",
    )
    analyze_parser.add_argument(
        "--saf-threshold",
        type=int,
        default=3,
        help="R2: failures before a success from the same IP (default: %(default)s).",
    )
    analyze_parser.add_argument(
        "--saf-window",
        type=int,
        default=900,
        help="R2: sliding window in seconds for success-after-failure (default: %(default)s).",
    )
    analyze_parser.add_argument(
        "--spray-threshold",
        type=int,
        default=5,
        help="R3: distinct usernames tried from one IP for spray alert (default: %(default)s).",
    )
    analyze_parser.add_argument(
        "--spray-window",
        type=int,
        default=600,
        help="R3: sliding window in seconds for password spray (default: %(default)s).",
    )
    analyze_parser.add_argument(
        "--root-threshold",
        type=int,
        default=3,
        help="R4: failed root or invalid-user attempts from one IP (default: %(default)s).",
    )
    analyze_parser.add_argument(
        "--start-hour",
        type=int,
        default=6,
        help="R5: start of normal business hours 0-23 (default: %(default)s).",
    )
    analyze_parser.add_argument(
        "--end-hour",
        type=int,
        default=20,
        help="R5: end of normal business hours 0-23 (default: %(default)s).",
    )
    analyze_parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write report to .txt, .json, or .html; format is inferred from the extension.",
    )

    return parser


def run_analysis(events: Sequence[LogEvent], args: argparse.Namespace) -> list[Alert]:
    """Run all five detection rules using thresholds from parsed CLI arguments."""
    alerts: list[Alert] = []
    alerts.extend(
        check_brute_force(
            events,
            threshold=args.brute_threshold,
            window_seconds=args.brute_window,
        )
    )
    alerts.extend(
        check_success_after_failure(
            events,
            failure_threshold=args.saf_threshold,
            window_seconds=args.saf_window,
        )
    )
    alerts.extend(
        check_password_spray(
            events,
            threshold=args.spray_threshold,
            window_seconds=args.spray_window,
        )
    )
    alerts.extend(
        check_root_or_invalid_user(
            events,
            threshold=args.root_threshold,
        )
    )
    alerts.extend(
        check_off_hours_login(
            events,
            start_hour=args.start_hour,
            end_hour=args.end_hour,
        )
    )
    return alerts


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point. Returns 0 on success or 1 on input errors."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "analyze":
        if not args.logfile.is_file():
            print(f"Error: log file not found: {args.logfile}", file=sys.stderr)
            return 1

        output_format = None
        if args.output is not None:
            output_format = args.output.suffix.lower()
            if output_format not in {".txt", ".json", ".html"}:
                extension = args.output.suffix or "(none)"
                print(
                    f"Error: unsupported output extension '{extension}'; "
                    "expected .txt, .json, or .html",
                    file=sys.stderr,
                )
                return 1

        with args.logfile.open("r", encoding="utf-8", errors="replace") as fh:
            events, unparsed_count = parse_log(fh)

        alerts = run_analysis(events, args)

        if output_format == ".json":
            rendered = generate_json_report(
                alerts,
                parsed_count=len(events),
                unparsed_count=unparsed_count,
                source=str(args.logfile),
            )
        elif output_format == ".html":
            rendered = generate_html_report(
                alerts,
                parsed_count=len(events),
                unparsed_count=unparsed_count,
                source=str(args.logfile),
            )
        else:
            rendered = format_text_report(
                alerts,
                parsed_count=len(events),
                unparsed_count=unparsed_count,
            )

        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        else:
            print(rendered)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
