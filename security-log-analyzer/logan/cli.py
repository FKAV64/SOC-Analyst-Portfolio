"""Command-line interface for logan."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Sequence

from logan.parser import LogEvent, parse_log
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

        with args.logfile.open("r", encoding="utf-8", errors="replace") as fh:
            events, unparsed_count = parse_log(fh)

        alerts = run_analysis(events, args)
        print(f"Parsed events: {len(events)} | Unparsed lines: {unparsed_count} | Alerts: {len(alerts)}")
        for alert in alerts:
            print(
                f"[{alert.severity}] {alert.rule_id} | {alert.src_ip} | "
                f"{alert.first_seen} -> {alert.last_seen} ({len(alert.evidence)} event(s))"
            )
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
