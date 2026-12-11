"""Unit tests for logan report generation (text, JSON, HTML)."""

import json

from logan.report import (
    format_text_report,
    generate_html_report,
    generate_json_report,
)
from logan.rules import Alert


def _sample_alerts() -> list[Alert]:
    return [
        Alert(
            rule_id="R1",
            severity="Low",
            src_ip="198.51.100.22",
            first_seen="Jan 15 03:21:00",
            last_seen="Jan 15 03:21:20",
            evidence=["Jan 15 03:21:00 server sshd[10]: Failed password for root from 198.51.100.22 port 22 ssh2"],
        ),
        Alert(
            rule_id="R2",
            severity="High",
            src_ip="203.0.113.45",
            first_seen="Jan 15 10:15:00",
            last_seen="Jan 15 10:15:30",
            evidence=[
                "Jan 15 10:15:00 server sshd[20]: Failed password for analyst from 203.0.113.45 port 22 ssh2",
                "Jan 15 10:15:30 server sshd[21]: Accepted password for analyst from 203.0.113.45 port 22 ssh2",
            ],
        ),
    ]


def test_format_text_report_includes_rule_name_and_no_braces() -> None:
    """Verify text report shows human-readable rule name and MITRE tag cleanly."""
    text = format_text_report(_sample_alerts(), parsed_count=10, unparsed_count=2)

    assert "Parsed events: 10 | Unparsed lines: 2 | Alerts: 2" in text
    assert "R2 - Success After Failure [T1110]" in text
    assert "R1 - Brute Force [T1110.001]" in text
    assert "{" not in text
    assert "}" not in text
    # High severity appears before Low severity
    assert text.index("[High]") < text.index("[Low]")


def test_json_report_contains_summary_and_alerts() -> None:
    """Positive test: JSON output contains valid summary and ordered alert records."""
    raw_json = generate_json_report(_sample_alerts(), parsed_count=12, unparsed_count=3, source="sample.log")
    data = json.loads(raw_json)

    assert data["source"] == "sample.log"
    assert data["summary"]["parsed_events"] == 12
    assert data["summary"]["unparsed_lines"] == 3
    assert data["summary"]["total_alerts"] == 2
    assert data["summary"]["unique_source_ips"] == 2
    assert data["summary"]["severity_counts"] == {"High": 1, "Medium": 0, "Low": 1}

    assert len(data["alerts"]) == 2
    assert data["alerts"][0]["rule_id"] == "R2"
    assert data["alerts"][0]["rule_name"] == "Success After Failure"
    assert data["alerts"][0]["mitre_attack"] == "T1110"
    assert data["alerts"][1]["rule_id"] == "R1"
    assert data["alerts"][1]["mitre_attack"] == "T1110.001"


def test_json_report_empty_alerts() -> None:
    """Negative/edge test: zero alerts still produces valid JSON summary."""
    raw_json = generate_json_report([], parsed_count=5, unparsed_count=0, source="clean.log")
    data = json.loads(raw_json)

    assert data["summary"]["total_alerts"] == 0
    assert data["summary"]["severity_counts"] == {"High": 0, "Medium": 0, "Low": 0}
    assert data["alerts"] == []


def test_html_report_sections_and_mitre_tag() -> None:
    """Positive test: HTML report renders summary, severity groups, per-IP timeline, and T1110."""
    html_out = generate_html_report(_sample_alerts(), parsed_count=15, unparsed_count=2, source="samples/sample.log")

    assert "<!DOCTYPE html>" in html_out
    assert "<h2>Summary</h2>" in html_out
    assert "<h2>Alerts by Severity</h2>" in html_out
    assert "<h2>Per-IP Timeline</h2>" in html_out
    assert "T1110" in html_out
    assert "Success After Failure" in html_out
    assert "Brute Force" in html_out
    assert "203.0.113.45" in html_out
    assert "198.51.100.22" in html_out


def test_html_report_escapes_html_characters() -> None:
    """Negative/security test: untrusted log content is HTML-escaped to prevent XSS."""
    malicious_alert = Alert(
        rule_id="R4",
        severity="Medium",
        src_ip="192.0.2.99",
        first_seen="Jan 15 03:00:00",
        last_seen="Jan 15 03:00:00",
        evidence=["Jan 15 03:00:00 server sshd[1]: Invalid user <script>alert(1)</script> from 192.0.2.99 port 22"],
    )

    html_out = generate_html_report([malicious_alert], parsed_count=1, unparsed_count=0)

    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out


def test_html_report_empty_alerts() -> None:
    """Negative/edge test: HTML report renders cleanly when there are no alerts."""
    html_out = generate_html_report([], parsed_count=4, unparsed_count=1)

    assert "No alerts detected." in html_out
    assert "No suspicious IPs observed." in html_out
