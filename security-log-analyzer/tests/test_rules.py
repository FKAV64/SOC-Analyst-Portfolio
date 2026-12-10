"""Unit tests for logan detection rules."""

from logan.parser import LogEvent
from logan.rules import (
    check_brute_force,
    check_off_hours_login,
    check_root_or_invalid_user,
    check_success_after_failure,
    check_password_spray
)


def make_event(
    timestamp: str = "Jan 15 03:21:04",
    host: str = "server",
    process: str = "sshd[12345]",
    event_type: str = "failed_password",
    user: str | None = "root",
    src_ip: str | None = "192.168.1.100",
    port: int | None = 22,
    raw: str = "Jan 15 03:21:04 server sshd[12345]: Failed password for root from 192.168.1.100 port 22 ssh2",
) -> LogEvent:
    """Helper to quickly construct synthetic LogEvent objects for testing."""
    return LogEvent(
        timestamp=timestamp,
        host=host,
        process=process,
        event_type=event_type,
        user=user,
        src_ip=src_ip,
        port=port,
        raw=raw,
    )


# ===========================================================================
# R4: Root or Invalid User Tests
# ===========================================================================

def test_r4_root_attempts_triggers_alert() -> None:
    """Positive test: 3 failed attempts on root from one IP triggers an R4 alert."""
    events = [
        make_event(timestamp="Jan 15 03:21:01", user="root", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:21:05", user="root", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:21:10", user="root", event_type="failed_password"),
    ]

    alerts = check_root_or_invalid_user(events, threshold=3)

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_id == "R4"
    assert alert.severity == "Medium"
    assert alert.src_ip == "192.168.1.100"
    assert alert.first_seen == "Jan 15 03:21:01"
    assert alert.last_seen == "Jan 15 03:21:10"
    assert len(alert.evidence) == 3


def test_r4_invalid_user_attempts_triggers_alert() -> None:
    """Positive test: Probing non-existent accounts triggers an R4 alert."""
    events = [
        make_event(timestamp="Jan 15 03:20:00", user="admin", event_type="failed_password_invalid"),
        make_event(timestamp="Jan 15 03:20:02", user="test", event_type="invalid_user"),
        make_event(timestamp="Jan 15 03:20:05", user="guest", event_type="failed_password_invalid"),
    ]

    alerts = check_root_or_invalid_user(events, threshold=3)

    assert len(alerts) == 1
    assert alerts[0].rule_id == "R4"
    assert alerts[0].severity == "Medium"
    assert len(alerts[0].evidence) == 3


def test_r4_below_threshold_does_not_trigger() -> None:
    """Negative test: Attempts below the threshold should not trigger an alert."""
    events = [
        make_event(timestamp="Jan 15 03:21:01", user="root", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:21:05", user="root", event_type="failed_password"),
    ]

    alerts = check_root_or_invalid_user(events, threshold=3)
    assert len(alerts) == 0


def test_r4_normal_user_failures_do_not_trigger() -> None:
    """Negative test: Normal user password failures (e.g. analyst) are not R4 alerts."""
    events = [
        make_event(user="analyst", event_type="failed_password"),
        make_event(user="analyst", event_type="failed_password"),
        make_event(user="analyst", event_type="failed_password"),
        make_event(user="analyst", event_type="failed_password"),
    ]

    alerts = check_root_or_invalid_user(events, threshold=3)
    assert len(alerts) == 0


def test_r4_multiple_ips_split_counts_no_false_positive() -> None:
    """Negative test: Attempts split across different IPs must not aggregate together."""
    events = [
        make_event(src_ip="192.168.1.10", user="root", event_type="failed_password"),
        make_event(src_ip="192.168.1.10", user="root", event_type="failed_password"),
        make_event(src_ip="192.168.1.20", user="root", event_type="failed_password"),
        make_event(src_ip="192.168.1.20", user="root", event_type="failed_password"),
    ]

    # Neither IP reached threshold=3
    alerts = check_root_or_invalid_user(events, threshold=3)
    assert len(alerts) == 0


def test_r4_custom_threshold() -> None:
    """Verify threshold parameter is configurable."""
    events = [
        make_event(user="root", event_type="failed_password"),
        make_event(user="root", event_type="failed_password"),
    ]

    # With threshold=2, 2 events should trigger
    alerts = check_root_or_invalid_user(events, threshold=2)
    assert len(alerts) == 1


# ===========================================================================
# R5: Off-Hours Login Tests
# ===========================================================================

def test_r5_off_hours_password_login_triggers() -> None:
    """Positive test: Successful password login at 03:00 (outside 06-20) triggers R5."""
    events = [
        make_event(
            timestamp="Jan 15 03:21:04",
            user="analyst",
            src_ip="192.168.1.50",
            event_type="accepted_password",
        )
    ]

    alerts = check_off_hours_login(events)

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_id == "R5"
    assert alert.severity == "Medium"
    assert alert.src_ip == "192.168.1.50"
    assert alert.first_seen == "Jan 15 03:21:04"
    assert alert.last_seen == "Jan 15 03:21:04"
    assert len(alert.evidence) == 1


def test_r5_off_hours_publickey_login_triggers() -> None:
    """Positive test: Successful publickey login at 22:30 (outside 06-20) triggers R5."""
    events = [
        make_event(
            timestamp="Jan 15 22:30:00",
            user="deployer",
            src_ip="192.168.1.60",
            event_type="accepted_publickey",
        )
    ]

    alerts = check_off_hours_login(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "R5"


def test_r5_business_hours_login_does_not_trigger() -> None:
    """Negative test: Successful login during daytime (14:15) should not trigger."""
    events = [
        make_event(
            timestamp="Jan 15 14:15:00",
            user="analyst",
            src_ip="192.168.1.50",
            event_type="accepted_password",
        ),
        # Exactly at 06:00 (start boundary) is inside business hours
        make_event(
            timestamp="Jan 15 06:00:00",
            user="analyst",
            src_ip="192.168.1.50",
            event_type="accepted_password",
        ),
    ]

    alerts = check_off_hours_login(events)
    assert len(alerts) == 0


def test_r5_off_hours_failed_login_does_not_trigger() -> None:
    """Negative test: A failed login at 03:00 is NOT an off-hours SUCCESS alert."""
    events = [
        make_event(
            timestamp="Jan 15 03:21:04",
            user="analyst",
            src_ip="192.168.1.50",
            event_type="failed_password",
        )
    ]

    alerts = check_off_hours_login(events)
    assert len(alerts) == 0


def test_r5_custom_hours_configuration() -> None:
    """Verify custom business hours (e.g. 08:00 - 17:00)."""
    # 07:15 is inside default 06-20, but outside custom 08-17
    events = [
        make_event(
            timestamp="Jan 15 07:15:00",
            user="analyst",
            src_ip="192.168.1.50",
            event_type="accepted_password",
        )
    ]

    # Default hours (6 to 20): no alert
    assert len(check_off_hours_login(events)) == 0

    # Custom hours (8 to 17): should trigger alert
    alerts = check_off_hours_login(events, start_hour=8, end_hour=17)
    assert len(alerts) == 1


# ===========================================================================
# R1: Brute Force Tests
# ===========================================================================

def test_r1_brute_force_triggers_alert() -> None:
    """Positive test: 5 failures within 10 minutes from one IP triggers R1."""
    events = [
        make_event(timestamp="Jan 15 03:00:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:02:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:04:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:06:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:08:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
    ]

    alerts = check_brute_force(events, threshold=5, window_seconds=600)

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_id == "R1"
    assert alert.severity == "Low"
    assert alert.src_ip == "192.168.1.10"
    assert alert.first_seen == "Jan 15 03:00:00"
    assert alert.last_seen == "Jan 15 03:08:00"
    assert len(alert.evidence) == 5


def test_r1_failures_spread_across_time_do_not_trigger() -> None:
    """Negative test: 5 failures spread across 5 hours (outside window) should not trigger."""
    events = [
        make_event(timestamp="Jan 15 01:00:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 02:00:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:00:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 04:00:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 05:00:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
    ]

    alerts = check_brute_force(events, threshold=5, window_seconds=600)
    assert len(alerts) == 0


def test_r1_below_threshold_does_not_trigger() -> None:
    """Negative test: Only 4 failures within window when threshold is 5."""
    events = [
        make_event(timestamp="Jan 15 03:00:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:01:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:02:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:03:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
    ]

    alerts = check_brute_force(events, threshold=5, window_seconds=600)
    assert len(alerts) == 0


def test_r1_multiple_ips_separated() -> None:
    """Negative test: Failures from distinct IPs should not be combined."""
    events = [
        make_event(timestamp="Jan 15 03:00:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:01:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:02:00", src_ip="192.168.1.20", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:03:00", src_ip="192.168.1.20", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:04:00", src_ip="192.168.1.20", user="analyst", event_type="failed_password"),
    ]

    alerts = check_brute_force(events, threshold=5, window_seconds=600)
    assert len(alerts) == 0


def test_r1_no_duplicate_alert_for_single_burst() -> None:
    """Ensure an ongoing attack burst of 7 attempts only fires 1 alert (not 3)."""
    events = [
        make_event(timestamp="Jan 15 03:01:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:02:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:03:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:04:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:05:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:06:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:07:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
    ]

    alerts = check_brute_force(events, threshold=5, window_seconds=600)
    assert len(alerts) == 1


# ===========================================================================
# R2: Success After Failure Tests
# ===========================================================================

def test_r2_success_after_failure_triggers_high_alert() -> None:
    """Positive test: 3 failures followed by a successful password login within 15 min triggers R2."""
    events = [
        make_event(timestamp="Jan 15 03:00:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password", raw="fail1"),
        make_event(timestamp="Jan 15 03:01:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password", raw="fail2"),
        make_event(timestamp="Jan 15 03:02:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password", raw="fail3"),
        make_event(timestamp="Jan 15 03:04:00", src_ip="192.168.1.10", user="analyst", event_type="accepted_password", raw="success1"),
    ]

    alerts = check_success_after_failure(events, failure_threshold=3, window_seconds=900)

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_id == "R2"
    assert alert.severity == "High"
    assert alert.src_ip == "192.168.1.10"
    assert alert.first_seen == "Jan 15 03:00:00"
    assert alert.last_seen == "Jan 15 03:04:00"
    assert alert.evidence == ["fail1", "fail2", "fail3", "success1"]


def test_r2_publickey_success_after_failure_triggers() -> None:
    """Positive test: Accepted publickey after 3 failures also triggers R2."""
    events = [
        make_event(timestamp="Jan 15 03:00:00", src_ip="192.168.1.10", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:01:00", src_ip="192.168.1.10", event_type="invalid_user"),
        make_event(timestamp="Jan 15 03:02:00", src_ip="192.168.1.10", event_type="failed_password_invalid"),
        make_event(timestamp="Jan 15 03:05:00", src_ip="192.168.1.10", event_type="accepted_publickey"),
    ]

    alerts = check_success_after_failure(events, failure_threshold=3, window_seconds=900)
    assert len(alerts) == 1
    assert alerts[0].severity == "High"


def test_r2_below_failure_threshold_does_not_trigger() -> None:
    """Negative test: 2 failures then success is below default threshold=3."""
    events = [
        make_event(timestamp="Jan 15 03:00:00", src_ip="192.168.1.10", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:01:00", src_ip="192.168.1.10", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:02:00", src_ip="192.168.1.10", event_type="accepted_password"),
    ]

    alerts = check_success_after_failure(events, failure_threshold=3, window_seconds=900)
    assert len(alerts) == 0


def test_r2_stale_failures_outside_window_do_not_trigger() -> None:
    """Negative test: 3 failures 1 hour before a success should be evicted, not alert."""
    events = [
        make_event(timestamp="Jan 15 01:00:00", src_ip="192.168.1.10", event_type="failed_password"),
        make_event(timestamp="Jan 15 01:01:00", src_ip="192.168.1.10", event_type="failed_password"),
        make_event(timestamp="Jan 15 01:02:00", src_ip="192.168.1.10", event_type="failed_password"),
        make_event(timestamp="Jan 15 02:00:00", src_ip="192.168.1.10", event_type="accepted_password"),
    ]

    alerts = check_success_after_failure(events, failure_threshold=3, window_seconds=900)
    assert len(alerts) == 0


def test_r2_different_ips_do_not_correlate() -> None:
    """Negative test: Failures from IP A and success from IP B should not trigger."""
    events = [
        make_event(timestamp="Jan 15 03:00:00", src_ip="192.168.1.10", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:01:00", src_ip="192.168.1.10", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:02:00", src_ip="192.168.1.10", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:03:00", src_ip="192.168.1.20", event_type="accepted_password"),
    ]

    alerts = check_success_after_failure(events, failure_threshold=3, window_seconds=900)
    assert len(alerts) == 0


def test_r2_clears_window_after_alert_no_duplicate() -> None:
    """Ensure a second successful login later does not re-alert on the same cleared failures."""
    events = [
        make_event(timestamp="Jan 15 03:00:00", src_ip="192.168.1.10", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:01:00", src_ip="192.168.1.10", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:02:00", src_ip="192.168.1.10", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:03:00", src_ip="192.168.1.10", event_type="accepted_password"),
        make_event(timestamp="Jan 15 03:05:00", src_ip="192.168.1.10", event_type="accepted_password"),
    ]

    alerts = check_success_after_failure(events, failure_threshold=3, window_seconds=900)
    assert len(alerts) == 1

# ===========================================================================
# R3: Password Spray
# ===========================================================================

def test_r3_password_spray_triggers_alert() -> None:
    """Positive test: 5 failures within 10 minutes from one IP on different user accounts triggers R3."""
    events = [
        make_event(timestamp="Jan 15 03:00:00", src_ip="192.168.1.10", user="John", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:02:00", src_ip="192.168.1.10", user="Mary", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:04:00", src_ip="192.168.1.10", user="Jack", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:06:00", src_ip="192.168.1.10", user="Tom", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:08:00", src_ip="192.168.1.10", user="Donfack", event_type="failed_password"),
    ]

    alerts = check_password_spray(events, threshold=5, window_seconds=600)

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_id == "R3"
    assert alert.severity == "Low"
    assert alert.src_ip == "192.168.1.10"
    assert alert.first_seen == "Jan 15 03:00:00"
    assert alert.last_seen == "Jan 15 03:08:00"
    assert len(alert.evidence) == 5


def test_r3_same_user_repeated_does_not_trigger() -> None:
    """Negative test: 5 failures on the same username is brute force (R1), not spray (R3)."""
    events = [
        make_event(timestamp="Jan 15 03:00:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:01:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:02:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:03:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:04:00", src_ip="192.168.1.10", user="analyst", event_type="failed_password"),
    ]

    alerts = check_password_spray(events, threshold=5, window_seconds=600)
    assert len(alerts) == 0


def test_r3_attempts_spread_outside_window_do_not_trigger() -> None:
    """Negative test: 5 distinct usernames spread across hours should be evicted, not alert."""
    events = [
        make_event(timestamp="Jan 15 01:00:00", src_ip="192.168.1.10", user="user1", event_type="failed_password"),
        make_event(timestamp="Jan 15 02:00:00", src_ip="192.168.1.10", user="user2", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:00:00", src_ip="192.168.1.10", user="user3", event_type="failed_password"),
        make_event(timestamp="Jan 15 04:00:00", src_ip="192.168.1.10", user="user4", event_type="failed_password"),
        make_event(timestamp="Jan 15 05:00:00", src_ip="192.168.1.10", user="user5", event_type="failed_password"),
    ]

    alerts = check_password_spray(events, threshold=5, window_seconds=600)
    assert len(alerts) == 0


def test_r3_below_threshold_does_not_trigger() -> None:
    """Negative test: 4 distinct usernames within window when threshold is 5."""
    events = [
        make_event(timestamp="Jan 15 03:00:00", src_ip="192.168.1.10", user="user1", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:01:00", src_ip="192.168.1.10", user="user2", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:02:00", src_ip="192.168.1.10", user="user3", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:03:00", src_ip="192.168.1.10", user="user4", event_type="failed_password"),
    ]

    alerts = check_password_spray(events, threshold=5, window_seconds=600)
    assert len(alerts) == 0


def test_r3_multiple_ips_separated() -> None:
    """Negative test: Distinct usernames split across separate IPs must not be combined."""
    events = [
        make_event(timestamp="Jan 15 03:00:00", src_ip="192.168.1.10", user="user1", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:01:00", src_ip="192.168.1.10", user="user2", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:02:00", src_ip="192.168.1.10", user="user3", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:03:00", src_ip="192.168.1.20", user="user4", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:04:00", src_ip="192.168.1.20", user="user5", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:05:00", src_ip="192.168.1.20", user="user6", event_type="failed_password"),
    ]

    alerts = check_password_spray(events, threshold=5, window_seconds=600)
    assert len(alerts) == 0


def test_r3_mixed_failure_types_and_no_duplicate_alert() -> None:
    """Positive test: Mixed failure types count toward spray and ongoing burst fires only once."""
    events = [
        make_event(timestamp="Jan 15 03:00:00", src_ip="192.168.1.10", user="user1", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:01:00", src_ip="192.168.1.10", user="user2", event_type="failed_password_invalid"),
        make_event(timestamp="Jan 15 03:02:00", src_ip="192.168.1.10", user="user3", event_type="invalid_user"),
        make_event(timestamp="Jan 15 03:03:00", src_ip="192.168.1.10", user="user4", event_type="failed_password"),
        make_event(timestamp="Jan 15 03:04:00", src_ip="192.168.1.10", user="user5", event_type="invalid_user"),
        make_event(timestamp="Jan 15 03:05:00", src_ip="192.168.1.10", user="user6", event_type="failed_password"),
    ]

    alerts = check_password_spray(events, threshold=5, window_seconds=600)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "R3"
    assert len(alerts[0].evidence) == 5

