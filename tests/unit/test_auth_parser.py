"""Unit tests for the strict auth.log (traditional syslog, sshd) parser and scenario-wide parsing."""

from datetime import datetime, timezone
from pathlib import Path

import pytest

from engine.config import load_config, load_scenario
from engine.models import EventType, LogSource, NormalizedEvent, ParseError, SkippedLine, make_event_id, sha256_hex
from engine.parsers import AuthLogParser, LogFileError, SourceContext, parse_auth_file, parse_scenario_sources

CONTEXT = SourceContext(scenario_id="scenario_test", source_file="auth.log", target="web-server-01")
UTC = timezone.utc
FAILED_ROOT = "Dec  1 09:00:00 web-server-01 sshd[1001]: Failed password for root from 192.0.2.10 port 50000 ssh2"


def _parser(timezone_name: str = "Asia/Jakarta", year: int = 2026) -> AuthLogParser:
    return AuthLogParser(CONTEXT, year=year, timezone_name=timezone_name)


def _parse(text: str, parser: AuthLogParser | None = None, line_number: int = 1):
    return (parser or _parser()).parse_line(text, text.encode("utf-8"), line_number)


def _event(text: str, parser: AuthLogParser | None = None) -> NormalizedEvent:
    result = _parse(text, parser)
    assert isinstance(result, NormalizedEvent), f"expected an event, got {result!r}"
    return result


def test_failed_password_all_fields():
    event = _parse(FAILED_ROOT, line_number=4)
    assert event == NormalizedEvent(
        event_id=make_event_id("scenario_test", "auth.log", 4, FAILED_ROOT.encode("utf-8")),
        timestamp=datetime(2026, 12, 1, 2, 0, 0, tzinfo=UTC),  # 09:00 Asia/Jakarta (UTC+7)
        source_ip="192.0.2.10",
        target="web-server-01",
        log_source=LogSource.AUTH,
        event_type=EventType.AUTH_FAILURE,
        raw_log=FAILED_ROOT,
        raw_sha256=sha256_hex(FAILED_ROOT.encode("utf-8")),
        source_file="auth.log",
        line_number=4,
        username="root",
    )


def test_failed_password_for_invalid_user():
    event = _event("Dec  1 09:00:01 web-server-01 sshd[1002]: Failed password for invalid user admin from 192.0.2.10 port 50001 ssh2")
    assert (event.event_type, event.username) == (EventType.AUTH_FAILURE, "admin")


def test_invalid_user_line():
    # sshd logs this next to the matching 'Failed password' line; it must not be another auth_failure.
    with_port = _event("Dec  1 09:00:01 web-server-01 sshd[1002]: Invalid user admin from 192.0.2.10 port 50001")
    without_port = _event("Dec  1 09:00:01 web-server-01 sshd[1002]: Invalid user admin from 192.0.2.10")
    assert with_port.event_type == EventType.AUTH_INVALID_USER
    assert without_port.event_type == EventType.AUTH_INVALID_USER
    assert with_port.username == "admin"


def test_accepted_password_and_publickey():
    password = _event("Dec  1 09:05:00 web-server-01 sshd[1100]: Accepted password for alice from 198.51.100.20 port 51000 ssh2")
    publickey = _event("Dec  1 09:06:00 web-server-01 sshd[1101]: Accepted publickey for alice from 198.51.100.20 port 51001 ssh2: ED25519 SHA256:abcdefABCDEF0123456789")
    assert (password.event_type, password.username, password.source_ip) == (EventType.AUTH_SUCCESS, "alice", "198.51.100.20")
    assert publickey.event_type == EventType.AUTH_SUCCESS


def test_two_digit_day():
    event = _event("Dec 15 23:59:59 web-server-01 sshd[1]: Failed password for root from 192.0.2.10 port 1 ssh2")
    assert event.timestamp == datetime(2026, 12, 15, 16, 59, 59, tzinfo=UTC)


def test_timezone_with_daylight_saving():
    event = _event("Jul  1 12:00:00 web-server-01 sshd[1]: Failed password for root from 192.0.2.10 port 1 ssh2",
                   _parser(timezone_name="Europe/Berlin"))
    assert event.timestamp == datetime(2026, 7, 1, 10, 0, 0, tzinfo=UTC)  # CEST is UTC+2


def test_year_rolls_over_after_december():
    parser = _parser(timezone_name="UTC")
    december = _event("Dec 31 23:59:59 web-server-01 sshd[1]: Failed password for root from 192.0.2.10 port 1 ssh2", parser)
    january = _event("Jan  1 00:00:05 web-server-01 sshd[1]: Failed password for root from 192.0.2.10 port 2 ssh2", parser)
    assert december.timestamp == datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC)
    assert january.timestamp == datetime(2027, 1, 1, 0, 0, 5, tzinfo=UTC)


def test_skipped_lines_count_for_rollover():
    parser = _parser(timezone_name="UTC")
    cron = _parse("Dec 31 23:59:00 web-server-01 CRON[900]: (root) CMD (run-parts /etc/cron.hourly)", parser)
    assert isinstance(cron, SkippedLine)
    january = _event("Jan  1 00:00:05 web-server-01 sshd[1]: Failed password for root from 192.0.2.10 port 2 ssh2", parser)
    assert january.timestamp.year == 2027


@pytest.mark.parametrize("text", [
    "Dec  1 09:00:00 web-server-01 CRON[900]: (root) CMD (true)",
    "Dec  1 09:00:00 web-server-01 systemd[1]: Started Session 5 of user alice.",
    "Dec  1 09:00:00 web-server-01 sshd[1001]: Connection closed by 192.0.2.10 port 50000 [preauth]",
    "Dec  1 09:00:00 web-server-01 sshd[1001]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.10",
])
def test_out_of_scope_lines_are_skipped(text):
    result = _parse(text, line_number=6)
    assert result == SkippedLine("auth.log", 6, "unsupported_message")


@pytest.mark.parametrize(("text", "reason"), [
    ("2026-12-01T09:00:00.000000+07:00 web-server-01 sshd[1]: Failed password for root from 192.0.2.10 port 1 ssh2", "invalid_format"),
    ("Dec  1 09:00:00 web-server-01 sshd[1] Failed password for root from 192.0.2.10 port 1 ssh2", "invalid_format"),
    ("just some text", "invalid_format"),
    ("Dez  1 09:00:00 web-server-01 sshd[1]: Failed password for root from 192.0.2.10 port 1 ssh2", "invalid_timestamp"),
    ("Feb 30 09:00:00 web-server-01 sshd[1]: Failed password for root from 192.0.2.10 port 1 ssh2", "invalid_timestamp"),
    ("Dec  1 25:00:00 web-server-01 sshd[1]: Failed password for root from 192.0.2.10 port 1 ssh2", "invalid_timestamp"),
    ("Dec  1 09:00:00 db-server-02 sshd[1]: Failed password for root from 192.0.2.10 port 1 ssh2", "hostname_mismatch"),
    ("Dec  1 09:00:00 web-server-01 sshd[1]: Failed password for root from 999.1.1.1 port 1 ssh2", "invalid_ip"),
    ("Dec  1 09:00:00 web-server-01 sshd[1]: Invalid user admin from not-an-ip", "invalid_ip"),
    ("Dec  1 09:00:00 web-server-01 sshd[1]: Failed password for invalid user  from 192.0.2.10 port 1 ssh2", "invalid_auth_message"),
    ("Dec  1 09:00:00 web-server-01 sshd[1]: Failed password for invalid user admin test from 192.0.2.10 port 1 ssh2", "invalid_auth_message"),
    ("Dec  1 09:00:00 web-server-01 sshd[1]: Failed password for root from 192.0.2.10 port 70000 ssh2", "invalid_auth_message"),
    ("Dec  1 09:00:00 web-server-01 sshd[1]: Failed password for root from 192.0.2.10", "invalid_auth_message"),
    ("Dec  1 09:00:00 web-server-01 sshd[1]: Accepted keyboard-interactive/pam for root from 192.0.2.10 port 1 ssh2", "invalid_auth_message"),
])
def test_invalid_lines_become_parse_errors(text, reason):
    result = _parse(text, line_number=9)
    assert isinstance(result, ParseError)
    assert (result.reason, result.line_number, result.source_file, result.raw_log) == (reason, 9, "auth.log", text)
    assert result.detail


def test_sample_fixture():
    fixture = Path(__file__).resolve().parent.parent / "fixtures" / "auth_sample.log"
    result = parse_auth_file(fixture, CONTEXT, 2026, "Asia/Jakarta", load_config().limits)
    assert [(e.line_number, e.event_type, e.username) for e in result.events] == [
        (1, EventType.AUTH_INVALID_USER, "admin"),
        (2, EventType.AUTH_FAILURE, "admin"),
        (3, EventType.AUTH_FAILURE, "root"),
        (5, EventType.AUTH_SUCCESS, "alice"),
    ]
    assert [(s.line_number, s.reason) for s in result.skipped_lines] == [(4, "unsupported_message")]
    assert [(p.line_number, p.reason) for p in result.parse_errors] == [(6, "hostname_mismatch")]


def _write_scenario(tmp_path: Path, access_lines: list[str] | None, auth_lines: list[str]) -> Path:
    directory = tmp_path / "scenario_test"
    directory.mkdir()
    (directory / "scenario.yaml").write_text(
        "scenario_id: scenario_test\ntitle: Test\nyear: 2026\ntimezone: Asia/Jakarta\nsources:\n"
        "  - {file: access.log, log_source: nginx, target: web-server-01}\n"
        "  - {file: auth.log, log_source: auth, target: web-server-01}\n",
        encoding="utf-8",
    )
    if access_lines is not None:
        (directory / "access.log").write_text("\n".join(access_lines) + "\n", encoding="utf-8")
    (directory / "auth.log").write_text("\n".join(auth_lines) + "\n", encoding="utf-8")
    return directory


def test_parse_scenario_sources_merges_all_files(tmp_path):
    access = ['192.0.2.20 - - [01/Dec/2026:09:00:00 +0700] "GET /admin HTTP/1.1" 404 10 "-" "-"']
    directory = _write_scenario(tmp_path, access, [FAILED_ROOT, "garbage"])
    result = parse_scenario_sources(load_scenario(directory), load_config().limits)
    assert [(e.source_file, e.log_source) for e in result.events] == [
        ("access.log", LogSource.NGINX), ("auth.log", LogSource.AUTH),
    ]
    assert [(p.source_file, p.line_number) for p in result.parse_errors] == [("auth.log", 2)]


def test_parse_scenario_sources_missing_file(tmp_path):
    directory = _write_scenario(tmp_path, None, [FAILED_ROOT])
    with pytest.raises(LogFileError, match="access.log"):
        parse_scenario_sources(load_scenario(directory), load_config().limits)
