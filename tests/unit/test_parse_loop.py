"""Unit tests for the format-independent part of engine.parsers.

A tiny stub line parser is used so these tests do not depend on any real log format:
lines starting with "ok" become events, anything else becomes a parse error.
"""

from datetime import datetime, timezone
from pathlib import Path

import pytest

from engine.models import EventType, LogSource, NormalizedEvent, ParseError, make_event_id, sha256_hex
from engine.parsers import LogFileError, parse_log_lines, read_log_lines

SOURCE = "stub.log"


class StubParser:
    """Minimal LineParser: 'ok...' lines become events, other lines become parse errors."""

    def parse_line(self, text: str, raw: bytes, line_number: int):
        if not text.startswith("ok"):
            return ParseError(SOURCE, line_number, "invalid_format", text, "stub rejects this line")
        return NormalizedEvent(
            event_id=make_event_id("scenario_test", SOURCE, line_number, raw),
            timestamp=datetime(2026, 12, 1, 2, 0, 0, tzinfo=timezone.utc),
            source_ip="192.0.2.10",
            target="web-server-01",
            log_source=LogSource.NGINX,
            event_type=EventType.HTTP_REQUEST,
            raw_log=text,
            raw_sha256=sha256_hex(raw),
            source_file=SOURCE,
            line_number=line_number,
        )


def _parse(lines: list[bytes], max_line_length: int = 100):
    return parse_log_lines(lines, StubParser(), SOURCE, max_line_length)


def test_empty_line_is_skipped():
    result = _parse([b"ok 1", b"", b"   ", b"ok 2"])
    assert [event.line_number for event in result.events] == [1, 4]
    assert [(line.line_number, line.reason) for line in result.skipped_lines] == [(2, "empty_line"), (3, "empty_line")]
    assert result.parse_errors == ()


def test_one_bad_line_does_not_stop_processing():
    result = _parse([b"ok 1", b"garbage", b"ok 3"])
    assert [event.line_number for event in result.events] == [1, 3]
    assert len(result.parse_errors) == 1
    assert result.parse_errors[0].line_number == 2
    assert result.parse_errors[0].raw_log == "garbage"


def test_duplicate_lines_point_to_first_occurrence():
    result = _parse([b"ok A", b"ok A", b"ok B", b"ok A"])
    first, second, other, fourth = result.events
    assert first.duplicate_of is None
    assert other.duplicate_of is None
    assert second.duplicate_of == first.event_id
    assert fourth.duplicate_of == first.event_id
    # Duplicates are still separate pieces of evidence.
    assert len({event.event_id for event in result.events}) == 4


def test_line_too_long_is_truncated_in_error():
    long_line = b"ok " + b"x" * 500
    result = _parse([long_line], max_line_length=100)
    assert result.events == ()
    error = result.parse_errors[0]
    assert error.reason == "line_too_long"
    assert error.raw_log.startswith("ok xxx")
    assert error.raw_log.endswith("[truncated 403 bytes]")
    assert len(error.raw_log) < 150


def test_invalid_utf8_is_reported_with_escaped_raw_log():
    result = _parse([b"ok caf\xe9"])
    error = result.parse_errors[0]
    assert error.reason == "invalid_utf8"
    assert error.raw_log == "ok caf\\xe9"


@pytest.mark.parametrize("raw", [b"ok \x00 nul", b"ok\ttab", b"ok \x1b[31m ansi", b"ok \x7f del"])
def test_control_characters_rejected(raw):
    result = _parse([raw])
    assert result.parse_errors[0].reason == "control_characters"


def test_byte_order_mark_reported():
    result = _parse([b"\xef\xbb\xbfok 1", b"ok 2"])
    assert result.parse_errors[0].reason == "byte_order_mark"
    assert result.parse_errors[0].line_number == 1
    assert [event.line_number for event in result.events] == [2]


def test_crlf_and_lf_files_give_identical_events(tmp_path: Path):
    lf_file = tmp_path / "lf.log"
    crlf_file = tmp_path / "crlf.log"
    lf_file.write_bytes(b"ok 1\nok 2\n")
    crlf_file.write_bytes(b"ok 1\r\nok 2\r\n")
    lf_events = _parse(read_log_lines(lf_file, 1000)).events
    crlf_events = _parse(read_log_lines(crlf_file, 1000)).events
    assert [e.raw_sha256 for e in lf_events] == [e.raw_sha256 for e in crlf_events]
    assert [e.event_id for e in lf_events] == [e.event_id for e in crlf_events]


def test_trailing_newline_gives_no_extra_line(tmp_path: Path):
    path = tmp_path / "a.log"
    path.write_bytes(b"ok 1\nok 2\n")
    assert read_log_lines(path, 1000) == [b"ok 1", b"ok 2"]


def test_file_without_trailing_newline(tmp_path: Path):
    path = tmp_path / "a.log"
    path.write_bytes(b"ok 1\nok 2")
    assert read_log_lines(path, 1000) == [b"ok 1", b"ok 2"]


def test_empty_file_has_no_lines(tmp_path: Path):
    path = tmp_path / "a.log"
    path.write_bytes(b"")
    assert read_log_lines(path, 1000) == []


def test_oversized_file_rejected(tmp_path: Path):
    path = tmp_path / "big.log"
    path.write_bytes(b"x" * 101)
    with pytest.raises(LogFileError, match="larger than 100 bytes"):
        read_log_lines(path, 100)


def test_missing_file_rejected(tmp_path: Path):
    with pytest.raises(LogFileError, match="not found"):
        read_log_lines(tmp_path / "missing.log", 100)
