"""Strict log parsers: raw log lines in, NormalizedEvents out.

The module has three layers:

1. ``read_log_lines`` reads a file as bytes (with a size limit) and splits it into lines.
2. ``parse_log_lines`` is the format-independent loop. It handles empty lines, the
   line-length limit, UTF-8 decoding, control characters and byte order marks, hands
   every remaining line to a format-specific line parser, and marks duplicate lines.
3. Format-specific line parsers implement ``LineParser.parse_line``:
   ``NginxParser`` for Nginx Combined access logs (auth.log follows in Session 3).

Parsers are strict: a line that does not match the supported format exactly becomes a
``ParseError`` with a stable ``reason`` code. Nothing is guessed, and one bad line never
stops the run. Parsers never compute scores or run detection rules.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Protocol, Sequence
from urllib.parse import unquote, unquote_plus

from engine.config import LimitsConfig
from engine.models import (
    EventType,
    LogSource,
    NormalizedEvent,
    ParseError,
    SkippedLine,
    make_event_id,
    sha256_hex,
)

LineOutcome = NormalizedEvent | ParseError | SkippedLine

_UTF8_BOM = b"\xef\xbb\xbf"
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")
_ABSENT_FIELD = "-"

# Percent-decoding rounds for decoded_target (design 6.1): two rounds reveal
# double-encoded payloads such as %2527 -> %27 -> '.
_DECODE_ROUNDS = 2

# Fixed English month table, so parsing never depends on the system locale.
_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
_MAX_UTC_OFFSET_HOURS = 14

# $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"
# Nginx escapes '"' inside fields as \x22, so [^"]* cannot be cut short by a quote.
# Every part is anchored and uses negated character classes: no nested quantifiers,
# so matching time is linear in the line length.
_NGINX_COMBINED = re.compile(
    r'(?P<remote_addr>\S+) - (?P<remote_user>\S+) \[(?P<time_local>[^\]]*)\] '
    r'"(?P<request>[^"]*)" (?P<status>\d{3}) (?P<body_bytes_sent>\d+) '
    r'"(?P<http_referer>[^"]*)" "(?P<http_user_agent>[^"]*)"'
)
_NGINX_TIME = re.compile(
    r"(?P<day>\d{2})/(?P<month>[A-Z][a-z]{2})/(?P<year>\d{4}):"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2}) "
    r"(?P<sign>[+-])(?P<offset_hours>\d{2})(?P<offset_minutes>\d{2})"
)
_REQUEST_LINE = re.compile(r"(?P<method>[A-Z]{1,16}) (?P<target>/\S*) HTTP/(?P<version>\d\.\d)")
_MIN_STATUS, _MAX_STATUS = 100, 599


class LogFileError(ValueError):
    """Raised when a log file cannot be read at all (missing, unreadable or too large)."""


@dataclass(frozen=True, slots=True)
class SourceContext:
    """Where the lines being parsed come from."""

    scenario_id: str
    source_file: str
    target: str


@dataclass(frozen=True, slots=True)
class ParseResult:
    """Everything a parser produced from one file, in line order."""

    events: tuple[NormalizedEvent, ...]
    parse_errors: tuple[ParseError, ...]
    skipped_lines: tuple[SkippedLine, ...]


class LineParser(Protocol):
    """A format-specific parser for one already-decoded, pre-checked line."""

    def parse_line(self, text: str, raw: bytes, line_number: int) -> LineOutcome:
        """Return an event, a parse error or a skipped line for one line."""
        ...


class _LineRejected(Exception):
    """Internal signal: the current line fails validation with ``reason``."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


# --------------------------------------------------------------------------- reading


def read_log_lines(path: Path, max_file_size_bytes: int) -> list[bytes]:
    """Read ``path`` and return its lines as bytes, without line terminators.

    Lines are split on ``\\n`` and one trailing ``\\r`` is removed, so files with
    Windows line endings give exactly the same lines as LF files.
    """
    try:
        if not path.is_file():
            raise LogFileError(f"log file not found: {path}")
        size = path.stat().st_size
        if size > max_file_size_bytes:
            raise LogFileError(f"log file {path} is larger than {max_file_size_bytes} bytes")
        data = path.read_bytes()
    except OSError as exc:
        raise LogFileError(f"cannot read log file {path}: {exc.strerror}") from exc
    if len(data) > max_file_size_bytes:  # the file grew between stat() and read
        raise LogFileError(f"log file {path} is larger than {max_file_size_bytes} bytes")
    lines = data.split(b"\n")
    if lines[-1] == b"":
        lines.pop()
    return [line[:-1] if line.endswith(b"\r") else line for line in lines]


# --------------------------------------------------------------------------- generic loop


def parse_log_lines(
    lines: Sequence[bytes], line_parser: LineParser, source_file: str, max_line_length: int,
) -> ParseResult:
    """Run ``line_parser`` over ``lines`` and collect events, parse errors and skipped lines.

    Checks that apply to every format happen here, before the line parser sees a line.
    An event whose raw bytes repeat an earlier event's gets ``duplicate_of`` set to the
    earlier ``event_id``; it is kept, because duplicates are still evidence.
    """
    events: list[NormalizedEvent] = []
    errors: list[ParseError] = []
    skipped: list[SkippedLine] = []
    first_event_by_hash: dict[str, str] = {}

    for line_number, raw in enumerate(lines, start=1):
        outcome = _check_and_decode(raw, line_number, source_file, max_line_length)
        if isinstance(outcome, str):
            outcome = line_parser.parse_line(outcome, raw, line_number)

        if isinstance(outcome, NormalizedEvent):
            first_id = first_event_by_hash.setdefault(outcome.raw_sha256, outcome.event_id)
            if first_id != outcome.event_id:
                outcome = replace(outcome, duplicate_of=first_id)
            events.append(outcome)
        elif isinstance(outcome, ParseError):
            errors.append(outcome)
        else:
            skipped.append(outcome)

    return ParseResult(tuple(events), tuple(errors), tuple(skipped))


def _check_and_decode(
    raw: bytes, line_number: int, source_file: str, max_line_length: int,
) -> str | ParseError | SkippedLine:
    """Apply the format-independent checks; return the decoded text if the line passes."""
    if not raw.strip():
        return SkippedLine(source_file, line_number, "empty_line")
    if len(raw) > max_line_length:
        shown = raw[:max_line_length].decode("utf-8", "backslashreplace")
        return ParseError(
            source_file, line_number, "line_too_long",
            f"{shown}...[truncated {len(raw) - max_line_length} bytes]",
            f"line is {len(raw)} bytes; the limit is {max_line_length}",
        )
    if raw.startswith(_UTF8_BOM):
        return ParseError(
            source_file, line_number, "byte_order_mark", raw.decode("utf-8", "backslashreplace"),
            "line starts with a UTF-8 byte order mark (file saved by an editor that adds one)",
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return ParseError(
            source_file, line_number, "invalid_utf8", raw.decode("utf-8", "backslashreplace"),
            f"byte {exc.start} is not valid UTF-8",
        )
    control = _CONTROL_CHARACTERS.search(text)
    if control:
        return ParseError(
            source_file, line_number, "control_characters", text,
            f"control character {control.group()!r} at position {control.start()}",
        )
    return text


# --------------------------------------------------------------------------- nginx


class NginxParser:
    """Strict parser for the Nginx Combined log format."""

    def __init__(self, context: SourceContext) -> None:
        self._context = context

    def parse_line(self, text: str, raw: bytes, line_number: int) -> LineOutcome:
        """Parse one Nginx Combined line into an event, or explain why it was rejected."""
        try:
            return self._build_event(text, raw, line_number)
        except _LineRejected as rejected:
            return ParseError(self._context.source_file, line_number, rejected.reason, text, rejected.detail)

    def _build_event(self, text: str, raw: bytes, line_number: int) -> NormalizedEvent:
        match = _NGINX_COMBINED.fullmatch(text)
        if match is None:
            raise _LineRejected("invalid_format", "line does not match the Nginx Combined log format")

        source_ip = _normalize_ip(match["remote_addr"])
        timestamp = _parse_nginx_time(match["time_local"])
        method, path, query = _parse_request_line(match["request"])
        status_code = _parse_status(match["status"])

        decoded_path = _percent_decode(path, plus_is_space=False)
        decoded_query = None if query is None else _percent_decode(query, plus_is_space=True)
        decoded_target = decoded_path if decoded_query is None else f"{decoded_path}?{decoded_query}"
        payload_signature = sha256_hex(decoded_query.lower().encode("utf-8")) if decoded_query else None

        context = self._context
        return NormalizedEvent(
            event_id=make_event_id(context.scenario_id, context.source_file, line_number, raw),
            timestamp=timestamp,
            source_ip=source_ip,
            target=context.target,
            log_source=LogSource.NGINX,
            event_type=EventType.HTTP_REQUEST,
            raw_log=text,
            raw_sha256=sha256_hex(raw),
            source_file=context.source_file,
            line_number=line_number,
            method=method,
            path=path,
            query=query,
            decoded_target=decoded_target,
            status_code=status_code,
            user_agent=_optional(match["http_user_agent"]),
            username=_optional(match["remote_user"]),
            payload_signature=payload_signature,
        )


def parse_nginx_file(path: Path, context: SourceContext, limits: LimitsConfig) -> ParseResult:
    """Read and parse one Nginx Combined access log."""
    lines = read_log_lines(path, limits.max_file_size_bytes)
    return parse_log_lines(lines, NginxParser(context), context.source_file, limits.max_line_length)


# --------------------------------------------------------------------------- field helpers


def _normalize_ip(value: str) -> str:
    """Validate an IP address and return its canonical text form."""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise _LineRejected("invalid_ip", f"{value!r} is not a valid IP address") from exc


def _parse_nginx_time(value: str) -> datetime:
    """Parse Nginx $time_local (``01/Dec/2026:09:00:00 +0700``) and convert it to UTC."""
    match = _NGINX_TIME.fullmatch(value)
    if match is None:
        raise _LineRejected("invalid_timestamp", f"{value!r} is not in the form dd/Mon/yyyy:HH:MM:SS +zzzz")
    month = _MONTHS.get(match["month"])
    if month is None:
        raise _LineRejected("invalid_timestamp", f"{match['month']!r} is not an English month abbreviation")
    offset_hours, offset_minutes = int(match["offset_hours"]), int(match["offset_minutes"])
    if offset_hours > _MAX_UTC_OFFSET_HOURS or offset_minutes >= 60:
        raise _LineRejected("invalid_timestamp", f"UTC offset {match['sign']}{match['offset_hours']}{match['offset_minutes']} is out of range")
    offset = timedelta(hours=offset_hours, minutes=offset_minutes)
    if match["sign"] == "-":
        offset = -offset
    try:
        local = datetime(
            int(match["year"]), month, int(match["day"]),
            int(match["hour"]), int(match["minute"]), int(match["second"]),
            tzinfo=timezone(offset),
        )
    except ValueError as exc:
        raise _LineRejected("invalid_timestamp", f"{value!r} is not a real date and time: {exc}") from exc
    return local.astimezone(timezone.utc)


def _parse_request_line(value: str) -> tuple[str, str, str | None]:
    """Split ``METHOD /target HTTP/x.y`` into method, path and query (``None`` without ``?``)."""
    match = _REQUEST_LINE.fullmatch(value)
    if match is None:
        raise _LineRejected(
            "invalid_request_line",
            f"{value!r} is not 'METHOD /path HTTP/x.y' (absolute URLs and malformed requests are not supported)",
        )
    path, separator, query = match["target"].partition("?")
    return match["method"], path, (query if separator else None)


def _parse_status(value: str) -> int:
    status = int(value)
    if not _MIN_STATUS <= status <= _MAX_STATUS:
        raise _LineRejected("invalid_status", f"status {value} is outside {_MIN_STATUS}-{_MAX_STATUS}")
    return status


def _percent_decode(value: str, plus_is_space: bool) -> str:
    """Percent-decode ``value`` for detection. Malformed escapes are left as they are."""
    decode = unquote_plus if plus_is_space else unquote
    for _ in range(_DECODE_ROUNDS):
        value = decode(value)
    return value


def _optional(value: str) -> str | None:
    """Nginx writes '-' for a missing value; map it to None."""
    return None if value == _ABSENT_FIELD else value
