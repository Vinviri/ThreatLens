"""Unit tests for the strict Nginx Combined parser."""

from datetime import datetime, timezone
from pathlib import Path

import pytest

from engine.config import load_config
from engine.models import EventType, LogSource, NormalizedEvent, ParseError, make_event_id, sha256_hex
from engine.parsers import NginxParser, SourceContext, parse_nginx_file

CONTEXT = SourceContext(scenario_id="scenario_test", source_file="access.log", target="web-server-01")
UTC = timezone.utc
VALID = '192.0.2.10 - - [01/Dec/2026:09:00:00 +0700] "GET /admin HTTP/1.1" 404 153 "-" "Mozilla/5.0 (X11; Linux x86_64)"'


def _line(ip="192.0.2.10", user="-", time="01/Dec/2026:09:00:00 +0700", request="GET /admin HTTP/1.1",
          status="404", size="153", referer="-", agent="Mozilla/5.0") -> str:
    return f'{ip} - {user} [{time}] "{request}" {status} {size} "{referer}" "{agent}"'


def _parse(text: str, line_number: int = 1):
    return NginxParser(CONTEXT).parse_line(text, text.encode("utf-8"), line_number)


def _event(text: str) -> NormalizedEvent:
    result = _parse(text)
    assert isinstance(result, NormalizedEvent), f"expected an event, got {result!r}"
    return result


def test_parses_all_fields_of_a_valid_line():
    event = _parse(VALID, line_number=7)
    assert event == NormalizedEvent(
        event_id=make_event_id("scenario_test", "access.log", 7, VALID.encode("utf-8")),
        timestamp=datetime(2026, 12, 1, 2, 0, 0, tzinfo=UTC),
        source_ip="192.0.2.10",
        target="web-server-01",
        log_source=LogSource.NGINX,
        event_type=EventType.HTTP_REQUEST,
        raw_log=VALID,
        raw_sha256=sha256_hex(VALID.encode("utf-8")),
        source_file="access.log",
        line_number=7,
        method="GET",
        path="/admin",
        query=None,
        decoded_target="/admin",
        status_code=404,
        user_agent="Mozilla/5.0 (X11; Linux x86_64)",
        username=None,
        payload_signature=None,
        duplicate_of=None,
    )


def test_negative_offset_converted_to_utc():
    event = _event(_line(time="30/Nov/2026:21:00:00 -0500"))
    assert event.timestamp == datetime(2026, 12, 1, 2, 0, 0, tzinfo=UTC)


def test_query_split_decoded_and_signed():
    request = "GET /search?q=1%27%20UNION%20SELECT%20password%20FROM%20users-- HTTP/1.1"
    event = _event(_line(request=request))
    assert event.path == "/search"
    assert event.query == "q=1%27%20UNION%20SELECT%20password%20FROM%20users--"
    assert event.decoded_target == "/search?q=1' UNION SELECT password FROM users--"
    assert event.payload_signature == sha256_hex("q=1' union select password from users--".encode("utf-8"))


def test_double_encoded_payload_decoded_in_two_rounds():
    event = _event(_line(request="GET /item?id=1%2527%2520OR%25201=1 HTTP/1.1"))
    assert event.decoded_target == "/item?id=1' OR 1=1"


def test_plus_is_space_only_in_query():
    event = _event(_line(request="GET /a+b?x=UNION+SELECT HTTP/1.1"))
    assert event.decoded_target == "/a+b?x=UNION SELECT"


def test_empty_query_has_no_payload_signature():
    event = _event(_line(request="GET /page? HTTP/1.1"))
    assert event.path == "/page"
    assert event.query == ""
    assert event.payload_signature is None


def test_payload_signature_ignores_case():
    upper = _event(_line(request="GET /a?q=UNION%20SELECT HTTP/1.1"))
    lower = _event(_line(request="GET /b?q=union%20select HTTP/1.1"))
    assert upper.payload_signature == lower.payload_signature


def test_remote_user_becomes_username():
    assert _event(_line(user="alice")).username == "alice"


def test_dash_user_agent_is_none():
    assert _event(_line(agent="-")).user_agent is None


def test_ipv6_address_is_normalized():
    assert _event(_line(ip="2001:DB8:0:0::1")).source_ip == "2001:db8::1"


def test_escaped_quote_in_user_agent():
    # Nginx writes a double quote inside a field as \x22.
    text = _line(agent=r"Mozilla/5.0 \x22quoted\x22")
    event = _event(text)
    assert event.user_agent == r"Mozilla/5.0 \x22quoted\x22"
    assert event.raw_log == text


@pytest.mark.parametrize("request_line", [
    "GET /a%zz HTTP/1.1",
    "GET /a?q=% HTTP/1.1",
    "GET /a?q=%ff%fe HTTP/1.1",
])
def test_malformed_percent_encoding_does_not_crash(request_line):
    event = _event(_line(request=request_line))
    assert event.decoded_target is not None


@pytest.mark.parametrize(("text", "reason"), [
    (_line(ip="999.1.1.1"), "invalid_ip"),
    (_line(ip="example.invalid"), "invalid_ip"),
    (_line(time="01/Dez/2026:09:00:00 +0700"), "invalid_timestamp"),
    (_line(time="31/Feb/2026:09:00:00 +0700"), "invalid_timestamp"),
    (_line(time="01/Dec/2026:24:00:00 +0700"), "invalid_timestamp"),
    (_line(time="01/Dec/2026:09:00:00 +2500"), "invalid_timestamp"),
    (_line(time="2026-12-01T09:00:00+07:00"), "invalid_timestamp"),
    (_line(request="-"), "invalid_request_line"),
    (_line(request=r"\x16\x03\x01\x00\xa5"), "invalid_request_line"),
    (_line(request="GET http://example.invalid/ HTTP/1.1"), "invalid_request_line"),
    (_line(request="get /admin HTTP/1.1"), "invalid_request_line"),
    (_line(request="GET /admin"), "invalid_request_line"),
    (_line(request="GET /a b HTTP/1.1"), "invalid_request_line"),
    (_line(status="000"), "invalid_status"),
    (_line(status="600"), "invalid_status"),
    (_line(size="-"), "invalid_format"),
    (VALID + " extra", "invalid_format"),
    (VALID[:40], "invalid_format"),
    ('192.0.2.10 - - [01/Dec/2026:09:00:00 +0700] GET /admin HTTP/1.1 404 153 "-" "-"', "invalid_format"),
])
def test_invalid_lines_become_parse_errors(text, reason):
    result = _parse(text, line_number=3)
    assert isinstance(result, ParseError)
    assert result.reason == reason
    assert result.line_number == 3
    assert result.source_file == "access.log"
    assert result.raw_log == text
    assert result.detail


def test_sample_fixture():
    fixture = Path(__file__).resolve().parent.parent / "fixtures" / "nginx_sample.log"
    result = parse_nginx_file(fixture, CONTEXT, load_config().limits)
    assert [(e.line_number, e.source_ip, e.path) for e in result.events] == [
        (1, "192.0.2.10", "/admin"), (2, "198.51.100.7", "/search"), (5, "192.0.2.10", "/admin"),
    ]
    assert result.events[1].decoded_target == "/search?q=1' UNION SELECT password FROM users--"
    assert result.events[2].duplicate_of == result.events[0].event_id
    assert [(e.line_number, e.reason) for e in result.parse_errors] == [(3, "invalid_ip")]
    assert [(s.line_number, s.reason) for s in result.skipped_lines] == [(4, "empty_line")]


def test_parse_nginx_file_end_to_end(tmp_path: Path):
    path = tmp_path / "access.log"
    lines = [VALID, _line(ip="999.1.1.1"), "", _line(ip="198.51.100.7", request="GET / HTTP/1.1", status="200")]
    path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    result = parse_nginx_file(path, CONTEXT, load_config().limits)
    assert [(e.line_number, e.source_ip) for e in result.events] == [(1, "192.0.2.10"), (4, "198.51.100.7")]
    assert [(e.line_number, e.reason) for e in result.parse_errors] == [(2, "invalid_ip")]
    assert [(s.line_number, s.reason) for s in result.skipped_lines] == [(3, "empty_line")]
