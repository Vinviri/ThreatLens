"""Unit tests for engine.models: hashing helpers, event IDs and NormalizedEvent invariants."""

import dataclasses
import re
from datetime import datetime, timedelta, timezone

import pytest

from engine.models import (
    EventType,
    LogSource,
    NormalizedEvent,
    make_event_id,
    sha256_hex,
)

UTC = timezone.utc
RAW = b"Dec  1 09:00:00 web-server-01 sshd[1001]: Failed password for root from 192.0.2.10 port 50000 ssh2"


def _auth_event(**overrides) -> NormalizedEvent:
    """Build a valid auth event with only the required fields, then apply overrides."""
    fields = {
        "event_id": make_event_id("scenario_test", "auth.log", 1, RAW),
        "timestamp": datetime(2026, 12, 1, 2, 0, 0, tzinfo=UTC),
        "source_ip": "192.0.2.10",
        "target": "web-server-01",
        "log_source": LogSource.AUTH,
        "event_type": EventType.AUTH_FAILURE,
        "raw_log": RAW.decode("utf-8"),
        "raw_sha256": sha256_hex(RAW),
        "source_file": "auth.log",
        "line_number": 1,
    }
    fields.update(overrides)
    return NormalizedEvent(**fields)


def test_sha256_hex_known_vector():
    # NIST test vector for SHA-256("abc").
    assert sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_event_id_format_and_determinism():
    first = make_event_id("scenario_test", "auth.log", 7, RAW)
    second = make_event_id("scenario_test", "auth.log", 7, RAW)
    assert first == second
    assert re.fullmatch(r"evt-[0-9a-f]{16}", first)


def test_event_id_differs_for_identical_lines_on_different_lines():
    # Two identical raw lines must stay two separate pieces of evidence.
    assert make_event_id("scenario_test", "auth.log", 1, RAW) != make_event_id("scenario_test", "auth.log", 2, RAW)


def test_event_id_differs_per_scenario_and_file():
    base = make_event_id("scenario_a", "auth.log", 1, RAW)
    assert base != make_event_id("scenario_b", "auth.log", 1, RAW)
    assert base != make_event_id("scenario_a", "access.log", 1, RAW)


def test_valid_event_has_null_optional_fields():
    event = _auth_event()
    assert event.method is None
    assert event.path is None
    assert event.status_code is None
    assert event.user_agent is None
    assert event.payload_signature is None
    assert event.duplicate_of is None


def test_rejects_naive_timestamp():
    with pytest.raises(ValueError, match="timezone-aware"):
        _auth_event(timestamp=datetime(2026, 12, 1, 2, 0, 0))


def test_rejects_non_utc_timestamp():
    jakarta = timezone(timedelta(hours=7))
    with pytest.raises(ValueError, match="UTC"):
        _auth_event(timestamp=datetime(2026, 12, 1, 9, 0, 0, tzinfo=jakarta))


def test_rejects_invalid_ip():
    with pytest.raises(ValueError, match="source_ip"):
        _auth_event(source_ip="999.1.1.1")


def test_rejects_line_number_zero():
    with pytest.raises(ValueError, match="line_number"):
        _auth_event(line_number=0)


def test_event_is_immutable():
    event = _auth_event()
    with pytest.raises(dataclasses.FrozenInstanceError):
        event.source_ip = "192.0.2.99"


def test_enums_serialize_as_strings():
    assert str(LogSource.NGINX) == "nginx"
    assert EventType.AUTH_FAILURE == "auth_failure"


def test_format_utc():
    from engine.models import format_utc

    assert format_utc(datetime(2026, 12, 1, 2, 0, 0, tzinfo=UTC)) == "2026-12-01T02:00:00Z"
    assert format_utc(datetime(2026, 12, 1, 2, 0, 0, 250000, tzinfo=UTC)) == "2026-12-01T02:00:00.250000Z"
    with pytest.raises(ValueError, match="not in UTC"):
        format_utc(datetime(2026, 12, 1, 2, 0, 0))
    with pytest.raises(ValueError, match="not in UTC"):
        format_utc(datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone(timedelta(hours=7))))
