"""Unit tests for engine.detector.match_event: one event against one rule."""

import pytest
from factories import auth_event, http_event, make_rule, matcher

from engine.detector import match_event
from engine.models import EventType, LogSource, MatchCondition
from engine.models import MatchOperator as Op


@pytest.mark.parametrize(("operator", "value", "expected"), [
    (Op.EQUALS, "/admin", True),
    (Op.EQUALS, "/ADMIN", True),
    (Op.EQUALS, "/adm", False),
    (Op.CONTAINS, "dmi", True),
    (Op.STARTSWITH, "/ad", True),
    (Op.STARTSWITH, "admin", False),
    (Op.ENDSWITH, "min", True),
    (Op.REGEX, r"^/a.m", True),
    (Op.REGEX, r"^/x", False),
])
def test_operators(operator, value, expected):
    rule = make_rule([matcher("path", operator, [value])])
    assert bool(match_event(rule, http_event(path="/admin"))) is expected


def test_case_sensitive_matcher_respects_case():
    rule = make_rule([matcher("path", Op.EQUALS, ["/Admin"], case_sensitive=True)])
    assert match_event(rule, http_event(path="/Admin")) == ("path equals '/Admin'",)
    assert match_event(rule, http_event(path="/admin")) == ()


def test_none_field_never_matches():
    rule = make_rule([matcher("user_agent", Op.CONTAINS, ["nikto"])])
    assert match_event(rule, http_event(user_agent=None)) == ()


def test_integer_field_compared_as_string():
    rule = make_rule([matcher("status_code", Op.EQUALS, ["404"])])
    assert match_event(rule, http_event(status=404)) == ("status_code equals '404'",)


def test_enum_field_compared_by_value():
    rule = make_rule([matcher("event_type", Op.EQUALS, ["auth_failure"])], log_source=LogSource.AUTH)
    assert match_event(rule, auth_event()) == ("event_type equals 'auth_failure'",)
    assert match_event(rule, auth_event(event_type=EventType.AUTH_SUCCESS)) == ()


def test_first_matching_value_is_reported():
    rule = make_rule([matcher("user_agent", Op.CONTAINS, ["sqlmap", "nikto", "nmap"])])
    assert match_event(rule, http_event(user_agent="Mozilla/5.00 (Nikto/2.5.0)")) == ("user_agent contains 'nikto'",)


def test_any_condition_reports_every_matching_matcher():
    rule = make_rule([
        matcher("path", Op.STARTSWITH, ["/admin"]),
        matcher("user_agent", Op.CONTAINS, ["nikto"]),
        matcher("method", Op.EQUALS, ["POST"]),
    ])
    assert match_event(rule, http_event(path="/admin", user_agent="Nikto")) == (
        "path startswith '/admin'", "user_agent contains 'nikto'",
    )


def test_all_condition_requires_every_matcher():
    rule = make_rule([
        matcher("path", Op.STARTSWITH, ["/admin"]),
        matcher("user_agent", Op.CONTAINS, ["nikto"]),
    ], condition=MatchCondition.ALL)
    assert match_event(rule, http_event(path="/admin", user_agent="Nikto")) != ()
    assert match_event(rule, http_event(path="/admin", user_agent="Mozilla")) == ()


def test_log_source_must_match():
    rule = make_rule([matcher("username", Op.EQUALS, ["root"])], log_source=LogSource.AUTH)
    nginx_event = http_event()
    assert match_event(rule, nginx_event) == ()


def test_regex_uses_search_on_decoded_target():
    rule = make_rule([matcher("decoded_target", Op.REGEX, [r"\bunion\s+select\b"])])
    event = http_event(path="/search", query="q=1%27%20UNION%20SELECT%20password")
    assert match_event(rule, event) == (r"decoded_target regex '\bunion\s+select\b'",)
