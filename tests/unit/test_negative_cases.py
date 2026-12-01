"""Negative tests from brief §12-C that are not covered elsewhere.

Ordinary traffic must not produce findings, and incomplete records must be rejected
with a reason instead of being half-parsed. (Invalid formats, malformed YAML, invalid
IPs, repeated events, uncorrelated IPs and out-of-window events are covered in the
parser, rule loader, detector and correlation test files.)
"""

import pytest
from factories import http_event

from engine.config import load_config
from engine.detector import detect, match_event
from engine.models import ParseError
from engine.parsers import AuthLogParser, NginxParser, SourceContext
from engine.rule_loader import DEFAULT_RULES_DIR, load_rules

CONFIG = load_config()
RULESET = load_rules(DEFAULT_RULES_DIR, CONFIG)
TL004 = next(rule for rule in RULESET.rules if rule.rule_id == "TL-004")


@pytest.mark.parametrize("agent", [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "curl/8.5.0",
    "python-requests/2.31.0",
    "Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)",
])
def test_benign_user_agents_do_not_match_tl004(agent):
    assert match_event(TL004, http_event(user_agent=agent)) == ()


def test_normal_http_requests_produce_no_findings():
    requests = [
        ("GET", "/", None), ("GET", "/index.html", None), ("GET", "/static/app.js", None),
        ("GET", "/products", "id=3"), ("GET", "/search", "q=how+to+sleep+better"),
        ("GET", "/search", "q=union+jack+shirt"), ("POST", "/login", None),
        ("GET", "/api/v1/orders", "page=2&sort=desc"), ("GET", "/blog/benchmarking-databases", None),
        ("GET", "/docs/information-schema-overview", None),
    ]
    events = [http_event(seconds=i, method=method, path=path, query=query)
              for i, (method, path, query) in enumerate(requests)]
    result = detect(events, RULESET, CONFIG.dedup)
    assert result.findings == ()
    assert result.matched_event_ids == ()


NGINX = NginxParser(SourceContext("scenario_test", "access.log", "web-server-01"))
AUTH = AuthLogParser(SourceContext("scenario_test", "auth.log", "web-server-01"), 2026, "Asia/Jakarta")


@pytest.mark.parametrize(("text", "reason"), [
    ('192.0.2.10 - - [01/Dec/2026:09:00:00 +0700] "GET / HTTP/1.1" 200 512 "-"', "invalid_format"),   # no User-Agent
    ('192.0.2.10 - - [01/Dec/2026:09:00:00 +0700] "GET / HTTP/1.1" 200 512', "invalid_format"),       # no referer, UA
    ('192.0.2.10 - - [01/Dec/2026:09:00:00 +0700] "GET / HTTP/1.1"', "invalid_format"),               # no status
    ('192.0.2.10 - - [] "GET / HTTP/1.1" 200 512 "-" "-"', "invalid_timestamp"),                      # empty time
    ('192.0.2.10 - - [01/Dec/2026:09:00:00 +0700] "" 200 512 "-" "-"', "invalid_request_line"),       # empty request
])
def test_incomplete_nginx_records_are_rejected(text, reason):
    result = NGINX.parse_line(text, text.encode("utf-8"), 1)
    assert isinstance(result, ParseError) and result.reason == reason


@pytest.mark.parametrize(("text", "reason"), [
    ("Dec  1 09:00:00 web-server-01 sshd[1]:", "invalid_format"),                                    # no message
    ("Dec  1 09:00:00 sshd[1]: Failed password for root from 192.0.2.10 port 1 ssh2", "invalid_format"),  # no host
    ("Dec  1 09:00:00 web-server-01 sshd[1]: Failed password for root", "invalid_auth_message"),     # no source
    # Regression (found in Phase 2): a cut-off "Invalid user" used to be skipped while a
    # cut-off "Failed password for root" was a parse error. Both are now parse errors.
    ("Dec  1 09:00:00 web-server-01 sshd[1]: Invalid user", "invalid_auth_message"),
    ("Dec  1 09:00:00 web-server-01 sshd[1]: Failed password", "invalid_auth_message"),
    ("Dec  1 09:00:00 web-server-01 sshd[1]: Accepted", "invalid_auth_message"),
    ("Dec  1 09:00:00 web-server-01 sshd[1]: Failed publickey for root from 192.0.2.10 port 1 ssh2", "unsupported_message"),
])
def test_incomplete_auth_records_are_rejected(text, reason):
    result = AUTH.parse_line(text, text.encode("utf-8"), 1)
    assert getattr(result, "reason", None) == reason
