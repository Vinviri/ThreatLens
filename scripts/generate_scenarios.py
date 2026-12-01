"""Generate ThreatLens's synthetic scenario folders.

Every scenario is reproducible: a fixed random seed, fixed timestamps, and files written
with LF line endings, so running this script again produces byte-identical files.

All data is invented for ThreatLens. IP addresses come only from the documentation
ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24; usernames are made up.

Usage:
    python scripts/generate_scenarios.py                  # writes data/scenarios/
    python scripts/generate_scenarios.py --output DIR
"""

from __future__ import annotations

import argparse
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

DEFAULT_OUTPUT = Path(__file__).resolve().parent.parent / "data" / "scenarios"
TARGET = "web-server-01"
UTC_OFFSET = "+0700"
LOCAL_TZ = timezone(timedelta(hours=7))  # Asia/Jakarta has no daylight saving time
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

BROWSER_AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
)


@dataclass
class ScenarioFiles:
    """Lines of one scenario, each with its local time, plus its scenario.yaml text."""

    scenario_id: str
    scenario_yaml: str
    access: list[tuple[datetime, int, str]] = field(default_factory=list)
    auth: list[tuple[datetime, int, str]] = field(default_factory=list)

    def add_access(self, moment: datetime, line: str) -> None:
        self.access.append((moment, len(self.access), line))

    def add_auth(self, moment: datetime, line: str) -> None:
        self.auth.append((moment, len(self.auth), line))


# --------------------------------------------------------------------------- line formats


def nginx_line(ip: str, moment: datetime, request: str, status: int, size: int, agent: str,
               referer: str = "-", user: str = "-") -> str:
    """One Nginx Combined line; ``request`` is the full request line (or raw junk)."""
    stamp = f"{moment.day:02d}/{MONTHS[moment.month - 1]}/{moment.year}:{moment:%H:%M:%S} {UTC_OFFSET}"
    return f'{ip} - {user} [{stamp}] "{request}" {status} {size} "{referer}" "{agent}"'


def syslog_line(moment: datetime, program: str, pid: int, message: str) -> str:
    """One traditional syslog line (space-padded day, no year, no timezone)."""
    return f"{MONTHS[moment.month - 1]} {moment.day:>2} {moment:%H:%M:%S} {TARGET} {program}[{pid}]: {message}"


def get(path: str) -> str:
    return f"GET {path} HTTP/1.1"


# --------------------------------------------------------------------------- scenario 1


SCENARIO_1_YAML = """\
scenario_id: scenario_1_botnet_noise
title: Botnet noise
description: >-
  Thirty minutes of ordinary traffic to web-server-01 with background noise from
  four unrelated internet scanners and one administrator. Expected result: a few
  LOW and MEDIUM findings, no alerts and no campaign.
year: 2026
timezone: Asia/Jakarta
sources:
  - {file: access.log, log_source: nginx, target: web-server-01}
  - {file: auth.log, log_source: auth, target: web-server-01}
"""

BENIGN_PAGES = (
    "/", "/index.html", "/products", "/products?id={n}", "/about", "/contact", "/login",
    "/static/app.css", "/static/app.js", "/search?q=running+shoes", "/search?q=union+jack+shirt",
    "/search?q=how+to+sleep+better", "/blog/benchmarking-databases",
)

# (ip, start offset in seconds, user agent, paths): each bot finishes in under 5 minutes.
BOTS = (
    ("203.0.113.10", 120, "Mozilla/5.0 zgrab/0.x",
     ("/", "/.env", "/.git/config", "/wp-login.php", "/robots.txt", "/admin")),
    ("203.0.113.11", 420, "masscan/1.3 (https://github.com/robertdavidgraham/masscan)",
     ("/", "/phpmyadmin/", "/backup.zip", "/favicon.ico")),
    ("203.0.113.12", 900, "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)",
     ("/", "/nmaplowercheck1764554400", "/HNAP1", "/evox/about", "/.env", "/admin/")),
    ("203.0.113.13", 1300, "python-requests/2.31.0",
     ("/wp-login.php", "/xmlrpc.php", "/backup/db.sql", "/.env")),
)


def build_scenario_1() -> ScenarioFiles:
    """Botnet noise: benign visitors, one administrator and four unrelated scanners."""
    rng = random.Random(1337)
    start = datetime(2026, 12, 1, 9, 0, 0, tzinfo=LOCAL_TZ)
    files = ScenarioFiles("scenario_1_botnet_noise", SCENARIO_1_YAML)

    # Ten benign visitors browsing for thirty minutes.
    for index in range(10):
        ip = f"198.51.100.{20 + index}"
        agent = rng.choice(BROWSER_AGENTS)
        for _ in range(rng.randint(14, 22)):
            moment = start + timedelta(seconds=rng.randint(0, 1799))
            path = rng.choice(BENIGN_PAGES).format(n=rng.randint(1, 40))
            status = 304 if path.startswith("/static/") and rng.random() < 0.5 else 200
            size = 0 if status == 304 else rng.randint(800, 24000)
            files.add_access(moment, nginx_line(ip, moment, get(path), status, size, agent))

    # An administrator using the admin panel: a documented TL-001 false positive.
    admin_ip, admin_agent = "192.0.2.50", BROWSER_AGENTS[0]
    for offset, request, status in (
        (600, get("/admin"), 200), (630, get("/admin/orders"), 200),
        (700, "POST /admin/orders/17 HTTP/1.1", 302), (780, get("/admin/reports"), 200),
    ):
        moment = start + timedelta(seconds=offset)
        files.add_access(moment, nginx_line(admin_ip, moment, request, status, rng.randint(1500, 9000), admin_agent))
    files.add_auth(start + timedelta(seconds=570), syslog_line(
        start + timedelta(seconds=570), "sshd", 4101,
        "Accepted publickey for opsadmin from 192.0.2.50 port 51122 ssh2: ED25519 SHA256:Jm4cQyY2Zx0h1pT9kE3vW8sLr6uN5aB7dF0gH2iJ4kM",
    ))
    files.add_auth(start + timedelta(seconds=571), syslog_line(
        start + timedelta(seconds=571), "systemd", 1, "Started Session 12 of user opsadmin."))

    # Four unrelated scanners, each light and short.
    for ip, offset, agent, paths in BOTS:
        for step, path in enumerate(paths):
            moment = start + timedelta(seconds=offset + step * 15 + rng.randint(0, 5))
            status = 200 if path in ("/", "/robots.txt", "/favicon.ico") else 404
            files.add_access(moment, nginx_line(ip, moment, get(path), status, rng.randint(150, 600), agent))
    tls_moment = start + timedelta(seconds=1380)
    files.add_access(tls_moment, nginx_line(
        "203.0.113.13", tls_moment, r"\x16\x03\x01\x00\xa5\x01\x00\x00\xa1\x03\x03", 400, 157, "-"))

    # One scanner also tries SSH three times: below the TL-002 threshold of five.
    for attempt in range(3):
        moment = start + timedelta(seconds=1000 + attempt * 20)
        files.add_auth(moment, syslog_line(
            moment, "sshd", 4300 + attempt,
            f"Failed password for root from 203.0.113.12 port {41000 + attempt} ssh2"))
    closed = start + timedelta(seconds=1065)
    files.add_auth(closed, syslog_line(closed, "sshd", 4303,
                                       "Connection closed by authenticating user root 203.0.113.12 port 41003 [preauth]"))

    # A visitor mistypes a password twice, then logs in.
    for offset, message in (
        (1500, "Failed password for dana from 198.51.100.21 port 52210 ssh2"),
        (1510, "Failed password for dana from 198.51.100.21 port 52211 ssh2"),
        (1525, "Accepted password for dana from 198.51.100.21 port 52212 ssh2"),
    ):
        moment = start + timedelta(seconds=offset)
        files.add_auth(moment, syslog_line(moment, "sshd", 4400 + offset % 100, message))

    # Routine CRON sessions.
    for offset in (0, 600, 1200):
        moment = start + timedelta(seconds=offset)
        files.add_auth(moment, syslog_line(moment, "CRON", 3900 + offset // 100,
                                           "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"))
    return files


# --------------------------------------------------------------------------- scenario 2


SCENARIO_2_YAML = """\
scenario_id: scenario_2_low_and_slow
title: Low and slow
description: >-
  One night-time hour on web-server-01. One attacker scans with Nikto, then guesses
  SSH passwords in two bursts that are fast enough for TL-002. A second attacker
  guesses one password every four minutes and stays below the threshold. Expected
  result: four findings, two alerts, no campaign, and one undetected actor that
  documents the TL-002 blind spot.
year: 2026
timezone: Asia/Jakarta
sources:
  - {file: access.log, log_source: nginx, target: web-server-01}
  - {file: auth.log, log_source: auth, target: web-server-01}
"""

NIKTO_AGENT = "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000003)"


def add_ssh_guesses(files: ScenarioFiles, ip: str, first: datetime, users: list[str], interval: int,
                    pid_base: int, port_base: int) -> None:
    """Failed SSH password attempts at exact intervals.

    Like real sshd, a guess for a user that does not exist (anything but root here)
    first logs ``Invalid user``, then ``Failed password for invalid user`` in the same second.
    """
    for attempt, user in enumerate(users):
        moment = first + timedelta(seconds=attempt * interval)
        pid, port = pid_base + attempt, port_base + attempt
        if user == "root":
            files.add_auth(moment, syslog_line(moment, "sshd", pid, f"Failed password for root from {ip} port {port} ssh2"))
        else:
            files.add_auth(moment, syslog_line(moment, "sshd", pid, f"Invalid user {user} from {ip} port {port}"))
            files.add_auth(moment, syslog_line(
                moment, "sshd", pid, f"Failed password for invalid user {user} from {ip} port {port} ssh2"))


def build_scenario_2() -> ScenarioFiles:
    """Low and slow: a steady guesser that TL-002 catches and a slow one that it misses."""
    rng = random.Random(2026)
    start = datetime(2026, 12, 2, 1, 0, 0, tzinfo=LOCAL_TZ)
    files = ScenarioFiles("scenario_2_low_and_slow", SCENARIO_2_YAML)

    # A few night-time visitors.
    for index in range(5):
        ip = f"198.51.100.{30 + index}"
        agent = rng.choice(BROWSER_AGENTS)
        for _ in range(rng.randint(6, 12)):
            moment = start + timedelta(seconds=rng.randint(0, 3599))
            path = rng.choice(BENIGN_PAGES).format(n=rng.randint(1, 40))
            files.add_access(moment, nginx_line(ip, moment, get(path), 200, rng.randint(800, 24000), agent))

    # Routine CRON sessions and two legitimate SSH users.
    for offset in (0, 900, 1800, 2700):
        moment = start + timedelta(seconds=offset)
        files.add_auth(moment, syslog_line(moment, "CRON", 6100 + offset // 100,
                                           "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"))
    deploy = start + timedelta(seconds=1200)
    files.add_auth(deploy, syslog_line(
        deploy, "sshd", 6201,
        "Accepted publickey for deploy from 192.0.2.60 port 50510 ssh2: ED25519 SHA256:q8Wm2Yt5Lp3Xc7Vn1Bz9Rk4Hs6Df0Ga2Jx8Ue5Oi3Ty"))
    files.add_auth(deploy + timedelta(seconds=1), syslog_line(
        deploy + timedelta(seconds=1), "systemd", 1, "Started Session 41 of user deploy."))
    for offset, message in (
        (2400, "Failed password for maria from 198.51.100.40 port 53311 ssh2"),
        (2420, "Accepted password for maria from 198.51.100.40 port 53312 ssh2"),
    ):
        moment = start + timedelta(seconds=offset)
        files.add_auth(moment, syslog_line(moment, "sshd", 6300 + offset % 100, message))

    # Steady guesser (exact times, no jitter): Nikto recon, then two SSH bursts.
    for offset, path in ((300, "/.env"), (320, "/wp-login.php"), (340, "/phpmyadmin/")):
        moment = start + timedelta(seconds=offset)
        files.add_access(moment, nginx_line("203.0.113.50", moment, get(path), 404, 162, NIKTO_AGENT))
    add_ssh_guesses(files, "203.0.113.50", start + timedelta(seconds=600),
                    ["root", "admin", "ubuntu", "test", "oracle", "postgres", "git", "pi"], 50, 7100, 40100)
    add_ssh_guesses(files, "203.0.113.50", start + timedelta(seconds=1800),
                    ["root", "admin", "support", "user", "guest", "ftp"], 50, 7200, 40200)

    # Low-and-slow guesser: one attempt every 240 s for an hour, never 5 within 300 s.
    add_ssh_guesses(files, "198.51.100.77", start + timedelta(seconds=30),
                    ["root", "admin", "test"] * 5, 240, 7300, 43000)
    return files


# --------------------------------------------------------------------------- writing

SCENARIOS = {
    "scenario_1_botnet_noise": build_scenario_1,
    "scenario_2_low_and_slow": build_scenario_2,
}


def write_scenario(files: ScenarioFiles, output_root: Path) -> list[Path]:
    """Write one scenario folder; lines are sorted by time (ties keep insertion order)."""
    folder = output_root / files.scenario_id
    folder.mkdir(parents=True, exist_ok=True)
    written = []
    for name, entries in (("access.log", files.access), ("auth.log", files.auth)):
        lines = [line for _moment, _index, line in sorted(entries)]
        path = folder / name
        path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
        written.append(path)
    yaml_path = folder / "scenario.yaml"
    yaml_path.write_bytes(files.scenario_yaml.encode("utf-8"))
    written.append(yaml_path)
    return written


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate ThreatLens synthetic scenarios.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="output root (default: data/scenarios)")
    args = parser.parse_args()
    for builder in SCENARIOS.values():
        for path in write_scenario(builder(), args.output):
            print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
