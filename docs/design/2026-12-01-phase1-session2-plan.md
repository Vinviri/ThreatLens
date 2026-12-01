# ThreatLens Phase 1 · Session 2 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A strict Nginx Combined parser that turns raw access-log lines into `NormalizedEvent`s, and records every rejected or out-of-scope line instead of dropping it.

**Architecture:** `engine/parsers.py` has three layers. `read_log_lines` reads a file as bytes, enforcing the size limit. `parse_log_lines` is the format-independent loop: empty lines, length limit, UTF-8, control characters, byte order mark, and duplicate marking. Format-specific line parsers (`NginxParser` now, `AuthLogParser` in Session 3) implement one method, `parse_line`.

**Tech Stack:** Python 3.11 standard library (`re`, `ipaddress`, `datetime`, `urllib.parse`).

**Spec:** `docs/design/2026-12-01-threatlens-v1-design.md` §6.1, §6.2.

## Global Constraints

- Same as Session 1. No new dependencies.
- `raw_log` is the original line text, unchanged. `raw_sha256` hashes the original line bytes without the line terminator.
- Timestamps are converted to UTC. The month table is fixed English, independent of locale.
- One bad line never stops the run.

## Review Focus

1. Nginx escapes `"` inside fields as `\x22`. A User-Agent containing it must parse, and `raw_log` must keep the escape. → `test_escaped_quote_in_user_agent`
2. A sample log saved with Windows line endings must give the same hashes and IDs as the LF version. → `test_crlf_and_lf_files_give_identical_events`
3. Malformed percent-encoding (`%zz`, a trailing `%`) or bytes that are not UTF-8 after decoding (`%ff`) must not crash decoding. → `test_malformed_percent_encoding_does_not_crash`
4. A file edited in Notepad may start with a UTF-8 byte order mark. Line 1 must become a parse error that says so, not a confusing "invalid IP". → `test_byte_order_mark_reported`
5. A huge line must not end up whole inside a parse error. → `test_line_too_long_is_truncated_in_error`

---

### Task 1: Format-independent reading and line loop

**Files:**
- Modify: `engine/models.py` (`ParseError` gets `detail: str = ""`)
- Create: `engine/parsers.py`
- Test: `tests/unit/test_parse_loop.py`

**Interfaces:**
- Produces:
  - `class LogFileError(ValueError)`
  - `@dataclass(frozen=True, slots=True) class SourceContext`: `scenario_id: str`, `source_file: str`, `target: str`
  - `@dataclass(frozen=True, slots=True) class ParseResult`: `events: tuple[NormalizedEvent, ...]`, `parse_errors: tuple[ParseError, ...]`, `skipped_lines: tuple[SkippedLine, ...]`
  - `class LineParser(Protocol)`: `def parse_line(self, text: str, raw: bytes, line_number: int) -> NormalizedEvent | ParseError | SkippedLine`
  - `def read_log_lines(path: Path, max_file_size_bytes: int) -> list[bytes]`: splits on `\n`, strips one trailing `\r`, drops the empty piece after a final newline. Missing, unreadable or oversized files raise `LogFileError`.
  - `def parse_log_lines(lines: Sequence[bytes], line_parser: LineParser, source_file: str, max_line_length: int) -> ParseResult`
- Reasons (stable codes): skipped `empty_line`; errors `line_too_long`, `invalid_utf8`, `control_characters`, `byte_order_mark`.
- Duplicates: an event whose `raw_sha256` equals an earlier event's in the same call gets `duplicate_of` = that earlier event's `event_id`.

- [ ] Tests first: empty line skipped; one bad line in the middle leaves the others parsed with correct line numbers; duplicates `[A, A, B, A]` → lines 2 and 4 point to line 1's ID; line too long → truncated `raw_log` ending with `[truncated N bytes]`; invalid UTF-8 → backslash-escaped `raw_log`; NUL and TAB → `control_characters`; BOM on line 1 → `byte_order_mark`; CRLF and LF files give identical bytes; trailing newline gives no extra line; oversized and missing files raise `LogFileError`.
- [ ] Run → FAIL (import error). Implement. Run → PASS.

### Task 2: Nginx Combined line parser

**Files:**
- Modify: `engine/parsers.py`
- Test: `tests/unit/test_nginx_parser.py`

**Interfaces:**
- Consumes: Task 1 types; `make_event_id`, `sha256_hex` from models; `LimitsConfig` from config.
- Produces:
  - `class NginxParser`: `__init__(self, context: SourceContext)`; `parse_line(...)` per the `LineParser` protocol.
  - `def parse_nginx_file(path: Path, context: SourceContext, limits: LimitsConfig) -> ParseResult`
- Field rules:
  - `source_ip` is validated and normalized with `str(ipaddress.ip_address(...))`.
  - `remote_user` maps to `username`, and `"-"` maps to `None`.
  - A User-Agent of `"-"` maps to `None`.
  - `status_code` must be in 100–599.
  - The request line must be `METHOD /target HTTP/d.d`, with the method in `[A-Z]{1,16}`.
  - `path` is the part before the first `?`, and `query` is the part after it (`None` if there is no `?`).
  - `decoded_target` is 2 rounds of percent-decoding. `+` becomes a space only in the query.
  - `payload_signature` is `sha256_hex(decoded_query.lower())` when the query is non-empty, else `None`.
- Error reasons: `invalid_format`, `invalid_ip`, `invalid_timestamp`, `invalid_request_line`, `invalid_status`.

- [ ] Tests first: all fields of a valid line (including UTC conversion from `+0700` and `-0500`); query split and 2-round decoding (`%2527` → `'`); `+` handling; empty query has no signature; signature ignores case; `remote_user`; `"-"` User-Agent; IPv6 normalization; escaped quote; malformed percent-encoding; parametrized error cases for each reason; `parse_nginx_file` end to end.
- [ ] Run → FAIL. Implement. Run → PASS.

### Task 3: Wrap-up

- [ ] Update design §6.2 with the field rules above. Full suite passes. Commit `feat(engine): strict Nginx combined log parser`.
