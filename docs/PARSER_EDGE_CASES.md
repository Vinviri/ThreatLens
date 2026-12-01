# Parser Edge Cases

How ThreatLens's strict parsers handle unusual input, and which test pins each behaviour.

The rules behind these behaviours are in [design §6.2](design/2026-12-01-threatlens-v1-design.md). Three general principles apply:

- **Nothing is guessed.** A line that does not match the supported format exactly becomes a **parse error** with a stable `reason` code and a readable `detail`.
- **Out of scope is not an error.** A valid line that ThreatLens does not analyse becomes a **skipped line**.
- **One bad line never stops a file.**

Test files referenced below live in `tests/unit/` unless a path says otherwise.

## Every file (format-independent loop)

| Input | Result | Test |
|---|---|---|
| Empty or whitespace-only line | skipped, `empty_line` | `test_parse_loop.py::test_empty_line_is_skipped` |
| Line longer than 8,192 bytes | parse error `line_too_long`; `raw_log` truncated with `...[truncated N bytes]` | `test_parse_loop.py::test_line_too_long_is_truncated_in_error` |
| Bytes that are not valid UTF-8 | parse error `invalid_utf8`; `raw_log` backslash-escaped | `test_parse_loop.py::test_invalid_utf8_is_reported_with_escaped_raw_log` |
| Control characters (NUL, TAB, ESC, DEL) | parse error `control_characters` | `test_parse_loop.py::test_control_characters_rejected` |
| UTF-8 byte order mark (file saved by some editors) | parse error `byte_order_mark`, instead of a misleading "invalid IP" | `test_parse_loop.py::test_byte_order_mark_reported` |
| Windows line endings (CRLF) | identical lines, hashes and event IDs as LF | `test_parse_loop.py::test_crlf_and_lf_files_give_identical_events` |
| Final newline present or missing | no phantom empty last line | `test_parse_loop.py::test_trailing_newline_gives_no_extra_line`, `::test_file_without_trailing_newline` |
| Empty file / empty scenario | no events; the report is still valid | `test_parse_loop.py::test_empty_file_has_no_lines`, `integration/test_end_to_end_properties.py::test_empty_scenario_produces_valid_report` |
| The same line twice | both kept as evidence; the second has `duplicate_of`; never counted toward a threshold | `test_parse_loop.py::test_duplicate_lines_point_to_first_occurrence`, `test_detector.py::test_duplicates_do_not_count_toward_threshold` |
| A bad line between good ones | the others are parsed, with correct line numbers | `test_parse_loop.py::test_one_bad_line_does_not_stop_processing` |
| File larger than 50 MB / missing file | `LogFileError` before reading (the CLI prints `error:` and exits 1) | `test_parse_loop.py::test_oversized_file_rejected`, `::test_missing_file_rejected` |
| Log file that is a symbolic link, or resolves outside the scenario folder | `LogFileError` | `integration/test_end_to_end_properties.py::test_link_check_runs_without_symlink_privileges` |

## Nginx Combined

| Input | Result | Test |
|---|---|---|
| Valid line | every field filled; time converted to UTC | `test_nginx_parser.py::test_parses_all_fields_of_a_valid_line` |
| Negative UTC offset (`-0500`) | converted correctly | `test_nginx_parser.py::test_negative_offset_converted_to_utc` |
| Percent-encoded query | `path` and raw `query` kept; `decoded_target` decoded | `test_nginx_parser.py::test_query_split_decoded_and_signed` |
| Double-encoded payload (`%2527`) | decoded in 2 rounds to `'` | `test_nginx_parser.py::test_double_encoded_payload_decoded_in_two_rounds` |
| `+` in path vs query | a space only in the query | `test_nginx_parser.py::test_plus_is_space_only_in_query` |
| Bare `?` | `query` is `""`; no payload signature | `test_nginx_parser.py::test_empty_query_has_no_payload_signature` |
| Malformed escapes (`%zz`, trailing `%`, `%ff`) | no crash; left as is or U+FFFD | `test_nginx_parser.py::test_malformed_percent_encoding_does_not_crash` |
| Quote inside a field (Nginx writes `\x22`) | parsed; `raw_log` keeps the escape | `test_nginx_parser.py::test_escaped_quote_in_user_agent` |
| IPv6 in different spellings | normalized (`2001:DB8:0:0::1` → `2001:db8::1`) | `test_nginx_parser.py::test_ipv6_address_is_normalized` |
| `-` as User-Agent or user | `null` | `test_nginx_parser.py::test_dash_user_agent_is_none`, `::test_remote_user_becomes_username` |
| Bad IP, or a host name instead of an IP | `invalid_ip` | `test_nginx_parser.py::test_invalid_lines_become_parse_errors` |
| Non-English month, Feb 30, hour 24, offset `+2500`, ISO timestamp, empty brackets | `invalid_timestamp` | same parametrized test; `test_negative_cases.py::test_incomplete_nginx_records_are_rejected` |
| `"-"` request, TLS bytes on an HTTP port, absolute URL, lowercase method, no protocol, space in path, empty request | `invalid_request_line` | same parametrized tests |
| Status `000` or `600` | `invalid_status` | same parametrized test |
| Bytes `-`, extra trailing text, cut-off line, missing quotes, missing referer, User-Agent or status | `invalid_format` | same parametrized tests |

## auth.log (traditional syslog, sshd)

| Input | Result | Test |
|---|---|---|
| `Failed password for [invalid user] X from IP port N ssh2` | `auth_failure` | `test_auth_parser.py::test_failed_password_all_fields`, `::test_failed_password_for_invalid_user` |
| `Invalid user X from IP [port N]` | `auth_invalid_user`, never counted by TL-002, so one attempt is not counted twice | `test_auth_parser.py::test_invalid_user_line` |
| `Accepted password\|publickey for X from IP port N ssh2[: key]` | `auth_success` | `test_auth_parser.py::test_accepted_password_and_publickey` |
| Space-padded and two-digit days | both parsed | `test_auth_parser.py::test_two_digit_day` |
| Timezone with daylight saving time | converted with IANA rules (`tzdata`) | `test_auth_parser.py::test_timezone_with_daylight_saving` |
| December → January | year + 1, also when the December line was skipped | `test_auth_parser.py::test_year_rolls_over_after_december`, `::test_skipped_lines_count_for_rollover` |
| Other programs (CRON, systemd), other sshd messages, `Failed publickey` | skipped, `unsupported_message` | `test_auth_parser.py::test_out_of_scope_lines_are_skipped`, `test_negative_cases.py::test_incomplete_auth_records_are_rejected` |
| ISO-8601 syslog timestamp, missing `:`, missing host or message | `invalid_format` | `test_auth_parser.py::test_invalid_lines_become_parse_errors`, `test_negative_cases.py` |
| Bad month, Feb 30, hour 25 | `invalid_timestamp` | same parametrized test |
| Host other than the configured target | `hostname_mismatch` | same parametrized test; `test_sample_fixture` |
| Bad IP in a supported message | `invalid_ip` | same parametrized test |
| Supported message that is malformed or cut off: empty user, user with a space, port 70000, no port, `Accepted keyboard-interactive/pam`, bare `Invalid user` / `Failed password` / `Accepted` | `invalid_auth_message`: security-relevant, so visible rather than skipped | same parametrized test; `test_negative_cases.py::test_incomplete_auth_records_are_rejected` (bare messages were skipped until Phase 2; this is now a regression test) |

## scenario.yaml (inputs to the parsers)

| Input | Result | Test |
|---|---|---|
| `file:` with `..`, separators, an absolute path or a leading dot | `ConfigError` | `test_scenario_config.py::test_rejects_unsafe_file_names` |
| Windows device names (`NUL`, `con.log`, `COM1`) | `ConfigError` | same test |
| Same file listed twice, in any letter case | `ConfigError` | `test_scenario_config.py::test_rejects_duplicate_file` |
| Unknown or path-like timezone | `ConfigError` | `test_scenario_config.py::test_rejects_bad_timezone` |
| `scenario_id` different from the folder name | `ConfigError` | `test_scenario_config.py::test_scenario_id_must_match_folder_name` |

## Not supported in v1 (rejected, not guessed)

- Syslog with ISO-8601 or RFC 5424 timestamps, journald exports, Windows event logs.
- Apache formats, and Nginx formats other than Combined (`$body_bytes_sent` must be a number).
- Absolute-form (proxy) request lines, `CONNECT`, and malformed request lines, which scanners often send. They become parse errors, so that evidence is visible but not analysed.
- sshd messages other than the three supported families (for example `Failed publickey`, PAM messages, `Connection closed`); these are skipped.
- auth.log files whose lines are out of time order across a month boundary. The year rollover assumes chronological files.
