"""Command-line entry point: run the whole ThreatLens pipeline on one scenario.

    threatlens analyze --scenario data/scenarios/scenario_1_botnet_noise

Pipeline: load config, scenario and rules -> parse logs -> detect findings -> score
actors -> correlate campaigns -> write analysis_output.json.

Expected input problems (missing files, invalid YAML, unreadable logs, unwritable
output) are reported as one ``error:`` line on stderr with exit code 1. Anything else is
a bug and is allowed to surface with a traceback.
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from engine import __version__
from engine.config import DEFAULT_CONFIG_PATH, ConfigError, load_config, load_scenario
from engine.correlation_engine import correlate
from engine.detector import detect
from engine.exporter import AnalysisResult, ExportError, export_analysis
from engine.models import Status
from engine.parsers import LogFileError, parse_scenario_sources
from engine.risk_engine import assess_risk
from engine.rule_loader import DEFAULT_RULES_DIR, RuleValidationError, load_rules

DEFAULT_OUTPUT_ROOT = Path(__file__).resolve().parent.parent / "data" / "output"

EXIT_OK = 0
EXIT_INPUT_ERROR = 1
_EXPECTED_ERRORS = (ConfigError, RuleValidationError, LogFileError, ExportError)


def run_analysis(scenario_dir: Path, config_path: Path, rules_dir: Path) -> AnalysisResult:
    """Run every analysis stage for one scenario folder and return all results."""
    config = load_config(config_path)
    scenario = load_scenario(scenario_dir)
    ruleset = load_rules(rules_dir, config)
    parsed = parse_scenario_sources(scenario, config.limits)
    detection = detect(parsed.events, ruleset, config.dedup)
    risk = assess_risk(parsed.events, detection.findings, config.risk, config.dedup)
    correlation = correlate(risk.findings, risk.actors, config.correlation)
    return AnalysisResult(scenario, config, ruleset, parsed, detection, risk, correlation)


def main(argv: Sequence[str] | None = None) -> int:
    """Parse arguments, run the requested command and return the process exit code."""
    args = _build_parser().parse_args(argv)
    try:
        result = run_analysis(args.scenario, args.config, args.rules)
        path = export_analysis(result, args.output, datetime.now(timezone.utc).replace(microsecond=0))
    except _EXPECTED_ERRORS as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    _print_summary(result, path)
    return EXIT_OK


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threatlens",
        description="ThreatLens: SOC detection engine and actor-centric investigation (synthetic data only).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    analyze = commands.add_parser("analyze", help="analyze one scenario folder and write analysis_output.json")
    analyze.add_argument("--scenario", type=Path, required=True,
                         help="scenario folder containing scenario.yaml and its log files")
    analyze.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH,
                         help="engine configuration (default: config/threatlens.yaml)")
    analyze.add_argument("--rules", type=Path, default=DEFAULT_RULES_DIR,
                         help="folder of YAML detection rules (default: rules/)")
    analyze.add_argument("--output", type=Path, default=DEFAULT_OUTPUT_ROOT,
                         help="output root; the file goes to <output>/<scenario_id>/ (default: data/output/)")
    return parser


def _print_summary(result: AnalysisResult, path: Path) -> None:
    parse = result.parse_result
    alerts = sum(1 for finding in result.risk.findings if finding.status is Status.ALERT)
    lines = [
        f"scenario: {result.scenario.scenario_id} ({result.scenario.title})",
        f"ruleset: {result.ruleset.version}",
        f"events: {len(parse.events)}  parse errors: {len(parse.parse_errors)}  skipped lines: {len(parse.skipped_lines)}",
        f"findings: {len(result.risk.findings)}  alerts: {alerts}",
        f"actors: {len(result.correlation.actors)}  campaigns: {len(result.correlation.campaigns)}",
        f"wrote: {path}",
    ]
    print("\n".join(lines))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
