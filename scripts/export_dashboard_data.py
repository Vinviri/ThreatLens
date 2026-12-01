"""Export analysis results for the dashboard.

Runs the ThreatLens engine on every scenario folder and writes, into the dashboard's
static data folder:

- ``<scenario_id>.json``: the full analysis_output.json document for that scenario;
- ``index.json``: the list of scenarios (ID, title, description, file, summary) that the
  dashboard's scenario selector reads.

Files are written atomically with LF line endings by the engine's own exporter.

Usage:
    python scripts/export_dashboard_data.py                       # writes dashboard/public/data/
    python scripts/export_dashboard_data.py --output DIR
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from engine.cli import run_analysis
from engine.config import DEFAULT_CONFIG_PATH, SCENARIO_FILE_NAME
from engine.exporter import SCHEMA_VERSION, build_report, render_report, write_report
from engine.models import format_utc
from engine.rule_loader import DEFAULT_RULES_DIR

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCENARIOS_DIR = ROOT / "data" / "scenarios"
DEFAULT_OUTPUT_DIR = ROOT / "dashboard" / "public" / "data"
INDEX_FILE_NAME = "index.json"


def export_all(scenarios_dir: Path, output_dir: Path, generated_at: datetime) -> list[dict[str, Any]]:
    """Analyse every scenario folder under ``scenarios_dir`` and write the dashboard data files.

    Returns the index entries, in scenario-ID order.
    """
    folders = sorted(path for path in scenarios_dir.iterdir() if (path / SCENARIO_FILE_NAME).is_file())
    entries: list[dict[str, Any]] = []
    for folder in folders:
        result = run_analysis(folder, DEFAULT_CONFIG_PATH, DEFAULT_RULES_DIR)
        document = build_report(result, generated_at)
        file_name = f"{result.scenario.scenario_id}.json"
        write_report(render_report(document), output_dir / file_name)
        entries.append({
            "scenario_id": result.scenario.scenario_id,
            "title": result.scenario.title,
            "description": result.scenario.description,
            "file": file_name,
            "summary": document["summary"],
        })
    index = {"schema_version": SCHEMA_VERSION, "generated_at": format_utc(generated_at), "scenarios": entries}
    write_report(render_report(index), output_dir / INDEX_FILE_NAME)
    return entries


def main() -> int:
    parser = argparse.ArgumentParser(description="Export ThreatLens analysis results for the dashboard.")
    parser.add_argument("--scenarios", type=Path, default=DEFAULT_SCENARIOS_DIR, help="scenario folders (default: data/scenarios)")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT_DIR, help="output folder (default: dashboard/public/data)")
    args = parser.parse_args()
    entries = export_all(args.scenarios, args.output, datetime.now(timezone.utc).replace(microsecond=0))
    for entry in entries:
        summary = entry["summary"]
        print(f"{entry['scenario_id']}: {summary['total_findings']} findings, {summary['total_alerts']} alerts, "
              f"{summary['total_campaigns']} campaigns -> {args.output / entry['file']}")
    print(f"index: {args.output / INDEX_FILE_NAME}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
