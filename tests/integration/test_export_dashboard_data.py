"""scripts/export_dashboard_data.py: engine output for every scenario, ready for the dashboard."""

import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCENARIOS = ROOT / "data" / "scenarios"
GENERATED_AT = datetime(2026, 12, 4, 1, 2, 3, tzinfo=timezone.utc)


def _load_script():
    spec = importlib.util.spec_from_file_location("export_dashboard_data", ROOT / "scripts" / "export_dashboard_data.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def exported(tmp_path_factory):
    output = tmp_path_factory.mktemp("dashboard_data")
    entries = _load_script().export_all(SCENARIOS, output, GENERATED_AT)
    return output, entries


def test_index_lists_every_scenario(exported):
    output, entries = exported
    index = json.loads((output / "index.json").read_text(encoding="utf-8"))
    assert index["schema_version"] == "1.0"
    assert index["generated_at"] == "2026-12-04T01:02:03Z"
    assert [s["scenario_id"] for s in index["scenarios"]] == [
        "scenario_1_botnet_noise", "scenario_2_low_and_slow", "scenario_3_coordinated_attack",
    ]
    assert index["scenarios"] == entries
    assert set(index["scenarios"][0]) == {"scenario_id", "title", "description", "file", "summary"}


def test_each_scenario_file_is_a_valid_report(exported):
    output, entries = exported
    for entry in entries:
        document = json.loads((output / entry["file"]).read_text(encoding="utf-8"))
        assert document["metadata"]["schema_version"] == "1.0"
        assert document["metadata"]["scenario"]["scenario_id"] == entry["scenario_id"]
        assert document["summary"] == entry["summary"]


def test_expected_totals_reach_the_dashboard(exported):
    _, entries = exported
    totals = {e["scenario_id"]: (e["summary"]["total_findings"], e["summary"]["total_alerts"],
                                 e["summary"]["total_campaigns"]) for e in entries}
    assert totals == {
        "scenario_1_botnet_noise": (8, 0, 0),
        "scenario_2_low_and_slow": (4, 2, 0),
        "scenario_3_coordinated_attack": (8, 3, 1),
    }


def test_only_expected_files_are_written(exported):
    output, entries = exported
    assert sorted(p.name for p in output.iterdir()) == sorted(["index.json"] + [e["file"] for e in entries])
    for path in output.iterdir():
        assert b"\r" not in path.read_bytes()


def test_dashboard_test_fixtures_match_the_engine(tmp_path):
    """dashboard/src/fixtures holds real engine output; this fails if the engine changes and they go stale."""
    fixed = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
    _load_script().export_all(SCENARIOS, tmp_path, fixed)
    fixtures = ROOT / "dashboard" / "src" / "fixtures"
    for name in ("index.json", "scenario_3_coordinated_attack.json"):
        assert (fixtures / name).read_bytes() == (tmp_path / name).read_bytes(), (
            f"{name} is stale: regenerate it with export_all(..., generated_at=2026-12-01T00:00:00Z)"
        )
