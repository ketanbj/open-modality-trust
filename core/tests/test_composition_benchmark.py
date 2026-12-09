"""Check the evaluator preserves its policy controls and actual state schedules."""

import runpy
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/benchmark_composition.py"
pytestmark = pytest.mark.skipif(not SCRIPT.is_file(), reason="evaluator belongs to the umbrella checkout")


def test_evaluation_controls_agree_only_at_equivalent_policy():
    experiment = runpy.run_path(str(SCRIPT))
    report = experiment["run"](1)
    assert report["summary"] == {
        "serial_observations": 80,
        "typed_decision_mismatches": 0,
        "negative_v2_acceptances": 0,
    }
    rows = {(row["mode"], row["scenario"]): row for row in report["rows"]}
    assert rows["single-sight-v1", "missing-tactile"]["accepted"]
    assert rows["naive-aggregation-isolated-simulation", "cross-interaction-splice"]["accepted"]
    assert not rows["context-bound-v2", "cross-interaction-splice"]["accepted"]
    assert rows["context-bound-v2", "valid"]["receipt_count"] == 1
    assert rows["context-bound-v2", "replay"]["new_receipts"] == 0
    assert rows["context-bound-v2", "replay"]["receipt_count"] == 1
    for scenario in report["matrix_preregistered_in_source"]:
        assert (
            rows["typed-serial-reference-simulation", scenario]["accepted"]
            == rows["context-bound-v2", scenario]["accepted"]
        )
    schedules = {row["schedule"]: row for row in report["transaction_schedules"]}
    assert schedules["rollback-then-retry"]["state_unchanged_after_failure"]
    assert schedules["rollback-then-retry"]["receipt_count_after_retry"] == 1
    assert sum(row["accepted"] for row in schedules["eight-concurrent-attempts"]["attempts"]) == 1
    assert schedules["eight-concurrent-attempts"]["receipt_count"] == 1


def test_evaluator_refuses_writes_outside_ignored_output(tmp_path):
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--repetitions", "1", "--output", str(tmp_path / "report.json")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert "fresh file beneath" in result.stderr
    assert not (tmp_path / "report.json").exists()
