from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


def command(state: Path, *args: str) -> list[str]:
    return [sys.executable, "-m", "purplenet", "--state", str(state), *args]


def run_ok(state: Path, *args: str) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command(state, *args), text=True, capture_output=True, check=False)
    assert result.returncode == 0, result.stderr
    return result


def init_state(state: Path) -> None:
    run_ok(state, "init")


def mock_command(state: Path) -> list[str]:
    return command(
        state,
        "run-mock",
        "--scope",
        str(state / "examples/scope.json"),
        "--approval",
        str(state / "examples/approval.json"),
        "--scenario",
        str(state / "examples/scenario.json"),
        "--actor",
        "example-operator",
    )


def test_cli_reports_recovers_and_verifies_interrupted_mock(tmp_path):
    state = tmp_path / "state"
    init_state(state)
    subprocess.run(mock_command(state), text=True, capture_output=True, check=True)
    runs = json.loads(run_ok(state, "list-runs").stdout)
    run_id = runs[0]["id"]
    run_ok(state, "report-run", run_id, "--actor", "reviewer")
    report = json.loads((state / "reports" / f"{run_id}.json").read_bytes())
    assert report["detection_result"] == "not_evaluated"
    assert (state / "reports" / f"{run_id}.md").is_file()
    runs[0]["state"] = "running"
    (state / "runs" / f"{run_id}.json").write_text(json.dumps(runs[0]), encoding="utf-8")
    first = json.loads(run_ok(state, "recover-interrupted", "--actor", "recovery-owner").stdout)
    second = json.loads(run_ok(state, "recover-interrupted", "--actor", "recovery-owner").stdout)
    assert first == [run_id]
    assert second == []
    run_ok(state, "verify-audit")
    assert subprocess.run(command(state, "show-run", "../outside"), capture_output=True).returncode


def test_changed_scenario_returns_failure_and_creates_no_run(tmp_path):
    state = tmp_path / "state"
    init_state(state)
    path = state / "examples/scenario.json"
    scenario = json.loads(path.read_bytes())
    scenario["mock_events"][0]["label"] = "changed after approval"
    path.write_text(json.dumps(scenario), encoding="utf-8")
    result = subprocess.run(mock_command(state), text=True, capture_output=True, check=False)
    assert result.returncode != 0
    assert "scenario not approved" in result.stderr
    assert list((state / "runs").iterdir()) == []
    run_ok(state, "verify-audit")


def test_state_check_outputs_findings_and_does_not_repair(tmp_path):
    state = tmp_path / "state"
    init_state(state)
    fresh = json.loads(run_ok(state, "check-state").stdout)
    assert fresh["consistent"] is True
    subprocess.run(mock_command(state), text=True, capture_output=True, check=True)
    valid = json.loads(run_ok(state, "check-state").stdout)
    assert valid["runs_checked"] == 1
    input_path = next((state / "inputs").iterdir())
    input_path.unlink()
    audit_bytes = (state / "audit.jsonl").read_bytes()
    result = subprocess.run(command(state, "check-state"), text=True, capture_output=True)
    assert result.returncode != 0
    invalid = json.loads(result.stdout)
    assert invalid["consistent"] is False
    assert invalid["findings"][0]["code"] == "missing_or_unsafe_inputs"
    assert not input_path.exists()
    assert (state / "audit.jsonl").read_bytes() == audit_bytes


def test_concurrent_cli_runs_serialize_and_preserve_audit_chain(tmp_path):
    state = tmp_path / "state"
    init_state(state)
    processes = [
        subprocess.Popen(mock_command(state), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for _ in range(2)
    ]
    for process in processes:
        stdout, stderr = process.communicate(timeout=20)
        assert process.returncode == 0, (stdout.decode(), stderr.decode())
    runs = json.loads(run_ok(state, "list-runs").stdout)
    assert len(runs) == 2
    assert all(run["state"] == "completed" for run in runs)
    assert "Verified" in run_ok(state, "verify-audit").stdout
