from __future__ import annotations

import time
import uuid

import pytest
from conftest import records

from purplenet import audit, health, lifecycle, report, runner
from purplenet.errors import PurpleNetError
from purplenet.models import RunState
from purplenet.store import Store


def current_records():
    now = int(time.time())
    return records(now - 1, now + 3600)


def test_exports_provenance_checked_synthetic_report(store):
    scope, approval, scenario = current_records()
    run = runner.run_mock(store, scope, approval, scenario, "operator")
    path = report.export(store, run.id, "reviewer")
    saved = Store.read_model(path, report.MockReport)
    assert path.with_suffix(".md").is_file()
    assert saved.evidence_kind == "synthetic_only"
    assert saved.detection_result == "not_evaluated"
    assert saved.inputs.approval.scenario_sha256 == run.scenario_sha256
    assert audit.verify(store) >= 4
    run.events[0].label = "modified"
    store.write(store.root / "runs" / f"{run.id}.json", run)
    with pytest.raises(PurpleNetError, match="differs"):
        report.export(store, run.id, "reviewer")


def test_recovers_all_abandoned_states_once_and_preserves_evidence(store):
    scope, approval, scenario = current_records()
    completed = runner.run_mock(store, scope, approval, scenario, "operator")
    abandoned_ids = []
    for state in (RunState.APPROVED, RunState.READY, RunState.RUNNING):
        abandoned = completed.model_copy(deep=True)
        abandoned.id = str(uuid.uuid4())
        abandoned.state = state
        store.write(store.root / "runs" / f"{abandoned.id}.json", abandoned)
        abandoned_ids.append(abandoned.id)
    recovered = lifecycle.recover_interrupted(store, "recovery-owner")
    assert set(recovered) == set(abandoned_ids)
    for run_id in abandoned_ids:
        saved = Store.read_model(store.root / "runs" / f"{run_id}.json", type(completed))
        assert saved.state == RunState.RECOVERY_REQUIRED
        assert len(saved.events) == len(completed.events)
    before = audit.verify(store)
    assert lifecycle.recover_interrupted(store, "recovery-owner") == []
    assert audit.verify(store) == before
    saved_completed = Store.read_model(
        store.root / "runs" / f"{completed.id}.json", type(completed)
    )
    assert saved_completed.state == RunState.COMPLETED


def test_new_run_recovers_abandoned_work_and_corrupt_inventory_blocks_dispatch(store):
    scope, approval, scenario = current_records()
    old = runner.run_mock(store, scope, approval, scenario, "operator")
    old.state = RunState.RUNNING
    store.write(store.root / "runs" / f"{old.id}.json", old)
    new = runner.run_mock(store, scope, approval, scenario, "operator")
    assert old.id != new.id
    saved = Store.read_model(store.root / "runs" / f"{old.id}.json", type(old))
    assert saved.state == RunState.RECOVERY_REQUIRED
    report.export(store, old.id, "reviewer")
    broken = store.root / "runs" / "broken.json"
    broken.write_bytes(b"not JSON")
    count = len(list((store.root / "runs").iterdir()))
    with pytest.raises(PurpleNetError):
        runner.run_mock(store, scope, approval, scenario, "operator")
    assert len(list((store.root / "runs").iterdir())) == count


def test_terminal_runs_cannot_restart_or_complete_from_ready(store):
    assert not RunState.COMPLETED.can_transition_to(RunState.RUNNING)
    assert not RunState.FAILED.can_transition_to(RunState.RUNNING)
    assert not RunState.RECOVERY_REQUIRED.can_transition_to(RunState.RUNNING)
    assert not RunState.READY.can_transition_to(RunState.COMPLETED)
    scope, approval, scenario = current_records()
    run = runner.run_mock(store, scope, approval, scenario, "operator")
    run.state = RunState.READY
    old_timestamp = run.updated_unix
    with pytest.raises(ValueError, match="backwards"):
        run.transition(RunState.RUNNING, old_timestamp - 1)
    assert run.state == RunState.READY
    assert run.updated_unix == old_timestamp


def test_invalid_audit_blocks_recovery_before_state_changes(store):
    scope, approval, scenario = current_records()
    run = runner.run_mock(store, scope, approval, scenario, "operator")
    run.state = RunState.RUNNING
    path = store.root / "runs" / f"{run.id}.json"
    store.write(path, run)
    (store.root / "audit.jsonl").write_bytes(b"corrupted audit\n")
    with pytest.raises(PurpleNetError):
        lifecycle.recover_interrupted(store, "recovery-owner")
    assert Store.read_model(path, type(run)).state == RunState.RUNNING
    with pytest.raises(PurpleNetError):
        runner.run_mock(store, scope, approval, scenario, "operator")


def test_state_check_accepts_fresh_and_valid_stores_without_changing_evidence(store):
    fresh = health.check(store)
    assert fresh.consistent
    assert fresh.audit_records == 0
    assert not (store.root / "audit.jsonl").exists()
    scope, approval, scenario = current_records()
    run = runner.run_mock(store, scope, approval, scenario, "operator")
    path = store.root / "runs" / f"{run.id}.json"
    run.state = RunState.RUNNING
    store.write(path, run)
    before_run = path.read_bytes()
    before_audit = (store.root / "audit.jsonl").read_bytes()
    checked = health.check(store)
    assert checked.consistent
    assert checked.active_runs == 1
    assert checked.runs_checked == 1
    assert path.read_bytes() == before_run
    assert (store.root / "audit.jsonl").read_bytes() == before_audit


def test_state_check_reports_missing_inputs_and_unlinked_run_ids(store):
    scope, approval, scenario = current_records()
    run = runner.run_mock(store, scope, approval, scenario, "operator")
    orphan = run.model_copy(deep=True)
    orphan.id = str(uuid.uuid4())
    store.write(store.root / "runs" / f"{orphan.id}.json", orphan)
    checked = health.check(store)
    assert not checked.consistent
    assert any(
        finding.code == "missing_run_authorization" and finding.run_id == orphan.id
        for finding in checked.findings
    )
    assert any(
        finding.code == "missing_or_unsafe_inputs" and finding.run_id == orphan.id
        for finding in checked.findings
    )


def test_state_check_collects_audit_and_provenance_failures_then_invalid_inventory(store):
    scope, approval, scenario = current_records()
    run = runner.run_mock(store, scope, approval, scenario, "operator")
    run.events[0].label = "tampered"
    store.write(store.root / "runs" / f"{run.id}.json", run)
    (store.root / "audit.jsonl").write_bytes(b"invalid\n")
    checked = health.check(store)
    assert not checked.consistent
    assert checked.audit_records is None
    assert any(finding.code == "invalid_audit_history" for finding in checked.findings)
    assert any(finding.code == "invalid_run_provenance" for finding in checked.findings)
    (store.root / "runs" / "broken.json").write_bytes(b"invalid")
    checked = health.check(store)
    assert any(finding.code == "invalid_run_inventory" for finding in checked.findings)
    assert checked.runs_checked == 0
