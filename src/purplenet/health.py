"""Read-only consistency preflight for local mock state."""

from __future__ import annotations

from purplenet import audit, report
from purplenet.models import Finding, RunInputs, RunState, StateCheck
from purplenet.store import Store


def check(store: Store) -> StateCheck:
    with store.lock():
        result = StateCheck(
            schema_version=1,
            consistent=True,
            runs_checked=0,
            active_runs=0,
            recovery_required_runs=0,
            audit_records=None,
            findings=[],
            limitations=[
                "Internal consistency does not prove authenticity against a local writer.",
                "No network isolation, independent sensor, approval identity, or service health "
                "is checked.",
                "Active or recovery-required runs require operator review even if their stored "
                "data is consistent.",
            ],
        )

        def finding(code: str, run_id: str | None, detail: str) -> None:
            result.consistent = False
            result.findings.append(Finding(code=code, run_id=run_id, detail=detail))

        try:
            runs = store.list_runs()
        except Exception as error:
            finding("invalid_run_inventory", None, str(error))
            runs = []
        audit_path = store.root / "audit.jsonl"
        if runs or not result.consistent or audit_path.exists() or audit_path.is_symlink():
            try:
                count, missing = audit.verify_runs(store, [run.id for run in runs])
                result.audit_records = count
                for run_id in missing:
                    finding(
                        "missing_run_authorization",
                        run_id,
                        "no allowed run_mock decision exists for this run ID",
                    )
            except Exception as error:
                finding("invalid_audit_history", None, str(error))
        else:
            result.audit_records = 0
        for run in runs:
            result.runs_checked += 1
            result.active_runs += int(run.state.is_active)
            result.recovery_required_runs += int(run.state == RunState.RECOVERY_REQUIRED)
            input_path = store.root / "inputs" / f"{run.id}.json"
            try:
                inputs = Store.read_model(input_path, RunInputs)
            except Exception:
                finding(
                    "missing_or_unsafe_inputs",
                    run.id,
                    "preserved input snapshot must be a regular file",
                )
                continue
            try:
                report.validate_provenance(run, inputs)
            except Exception as error:
                finding("invalid_run_provenance", run.id, str(error))
        return result
