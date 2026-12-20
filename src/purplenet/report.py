"""Provenance-checked synthetic evidence report export."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from purplenet import __version__, audit, policy, runner
from purplenet.errors import PurpleNetError
from purplenet.models import (
    MockReport,
    Run,
    RunInputs,
    RunState,
    canonical_json_bytes,
    valid_id,
    valid_person,
)
from purplenet.store import Store


def validate_provenance(run: Run, inputs: RunInputs) -> None:
    scope, approval, scenario = inputs.scope, inputs.approval, inputs.scenario
    if (
        run.schema_version != 1
        or not valid_id(run.id)
        or run.scope_id != scope.id
        or run.scope_sha256 != scope.digest()
        or run.approval_id != approval.id
        or run.scenario_id != scenario.id
        or run.scenario_sha256 != scenario.digest()
        or run.target != scenario.target
        or run.updated_unix < run.created_unix
        or len(run.events) > len(scenario.mock_events)
    ):
        raise PurpleNetError("stored run does not match preserved input provenance")
    policy.authorize(scope, approval, scenario, run.actor, run.created_unix)
    for observed, expected in zip(run.events, scenario.mock_events, strict=False):
        if (
            observed.id != expected.id
            or observed.label != expected.label
            or observed.source != "purplenet/mock"
            or observed.observed_unix < run.created_unix
            or observed.observed_unix > run.updated_unix
        ):
            raise PurpleNetError("stored mock event differs from approved scenario")
        policy.authorize(scope, approval, scenario, run.actor, observed.observed_unix)
    if run.state == RunState.COMPLETED and len(run.events) != len(scenario.mock_events):
        raise PurpleNetError("completed run is missing expected synthetic events")


def export(store: Store, run_id: str, actor: str) -> Path:
    if not valid_id(run_id) or not valid_person(actor):
        raise PurpleNetError("invalid run ID or report actor")
    with store.lock():
        count = audit.verify(store)
        run = Store.read_model(store.root / "runs" / f"{run_id}.json", Run)
        inputs = Store.read_model(store.root / "inputs" / f"{run_id}.json", RunInputs)
        if run.id != run_id:
            raise PurpleNetError("run ID mismatch")
        validate_provenance(run, inputs)
        report = MockReport(
            schema_version=1,
            generator_version=__version__,
            generated_unix=runner.now_unix(),
            evidence_kind="synthetic_only",
            detection_result="not_evaluated",
            run_sha256=hashlib.sha256(canonical_json_bytes(run)).hexdigest(),
            inputs_sha256=hashlib.sha256(canonical_json_bytes(inputs)).hexdigest(),
            verified_audit_records=count,
            limitations=[
                "Synthetic events do not demonstrate independent sensor detection.",
                "Local hashes provide consistency checks, not signatures or external anchoring.",
                "Actor and approver names are not authenticated identities.",
            ],
            run=run,
            inputs=inputs,
        )
        path = store.root / "reports" / f"{run_id}.json"
        audit.append(
            store,
            runner.now_unix(),
            actor,
            "report_export",
            "requested",
            "mock JSON report requested",
            run_id,
        )
        store.write(path, report)
        detail = json.dumps(
            report.model_dump(mode="json"), ensure_ascii=False, allow_nan=False, indent=2
        )
        markdown = (
            "# PurpleNet mock evidence report\n\n"
            f"Run: `{run_id}`\n\n"
            "Evidence: **synthetic only**. Detection: **not evaluated**.\n\n"
            "The embedded JSON records scope, approval, scenario, observations, and hashes. "
            "Local writers can rewrite the whole store; these hashes are not signatures.\n\n"
            + "\n".join(f"    {line}" for line in detail.splitlines())
            + "\n"
        )
        store.write_bytes(store.root / "reports" / f"{run_id}.md", markdown.encode("utf-8"))
        audit.append(
            store,
            runner.now_unix(),
            actor,
            "report_export",
            "completed",
            "mock JSON report saved",
            run_id,
        )
        return path
