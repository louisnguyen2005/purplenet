"""Data-only mock execution; it never opens sockets or starts processes."""

from __future__ import annotations

import time
import uuid

from purplenet import audit, lifecycle, policy
from purplenet.errors import PurpleNetError
from purplenet.models import (
    Approval,
    NetworkScope,
    ObservedEvent,
    Run,
    RunState,
    Scenario,
)
from purplenet.store import Store


def now_unix() -> int:
    return int(time.time())


def validate(scope: NetworkScope, approval: Approval, scenario: Scenario, actor: str) -> None:
    policy.authorize(scope, approval, scenario, actor, now_unix())


def run_mock(
    store: Store,
    scope: NetworkScope,
    approval: Approval,
    scenario: Scenario,
    actor: str,
) -> Run:
    with store.lock():
        now = now_unix()
        try:
            policy.authorize(scope, approval, scenario, actor, now)
        except (ValueError, PurpleNetError) as error:
            audit.append(store, now, actor, "run_mock", "denied", str(error), None)
            raise
        lifecycle.recover_locked(store, actor)
        run = Run(
            schema_version=1,
            id=str(uuid.uuid4()),
            scope_id=scope.id,
            scope_sha256=scope.digest(),
            approval_id=approval.id,
            scenario_id=scenario.id,
            scenario_sha256=scenario.digest(),
            actor=actor,
            target=scenario.target,
            state=RunState.APPROVED,
            created_unix=now,
            updated_unix=now,
            events=[],
        )
        run_path = store.root / "runs" / f"{run.id}.json"
        audit.append(store, now, actor, "run_mock", "allowed", "policy checks passed", run.id)
        from purplenet.models import RunInputs

        store.write(
            store.root / "inputs" / f"{run.id}.json",
            RunInputs(scope=scope, approval=approval, scenario=scenario),
        )
        store.write(run_path, run)
        lifecycle.transition_locked(store, run, RunState.READY, actor, "mock inputs preserved")
        lifecycle.transition_locked(
            store, run, RunState.RUNNING, actor, "begin synthetic observations"
        )
        for event in scenario.mock_events:
            try:
                policy.authorize(scope, approval, scenario, actor, now_unix())
            except (ValueError, PurpleNetError) as error:
                lifecycle.transition_locked(store, run, RunState.FAILED, actor, str(error))
                audit.append(
                    store,
                    now_unix(),
                    actor,
                    "run_mock",
                    "stopped",
                    str(error),
                    run.id,
                )
                raise
            if len(run.events) >= scope.max_mock_events:
                raise PurpleNetError("mock event limit reached")
            run.events.append(
                ObservedEvent(
                    id=event.id,
                    label=event.label,
                    source="purplenet/mock",
                    observed_unix=max(now_unix(), run.updated_unix),
                )
            )
            run.updated_unix = max(now_unix(), run.updated_unix)
            store.write(run_path, run)
        lifecycle.transition_locked(
            store,
            run,
            RunState.COMPLETED,
            actor,
            "all synthetic observations stored",
        )
        audit.append(
            store,
            now_unix(),
            actor,
            "run_mock",
            "completed",
            "all mock events recorded",
            run.id,
        )
        return run
