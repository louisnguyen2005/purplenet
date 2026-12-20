"""Guarded run transitions and interrupted-run recovery."""

from __future__ import annotations

from purplenet import audit, runner
from purplenet.errors import PurpleNetError
from purplenet.models import Run, RunState, valid_person
from purplenet.store import Store


def transition_locked(
    store: Store,
    run: Run,
    next_state: RunState,
    actor: str,
    reason: str,
) -> None:
    changed = run.model_copy(deep=True)
    changed.transition(next_state, max(runner.now_unix(), run.updated_unix))
    detail = f"{run.state.value} -> {next_state.value}: {reason}"
    audit.append(
        store,
        changed.updated_unix,
        actor,
        "run_transition",
        "requested",
        detail,
        run.id,
    )
    store.write(store.root / "runs" / f"{run.id}.json", changed)
    run.state = changed.state
    run.updated_unix = changed.updated_unix
    audit.append(
        store,
        run.updated_unix,
        actor,
        "run_transition",
        "recorded",
        detail,
        run.id,
    )


def recover_locked(store: Store, actor: str) -> list[str]:
    if not valid_person(actor):
        raise PurpleNetError("recovery actor must be named and at most 120 bytes")
    runs = store.list_runs()
    if runs or (store.root / "audit.jsonl").exists():
        audit.verify(store)
    recovered: list[str] = []
    for run in runs:
        if run.state.is_active:
            transition_locked(
                store,
                run,
                RunState.RECOVERY_REQUIRED,
                actor,
                "abandoned mock run found under exclusive lock; no resumption attempted",
            )
            recovered.append(run.id)
    return recovered


def recover_interrupted(store: Store, actor: str) -> list[str]:
    with store.lock():
        return recover_locked(store, actor)
