"""PurpleNet command-line interface."""

from __future__ import annotations

import json
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from purplenet import audit, health, lifecycle, report, runner
from purplenet.errors import PurpleNetError
from purplenet.models import (
    Approval,
    Asset,
    MockEvent,
    NetworkScope,
    Run,
    Scenario,
    valid_id,
)
from purplenet.store import Store

app = typer.Typer(
    name="purplenet",
    help="Governed single-network validation (mock stage)",
    no_args_is_help=True,
    add_completion=False,
)


@app.callback()
def configure(
    ctx: typer.Context,
    state: Annotated[Path, typer.Option("--state", help="Local state directory")] = Path("./state"),
) -> None:
    ctx.obj = state


def _fail(error: Exception) -> NoReturn:
    typer.echo(f"error: {error}", err=True)
    raise typer.Exit(code=1)


def _json(value: object) -> str:
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="json")
    elif isinstance(value, list):
        value = [
            item.model_dump(mode="json") if hasattr(item, "model_dump") else item for item in value
        ]
    return json.dumps(value, ensure_ascii=False, allow_nan=False, indent=2)


def _read_inputs(
    scope_path: Path,
    approval_path: Path,
    scenario_path: Path,
) -> tuple[NetworkScope, Approval, Scenario]:
    return (
        Store.read_model(scope_path, NetworkScope),
        Store.read_model(approval_path, Approval),
        Store.read_model(scenario_path, Scenario),
    )


@app.command("init")
def init(ctx: typer.Context) -> None:
    """Create state and example files using reserved documentation addresses."""
    try:
        store = Store.init(ctx.obj)
        with store.lock():
            now = runner.now_unix()
            scope = NetworkScope(
                schema_version=1,
                id="example-scope",
                owner="example-owner",
                environment="documentation-lab",
                allowed_cidrs=[ip_network("192.0.2.0/24")],
                assets=[Asset(id="example-vm", ip=ip_address("192.0.2.10"))],
                excluded_ips=[],
                valid_from_unix=max(0, now - 60),
                valid_until_unix=now + 86_400,
                max_mock_events=20,
                allowed_scenarios=["example-observations"],
            )
            scenario = Scenario(
                schema_version=1,
                id="example-observations",
                description="Synthetic events only; no network traffic or system modification",
                target=ip_address("192.0.2.10"),
                target_asset_id="example-vm",
                mock_events=[
                    MockEvent(id="sample-file-event", label="Synthetic file integrity signal"),
                    MockEvent(id="sample-network-event", label="Synthetic network sensor signal"),
                ],
            )
            approval = Approval(
                schema_version=2,
                id="example-approval",
                scope_id=scope.id,
                scope_sha256=scope.digest(),
                scenario_id=scenario.id,
                scenario_sha256=scenario.digest(),
                approved_by="example-approver",
                valid_from_unix=max(0, now - 60),
                valid_until_unix=now + 86_400,
            )
            directory = store.root / "examples"
            store.write(directory / "scope.json", scope)
            store.write(directory / "approval.json", approval)
            store.write(directory / "scenario.json", scenario)
            typer.echo(f"Initialized mock state at {store.root}")
            typer.echo(
                "Example files expire after one day; they are not real network authorization."
            )
    except Exception as error:
        _fail(error)


@app.command("validate")
def validate_command(
    scope: Annotated[Path, typer.Option("--scope")],
    approval: Annotated[Path, typer.Option("--approval")],
    scenario: Annotated[Path, typer.Option("--scenario")],
    actor: Annotated[str, typer.Option("--actor")],
) -> None:
    """Evaluate a proposed mock exercise without creating a run."""
    try:
        values = _read_inputs(scope, approval, scenario)
        runner.validate(*values, actor)
        typer.echo("Allowed for mock validation; no action was executed.")
    except Exception as error:
        _fail(error)


@app.command("run-mock")
def run_mock_command(
    ctx: typer.Context,
    scope: Annotated[Path, typer.Option("--scope")],
    approval: Annotated[Path, typer.Option("--approval")],
    scenario: Annotated[Path, typer.Option("--scenario")],
    actor: Annotated[str, typer.Option("--actor")],
) -> None:
    """Run a policy-approved, data-only mock scenario."""
    try:
        inputs = _read_inputs(scope, approval, scenario)
        store = Store.open(ctx.obj)
        run = runner.run_mock(store, *inputs, actor)
        typer.echo(f"Run {run.id} completed with {len(run.events)} synthetic events")
        typer.echo(f"Saved at {store.root / 'runs' / f'{run.id}.json'}")
    except Exception as error:
        _fail(error)


@app.command("show-run")
def show_run(ctx: typer.Context, run_id: str) -> None:
    """Display a saved run by ID."""
    try:
        if not valid_id(run_id):
            raise PurpleNetError("invalid run ID")
        store = Store.open(ctx.obj)
        with store.lock():
            run = Store.read_model(store.root / "runs" / f"{run_id}.json", Run)
            if run.id != run_id:
                raise PurpleNetError("run ID mismatch")
            typer.echo(_json(run))
    except Exception as error:
        _fail(error)


@app.command("report-run")
def report_run(
    ctx: typer.Context, run_id: str, actor: Annotated[str, typer.Option("--actor")]
) -> None:
    """Create a provenance-checked JSON and Markdown report for a mock run."""
    try:
        path = report.export(Store.open(ctx.obj), run_id, actor)
        typer.echo(f"Saved mock report at {path}")
    except Exception as error:
        _fail(error)


@app.command("list-runs")
def list_runs(ctx: typer.Context) -> None:
    """List saved runs in a consistent store snapshot."""
    try:
        store = Store.open(ctx.obj)
        with store.lock():
            typer.echo(_json(store.list_runs()))
    except Exception as error:
        _fail(error)


@app.command("check-state")
def check_state(ctx: typer.Context) -> None:
    """Check stored mock provenance and audit consistency without repairing state."""
    try:
        result = health.check(Store.open(ctx.obj))
        typer.echo(_json(result))
        if not result.consistent:
            raise PurpleNetError(f"state consistency check found {len(result.findings)} issue(s)")
    except PurpleNetError as error:
        _fail(error)
    except Exception as error:
        _fail(error)


@app.command("recover-interrupted")
def recover_interrupted(ctx: typer.Context, actor: Annotated[str, typer.Option("--actor")]) -> None:
    """Mark abandoned mock runs recovery-required; never resume them."""
    try:
        ids = lifecycle.recover_interrupted(Store.open(ctx.obj), actor)
        typer.echo(_json(ids))
    except Exception as error:
        _fail(error)


@app.command("verify-audit")
def verify_audit(ctx: typer.Context) -> None:
    """Check the local hash-linked audit sequence."""
    try:
        store = Store.open(ctx.obj)
        with store.lock():
            count = audit.verify(store)
        typer.echo(f"Verified {count} audit records")
    except Exception as error:
        _fail(error)
