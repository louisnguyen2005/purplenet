# PurpleNet

PurpleNet is a governed, single-network validation platform under construction. The current Python CLI provides versioned scope, approval, scenario, run, and audit records; fail-closed policy checks; and a synthetic mock runner. It creates no network traffic, shell commands, or endpoint changes.

## Install and run

Install [uv](https://docs.astral.sh/uv/), then run:

```sh
uv sync --locked
uv run --locked purplenet init
uv run --locked purplenet validate --scope state/examples/scope.json --approval state/examples/approval.json --scenario state/examples/scenario.json --actor example-operator
uv run --locked purplenet run-mock --scope state/examples/scope.json --approval state/examples/approval.json --scenario state/examples/scenario.json --actor example-operator
```

The mock run prints a run ID. Inspect it with `uv run --locked purplenet show-run <ID>`. Use `--state DIR` before a command to select another local state directory. Check the audit chain with `uv run --locked purplenet verify-audit`.

Export provenance-checked JSON and Markdown evidence with `uv run --locked purplenet report-run <ID> --actor example-reviewer`. Reports preserve approved inputs and label observations as synthetic. Use `uv run --locked purplenet list-runs` to inspect saved runs and `uv run --locked purplenet recover-interrupted --actor example-recovery-owner` after an interruption. Use `uv run --locked purplenet check-state` for a read-only consistency preflight. See [report format](docs/MOCK_REPORTS.md), [run lifecycle](docs/RUN_LIFECYCLE.md), and [state checks](docs/STATE_CHECK.md).

The sample scope uses `192.0.2.0/24`, a documentation network. The generated approval is a demo fixture and expires after one day. It does not authorize activity on a real network. The proposed first lab uses libvirt and `10.77.0.0/24`; its isolated-network XML and deliberately expired scope template are in [deploy/libvirt](deploy/libvirt/README.md). They are not activated by the CLI.

The [threat model](docs/THREAT_MODEL.md) records current mock-stage trust boundaries, misuse cases, and gates for planned connectors, evidence, and AI features.

## Policy and state

Before a mock run, PurpleNet checks schema versions, IDs, scope and approval windows, exact scope and scenario digests, distinct approver and operator, allowed scenario, event cap, excluded target IPs, and CIDR membership. It rechecks before each synthetic event. Denials and completions are written to a hash-linked JSONL audit log.

Approval schema 2 binds the exact scenario digest. Legacy approvals must be regenerated; changes to scenario contents invalidate approval even when the scenario ID stays the same. The audit chain is locally tamper-evident but not tamper-proof: a writer with access to both state and audit files can rewrite history. A future release needs external digest anchoring and authenticated multi-user approval.

## Layout

```text
src/purplenet/              Python CLI, models, policy, storage, audit, runner, reports
tests/                      policy, storage, audit, recovery, and CLI regressions
docs/                       blueprint, threat model, reports, operations, and roadmap
.github/workflows/          Python formatting, lint, and test checks
state/                      local generated examples, runs, and audit log (gitignored)
```

## Development status

This is a local mock implementation, not a production deployment. It lacks a live sensor connector, external identity provider, transactional database, service recovery, dashboard, and signed releases. No production or non-mock execution path exists.

The local store uses JSON files and an exclusive file lock. It is not a transactional database or a security boundary against a user who can write the state directory. See [local state constraints](docs/LOCAL_STATE.md) for byte limits, filesystem assumptions, and failure behavior.

## Development

Install dependencies with `uv sync --locked`. Run `uv run --locked ruff format --check src tests`, `uv run --locked ruff check src tests`, and `uv run --locked pytest`. CI runs these checks on Linux and Windows. The [testing guide](docs/TESTING.md) describes coverage and limits.

The project tracker records planned work in [the Excel workbook](docs/PurpleNet_Implementation_Tracker.xlsx). For folder responsibilities and development ordering, see the [folder guide](docs/project-management/FOLDER_GUIDE.md), [delivery roadmap](docs/project-management/ROADMAP.md), and [contribution procedure](CONTRIBUTING.md).

The workbook's **Enhancement Backlog** contains 15 prioritized future proposals with dependencies and acceptance evidence. These are separate from the 81 implementation tasks and are not included in completion totals.
