# Automated verification

Install the locked environment and run the same gates used in CI:

```sh
uv sync --locked
uv run --locked ruff format --check src tests
uv run --locked ruff check src tests
uv run --locked pytest
```

The Python suite has 27 tests on Linux. One Unix symlink regression is skipped on Windows, where the test suite has 26. Tests use disposable directories and synthetic documentation addresses; they create no lab network traffic.

| Suite | Behavior exercised |
|---|---|
| Core policy | Exact scope and scenario binding; window boundaries; unknown and excluded assets; duplicate inventory; stale approval; distinct operator names including padding and UTF-8 input length |
| Core report/recovery | Provenance, modified observations, interrupted states, recovery idempotency, no terminal restart, invalid timestamps, corrupt audit and inventory blocking dispatch |
| Core storage/audit | Corrupt and incomplete JSONL, append refusal without mutation, byte limits, bounded input reads, parent traversal, symlinked outputs and lock/audit paths on Unix |
| CLI process tests | Init, run, list, report, recover, verify; rejected changed scenario with nonzero exit and no run; concurrent processes serialized by the store lock |
| State consistency checks | Fresh and valid stores; unchanged evidence; missing snapshots; unlinked run IDs; simultaneous audit/provenance failures; malformed inventory; structured CLI findings and failure exit |

The CLI tests launch the installed Python module as a subprocess. Recovery cases simulate interrupted saved state. They do not prove power-loss durability, real adapter stop behavior, independent sensor detection, or hostile filesystem race resistance.

## Continuous checks

GitHub Actions runs formatting, lint, and tests on Linux and Windows for pushes and pull requests. The workflow supports manual dispatch and a weekly Monday check at 02:00 UTC. Each job has a fifteen-minute timeout; superseded runs for the same ref are cancelled. Actions and Python dependencies are locked or pinned in the workflow and `uv.lock`.

The schedule runs verification only. It does not edit source, deploy a lab, publish a release, or approve a scope. Scheduled GitHub runs depend on repository Actions settings and platform scheduling; inspect the Actions page for actual execution results.

## Migration compatibility

Python keeps the existing JSON field order and compact UTF-8 serialization used by scope, scenario, run, input, and audit hashes. During the migration, fresh fixtures were generated independently by the old Rust CLI and the Python CLI; each implementation accepted the other's schema-2 approval and verified the other's audit chain. The Rust and Python exporters produced matching run and input hashes for the same run. IPv6 and UTF-8 fixture values were included. This does not make schema-1 approvals valid, nor does it turn local hash links into authenticated records.
