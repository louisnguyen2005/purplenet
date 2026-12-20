# Repository folder responsibilities

| Location | Responsibility | Change guidance |
|---|---|---|
| `src/purplenet/cli.py` | Parse commands and present results | Keep policy, storage, and lifecycle behavior in their own modules. |
| `src/purplenet/models.py` | Versioned records, parsing, validation, and canonical digests | Preserve JSON field order and compatibility for serialized changes. |
| `src/purplenet/policy.py` | Deterministic authorization | Add denial cases for new approval or scope behavior. |
| `src/purplenet/runner.py` | Synthetic execution | Preserve exact approved inputs and recheck before dispatch. |
| `src/purplenet/lifecycle.py` | Audited transition persistence and recovery | Require the store lock and explain interruption behavior. |
| `src/purplenet/store.py` | Local persistence, inventory, atomic writes, and locking | Keep bounds and malformed-state behavior explicit. |
| `src/purplenet/audit.py` | Local hash-linked decisions | Do not describe local hashes as external tamper protection. |
| `src/purplenet/report.py` | Evidence consistency checks and mock export | Keep synthetic results distinct from independent detection evidence. |
| `src/purplenet/health.py` | Read-only state consistency preflight | Preserve findings, distinguish consistency from readiness, and never repair implicitly. |
| `tests/` | Policy, workflow, CLI, and fault regressions | Exercise observable behavior and concrete failure risks with disposable state. |
| `deploy/libvirt` | Proposed isolated lab configuration | Keep owner, inventory, and deployment state explicit. |
| `docs` | User guides, design, validation, and workbook | Update the relevant guide with behavior and schema changes. |
| `docs/project-management` | Delivery ordering and repository responsibilities | Reference tracker IDs; avoid a second editable task-status database. |
| `.github` | CI and work-item templates | Keep workflow permissions minimal. |
| `state` (ignored) | Local examples, runs, preserved inputs, audit, and reports | Keep credentials, real scope records, and private evidence out of Git. |

Keep the package modular while the product is small. A future connector process should have its own permission boundary and protocol; a folder split alone does not isolate its privileges.
