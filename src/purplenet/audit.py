"""Bounded, hash-linked local audit log."""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Callable
from pathlib import Path

from pydantic import ValidationError

from purplenet.errors import PurpleNetError
from purplenet.models import AuditRecord, canonical_json_bytes
from purplenet.store import Store

MAX_RECORD_BYTES = 65_536
MAX_LOG_BYTES = 32 * 1024 * 1024
ZERO_HASH = "0" * 64


def _scan(path: Path, visit: Callable[[AuditRecord], None] | None = None) -> tuple[int, str, int]:
    try:
        metadata = path.lstat()
    except OSError as error:
        raise PurpleNetError(f"read audit log: {error}") from error
    if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
        raise PurpleNetError("audit must be a regular file within the log byte limit")
    if metadata.st_size > MAX_LOG_BYTES:
        raise PurpleNetError("audit must be a regular file within the log byte limit")
    expected_previous = ZERO_HASH
    count = 0
    total = 0
    try:
        with path.open("rb") as file:
            while True:
                line = file.readline(MAX_RECORD_BYTES + 1)
                if not line:
                    break
                total += len(line)
                if (
                    len(line) > MAX_RECORD_BYTES
                    or total > MAX_LOG_BYTES
                    or not line.endswith(b"\n")
                ):
                    raise PurpleNetError("audit byte limit exceeded or incomplete trailing record")
                try:
                    value = Store.read_json_line(line)
                    record = AuditRecord.model_validate(value)
                except (ValidationError, ValueError, TypeError) as error:
                    raise PurpleNetError(f"parse audit record: {error}") from error
                expected_sequence = count + 1
                if (
                    record.sequence != expected_sequence
                    or record.previous_hash != expected_previous
                ):
                    raise PurpleNetError(
                        "audit chain sequence or predecessor mismatch at record "
                        f"{expected_sequence}"
                    )
                digest = hashlib.sha256(record.hash_material()).hexdigest()
                if record.record_hash != digest:
                    raise PurpleNetError(
                        f"audit record hash mismatch at record {expected_sequence}"
                    )
                if visit is not None:
                    visit(record)
                expected_previous = record.record_hash
                count += 1
    except OSError as error:
        raise PurpleNetError(f"read audit log: {error}") from error
    return count, expected_previous, total


def append(
    store: Store,
    at_unix: int,
    actor: str,
    action: str,
    decision: str,
    reason: str,
    run_id: str | None,
) -> AuditRecord:
    path = store.root / "audit.jsonl"
    store.prepare_file(path)
    if path.exists():
        count, previous_hash, existing_bytes = _scan(path)
    else:
        count, previous_hash, existing_bytes = 0, ZERO_HASH, 0
    record = AuditRecord(
        sequence=count + 1,
        previous_hash=previous_hash,
        at_unix=at_unix,
        actor=actor,
        action=action,
        decision=decision,
        reason=reason,
        run_id=run_id,
        record_hash="",
    )
    record.record_hash = hashlib.sha256(record.hash_material()).hexdigest()
    encoded = canonical_json_bytes(record) + b"\n"
    if len(encoded) > MAX_RECORD_BYTES or existing_bytes + len(encoded) > MAX_LOG_BYTES:
        raise PurpleNetError("audit record or log byte limit exceeded")
    store.prepare_file(path)
    try:
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags, 0o600)
        with os.fdopen(descriptor, "ab") as file:
            file.write(encoded)
            file.flush()
            os.fsync(file.fileno())
    except OSError as error:
        raise PurpleNetError(f"append audit record: {error}") from error
    return record


def verify(store: Store) -> int:
    path = store.root / "audit.jsonl"
    store.prepare_file(path)
    count, _, _ = _scan(path)
    return count


def verify_runs(store: Store, run_ids: list[str]) -> tuple[int, list[str]]:
    missing = set(run_ids)

    def visit(record: AuditRecord) -> None:
        if record.action == "run_mock" and record.decision == "allowed" and record.run_id:
            missing.discard(record.run_id)

    path = store.root / "audit.jsonl"
    store.prepare_file(path)
    count, _, _ = _scan(path, visit)
    return count, sorted(missing)
