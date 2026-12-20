"""Versioned JSON records used by PurpleNet.

Field declaration order is part of the existing Rust digest format. Keep it in
sync with the original structs when changing these models.
"""

from __future__ import annotations

import hashlib
import json
import re
from enum import StrEnum
from typing import Annotated, Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    IPvAnyNetwork,
    StrictBool,
    StrictInt,
)

UInt32 = Annotated[StrictInt, Field(ge=0, le=2**32 - 1)]
UInt64 = Annotated[StrictInt, Field(ge=0, le=2**64 - 1)]


class StrictRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Asset(StrictRecord):
    id: str
    ip: IPvAnyAddress


class NetworkScope(StrictRecord):
    schema_version: UInt32
    id: str
    owner: str
    environment: str
    allowed_cidrs: list[IPvAnyNetwork]
    assets: list[Asset]
    excluded_ips: list[IPvAnyAddress] = Field(default_factory=list)
    valid_from_unix: UInt64
    valid_until_unix: UInt64
    max_mock_events: UInt32
    allowed_scenarios: list[str]

    def digest(self) -> str:
        return hashlib.sha256(canonical_json_bytes(self)).hexdigest()


class Approval(StrictRecord):
    schema_version: UInt32
    id: str
    scope_id: str
    scope_sha256: str
    scenario_id: str
    scenario_sha256: str
    approved_by: str
    valid_from_unix: UInt64
    valid_until_unix: UInt64

    def validate(self) -> None:
        if (
            self.schema_version != 2
            or not valid_id(self.id)
            or not valid_id(self.scope_id)
            or not valid_id(self.scenario_id)
            or not valid_person(self.approved_by)
            or not valid_sha256(self.scope_sha256)
            or not valid_sha256(self.scenario_sha256)
            or self.valid_from_unix >= self.valid_until_unix
        ):
            raise ValueError("invalid approval (version 2 and exact scenario digest required)")


class MockEvent(StrictRecord):
    id: str
    label: str


class Scenario(StrictRecord):
    schema_version: UInt32
    id: str
    description: str
    target: IPvAnyAddress
    target_asset_id: str
    mock_events: list[MockEvent]

    def validate(self) -> None:
        if (
            self.schema_version != 1
            or not valid_id(self.id)
            or utf8_len(self.description) > 500
            or not valid_id(self.target_asset_id)
            or not 1 <= len(self.mock_events) <= 100
        ):
            raise ValueError("invalid scenario")
        ids: set[str] = set()
        for event in self.mock_events:
            if (
                not valid_id(event.id)
                or not event.label.strip()
                or utf8_len(event.label) > 200
                or event.id in ids
            ):
                raise ValueError("invalid or duplicate mock event ID")
            ids.add(event.id)

    def digest(self) -> str:
        return hashlib.sha256(canonical_json_bytes(self)).hexdigest()


class RunState(StrEnum):
    APPROVED = "approved"
    READY = "ready"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    RECOVERY_REQUIRED = "recovery_required"

    @property
    def is_active(self) -> bool:
        return self in {self.APPROVED, self.READY, self.RUNNING}

    def can_transition_to(self, next_state: RunState) -> bool:
        return (self, next_state) in {
            (self.APPROVED, self.READY),
            (self.READY, self.RUNNING),
            (self.RUNNING, self.COMPLETED),
        } or (self.is_active and next_state in {self.FAILED, self.RECOVERY_REQUIRED})


class ObservedEvent(BaseModel):
    # These Rust records accepted unknown fields, so preserve that compatibility.
    model_config = ConfigDict(extra="ignore")

    id: str
    label: str
    source: str
    observed_unix: UInt64


class Run(BaseModel):
    # These Rust records accepted unknown fields, so preserve that compatibility.
    model_config = ConfigDict(extra="ignore")

    schema_version: UInt32
    id: str
    scope_id: str
    scope_sha256: str
    approval_id: str
    scenario_id: str
    scenario_sha256: str
    actor: str
    target: IPvAnyAddress
    state: RunState
    created_unix: UInt64
    updated_unix: UInt64
    events: list[ObservedEvent]

    def transition(self, next_state: RunState, now: int) -> None:
        if not self.state.can_transition_to(next_state):
            raise ValueError(f"invalid run transition: {self.state.value} -> {next_state.value}")
        if now < self.updated_unix or now < self.created_unix:
            raise ValueError("run transition timestamp moved backwards")
        self.state = next_state
        self.updated_unix = now


class RunInputs(StrictRecord):
    scope: NetworkScope
    approval: Approval
    scenario: Scenario


class MockReport(BaseModel):
    model_config = ConfigDict(extra="ignore")

    schema_version: UInt32
    generator_version: str
    generated_unix: UInt64
    evidence_kind: str
    detection_result: str
    run_sha256: str
    inputs_sha256: str
    verified_audit_records: UInt64
    limitations: list[str]
    run: Run
    inputs: RunInputs


class Finding(StrictRecord):
    code: str
    run_id: str | None
    detail: str


class StateCheck(StrictRecord):
    schema_version: UInt32
    consistent: StrictBool
    runs_checked: UInt64
    active_runs: UInt64
    recovery_required_runs: UInt64
    audit_records: UInt64 | None
    findings: list[Finding]
    limitations: list[str]


class AuditRecord(StrictRecord):
    sequence: UInt64
    previous_hash: str
    at_unix: UInt64
    actor: str
    action: str
    decision: str
    reason: str
    run_id: str | None
    record_hash: str

    def hash_material(self) -> bytes:
        # The original Rust code hashes a JSON tuple, which serializes as an array.
        values = [
            self.sequence,
            self.previous_hash,
            self.at_unix,
            self.actor,
            self.action,
            self.decision,
            self.reason,
            self.run_id,
        ]
        return canonical_json_bytes(values)


def canonical_json_bytes(value: Any) -> bytes:
    """Match serde_json's compact, insertion-ordered UTF-8 output for these records."""
    if isinstance(value, BaseModel):
        value = value.model_dump(mode="json")
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")


def pretty_json_bytes(value: Any) -> bytes:
    if isinstance(value, BaseModel):
        value = value.model_dump(mode="json")
    return json.dumps(value, ensure_ascii=False, allow_nan=False, indent=2).encode("utf-8")


def valid_id(value: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", value, flags=re.ASCII))


def utf8_len(value: str) -> int:
    return len(value.encode("utf-8"))


def valid_person(value: str) -> bool:
    return bool(value.strip()) and utf8_len(value) <= 120


def valid_sha256(value: str) -> bool:
    return len(value) == 64 and all(char in "0123456789abcdefABCDEF" for char in value)


def validate_scope(scope: NetworkScope) -> None:
    if scope.schema_version != 1 or not valid_id(scope.id):
        raise ValueError("invalid scope version or ID")
    if not valid_person(scope.owner) or not valid_id(scope.environment):
        raise ValueError("invalid owner or environment")
    if not 1 <= len(scope.allowed_cidrs) <= 32:
        raise ValueError("scope needs 1..=32 CIDRs")
    if not 1 <= len(scope.assets) <= 256:
        raise ValueError("scope needs 1..=256 named assets")
    asset_ids: set[str] = set()
    asset_ips: set[str] = set()
    for asset in scope.assets:
        ip = str(asset.ip)
        if (
            not valid_id(asset.id)
            or asset.id in asset_ids
            or ip in asset_ips
            or not any(asset.ip in cidr for cidr in scope.allowed_cidrs)
            or asset.ip in scope.excluded_ips
        ):
            raise ValueError("invalid, duplicate, or out-of-scope asset")
        asset_ids.add(asset.id)
        asset_ips.add(ip)
    if scope.valid_from_unix >= scope.valid_until_unix:
        raise ValueError("invalid scope window")
    if not 1 <= scope.max_mock_events <= 100:
        raise ValueError("max_mock_events must be 1..=100")
    if not scope.allowed_scenarios or any(not valid_id(item) for item in scope.allowed_scenarios):
        raise ValueError("invalid allowed_scenarios")
