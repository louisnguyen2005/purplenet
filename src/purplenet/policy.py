"""Fail-closed scope, approval, and scenario authorization."""

from __future__ import annotations

from purplenet.models import (
    Approval,
    NetworkScope,
    Scenario,
    valid_person,
    validate_scope,
)


def authorize(
    scope: NetworkScope, approval: Approval, scenario: Scenario, actor: str, now: int
) -> None:
    validate_scope(scope)
    approval.validate()
    scenario.validate()
    if not valid_person(actor) or actor.strip() == approval.approved_by.strip():
        raise ValueError("operator must be named and distinct from approver")
    if scope.id != approval.scope_id or scope.digest() != approval.scope_sha256:
        raise ValueError("approval is not bound to this exact scope")
    if (
        scenario.id != approval.scenario_id
        or scenario.digest() != approval.scenario_sha256
        or scenario.id not in scope.allowed_scenarios
    ):
        raise ValueError("scenario not approved by scope and approval")
    if not scope.valid_from_unix <= now < scope.valid_until_unix:
        raise ValueError("scope window is not active")
    if not approval.valid_from_unix <= now < approval.valid_until_unix:
        raise ValueError("approval window is not active")
    if len(scenario.mock_events) > scope.max_mock_events:
        raise ValueError("scenario exceeds scope event limit")
    if scenario.target in scope.excluded_ips:
        raise ValueError("target is excluded")
    if not any(scenario.target in cidr for cidr in scope.allowed_cidrs):
        raise ValueError("target is outside approved CIDRs")
    if not any(
        asset.id == scenario.target_asset_id and asset.ip == scenario.target
        for asset in scope.assets
    ):
        raise ValueError("target is not an exact named asset in the scope")
