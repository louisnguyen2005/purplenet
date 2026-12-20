from __future__ import annotations

from ipaddress import ip_address

import pytest
from conftest import records
from pydantic import ValidationError

from purplenet import policy
from purplenet.models import Asset, NetworkScope, canonical_json_bytes


def test_allows_exact_approved_mock():
    scope, approval, scenario = records()
    policy.authorize(scope, approval, scenario, "operator", 150)


def test_refuses_out_of_scope_target_and_changed_scope():
    scope, approval, scenario = records()
    changed = scenario.model_copy(update={"target": ip_address("198.51.100.10")})
    approval.scenario_sha256 = changed.digest()
    with pytest.raises(ValueError, match="outside approved CIDRs"):
        policy.authorize(scope, approval, changed, "operator", 150)
    modified_scope = scope.model_copy(update={"owner": "different-owner"})
    with pytest.raises(ValueError, match="exact scope"):
        policy.authorize(modified_scope, approval, scenario, "operator", 150)


def test_refuses_expired_and_self_approval():
    scope, approval, scenario = records()
    with pytest.raises(ValueError, match="window"):
        policy.authorize(scope, approval, scenario, "operator", 200)
    with pytest.raises(ValueError, match="distinct"):
        policy.authorize(scope, approval, scenario, "approver", 150)


def test_changed_scenario_same_id_is_denied():
    scope, approval, scenario = records()
    scenario.mock_events[0].label = "changed after approval"
    with pytest.raises(ValueError, match="scenario not approved"):
        policy.authorize(scope, approval, scenario, "operator", 150)


def test_rejects_legacy_approval_and_unknown_asset():
    scope, approval, scenario = records()
    approval.schema_version = 1
    with pytest.raises(ValueError, match="version 2"):
        policy.authorize(scope, approval, scenario, "operator", 150)
    approval.schema_version = 2
    scenario.target_asset_id = "unknown"
    approval.scenario_sha256 = scenario.digest()
    with pytest.raises(ValueError, match="exact named asset"):
        policy.authorize(scope, approval, scenario, "operator", 150)


def test_scope_and_approval_windows_are_start_inclusive_end_exclusive():
    scope, approval, scenario = records()
    for timestamp, allowed in ((99, False), (100, True), (199, True), (200, False)):
        if allowed:
            policy.authorize(scope, approval, scenario, "operator", timestamp)
        else:
            with pytest.raises(ValueError, match="window"):
                policy.authorize(scope, approval, scenario, "operator", timestamp)


def test_operator_names_cannot_bypass_separation_with_padding():
    scope, approval, scenario = records()
    approval.approved_by = " approver "
    for actor in ("approver", " approver ", "", " "):
        with pytest.raises(ValueError, match="distinct"):
            policy.authorize(scope, approval, scenario, actor, 150)
    with pytest.raises(ValueError, match="distinct"):
        policy.authorize(scope, approval, scenario, "x" * 121, 150)


def test_exclusions_duplicate_assets_and_event_caps_are_denied():
    scope, approval, scenario = records()
    scenario.target = ip_address("192.0.2.11")
    approval.scenario_sha256 = scenario.digest()
    scope.excluded_ips.append(scenario.target)
    approval.scope_sha256 = scope.digest()
    with pytest.raises(ValueError, match="excluded"):
        policy.authorize(scope, approval, scenario, "operator", 150)
    scope.excluded_ips.clear()
    scenario.target = ip_address("192.0.2.10")
    approval.scenario_sha256 = scenario.digest()
    scope.assets.append(Asset(id="test-vm", ip=ip_address("192.0.2.10")))
    approval.scope_sha256 = scope.digest()
    with pytest.raises(ValueError, match="duplicate"):
        policy.authorize(scope, approval, scenario, "operator", 150)
    scope.assets.pop()
    approval.scope_sha256 = scope.digest()
    scenario.mock_events.extend(
        [
            scenario.mock_events[0].model_copy(update={"id": "two"}),
            scenario.mock_events[0].model_copy(update={"id": "three"}),
        ]
    )
    approval.scenario_sha256 = scenario.digest()
    with pytest.raises(ValueError, match="event limit"):
        policy.authorize(scope, approval, scenario, "operator", 150)


def test_json_schemas_reject_unknown_fields_and_digest_bytes_are_utf8():
    scope, _, _ = records()
    data = scope.model_dump(mode="json")
    data["unexpected"] = "rejected"
    with pytest.raises(ValidationError):
        NetworkScope.model_validate(data)
    assert (
        canonical_json_bytes({"unicode": "á", "line": "\n"})
        == b'{"unicode":"\xc3\xa1","line":"\\n"}'
    )
