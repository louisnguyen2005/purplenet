from __future__ import annotations

from ipaddress import ip_address, ip_network

import pytest

from purplenet.models import Approval, Asset, MockEvent, NetworkScope, Scenario
from purplenet.store import Store


def records(start: int = 100, end: int = 200):
    scope = NetworkScope(
        schema_version=1,
        id="lab",
        owner="owner",
        environment="lab",
        allowed_cidrs=[ip_network("192.0.2.0/24")],
        assets=[Asset(id="test-vm", ip=ip_address("192.0.2.10"))],
        excluded_ips=[],
        valid_from_unix=start,
        valid_until_unix=end,
        max_mock_events=2,
        allowed_scenarios=["demo"],
    )
    scenario = Scenario(
        schema_version=1,
        id="demo",
        description="mock",
        target=ip_address("192.0.2.10"),
        target_asset_id="test-vm",
        mock_events=[MockEvent(id="one", label="synthetic")],
    )
    approval = Approval(
        schema_version=2,
        id="approval",
        scope_id=scope.id,
        scope_sha256=scope.digest(),
        scenario_id=scenario.id,
        scenario_sha256=scenario.digest(),
        approved_by="approver",
        valid_from_unix=start,
        valid_until_unix=end,
    )
    return scope, approval, scenario


@pytest.fixture
def store(tmp_path):
    return Store.init(tmp_path / "state")
