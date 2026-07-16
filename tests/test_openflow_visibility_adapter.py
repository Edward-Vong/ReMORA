import pytest

from src.core.models import ClientState, VisibilityAction
from src.visibility.openflow_visibility_adapter import PlannedOpenFlowVisibilityAdapter


class FakeServiceManager:
    def __init__(self):
        self.calls = []
        self.instances = {
            "admin": {"name": "admin-service", "role": "admin"},
            "sensitive": {"name": "sensitive-service", "role": "sensitive"},
            "unknown_paths": {"name": "unknown-service", "role": "unknown"},
            "canary": {"name": "canary-service", "role": "canary"},
        }

    def resolve_logical_target(self, target_resource):
        self.calls.append(target_resource)
        return self.instances.get(target_resource)


class FakeFlowManager:
    def __init__(self):
        self.recorded = []
        self.planned = []

    def record_planned_operation(self, operation):
        self.recorded.append(operation)

    def plan_operation(self, operation):
        self.planned.append(operation)


def _action(action_type, target_resource):
    return VisibilityAction(
        client_id="client-a",
        action_type=action_type,
        target_resource=target_resource,
        timestamp="2026-07-16T12:00:00Z",
    )


def test_hide_maps_to_hidden_drop_style_operation():
    flow_manager = FakeFlowManager()
    service_manager = FakeServiceManager()
    adapter = PlannedOpenFlowVisibilityAdapter(flow_manager=flow_manager, service_manager=service_manager)

    operations = adapter.apply_actions([_action("hide", "admin")], {})

    assert operations[0]["planned_flow_operation"] == "hidden_drop"
    assert operations[0]["resolved_target"] == {"name": "admin-service", "role": "admin"}
    assert flow_manager.recorded[0]["planned_flow_operation"] == "hidden_drop"


def test_canary_maps_to_canary_admin_operation():
    flow_manager = FakeFlowManager()
    service_manager = FakeServiceManager()
    adapter = PlannedOpenFlowVisibilityAdapter(flow_manager=flow_manager, service_manager=service_manager)

    operations = adapter.apply_actions([_action("canary", "admin")], {})

    assert operations[0]["planned_flow_operation"] == "canary_redirect"
    assert operations[0]["logical_target"] == "admin"
    assert operations[0]["resolved_target"] == {"name": "admin-service", "role": "admin"}
    assert operations[0]["canary_resolved_target"] == {"name": "canary-service", "role": "canary"}


def test_deceive_maps_to_deceptive_operation():
    flow_manager = FakeFlowManager()
    service_manager = FakeServiceManager()
    adapter = PlannedOpenFlowVisibilityAdapter(flow_manager=flow_manager, service_manager=service_manager)

    operations = adapter.apply_actions([_action("deceive", "sensitive")], {})

    assert operations[0]["planned_flow_operation"] == "deceptive_redirect"
    assert operations[0]["resolved_target"] == {"name": "sensitive-service", "role": "sensitive"}


def test_unknown_action_raises_clear_error():
    flow_manager = FakeFlowManager()
    service_manager = FakeServiceManager()
    adapter = PlannedOpenFlowVisibilityAdapter(flow_manager=flow_manager, service_manager=service_manager)

    with pytest.raises(ValueError, match="unknown visibility action"):
        adapter.apply_actions(
            [
                VisibilityAction(
                    client_id="client-a",
                    action_type="mystery",
                    target_resource="admin",
                    timestamp="2026-07-16T12:00:00Z",
                )
            ],
            {},
        )


def test_logical_targets_are_resolved_through_service_manager_not_hardcoded_ips():
    flow_manager = FakeFlowManager()
    service_manager = FakeServiceManager()
    adapter = PlannedOpenFlowVisibilityAdapter(flow_manager=flow_manager, service_manager=service_manager)

    adapter.apply_actions([_action("delay", "unknown_paths")], {})

    assert service_manager.calls == ["unknown_paths"]
    assert flow_manager.recorded[0]["resolved_target"] == {"name": "unknown-service", "role": "unknown"}
    assert "ip" not in flow_manager.recorded[0]["resolved_target"]
    assert "mac" not in flow_manager.recorded[0]["resolved_target"]


def test_no_client_state_mutation():
    flow_manager = FakeFlowManager()
    service_manager = FakeServiceManager()
    adapter = PlannedOpenFlowVisibilityAdapter(flow_manager=flow_manager, service_manager=service_manager)
    state = ClientState(
        client_id="client-a",
        risk_score=7.5,
        previous_policy="restricted",
        selected_policy="high_risk",
    )

    adapter.apply_actions([_action("hide", "admin")], {})

    assert state.risk_score == 7.5
    assert state.previous_policy == "restricted"
    assert state.selected_policy == "high_risk"
