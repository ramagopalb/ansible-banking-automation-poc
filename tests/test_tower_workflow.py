"""Tests for TowerWorkflowManager."""

import pytest
from ansible_automation.tower_workflow import TowerWorkflowManager


@pytest.fixture
def twm():
    mgr = TowerWorkflowManager()
    mgr.create_inventory("prod_inventory", source="dynamic")
    mgr.create_job_template(
        "deploy_app", playbook="deploy.yml",
        inventory="prod_inventory", project="banking_app",
    )
    mgr.create_job_template(
        "run_tests", playbook="test.yml",
        inventory="prod_inventory", project="banking_app",
    )
    return mgr


def test_create_job_template(twm):
    template = twm.get_job_template("deploy_app")
    assert template is not None
    assert template["playbook"] == "deploy.yml"
    assert template["inventory"] == "prod_inventory"


def test_list_job_templates(twm):
    names = twm.list_job_templates()
    assert "deploy_app" in names
    assert "run_tests" in names


def test_create_workflow_and_add_nodes(twm):
    twm.create_workflow("full_deploy", description="End-to-end deployment")
    twm.add_workflow_node("full_deploy", "run_tests")
    twm.add_workflow_node("full_deploy", "deploy_app", depends_on=["run_tests"])
    wf = twm.get_workflow("full_deploy")
    assert len(wf["nodes"]) == 2


def test_validate_workflow_valid(twm):
    twm.create_workflow("valid_wf")
    twm.add_workflow_node("valid_wf", "run_tests")
    twm.add_workflow_node("valid_wf", "deploy_app", depends_on=["run_tests"])
    result = twm.validate_workflow("valid_wf")
    assert result["valid"] is True


def test_validate_workflow_missing_dep(twm):
    twm.create_workflow("bad_wf")
    twm.add_workflow_node("bad_wf", "deploy_app", depends_on=["nonexistent_step"])
    result = twm.validate_workflow("bad_wf")
    assert result["valid"] is False
    assert len(result["errors"]) == 1


def test_rbac_permissions(twm):
    twm.create_user("alice", role="admin")
    twm.create_user("bob", role="viewer")
    twm.create_user("charlie", role="operator")
    assert twm.check_permission("alice", "execute") is True
    assert twm.check_permission("alice", "delete") is True
    assert twm.check_permission("bob", "execute") is False
    assert twm.check_permission("bob", "view") is True
    assert twm.check_permission("charlie", "execute") is True
    assert twm.check_permission("charlie", "delete") is False


def test_audit_log(twm):
    # The fixture already created inventory + 2 templates = 3 log entries
    logs = twm.get_audit_log()
    assert len(logs) >= 3
    assert all("timestamp" in entry for entry in logs)
    assert all("action" in entry for entry in logs)


def test_inventory_management(twm):
    twm.add_host_to_inventory("prod_inventory", "app1.bank.local",
                               group="app_servers", variables={"env": "prod"})
    inv = twm.get_inventory("prod_inventory")
    assert "app1.bank.local" in inv["hosts"]
    assert "app_servers" in inv["groups"]
