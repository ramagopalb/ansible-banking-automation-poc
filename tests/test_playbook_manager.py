"""Tests for PlaybookManager."""

import pytest
from ansible_automation.playbook_manager import PlaybookManager


@pytest.fixture
def pm():
    return PlaybookManager()


# --- Playbook validation ---

def test_valid_playbook(pm):
    playbook = {
        "name": "Install nginx",
        "hosts": "webservers",
        "tasks": [
            {"name": "Install package", "yum": {"name": "nginx", "state": "present"}},
        ],
    }
    result = pm.validate_playbook(playbook)
    assert result["valid"] is True
    assert result["errors"] == []


def test_playbook_missing_hosts(pm):
    playbook = {"name": "Bad playbook", "tasks": []}
    result = pm.validate_playbook(playbook)
    assert result["valid"] is False
    assert any("hosts" in e for e in result["errors"])


def test_task_missing_name(pm):
    playbook = {
        "hosts": "all",
        "tasks": [{"yum": {"name": "nginx"}}],
    }
    result = pm.validate_playbook(playbook)
    assert result["valid"] is False
    assert any("name" in e for e in result["errors"])


def test_vars_must_be_dict(pm):
    playbook = {"hosts": "all", "vars": "not_a_dict"}
    result = pm.validate_playbook(playbook)
    assert result["valid"] is False


# --- Role dependencies ---

def test_role_dependencies_satisfied(pm):
    pm.register_role("nginx", dependencies=["common"])
    result = pm.check_role_dependencies(["nginx", "common"])
    assert result["satisfied"] is True


def test_role_dependencies_missing(pm):
    pm.register_role("nginx")
    result = pm.check_role_dependencies(["nginx", "unknown_role"])
    assert result["satisfied"] is False
    assert "unknown_role" in result["missing"]


# --- Jinja2 template validation ---

def test_valid_template(pm):
    result = pm.validate_template("Hello {{ name }}, welcome to {{ env }}")
    assert result["valid"] is True
    assert sorted(result["variables"]) == ["env", "name"]


def test_invalid_template(pm):
    result = pm.validate_template("Hello {{ name }")
    assert result["valid"] is False


# --- Execution plan ---

def test_execution_plan(pm):
    playbook = {
        "name": "Deploy app",
        "hosts": "app_servers",
        "tasks": [
            {"name": "Install deps", "yum": {"name": "httpd"}},
            {"name": "Start service", "service": {"name": "httpd", "state": "started"}},
        ],
    }
    plan = pm.generate_execution_plan(playbook)
    assert plan["playbook_name"] == "Deploy app"
    assert len(plan["execution_steps"]) == 2
    assert len(plan["pre_checks"]) > 0
    assert len(plan["post_checks"]) > 0


# --- Inventory validation ---

def test_valid_inventory(pm):
    inventory = {
        "webservers": {"hosts": {"web1": {}, "web2": {}}, "vars": {"http_port": 80}},
    }
    result = pm.validate_inventory(inventory)
    assert result["valid"] is True


def test_inventory_missing_hosts(pm):
    inventory = {"webservers": {"vars": {"http_port": 80}}}
    result = pm.validate_inventory(inventory)
    assert result["valid"] is False
