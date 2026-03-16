"""Tests for ConfigManager."""

import pytest
from ansible_automation.config_manager import ConfigManager


@pytest.fixture
def cm():
    return ConfigManager()


def test_set_and_get_baseline(cm):
    config = {"selinux": "enforcing", "firewall": "enabled"}
    cm.set_baseline("server1", config)
    baseline = cm.get_baseline("server1")
    assert baseline == config
    # Verify deep copy (mutation safety)
    baseline["selinux"] = "permissive"
    assert cm.get_baseline("server1")["selinux"] == "enforcing"


def test_rhel_baseline(cm):
    cm.set_rhel_baseline("rhel-host")
    baseline = cm.get_baseline("rhel-host")
    assert baseline["selinux"] == "enforcing"
    assert baseline["sshd"]["PermitRootLogin"] == "no"


def test_no_drift_when_matching(cm):
    config = {"selinux": "enforcing", "firewall": "enabled"}
    cm.set_baseline("server1", config)
    cm.set_current_config("server1", config)
    result = cm.detect_drift("server1")
    assert result["has_drift"] is False
    assert result["drifts"] == []


def test_drift_detected(cm):
    cm.set_baseline("server1", {"selinux": "enforcing", "firewall": "enabled"})
    cm.set_current_config("server1", {"selinux": "permissive", "firewall": "enabled"})
    result = cm.detect_drift("server1")
    assert result["has_drift"] is True
    assert any(d["path"] == "selinux" for d in result["drifts"])


def test_remediation_playbook_generated(cm):
    cm.set_baseline("server1", {"selinux": "enforcing", "firewall": "enabled"})
    cm.set_current_config("server1", {"selinux": "permissive", "firewall": "disabled"})
    playbook = cm.generate_remediation_playbook("server1")
    assert playbook["hosts"] == "server1"
    assert playbook["become"] is True
    assert len(playbook["tasks"]) >= 2


def test_dynamic_inventory(cm):
    cm.add_host_to_inventory("webservers", "web1.example.com", {"ansible_host": "10.0.0.1"})
    cm.add_host_to_inventory("webservers", "web2.example.com", {"ansible_host": "10.0.0.2"})
    cm.set_group_vars("webservers", {"http_port": 80})
    inv = cm.get_inventory()
    assert "webservers" in inv
    assert "web1.example.com" in inv["webservers"]["hosts"]
    assert inv["webservers"]["vars"]["http_port"] == 80


def test_export_inventory_yaml(cm):
    cm.add_host_to_inventory("dbservers", "db1.example.com")
    yaml_str = cm.export_inventory_yaml()
    assert "dbservers" in yaml_str
    assert "db1.example.com" in yaml_str
