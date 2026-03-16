"""Tests for CISComplianceChecker."""

import pytest
from ansible_automation.security_compliance import CISComplianceChecker


@pytest.fixture
def checker():
    return CISComplianceChecker()


def _fully_compliant_state():
    """Return a server state where all CIS checks pass."""
    return {
        "cramfs_disabled": True,
        "tmp_separate_partition": True,
        "sshd_config_permissions": True,
        "ssh_protocol_2": True,
        "ssh_root_login_disabled": True,
        "ssh_empty_passwords_disabled": True,
        "firewalld_active": True,
        "firewall_default_zone_drop": True,
        "auditd_running": True,
        "audit_log_size_configured": True,
    }


def test_full_compliance(checker):
    report = checker.check_compliance("server1", _fully_compliant_state())
    assert report["compliance_pct"] == 100.0
    assert report["failed"] == 0


def test_partial_compliance(checker):
    state = _fully_compliant_state()
    state["ssh_root_login_disabled"] = False
    state["auditd_running"] = False
    report = checker.check_compliance("server1", state)
    assert report["failed"] == 2
    assert report["compliance_pct"] < 100.0


def test_get_failed_rules(checker):
    state = _fully_compliant_state()
    state["firewalld_active"] = False
    checker.check_compliance("server1", state)
    failed = checker.get_failed_rules("server1")
    assert len(failed) == 1
    assert failed[0]["rule_id"] == "3.5.1"


def test_ssh_category_check(checker):
    state = {"ssh_protocol_2": True, "ssh_root_login_disabled": False}
    result = checker.check_ssh_compliance(state)
    assert result["category"] == "ssh"
    assert result["total"] == 4  # 4 SSH rules
    assert result["failed"] >= 1


def test_hardening_playbook(checker):
    state = _fully_compliant_state()
    state["ssh_root_login_disabled"] = False
    state["firewalld_active"] = False
    checker.check_compliance("server1", state)
    playbook = checker.generate_hardening_playbook("server1")
    assert playbook["hosts"] == "server1"
    assert playbook["become"] is True
    assert len(playbook["tasks"]) >= 2
    task_names = [t["name"] for t in playbook["tasks"]]
    assert any("5.2.3" in n for n in task_names)
    assert any("3.5.1" in n for n in task_names)


def test_remediation_role(checker):
    state = _fully_compliant_state()
    state["auditd_running"] = False
    state["cramfs_disabled"] = False
    checker.check_compliance("server1", state)
    role = checker.generate_remediation_role("server1")
    assert "cis_hardening" in role["role_name"]
    assert len(role["tasks_main"]) >= 2
