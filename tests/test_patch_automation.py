"""Tests for PatchManager."""

import pytest
from ansible_automation.patch_automation import PatchManager


@pytest.fixture
def pm():
    mgr = PatchManager()
    mgr.register_server("web1", "DC-Sheffield", role="application", tier=1)
    mgr.register_server("web2", "DC-Sheffield", role="application", tier=1)
    mgr.register_server("db1", "DC-Sheffield", role="database", tier=2)
    return mgr


def test_register_server(pm):
    assert "web1" in pm.servers
    assert pm.servers["web1"]["data_centre"] == "DC-Sheffield"


def test_plan_patch_window(pm):
    window = pm.plan_patch_window("DC-Sheffield", "2026-03-20T22:00:00Z")
    assert window["data_centre"] == "DC-Sheffield"
    assert window["total_servers"] == 3
    assert 1 in window["tiers"]
    assert 2 in window["tiers"]
    assert window["strategy"] == "rolling"


def test_generate_patch_playbook(pm):
    pm.add_pending_patches("web1", [
        {"name": "CVE-2026-1234", "severity": "critical", "package": "openssl"},
    ])
    playbook = pm.generate_patch_playbook("web1")
    assert playbook["hosts"] == "web1"
    assert playbook["become"] is True
    task_names = [t["name"] for t in playbook["tasks"]]
    assert any("Pre-patch" in n for n in task_names)
    assert any("Post-patch" in n for n in task_names)
    assert any("patch" in n.lower() for n in task_names)


def test_generate_patch_playbook_unknown_server(pm):
    result = pm.generate_patch_playbook("unknown-host")
    assert "error" in result


def test_rolling_playbook(pm):
    playbooks = pm.generate_rolling_playbook("DC-Sheffield")
    assert len(playbooks) == 2  # tier 1 and tier 2
    assert "Tier 1" in playbooks[0]["name"]
    assert "Tier 2" in playbooks[1]["name"]


def test_health_check_validation_pass(pm):
    pre = {"services_running": 10, "disk_ok": True, "app_healthy": True}
    post = {"services_running": 10, "disk_ok": True, "app_healthy": True}
    result = pm.validate_health_checks(pre, post)
    assert result["passed"] is True


def test_health_check_validation_fail(pm):
    pre = {"services_running": 10, "disk_ok": True, "app_healthy": True}
    post = {"services_running": 8, "disk_ok": True, "app_healthy": False}
    result = pm.validate_health_checks(pre, post)
    assert result["passed"] is False
    assert len(result["issues"]) == 2


def test_compliance_tracking(pm):
    pm.add_pending_patches("web1", [
        {"name": "CVE-2026-0001", "severity": "critical", "package": "openssl"},
        {"name": "CVE-2026-0002", "severity": "important", "package": "bash"},
    ])
    pm.record_patch_compliance("web1", ["openssl"])
    status = pm.get_compliance_status()
    assert status["web1"]["pending_count"] == 1
    assert status["web1"]["compliant"] is False
