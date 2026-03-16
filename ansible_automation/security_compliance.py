"""CIS benchmark compliance checking and hardening for RHEL systems."""

import copy
from datetime import datetime


class CISComplianceChecker:
    """Validates CIS benchmark rules for RHEL, generates hardening
    playbooks, and produces compliance reports."""

    # CIS benchmark rules for RHEL (simplified subset)
    CIS_RULES = {
        "1.1.1": {
            "title": "Ensure mounting of cramfs filesystems is disabled",
            "category": "filesystem",
            "check_key": "cramfs_disabled",
        },
        "1.1.2": {
            "title": "Ensure /tmp is a separate partition",
            "category": "filesystem",
            "check_key": "tmp_separate_partition",
        },
        "5.2.1": {
            "title": "Ensure permissions on /etc/ssh/sshd_config are configured",
            "category": "ssh",
            "check_key": "sshd_config_permissions",
        },
        "5.2.2": {
            "title": "Ensure SSH Protocol is set to 2",
            "category": "ssh",
            "check_key": "ssh_protocol_2",
        },
        "5.2.3": {
            "title": "Ensure SSH root login is disabled",
            "category": "ssh",
            "check_key": "ssh_root_login_disabled",
        },
        "5.2.4": {
            "title": "Ensure SSH PermitEmptyPasswords is disabled",
            "category": "ssh",
            "check_key": "ssh_empty_passwords_disabled",
        },
        "3.5.1": {
            "title": "Ensure firewalld is installed and active",
            "category": "firewall",
            "check_key": "firewalld_active",
        },
        "3.5.2": {
            "title": "Ensure default zone is set to drop",
            "category": "firewall",
            "check_key": "firewall_default_zone_drop",
        },
        "4.1.1": {
            "title": "Ensure auditd is installed and running",
            "category": "audit",
            "check_key": "auditd_running",
        },
        "4.1.2": {
            "title": "Ensure audit log storage size is configured",
            "category": "audit",
            "check_key": "audit_log_size_configured",
        },
    }

    def __init__(self):
        self.scan_results: dict[str, dict] = {}

    # ------------------------------------------------------------------
    # Scanning / checking
    # ------------------------------------------------------------------

    def check_compliance(self, server: str, server_state: dict) -> dict:
        """Run CIS compliance checks against a server's reported state.

        `server_state` is a dict of check_key -> bool values indicating
        whether each control is in the expected state.

        Returns a compliance report dict.
        """
        results = {}
        passed = 0
        failed = 0

        for rule_id, rule in self.CIS_RULES.items():
            check_key = rule["check_key"]
            is_compliant = server_state.get(check_key, False)
            results[rule_id] = {
                "title": rule["title"],
                "category": rule["category"],
                "status": "PASS" if is_compliant else "FAIL",
            }
            if is_compliant:
                passed += 1
            else:
                failed += 1

        report = {
            "server": server,
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "total_rules": len(self.CIS_RULES),
            "passed": passed,
            "failed": failed,
            "compliance_pct": round(passed / len(self.CIS_RULES) * 100, 1),
            "results": results,
        }
        self.scan_results[server] = report
        return report

    def get_failed_rules(self, server: str) -> list[dict]:
        """Return the list of failed CIS rules for a previously scanned server."""
        report = self.scan_results.get(server)
        if report is None:
            return []
        return [
            {"rule_id": rid, **info}
            for rid, info in report["results"].items()
            if info["status"] == "FAIL"
        ]

    # ------------------------------------------------------------------
    # Category-specific checks
    # ------------------------------------------------------------------

    def check_ssh_compliance(self, server_state: dict) -> dict:
        """Check only SSH-related CIS rules."""
        return self._check_category("ssh", server_state)

    def check_firewall_compliance(self, server_state: dict) -> dict:
        """Check only firewall-related CIS rules."""
        return self._check_category("firewall", server_state)

    def check_audit_compliance(self, server_state: dict) -> dict:
        """Check only audit-related CIS rules."""
        return self._check_category("audit", server_state)

    def check_filesystem_compliance(self, server_state: dict) -> dict:
        """Check only filesystem-related CIS rules."""
        return self._check_category("filesystem", server_state)

    def _check_category(self, category: str, server_state: dict) -> dict:
        results = {}
        for rule_id, rule in self.CIS_RULES.items():
            if rule["category"] != category:
                continue
            check_key = rule["check_key"]
            is_compliant = server_state.get(check_key, False)
            results[rule_id] = {
                "title": rule["title"],
                "status": "PASS" if is_compliant else "FAIL",
            }
        passed = sum(1 for r in results.values() if r["status"] == "PASS")
        return {
            "category": category,
            "total": len(results),
            "passed": passed,
            "failed": len(results) - passed,
            "results": results,
        }

    # ------------------------------------------------------------------
    # Hardening playbook generation
    # ------------------------------------------------------------------

    def generate_hardening_playbook(self, server: str) -> dict:
        """Generate an Ansible playbook to remediate failed CIS rules."""
        failed = self.get_failed_rules(server)
        tasks = []

        for rule in failed:
            category = rule["category"]
            rule_id = rule["rule_id"]
            title = rule["title"]

            if category == "ssh":
                tasks.extend(self._ssh_remediation_tasks(rule_id, title))
            elif category == "firewall":
                tasks.extend(self._firewall_remediation_tasks(rule_id, title))
            elif category == "audit":
                tasks.extend(self._audit_remediation_tasks(rule_id, title))
            elif category == "filesystem":
                tasks.extend(self._filesystem_remediation_tasks(rule_id, title))

        return {
            "name": f"CIS hardening for {server}",
            "hosts": server,
            "become": True,
            "tasks": tasks,
            "handlers": [
                {"name": "restart sshd", "service": {"name": "sshd", "state": "restarted"}},
                {"name": "restart auditd", "service": {"name": "auditd", "state": "restarted"}},
                {"name": "reload firewalld", "service": {"name": "firewalld", "state": "reloaded"}},
            ],
        }

    @staticmethod
    def _ssh_remediation_tasks(rule_id, title):
        tasks = []
        if rule_id == "5.2.1":
            tasks.append({
                "name": f"CIS {rule_id}: {title}",
                "file": {"path": "/etc/ssh/sshd_config", "owner": "root", "group": "root", "mode": "0600"},
            })
        elif rule_id == "5.2.2":
            tasks.append({
                "name": f"CIS {rule_id}: {title}",
                "lineinfile": {"path": "/etc/ssh/sshd_config", "regexp": "^Protocol", "line": "Protocol 2"},
                "notify": "restart sshd",
            })
        elif rule_id == "5.2.3":
            tasks.append({
                "name": f"CIS {rule_id}: {title}",
                "lineinfile": {"path": "/etc/ssh/sshd_config", "regexp": "^PermitRootLogin", "line": "PermitRootLogin no"},
                "notify": "restart sshd",
            })
        elif rule_id == "5.2.4":
            tasks.append({
                "name": f"CIS {rule_id}: {title}",
                "lineinfile": {"path": "/etc/ssh/sshd_config", "regexp": "^PermitEmptyPasswords", "line": "PermitEmptyPasswords no"},
                "notify": "restart sshd",
            })
        return tasks

    @staticmethod
    def _firewall_remediation_tasks(rule_id, title):
        tasks = []
        if rule_id == "3.5.1":
            tasks.append({
                "name": f"CIS {rule_id}: {title}",
                "service": {"name": "firewalld", "state": "started", "enabled": True},
            })
        elif rule_id == "3.5.2":
            tasks.append({
                "name": f"CIS {rule_id}: {title}",
                "command": "firewall-cmd --set-default-zone=drop",
                "notify": "reload firewalld",
            })
        return tasks

    @staticmethod
    def _audit_remediation_tasks(rule_id, title):
        tasks = []
        if rule_id == "4.1.1":
            tasks.append({
                "name": f"CIS {rule_id}: {title}",
                "service": {"name": "auditd", "state": "started", "enabled": True},
            })
        elif rule_id == "4.1.2":
            tasks.append({
                "name": f"CIS {rule_id}: {title}",
                "lineinfile": {"path": "/etc/audit/auditd.conf", "regexp": "^max_log_file ", "line": "max_log_file = 1024"},
                "notify": "restart auditd",
            })
        return tasks

    @staticmethod
    def _filesystem_remediation_tasks(rule_id, title):
        tasks = []
        if rule_id == "1.1.1":
            tasks.append({
                "name": f"CIS {rule_id}: {title}",
                "lineinfile": {"path": "/etc/modprobe.d/CIS.conf", "line": "install cramfs /bin/true", "create": True},
            })
        elif rule_id == "1.1.2":
            tasks.append({
                "name": f"CIS {rule_id}: {title}",
                "debug": {"msg": "Manual action required: configure /tmp as separate partition"},
            })
        return tasks

    # ------------------------------------------------------------------
    # Remediation role generation
    # ------------------------------------------------------------------

    def generate_remediation_role(self, server: str) -> dict:
        """Generate an Ansible role structure for CIS remediation.

        Returns a dict representing the role directory layout with
        tasks/main.yml content.
        """
        failed = self.get_failed_rules(server)
        categories = set(r["category"] for r in failed)

        role = {
            "role_name": f"cis_hardening_{server}",
            "tasks_main": [],
            "handlers_main": [],
            "defaults_main": {},
            "meta_main": {
                "dependencies": [],
                "galaxy_info": {
                    "role_name": f"cis_hardening_{server}",
                    "description": f"CIS hardening role for {server}",
                    "company": "Banking Corp",
                },
            },
        }

        for cat in sorted(categories):
            role["tasks_main"].append({
                "name": f"Include {cat} hardening tasks",
                "include_tasks": f"{cat}.yml",
            })

        return role
