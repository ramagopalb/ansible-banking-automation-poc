"""Configuration management with drift detection and remediation."""

import copy
from datetime import datetime

import yaml


class ConfigManager:
    """Manages server configuration baselines, detects drift,
    generates remediation playbooks, and handles dynamic inventories."""

    # Default RHEL baseline configuration
    RHEL_DEFAULTS = {
        "selinux": "enforcing",
        "firewall": "enabled",
        "sshd": {
            "PermitRootLogin": "no",
            "PasswordAuthentication": "no",
            "Protocol": "2",
            "MaxAuthTries": "4",
            "ClientAliveInterval": "300",
        },
        "ntp": "enabled",
        "audit": "enabled",
        "kernel_params": {
            "net.ipv4.ip_forward": "0",
            "net.ipv4.conf.all.send_redirects": "0",
            "net.ipv4.conf.default.accept_source_route": "0",
        },
    }

    def __init__(self):
        self.baselines: dict[str, dict] = {}
        self.current_configs: dict[str, dict] = {}
        self.inventory: dict[str, dict] = {}

    # ------------------------------------------------------------------
    # Baseline management
    # ------------------------------------------------------------------

    def set_baseline(self, server: str, config: dict):
        """Store a configuration baseline for a server."""
        self.baselines[server] = copy.deepcopy(config)

    def get_baseline(self, server: str) -> dict | None:
        """Retrieve the stored baseline for a server."""
        return copy.deepcopy(self.baselines.get(server))

    def set_rhel_baseline(self, server: str):
        """Apply the default RHEL baseline to a server."""
        self.baselines[server] = copy.deepcopy(self.RHEL_DEFAULTS)

    # ------------------------------------------------------------------
    # Current configuration
    # ------------------------------------------------------------------

    def set_current_config(self, server: str, config: dict):
        """Record the current configuration state of a server."""
        self.current_configs[server] = copy.deepcopy(config)

    # ------------------------------------------------------------------
    # Drift detection
    # ------------------------------------------------------------------

    def detect_drift(self, server: str) -> dict:
        """Compare a server's current config against its baseline.

        Returns dict with 'has_drift' (bool) and 'drifts' (list of dicts
        describing each difference).
        """
        baseline = self.baselines.get(server)
        current = self.current_configs.get(server)

        if baseline is None:
            return {"has_drift": False, "drifts": [], "error": "No baseline set"}
        if current is None:
            return {"has_drift": False, "drifts": [], "error": "No current config recorded"}

        drifts = self._compare(baseline, current, path="")
        return {"has_drift": len(drifts) > 0, "drifts": drifts}

    def _compare(self, baseline, current, path) -> list[dict]:
        drifts = []
        if isinstance(baseline, dict):
            for key in baseline:
                full_path = f"{path}.{key}" if path else key
                if key not in current:
                    drifts.append({
                        "path": full_path,
                        "expected": baseline[key],
                        "actual": "MISSING",
                    })
                else:
                    drifts.extend(self._compare(baseline[key], current[key], full_path))
        else:
            if str(baseline) != str(current):
                drifts.append({
                    "path": path,
                    "expected": str(baseline),
                    "actual": str(current),
                })
        return drifts

    # ------------------------------------------------------------------
    # Remediation playbook generation
    # ------------------------------------------------------------------

    def generate_remediation_playbook(self, server: str) -> dict:
        """Generate an Ansible playbook to fix detected drift.

        Returns a playbook dict ready for YAML serialisation.
        """
        drift_result = self.detect_drift(server)
        tasks = []

        for drift in drift_result.get("drifts", []):
            path = drift["path"]
            expected = drift["expected"]

            if path == "selinux":
                tasks.append({
                    "name": f"Set SELinux to {expected}",
                    "selinux": {"state": expected},
                })
            elif path == "firewall":
                tasks.append({
                    "name": f"Ensure firewall is {expected}",
                    "service": {"name": "firewalld", "state": "started", "enabled": True},
                })
            elif path.startswith("sshd."):
                param = path.split(".")[-1]
                tasks.append({
                    "name": f"Set sshd {param} to {expected}",
                    "lineinfile": {
                        "path": "/etc/ssh/sshd_config",
                        "regexp": f"^{param}",
                        "line": f"{param} {expected}",
                    },
                    "notify": "restart sshd",
                })
            elif path.startswith("kernel_params."):
                param = path.split(".", 1)[-1]
                tasks.append({
                    "name": f"Set kernel param {param} to {expected}",
                    "sysctl": {"name": param, "value": str(expected), "state": "present"},
                })
            else:
                tasks.append({
                    "name": f"Remediate {path} -> {expected}",
                    "debug": {"msg": f"Manual remediation needed for {path}"},
                })

        playbook = {
            "name": f"Remediate configuration drift on {server}",
            "hosts": server,
            "become": True,
            "tasks": tasks,
            "handlers": [
                {
                    "name": "restart sshd",
                    "service": {"name": "sshd", "state": "restarted"},
                }
            ],
        }
        return playbook

    # ------------------------------------------------------------------
    # Dynamic inventory management
    # ------------------------------------------------------------------

    def add_host_to_inventory(self, group: str, hostname: str, variables: dict | None = None):
        """Add a host to the dynamic inventory under a group."""
        if group not in self.inventory:
            self.inventory[group] = {"hosts": {}, "vars": {}}
        self.inventory[group]["hosts"][hostname] = variables or {}

    def set_group_vars(self, group: str, variables: dict):
        """Set group-level variables for an inventory group."""
        if group not in self.inventory:
            self.inventory[group] = {"hosts": {}, "vars": {}}
        self.inventory[group]["vars"].update(variables)

    def get_inventory(self) -> dict:
        """Return the full dynamic inventory."""
        return copy.deepcopy(self.inventory)

    def export_inventory_yaml(self) -> str:
        """Export the dynamic inventory as YAML."""
        export = {}
        for group, data in self.inventory.items():
            export[group] = {
                "hosts": data["hosts"],
            }
            if data.get("vars"):
                export[group]["vars"] = data["vars"]
        return yaml.dump(export, default_flow_style=False)
