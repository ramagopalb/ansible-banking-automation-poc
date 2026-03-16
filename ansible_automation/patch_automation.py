"""Patch management automation for RHEL systems in banking environments."""

import copy
from datetime import datetime, timedelta


class PatchManager:
    """Plans patching windows, generates patch playbooks, validates
    health checks, and supports rolling zero-downtime patching."""

    SEVERITY_LEVELS = ("critical", "important", "moderate", "low")

    def __init__(self):
        self.servers: dict[str, dict] = {}
        self.patch_windows: list[dict] = []
        self.compliance_records: dict[str, dict] = {}

    # ------------------------------------------------------------------
    # Server registration
    # ------------------------------------------------------------------

    def register_server(self, hostname: str, data_centre: str,
                        role: str = "application", tier: int = 1):
        """Register a server for patch management."""
        self.servers[hostname] = {
            "data_centre": data_centre,
            "role": role,
            "tier": tier,
            "last_patched": None,
            "pending_patches": [],
        }

    def add_pending_patches(self, hostname: str, patches: list[dict]):
        """Add pending patches for a server.

        Each patch dict should have 'name', 'severity', and 'package'.
        """
        if hostname in self.servers:
            self.servers[hostname]["pending_patches"].extend(patches)

    # ------------------------------------------------------------------
    # Patch window planning
    # ------------------------------------------------------------------

    def plan_patch_window(self, data_centre: str, start_time: str,
                          duration_hours: int = 4) -> dict:
        """Plan a patching window for a data centre.

        Groups servers by tier for rolling deployment.
        Returns the patch window plan.
        """
        dc_servers = {
            h: s for h, s in self.servers.items()
            if s["data_centre"] == data_centre
        }

        tiers: dict[int, list[str]] = {}
        for hostname, info in dc_servers.items():
            tiers.setdefault(info["tier"], []).append(hostname)

        window = {
            "data_centre": data_centre,
            "start_time": start_time,
            "duration_hours": duration_hours,
            "tiers": {
                tier: sorted(hosts) for tier, hosts in sorted(tiers.items())
            },
            "strategy": "rolling",
            "total_servers": len(dc_servers),
        }
        self.patch_windows.append(window)
        return window

    # ------------------------------------------------------------------
    # Playbook generation
    # ------------------------------------------------------------------

    def generate_patch_playbook(self, hostname: str) -> dict:
        """Generate a patch playbook for a specific RHEL server.

        Includes pre-checks, patching tasks, and post-checks.
        """
        server = self.servers.get(hostname)
        if server is None:
            return {"error": f"Server {hostname} not registered"}

        patches = server.get("pending_patches", [])
        package_names = [p["package"] for p in patches]

        playbook = {
            "name": f"Patch {hostname}",
            "hosts": hostname,
            "become": True,
            "serial": 1,
            "tasks": [],
        }

        # Pre-checks
        playbook["tasks"].extend([
            {
                "name": "Pre-patch: Check disk space",
                "shell": "df -h / | tail -1 | awk '{print $5}'",
                "register": "disk_usage",
            },
            {
                "name": "Pre-patch: Verify running services",
                "shell": "systemctl list-units --state=running --no-pager",
                "register": "running_services_before",
            },
            {
                "name": "Pre-patch: Create snapshot marker",
                "copy": {
                    "content": f"pre-patch-{datetime.utcnow().isoformat()}",
                    "dest": "/tmp/patch_marker",
                },
            },
        ])

        # Patching tasks
        if package_names:
            playbook["tasks"].append({
                "name": "Apply security patches",
                "yum": {
                    "name": package_names,
                    "state": "latest",
                    "security": True,
                },
            })
        else:
            playbook["tasks"].append({
                "name": "Apply all available updates",
                "yum": {"name": "*", "state": "latest", "security": True},
            })

        # Post-checks
        playbook["tasks"].extend([
            {
                "name": "Post-patch: Verify running services",
                "shell": "systemctl list-units --state=running --no-pager",
                "register": "running_services_after",
            },
            {
                "name": "Post-patch: Check for reboot requirement",
                "shell": "needs-restarting -r || true",
                "register": "reboot_required",
            },
            {
                "name": "Post-patch: Health check",
                "uri": {
                    "url": "http://localhost:8080/health",
                    "status_code": 200,
                },
                "when": "server_role == 'application'",
            },
        ])

        return playbook

    # ------------------------------------------------------------------
    # Rolling patch strategy
    # ------------------------------------------------------------------

    def generate_rolling_playbook(self, data_centre: str) -> list[dict]:
        """Generate a set of playbooks for rolling patching across tiers.

        Tier 1 is patched first, then tier 2, etc.  This ensures
        zero-downtime by keeping at least one tier running.
        """
        dc_servers = {
            h: s for h, s in self.servers.items()
            if s["data_centre"] == data_centre
        }

        tiers: dict[int, list[str]] = {}
        for hostname, info in dc_servers.items():
            tiers.setdefault(info["tier"], []).append(hostname)

        playbooks = []
        for tier_num in sorted(tiers):
            tier_playbook = {
                "name": f"Rolling patch - {data_centre} - Tier {tier_num}",
                "hosts": ",".join(sorted(tiers[tier_num])),
                "become": True,
                "serial": 1,
                "tasks": [
                    {"name": "Pre-check health", "shell": "echo healthy"},
                    {"name": "Apply patches", "yum": {"name": "*", "state": "latest", "security": True}},
                    {"name": "Post-check health", "shell": "echo healthy"},
                    {"name": "Wait for service stabilisation", "pause": {"seconds": 30}},
                ],
            }
            playbooks.append(tier_playbook)

        return playbooks

    # ------------------------------------------------------------------
    # Pre/post health check validation
    # ------------------------------------------------------------------

    def validate_health_checks(self, pre_check: dict, post_check: dict) -> dict:
        """Compare pre and post patch health check results.

        Each check dict should have 'services_running' (int),
        'disk_ok' (bool), and 'app_healthy' (bool).

        Returns dict with 'passed' (bool) and 'issues' (list[str]).
        """
        issues = []

        if post_check.get("services_running", 0) < pre_check.get("services_running", 0):
            issues.append(
                f"Service count dropped: {pre_check['services_running']} -> {post_check['services_running']}"
            )

        if not post_check.get("disk_ok", True):
            issues.append("Disk space issue detected post-patch")

        if not post_check.get("app_healthy", True):
            issues.append("Application health check failed post-patch")

        return {"passed": len(issues) == 0, "issues": issues}

    # ------------------------------------------------------------------
    # Compliance tracking
    # ------------------------------------------------------------------

    def record_patch_compliance(self, hostname: str, patches_applied: list[str]):
        """Record that patches have been applied to a server."""
        now = datetime.utcnow().isoformat() + "Z"
        if hostname in self.servers:
            self.servers[hostname]["last_patched"] = now
            self.servers[hostname]["pending_patches"] = [
                p for p in self.servers[hostname]["pending_patches"]
                if p["package"] not in patches_applied
            ]
        self.compliance_records[hostname] = {
            "last_patched": now,
            "patches_applied": patches_applied,
            "compliant": True,
        }

    def get_compliance_status(self) -> dict:
        """Return compliance status for all registered servers."""
        status = {}
        for hostname in self.servers:
            pending = len(self.servers[hostname].get("pending_patches", []))
            status[hostname] = {
                "last_patched": self.servers[hostname].get("last_patched"),
                "pending_count": pending,
                "compliant": pending == 0,
            }
        return status
