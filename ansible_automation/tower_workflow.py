"""Ansible Tower/AAP workflow management with RBAC and audit trails."""

import copy
from datetime import datetime


class TowerWorkflowManager:
    """Defines job templates, creates workflows, manages inventories,
    handles RBAC, and generates audit trail logs."""

    def __init__(self):
        self.job_templates: dict[str, dict] = {}
        self.workflows: dict[str, dict] = {}
        self.inventories: dict[str, dict] = {}
        self.users: dict[str, dict] = {}
        self.audit_log: list[dict] = []

    # ------------------------------------------------------------------
    # Audit trail
    # ------------------------------------------------------------------

    def _log(self, action: str, user: str = "system", details: str = ""):
        self.audit_log.append({
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "action": action,
            "user": user,
            "details": details,
        })

    def get_audit_log(self, limit: int | None = None) -> list[dict]:
        """Return audit log entries (newest first)."""
        logs = list(reversed(self.audit_log))
        if limit:
            logs = logs[:limit]
        return logs

    # ------------------------------------------------------------------
    # Job templates
    # ------------------------------------------------------------------

    def create_job_template(self, name: str, playbook: str,
                            inventory: str, project: str,
                            credentials: str = "default",
                            extra_vars: dict | None = None,
                            user: str = "admin") -> dict:
        """Create a new job template."""
        template = {
            "name": name,
            "playbook": playbook,
            "inventory": inventory,
            "project": project,
            "credentials": credentials,
            "extra_vars": extra_vars or {},
            "created_at": datetime.utcnow().isoformat() + "Z",
            "created_by": user,
        }
        self.job_templates[name] = template
        self._log("create_job_template", user, f"Created template: {name}")
        return copy.deepcopy(template)

    def get_job_template(self, name: str) -> dict | None:
        """Retrieve a job template by name."""
        return copy.deepcopy(self.job_templates.get(name))

    def list_job_templates(self) -> list[str]:
        """List all job template names."""
        return sorted(self.job_templates.keys())

    # ------------------------------------------------------------------
    # Workflow templates
    # ------------------------------------------------------------------

    def create_workflow(self, name: str, description: str = "",
                        user: str = "admin") -> dict:
        """Create a workflow template."""
        workflow = {
            "name": name,
            "description": description,
            "nodes": [],
            "created_at": datetime.utcnow().isoformat() + "Z",
            "created_by": user,
        }
        self.workflows[name] = workflow
        self._log("create_workflow", user, f"Created workflow: {name}")
        return copy.deepcopy(workflow)

    def add_workflow_node(self, workflow_name: str, job_template: str,
                          depends_on: list[str] | None = None,
                          on_success: str | None = None,
                          on_failure: str | None = None,
                          user: str = "admin") -> dict:
        """Add a node (job template reference) to a workflow.

        `depends_on` lists job template names that must complete first.
        """
        workflow = self.workflows.get(workflow_name)
        if workflow is None:
            return {"error": f"Workflow '{workflow_name}' not found"}

        if job_template not in self.job_templates:
            return {"error": f"Job template '{job_template}' not found"}

        node = {
            "job_template": job_template,
            "depends_on": depends_on or [],
            "on_success": on_success,
            "on_failure": on_failure,
        }
        workflow["nodes"].append(node)
        self._log("add_workflow_node", user,
                  f"Added {job_template} to workflow {workflow_name}")
        return copy.deepcopy(node)

    def get_workflow(self, name: str) -> dict | None:
        """Retrieve a workflow by name."""
        return copy.deepcopy(self.workflows.get(name))

    def validate_workflow(self, workflow_name: str) -> dict:
        """Validate workflow dependencies are satisfiable.

        Returns dict with 'valid' (bool) and 'errors' (list[str]).
        """
        workflow = self.workflows.get(workflow_name)
        if workflow is None:
            return {"valid": False, "errors": [f"Workflow '{workflow_name}' not found"]}

        errors = []
        node_templates = {n["job_template"] for n in workflow["nodes"]}

        for node in workflow["nodes"]:
            for dep in node.get("depends_on", []):
                if dep not in node_templates:
                    errors.append(
                        f"Node '{node['job_template']}' depends on "
                        f"'{dep}' which is not in the workflow"
                    )

        return {"valid": len(errors) == 0, "errors": errors}

    # ------------------------------------------------------------------
    # Dynamic inventories
    # ------------------------------------------------------------------

    def create_inventory(self, name: str, source: str = "static",
                         variables: dict | None = None,
                         user: str = "admin") -> dict:
        """Create a dynamic inventory."""
        inventory = {
            "name": name,
            "source": source,
            "variables": variables or {},
            "hosts": {},
            "groups": {},
            "created_at": datetime.utcnow().isoformat() + "Z",
        }
        self.inventories[name] = inventory
        self._log("create_inventory", user, f"Created inventory: {name}")
        return copy.deepcopy(inventory)

    def add_host_to_inventory(self, inventory_name: str, hostname: str,
                               group: str = "all",
                               variables: dict | None = None):
        """Add a host to an inventory."""
        inv = self.inventories.get(inventory_name)
        if inv is None:
            return {"error": f"Inventory '{inventory_name}' not found"}
        inv["hosts"][hostname] = {"group": group, "variables": variables or {}}
        if group not in inv["groups"]:
            inv["groups"][group] = []
        inv["groups"][group].append(hostname)

    def get_inventory(self, name: str) -> dict | None:
        """Retrieve an inventory by name."""
        return copy.deepcopy(self.inventories.get(name))

    # ------------------------------------------------------------------
    # Role-based access control
    # ------------------------------------------------------------------

    VALID_ROLES = ("admin", "operator", "viewer", "auditor")

    def create_user(self, username: str, role: str = "viewer",
                     teams: list[str] | None = None,
                     admin_user: str = "admin") -> dict:
        """Create a user with a role assignment."""
        if role not in self.VALID_ROLES:
            return {"error": f"Invalid role: {role}. Must be one of {self.VALID_ROLES}"}

        user = {
            "username": username,
            "role": role,
            "teams": teams or [],
            "created_at": datetime.utcnow().isoformat() + "Z",
        }
        self.users[username] = user
        self._log("create_user", admin_user, f"Created user: {username} with role: {role}")
        return copy.deepcopy(user)

    def check_permission(self, username: str, action: str) -> bool:
        """Check whether a user has permission for an action.

        Permissions model:
          admin    -> all actions
          operator -> execute, view
          viewer   -> view
          auditor  -> view, audit
        """
        user = self.users.get(username)
        if user is None:
            return False

        role = user["role"]
        permissions = {
            "admin": {"execute", "view", "create", "delete", "audit"},
            "operator": {"execute", "view"},
            "viewer": {"view"},
            "auditor": {"view", "audit"},
        }
        return action in permissions.get(role, set())

    def get_user(self, username: str) -> dict | None:
        """Retrieve a user record."""
        return copy.deepcopy(self.users.get(username))
