"""Playbook management and validation for Ansible automation."""

import re
from datetime import datetime

import yaml
from jinja2 import Environment, BaseLoader, TemplateSyntaxError


class PlaybookManager:
    """Validates playbook structure, checks role dependencies,
    validates Jinja2 templates, and generates execution plans."""

    REQUIRED_TASK_FIELDS = {"name"}
    VALID_PLAYBOOK_KEYS = {
        "name", "hosts", "tasks", "handlers", "vars", "roles",
        "become", "become_user", "gather_facts", "tags", "pre_tasks",
        "post_tasks", "serial", "strategy", "environment",
    }

    def __init__(self):
        self.jinja_env = Environment(loader=BaseLoader())
        self.known_roles = set()

    # ------------------------------------------------------------------
    # Playbook validation
    # ------------------------------------------------------------------

    def validate_playbook(self, playbook: dict) -> dict:
        """Validate a playbook dictionary for correct YAML structure.

        Returns a dict with 'valid' (bool) and 'errors' (list[str]).
        """
        errors = []

        if not isinstance(playbook, dict):
            return {"valid": False, "errors": ["Playbook must be a dictionary"]}

        # Must have 'hosts'
        if "hosts" not in playbook:
            errors.append("Playbook missing required key: 'hosts'")

        # Validate tasks if present
        if "tasks" in playbook:
            task_errors = self._validate_tasks(playbook["tasks"])
            errors.extend(task_errors)

        # Validate handlers if present
        if "handlers" in playbook:
            handler_errors = self._validate_tasks(playbook["handlers"], kind="handler")
            errors.extend(handler_errors)

        # Validate vars if present
        if "vars" in playbook and not isinstance(playbook["vars"], dict):
            errors.append("'vars' must be a dictionary")

        return {"valid": len(errors) == 0, "errors": errors}

    def _validate_tasks(self, tasks, kind="task"):
        errors = []
        if not isinstance(tasks, list):
            return [f"'{kind}s' must be a list"]
        for i, task in enumerate(tasks):
            if not isinstance(task, dict):
                errors.append(f"{kind} {i} must be a dictionary")
                continue
            if "name" not in task:
                errors.append(f"{kind} {i} missing required field: 'name'")
        return errors

    # ------------------------------------------------------------------
    # Role dependency checking
    # ------------------------------------------------------------------

    def register_role(self, role_name: str, dependencies: list[str] | None = None):
        """Register a known role with optional dependencies."""
        self.known_roles.add(role_name)
        if dependencies:
            for dep in dependencies:
                self.known_roles.add(dep)

    def check_role_dependencies(self, roles: list[str]) -> dict:
        """Check whether all referenced roles are registered.

        Returns dict with 'satisfied' (bool) and 'missing' (list[str]).
        """
        missing = [r for r in roles if r not in self.known_roles]
        return {"satisfied": len(missing) == 0, "missing": missing}

    # ------------------------------------------------------------------
    # Jinja2 template validation
    # ------------------------------------------------------------------

    def validate_template(self, template_string: str) -> dict:
        """Validate a Jinja2 template string.

        Returns dict with 'valid' (bool), 'error' (str|None),
        and 'variables' (list[str]) found in the template.
        """
        try:
            parsed = self.jinja_env.parse(template_string)
            variables = sorted(self._extract_variables(parsed))
            return {"valid": True, "error": None, "variables": variables}
        except TemplateSyntaxError as exc:
            return {"valid": False, "error": str(exc), "variables": []}

    @staticmethod
    def _extract_variables(parsed):
        """Extract referenced variable names from a parsed Jinja2 AST."""
        from jinja2 import meta
        return meta.find_undeclared_variables(parsed)

    # ------------------------------------------------------------------
    # Execution plan generation
    # ------------------------------------------------------------------

    def generate_execution_plan(self, playbook: dict) -> dict:
        """Generate an execution plan with pre/post checks.

        Returns a structured plan dict.
        """
        plan = {
            "generated_at": datetime.utcnow().isoformat() + "Z",
            "playbook_name": playbook.get("name", "unnamed"),
            "target_hosts": playbook.get("hosts", "all"),
            "pre_checks": [
                "Verify SSH connectivity to target hosts",
                "Validate inventory is reachable",
                "Check disk space on target hosts",
                "Verify required Ansible roles are available",
            ],
            "execution_steps": [],
            "post_checks": [
                "Verify services are running",
                "Run smoke tests",
                "Validate configuration files",
                "Check application health endpoints",
            ],
        }

        for i, task in enumerate(playbook.get("tasks", []), 1):
            plan["execution_steps"].append({
                "order": i,
                "task": task.get("name", f"task-{i}"),
                "module": self._detect_module(task),
            })

        return plan

    @staticmethod
    def _detect_module(task: dict) -> str:
        skip = {"name", "when", "register", "notify", "tags", "become", "loop", "with_items"}
        for key in task:
            if key not in skip:
                return key
        return "unknown"

    # ------------------------------------------------------------------
    # Inventory validation
    # ------------------------------------------------------------------

    def validate_inventory(self, inventory: dict) -> dict:
        """Validate an inventory structure.

        Expects a dict with group names as keys. Each group should have
        'hosts' (dict) and optionally 'vars' (dict) and 'children' (list).

        Returns dict with 'valid' (bool) and 'errors' (list[str]).
        """
        errors = []

        if not isinstance(inventory, dict):
            return {"valid": False, "errors": ["Inventory must be a dictionary"]}

        for group_name, group_data in inventory.items():
            if not isinstance(group_data, dict):
                errors.append(f"Group '{group_name}' must be a dictionary")
                continue
            if "hosts" not in group_data:
                errors.append(f"Group '{group_name}' missing 'hosts' key")
            elif not isinstance(group_data["hosts"], dict):
                errors.append(f"Group '{group_name}' 'hosts' must be a dictionary")
            if "vars" in group_data and not isinstance(group_data["vars"], dict):
                errors.append(f"Group '{group_name}' 'vars' must be a dictionary")

        return {"valid": len(errors) == 0, "errors": errors}

    # ------------------------------------------------------------------
    # YAML parsing helper
    # ------------------------------------------------------------------

    @staticmethod
    def parse_yaml(yaml_string: str) -> dict:
        """Parse a YAML string and return the data."""
        return yaml.safe_load(yaml_string)
