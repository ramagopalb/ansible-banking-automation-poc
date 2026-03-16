# Ansible Banking Automation Platform POC

A demonstration of enterprise Ansible automation for banking-grade infrastructure management. This proof-of-concept showcases how Ansible can be used to automate server provisioning, configuration management, security compliance, and patch management in a regulated banking environment running on-premises and private cloud infrastructure.

## Overview

This project implements core automation patterns required in banking and financial services environments, where strict change control, audit trails, and CIS compliance are mandatory. It covers:

- **Playbook Management** - Structured validation and execution planning for Ansible playbooks
- **Configuration Drift Detection** - Baseline management and automated remediation
- **Patch Automation** - Rolling patch strategies with zero-downtime across data centres
- **CIS Security Compliance** - Automated CIS benchmark validation and hardening for RHEL
- **Ansible Tower/AAP Workflows** - Job templates, RBAC, and audit trail management

## Features

- Playbook YAML validation with role dependency checking
- Jinja2 template validation for configuration templates
- Server configuration baseline management with drift detection
- Automated remediation playbook generation
- Rolling patch strategy with pre/post health checks
- CIS benchmark compliance checking for RHEL systems
- Ansible Tower/AAP workflow template management
- Role-based access control simulation
- Comprehensive audit trail logging
- Dynamic inventory management

## Project Structure

```
POC_Project/
├── README.md
├── requirements.txt
├── .gitignore
├── ansible_automation/
│   ├── __init__.py
│   ├── playbook_manager.py
│   ├── config_manager.py
│   ├── patch_automation.py
│   ├── security_compliance.py
│   └── tower_workflow.py
└── tests/
    ├── __init__.py
    ├── test_playbook_manager.py
    ├── test_config_manager.py
    ├── test_patch_automation.py
    ├── test_security_compliance.py
    └── test_tower_workflow.py
```

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run all tests
pytest -q

# Example usage
python -c "
from ansible_automation.playbook_manager import PlaybookManager
pm = PlaybookManager()
playbook = {
    'name': 'Deploy web servers',
    'hosts': 'webservers',
    'tasks': [{'name': 'Install nginx', 'yum': {'name': 'nginx', 'state': 'present'}}]
}
result = pm.validate_playbook(playbook)
print(f'Validation: {result}')
"
```

## Testing

```bash
# Run all tests
pytest -q

# Run tests with verbose output
pytest -v

# Run a specific test module
pytest tests/test_playbook_manager.py -v
```

## Architecture

The project follows a modular architecture where each component handles a distinct automation concern:

1. **PlaybookManager** - Validates playbook structure, checks role dependencies, validates Jinja2 templates, and generates execution plans with pre/post checks
2. **ConfigManager** - Manages server configuration baselines, detects drift, generates remediation playbooks, and handles RHEL-specific configurations
3. **PatchManager** - Plans patching windows, generates RHEL patch playbooks, validates health checks, and supports rolling zero-downtime patching
4. **CISComplianceChecker** - Validates CIS benchmarks for RHEL, generates hardening playbooks, checks SSH/firewall/audit/filesystem configs, and produces compliance reports
5. **TowerWorkflowManager** - Defines job templates, creates workflow dependencies, manages dynamic inventories, handles RBAC, and generates audit trails

## Key Technologies

- **Ansible** - Core automation engine
- **Ansible Tower / AAP** - Enterprise workflow orchestration
- **Python** - Automation scripting and tooling
- **YAML** - Playbook and configuration format
- **Jinja2** - Template engine for configuration rendering
- **RHEL** - Target operating system for banking infrastructure
- **CIS Benchmarks** - Security compliance framework
- **pytest** - Testing framework

## Repository

GitHub: [https://github.com/ramagopalb/ansible-banking-automation-poc](https://github.com/ramagopalb/ansible-banking-automation-poc)
