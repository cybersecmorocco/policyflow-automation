#!/usr/bin/python
"""Choose the policy files for the requested framework versions."""

import os

DOCUMENTATION = r"""
---
module: policyflow_select
short_description: Load policies for one supported version of each framework
description:
  - Each framework has two supported releases. A list of names uses the newer one.
options:
  root:
    description: Directory that contains one folder per framework.
    required: true
    type: path
  frameworks:
    description: JSON object of framework name to version, or a JSON list of names.
    required: true
    type: str
  categories:
    description: Optional JSON object of framework name to category ids. A missing framework keeps every category.
    type: str
    default: "{}"
"""

SUPPORTED = {
    "cis": ["8.1", "8"],
    "disa": ["2026", "2025"],
    "nist": ["5.2.0", "5.1.1"],
    "pci": ["4.0.1", "4.0"],
    "hipaa": ["164-current", "nprm-2025"],
    "nis2": ["2024-2690", "2022-2555"],
}


def selection(requested):
    if isinstance(requested, dict):
        return {str(key): str(value) for key, value in requested.items()}
    if isinstance(requested, list):
        return {str(name): SUPPORTED[str(name)][0] for name in requested}
    return {}


def main():
    from ansible.module_utils.basic import AnsibleModule
    import json
    import yaml

    module = AnsibleModule(
        argument_spec=dict(
            root=dict(type="path", required=True),
            frameworks=dict(type="str", required=True),
            categories=dict(type="str", default="{}"),
        ),
        supports_check_mode=True,
    )
    chosen = selection(json.loads(module.params["frameworks"]))
    categories = json.loads(module.params["categories"] or "{}")
    if not isinstance(categories, dict):
        module.fail_json(msg="categories must be a JSON object of framework to category ids.")
    policies = []
    root = module.params["root"]
    for framework, version in chosen.items():
        if framework not in SUPPORTED:
            module.fail_json(msg="Unknown framework %s." % framework)
        if version not in SUPPORTED[framework]:
            module.fail_json(msg="%s version %s is not supported. Use %s." % (framework, version, " or ".join(SUPPORTED[framework])))
        folder = os.path.join(root, framework, version)
        if not os.path.isdir(folder):
            module.fail_json(msg="No policies for %s %s at %s." % (framework, version, folder))
        for name in sorted(os.listdir(folder)):
            if not name.endswith(".yml"):
                continue
            path = os.path.join(folder, name)
            with open(path, "r", encoding="utf-8") as handle:
                policies.append(yaml.safe_load(handle))
    if categories:
        present = {}
        for policy in policies:
            present.setdefault(str(policy.get("framework")), set()).add(str(policy.get("category")))
        for framework, wanted in categories.items():
            if framework not in chosen:
                module.fail_json(msg="Category filter names %s, which is not selected." % framework)
            if not isinstance(wanted, list) or not wanted:
                module.fail_json(msg="Category filter for %s must be a non-empty list." % framework)
            unknown = [str(item) for item in wanted if str(item) not in present.get(framework, set())]
            if unknown:
                module.fail_json(msg="%s has no category %s. Use %s." % (framework, ", ".join(unknown), ", ".join(sorted(present.get(framework, set())))))
        allowed = {str(framework): set(str(item) for item in wanted) for framework, wanted in categories.items()}
        policies = [policy for policy in policies if str(policy.get("framework")) not in allowed or str(policy.get("category")) in allowed[str(policy.get("framework"))]]
    module.exit_json(changed=False, policies=policies, versions=chosen)


if __name__ == "__main__":
    main()
