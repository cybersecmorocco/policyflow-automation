#!/usr/bin/python
"""Evaluate framework policy files against the live host. Does not change the host."""

DOCUMENTATION = r"""
---
module: policyflow_policies
short_description: Run framework policy checks on this host
description:
  - Read the host once and compare each policy with the observed value.
options:
  policies:
    description: Policy records loaded from the policies directory.
    required: true
    type: list
"""


def command_exists(run, name):
    rc, out, err = run(["/bin/sh", "-c", "command -v %s" % name])
    return rc == 0 and bool(out.strip())


def read_sshd(run):
    rc, out, err = run(["sshd", "-T"])
    if rc != 0:
        rc, out, err = run(["sudo", "-n", "sshd", "-T"])
    values = {}
    if rc != 0:
        return values
    for line in out.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            values[parts[0].lower()] = parts[1].strip()
    return values


def read_sysctl(run):
    rc, out, err = run(["sysctl", "-a"])
    values = {}
    if rc != 0 and not out:
        return values
    for line in out.splitlines():
        if " = " not in line:
            continue
        key, value = line.split(" = ", 1)
        values[key.strip()] = value.strip()
    return values


def read_text(run, path):
    rc, out, err = run(["cat", path])
    return out if rc == 0 else ""


def read_processes(run):
    rc, out, err = run(["ps", "-eo", "comm"])
    if rc != 0:
        return set()
    return set(out.split())


def read_firewall_default(run):
    if not command_exists(run, "iptables"):
        return "accept", False
    rc, out, err = run(["iptables", "-S"])
    if rc != 0:
        return "accept", False
    for line in out.splitlines():
        if line.startswith("-P INPUT "):
            policy = line.split()[-1].upper()
            return ("drop" if policy in ("DROP", "REJECT") else "accept"), True
    return "accept", True


def package_state(run, name):
    rc, out, err = run(["dpkg-query", "-W", "-f", "${Status}", name])
    if rc == 0 and "install ok installed" in out:
        return "installed"
    return "absent"


def file_stat(run, path):
    rc, out, err = run(["stat", "-c", "%a %U", path])
    if rc != 0:
        return None
    parts = out.split()
    if len(parts) < 2:
        return None
    return {"mode": parts[0], "owner": parts[1]}


def mount_source(run, path):
    rc, out, err = run(["findmnt", "-n", "-o", "SOURCE", "-T", path])
    if rc != 0:
        return ""
    return out.strip()


def login_value(text, key):
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if parts and parts[0] == key and len(parts) > 1:
            return parts[1]
    return "absent"


def as_int(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def evaluate(policy, host):
    kind = policy.get("check")
    desired = str(policy.get("desired", ""))
    if kind == "manual":
        return "manual", desired
    if kind == "sshd":
        observed = host["sshd"].get(policy["key"].lower(), "absent")
        return ("pass" if observed == desired else "fail"), observed
    if kind == "sshd_choice":
        observed = host["sshd"].get(policy["key"].lower(), "absent")
        allowed = desired.split()
        return ("pass" if observed in allowed else "fail"), observed
    if kind == "sshd_max":
        observed = host["sshd"].get(policy["key"].lower(), "absent")
        number = as_int(observed)
        limit = as_int(desired)
        if number is None or limit is None:
            return "fail", observed
        if policy.get("nonzero") and number <= 0:
            return "fail", observed
        return ("pass" if number <= limit else "fail"), observed
    if kind == "sysctl":
        observed = host["sysctl"].get(policy["key"], "absent")
        if policy.get("compare") == "min":
            got = as_int(observed)
            want = as_int(desired)
            if got is None or want is None:
                return "fail", observed
            return ("pass" if got >= want else "fail"), observed
        return ("pass" if observed == desired else "fail"), observed
    if kind == "mode":
        stat = host["files"].get(policy["path"])
        observed = "absent" if stat is None else stat["mode"]
        return ("pass" if observed == desired else "fail"), observed
    if kind == "owner":
        stat = host["files"].get(policy["path"])
        observed = "absent" if stat is None else stat["owner"]
        return ("pass" if observed == desired else "fail"), observed
    if kind == "package":
        observed = package_state(lambda argv: host["run"](argv), policy["package"])
        return ("pass" if observed == desired else "fail"), observed
    if kind == "process":
        names = policy.get("names") or []
        running = [name for name in names if name in host["processes"]]
        observed = "running" if running else "not running"
        return ("pass" if observed == desired else "fail"), observed
    if kind == "firewall_default":
        observed = host["firewall_default"]
        return ("pass" if observed == desired else "fail"), observed
    if kind == "separate_mount":
        root = host["root_source"]
        this = mount_source(host["run"], policy["path"])
        if not this:
            return "fail", "absent"
        observed = "separate" if this != root else "same as root"
        return ("pass" if observed == desired else "fail"), observed
    if kind == "login_max":
        observed = login_value(host["login_defs"], policy["key"])
        number = as_int(observed)
        limit = as_int(desired)
        if number is None or limit is None:
            return "fail", observed
        return ("pass" if number <= limit else "fail"), observed
    if kind == "login_min":
        observed = login_value(host["login_defs"], policy["key"])
        number = as_int(observed)
        limit = as_int(desired)
        if number is None or limit is None:
            return "fail", observed
        return ("pass" if number >= limit else "fail"), observed
    return "fail", "unknown check"


def gather(run):
    files = {}
    for path in ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"):
        files[path] = file_stat(run, path)
    return {
        "run": run,
        "sshd": read_sshd(run),
        "sysctl": read_sysctl(run),
        "processes": read_processes(run),
        "firewall_default": read_firewall_default(run)[0],
        "files": files,
        "login_defs": read_text(run, "/etc/login.defs"),
        "root_source": mount_source(run, "/"),
    }


def finding_for(policy, result, observed):
    frameworks = [policy.get("framework")]
    return {
        "name": policy.get("id"),
        "title": policy.get("title"),
        "kind": "policy",
        "frameworks": frameworks,
        "result": result,
        "desired": str(policy.get("desired", "")),
        "observed": observed,
        "mapped": policy.get("mapped", "no"),
    }


def main():
    from ansible.module_utils.basic import AnsibleModule

    module = AnsibleModule(
        argument_spec=dict(policies=dict(type="list", required=True)),
        supports_check_mode=True,
    )

    def run(argv):
        return module.run_command(argv, check_rc=False)

    host = gather(run)
    findings = []
    for policy in module.params["policies"]:
        result, observed = evaluate(policy, host)
        findings.append(finding_for(policy, result, observed))
    module.exit_json(changed=False, findings=findings)


if __name__ == "__main__":
    main()
