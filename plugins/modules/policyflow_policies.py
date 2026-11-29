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
    script = "if [ -d '%s' ]; then find '%s' -type f -exec cat {} +; else cat '%s'; fi" % (path, path, path)
    rc, out, err = run(["/bin/sh", "-c", script])
    if rc != 0 or out == "":
        rc, out, err = run(["sudo", "-n", "/bin/sh", "-c", script])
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


def as_int_octal(value):
    text = str(value).strip()
    if text.startswith("0") or len(text) == 3:
        try:
            return int(text, 8)
        except ValueError:
            return None
    return as_int(text)


def uid_zero_accounts(text):
    names = []
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) > 2 and parts[2] == "0":
            names.append(parts[0])
    return names


def empty_password_accounts(text):
    names = []
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) > 1 and parts[1] == "":
            names.append(parts[0])
    return names


def pam_value(text, key):
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" in stripped:
            name, value = stripped.split("=", 1)
            if name.strip() == key:
                return value.strip()
        parts = stripped.split()
        if parts and parts[0] == key and len(parts) > 1:
            return parts[1]
    return "absent"


def cached_stat(host, path):
    if path not in host["files"]:
        host["files"][path] = file_stat(host["run"], path)
    return host["files"][path]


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
        stat = cached_stat(host, policy["path"])
        observed = "absent" if stat is None else stat["mode"]
        return ("pass" if observed == desired else "fail"), observed
    if kind == "owner":
        stat = cached_stat(host, policy["path"])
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
    if kind == "umask_min":
        observed = login_value(host["login_defs"], "UMASK")
        got = as_int_octal(observed)
        want = as_int_octal(desired)
        if got is None or want is None:
            return "fail", observed
        return ("pass" if got >= want else "fail"), observed
    if kind == "uid0_only_root":
        names = uid_zero_accounts(host["passwd"])
        observed = ",".join(names) if names else "none"
        return ("pass" if observed == "root" else "fail"), observed
    if kind == "no_empty_password":
        names = empty_password_accounts(host["shadow"])
        observed = ",".join(names) if names else "none"
        return ("pass" if observed == "none" else "fail"), observed
    if kind == "sticky":
        stat = cached_stat(host, policy["path"])
        if stat is None:
            return "fail", "absent"
        observed = "sticky" if stat["mode"].startswith("1") else stat["mode"]
        return ("pass" if observed == desired else "fail"), observed
    if kind == "audit_rule":
        present = policy.get("needle", "") in host["audit_rules"]
        observed = "present" if present else "absent"
        return ("pass" if observed == desired else "fail"), observed
    if kind == "pam_min":
        observed = pam_value(host["pwquality"], policy["key"])
        got = as_int(observed)
        want = as_int(desired)
        if got is None or want is None:
            return "fail", observed
        return ("pass" if got >= want else "fail"), observed
    if kind == "text_contains":
        haystack = host["texts"].get(policy.get("bucket"), "")
        needle = policy.get("needle", "")
        present = needle in haystack
        observed = "present" if present else "absent"
        return ("pass" if observed == desired else "fail"), observed
    if kind == "text_avoids":
        haystack = host["texts"].get(policy.get("bucket"), "")
        needle = policy.get("needle", "")
        present = needle in haystack
        observed = "present" if present else "absent"
        return ("pass" if (desired == "absent" and not present) or (desired == "present" and present) else "fail"), observed
    if kind == "module_disabled":
        name = policy.get("module")
        if name in host["loaded_modules"]:
            observed = "loaded"
        elif ("blacklist %s" % name) in host["modprobe"] or ("install %s /bin" % name) in host["modprobe"]:
            observed = "disabled"
        else:
            observed = "not blacklisted"
        return ("pass" if observed == desired else "fail"), observed
    if kind == "ssh_banned":
        observed = host["sshd"].get(policy["key"].lower(), "absent")
        banned = [item for item in desired.split() if item in observed.split(",")]
        if observed == "absent":
            return "fail", observed
        return ("pass" if not banned else "fail"), ("none" if not banned else ",".join(banned))
    if kind == "file_nonempty":
        text = read_text(host["run"], policy["path"]).strip()
        observed = "present" if text else "empty"
        return ("pass" if observed == desired else "fail"), observed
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
        "passwd": read_text(run, "/etc/passwd"),
        "shadow": read_text(run, "/etc/shadow"),
        "pwquality": read_text(run, "/etc/security/pwquality.conf"),
        "audit_rules": read_text(run, "/etc/audit/audit.rules") + "\n" + read_text(run, "/etc/audit/rules.d"),
        "loaded_modules": set(line.split()[0] for line in read_text(run, "/proc/modules").splitlines() if line.split()),
        "modprobe": read_text(run, "/etc/modprobe.d"),
        "texts": {
            "sudoers": read_text(run, "/etc/sudoers") + "\n" + read_text(run, "/etc/sudoers.d"),
            "pam_password": read_text(run, "/etc/pam.d/common-password"),
            "pam_auth": read_text(run, "/etc/pam.d/common-auth"),
        },
    }


def apply_evidence(policy, result, observed, records):
    """A manual item stays unseen until a person records who did it and when."""
    if result != "manual":
        return result, observed
    for record in records or []:
        same = (
            record.get("id") == policy.get("id")
            and record.get("framework") == policy.get("framework")
            and str(record.get("version")) == str(policy.get("version"))
        )
        if not same:
            continue
        who = str(record.get("by") or "").strip()
        when = str(record.get("date") or "").strip()
        status = str(record.get("status") or "").strip()
        if status in ("done", "not_done") and who and when:
            label = "done" if status == "done" else "not_done"
            return "recorded", "%s by %s on %s" % (label, who, when)
    return "not_recorded", "no evidence record"


def finding_for(policy, result, observed):
    frameworks = [policy.get("framework")]
    return {
        "name": policy.get("id"),
        "title": policy.get("title"),
        "kind": "policy",
        "frameworks": frameworks,
        "version": str(policy.get("version", "")),
        "category": str(policy.get("category", "")),
        "category_title": str(policy.get("category_title", "")),
        "category_source": str(policy.get("category_source", "")),
        "reference": str(policy.get("reference", "")),
        "result": result,
        "desired": str(policy.get("desired", "")),
        "observed": observed,
        "mapped": policy.get("mapped", "no"),
    }


def main():
    from ansible.module_utils.basic import AnsibleModule

    module = AnsibleModule(
        argument_spec=dict(
            policies=dict(type="list", required=True),
            evidence=dict(type="list", default=[]),
        ),
        supports_check_mode=True,
    )

    def run(argv):
        return module.run_command(argv, check_rc=False)

    host = gather(run)
    findings = []
    for policy in module.params["policies"]:
        result, observed = evaluate(policy, host)
        result, observed = apply_evidence(policy, result, observed, module.params["evidence"])
        findings.append(finding_for(policy, result, observed))
    module.exit_json(changed=False, findings=findings)


if __name__ == "__main__":
    main()
