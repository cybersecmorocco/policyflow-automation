#!/usr/bin/env python3
"""Write one policy file per framework check. Titles are original."""

import pathlib

ROOT = pathlib.Path(__file__).resolve().parent

# Latest release first, then the one before it.
VERSIONS = {
    "cis": ["8.1", "8"],
    "disa": ["2026", "2025"],
    "nist": ["5.2.0", "5.1.1"],
    "pci": ["4.0.1", "4.0"],
    "hipaa": ["164-current", "nprm-2025"],
    "nis2": ["2024-2690", "2022-2555"],
}

SSH = [
    ("ssh_root_login", "SSH does not allow a direct root login", "sshd", {"key": "permitrootlogin", "desired": "no"}),
    ("ssh_password_auth", "SSH does not accept passwords", "sshd", {"key": "passwordauthentication", "desired": "no"}),
    ("ssh_empty_passwords", "SSH rejects empty passwords", "sshd", {"key": "permitemptypasswords", "desired": "no"}),
    ("ssh_host_based", "SSH does not trust host-based login", "sshd", {"key": "hostbasedauthentication", "desired": "no"}),
    ("ssh_x11", "SSH does not forward X11", "sshd", {"key": "x11forwarding", "desired": "no"}),
    ("ssh_max_auth_tries", "SSH limits authentication attempts", "sshd_max", {"key": "maxauthtries", "desired": "4"}),
    ("ssh_login_grace", "SSH limits the login grace time", "sshd_max", {"key": "logingracetime", "desired": "60"}),
    ("ssh_client_alive", "SSH drops an idle session", "sshd_max", {"key": "clientaliveinterval", "desired": "900", "nonzero": True}),
    ("ssh_ignore_rhosts", "SSH ignores rhosts files", "sshd", {"key": "ignorerhosts", "desired": "yes"}),
    ("ssh_log_level", "SSH logs at info or verbose", "sshd_choice", {"key": "loglevel", "desired": "INFO VERBOSE"}),
]

SYSCTL = [
    ("net_ipv4_ip_forward", "The host does not forward IPv4 packets", "net.ipv4.ip_forward", "0"),
    ("net_ipv4_send_redirects_all", "The host does not send ICMP redirects on all interfaces", "net.ipv4.conf.all.send_redirects", "0"),
    ("net_ipv4_send_redirects_default", "The host does not send ICMP redirects by default", "net.ipv4.conf.default.send_redirects", "0"),
    ("net_ipv4_accept_redirects_all", "The host ignores IPv4 ICMP redirects on all interfaces", "net.ipv4.conf.all.accept_redirects", "0"),
    ("net_ipv4_accept_redirects_default", "The host ignores IPv4 ICMP redirects by default", "net.ipv4.conf.default.accept_redirects", "0"),
    ("net_ipv4_source_route_all", "The host ignores IPv4 source routed packets on all interfaces", "net.ipv4.conf.all.accept_source_route", "0"),
    ("net_ipv4_source_route_default", "The host ignores IPv4 source routed packets by default", "net.ipv4.conf.default.accept_source_route", "0"),
    ("net_ipv4_log_martians_all", "The host logs impossible IPv4 addresses on all interfaces", "net.ipv4.conf.all.log_martians", "1"),
    ("net_ipv4_log_martians_default", "The host logs impossible IPv4 addresses by default", "net.ipv4.conf.default.log_martians", "1"),
    ("net_ipv4_rp_filter_all", "The host checks the return path of IPv4 packets", "net.ipv4.conf.all.rp_filter", "1"),
    ("net_ipv4_rp_filter_default", "The host checks the return path of IPv4 packets by default", "net.ipv4.conf.default.rp_filter", "1"),
    ("net_ipv4_echo_broadcast", "The host ignores broadcast ICMP echo", "net.ipv4.icmp_echo_ignore_broadcasts", "1"),
    ("net_ipv4_bogus_errors", "The host ignores bogus ICMP errors", "net.ipv4.icmp_ignore_bogus_error_responses", "1"),
    ("net_ipv4_tcp_syncookies", "The host uses TCP syncookies", "net.ipv4.tcp_syncookies", "1"),
    ("net_ipv6_accept_redirects_all", "The host ignores IPv6 ICMP redirects", "net.ipv6.conf.all.accept_redirects", "0"),
    ("net_ipv6_accept_redirects_default", "The host ignores IPv6 ICMP redirects by default", "net.ipv6.conf.default.accept_redirects", "0"),
    ("net_ipv6_source_route_all", "The host ignores IPv6 source routed packets", "net.ipv6.conf.all.accept_source_route", "0"),
    ("net_ipv6_accept_ra_all", "The host ignores IPv6 router advertisements", "net.ipv6.conf.all.accept_ra", "0"),
    ("net_ipv6_accept_ra_default", "The host ignores IPv6 router advertisements by default", "net.ipv6.conf.default.accept_ra", "0"),
    ("kernel_aslr", "The host randomizes process address space", "kernel.randomize_va_space", "2"),
    ("kernel_suid_dump", "The host does not dump core for setuid programs", "fs.suid_dumpable", "0"),
]

FILES = [
    ("passwd_mode", "/etc/passwd is not writable by group or other", "/etc/passwd", "644"),
    ("shadow_mode", "/etc/shadow is readable only by root", "/etc/shadow", "640"),
    ("group_mode", "/etc/group is not writable by group or other", "/etc/group", "644"),
    ("gshadow_mode", "/etc/gshadow is readable only by root", "/etc/gshadow", "640"),
    ("passwd_owner", "/etc/passwd is owned by root", "/etc/passwd", "root"),
    ("shadow_owner", "/etc/shadow is owned by root", "/etc/shadow", "root"),
    ("sudoers_mode", "/etc/sudoers is not writable by group or other", "/etc/sudoers", "440"),
    ("crontab_mode", "/etc/crontab is readable only by root", "/etc/crontab", "600"),
]

LOGIN = [
    ("pass_max_days", "Passwords expire within a year", "PASS_MAX_DAYS", "365", "max"),
    ("pass_min_days", "A password cannot be changed again immediately", "PASS_MIN_DAYS", "1", "min"),
    ("pass_warn_age", "Users are warned before a password expires", "PASS_WARN_AGE", "7", "min"),
]

PACKAGES = [
    ("sudo_installed", "Privilege changes go through sudo", "sudo", "installed"),
    ("telnet_absent", "The telnet client is not installed", "telnet", "absent"),
    ("rsh_absent", "The rsh client is not installed", "rsh-client", "absent"),
]

EXTRA = [
    ("uid0_only_root", "Only root has user id 0", "uid0_only_root", {"desired": "root"}),
    ("no_empty_password", "No account has an empty password", "no_empty_password", {"desired": "none"}),
    ("umask_restrictive", "New files are not readable by every account", "umask_min", {"desired": "027"}),
    ("tmp_sticky", "/tmp has the sticky bit", "sticky", {"path": "/tmp", "desired": "sticky"}),
    ("pam_minlen", "Passwords have a minimum length", "pam_min", {"key": "minlen", "desired": "14"}),
    ("pam_remember", "Previous passwords are remembered", "text_contains", {"bucket": "pam_password", "needle": "remember=", "desired": "present"}),
    ("pam_no_nullok", "PAM does not accept a null password", "text_avoids", {"bucket": "pam_password", "needle": "nullok", "desired": "absent"}),
    ("sudo_use_pty", "sudo runs commands in a pseudo-terminal", "text_contains", {"bucket": "sudoers", "needle": "use_pty", "desired": "present"}),
    ("sudo_logfile", "sudo writes a command log", "text_contains", {"bucket": "sudoers", "needle": "logfile", "desired": "present"}),
    ("audit_time_change", "Audit rules watch changes to the system time", "audit_rule", {"needle": "time-change", "desired": "present"}),
    ("audit_identity", "Audit rules watch identity files", "audit_rule", {"needle": "identity", "desired": "present"}),
    ("audit_sudoers", "Audit rules watch the sudoers file", "audit_rule", {"needle": "/etc/sudoers", "desired": "present"}),
    ("ssh_weak_ciphers", "SSH does not offer weak ciphers", "ssh_banned", {"key": "ciphers", "desired": "3des-cbc aes128-cbc aes192-cbc aes256-cbc arcfour blowfish-cbc"}),
    ("ssh_weak_macs", "SSH does not offer weak MAC algorithms", "ssh_banned", {"key": "macs", "desired": "hmac-md5 hmac-md5-96 hmac-sha1-96 umac-64@openssh.com"}),
    ("ssh_user_environment", "SSH does not accept user environment files", "sshd", {"key": "permituserenvironment", "desired": "no"}),
    ("issue_banner", "A local login banner file is present", "file_nonempty", {"path": "/etc/issue", "desired": "present"}),
    ("issue_net_banner", "A network login banner file is present", "file_nonempty", {"path": "/etc/issue.net", "desired": "present"}),
]

DISABLED_MODULES = ["cramfs", "freevxfs", "jffs2", "hfs", "hfsplus", "squashfs", "udf", "usb-storage"]

ABSENT_SERVICES = [
    ("avahi", "The multicast DNS service", "avahi-daemon", "avahi-daemon"),
    ("cups", "The print service", "cups", "cupsd"),
    ("rpcbind", "The RPC bind service", "rpcbind", "rpcbind"),
    ("snmp", "The SNMP service", "snmpd", "snmpd"),
    ("ftp", "The FTP service", "vsftpd", "vsftpd"),
    ("telnet_server", "The telnet service", "telnetd", "telnetd"),
    ("nis", "The NIS client", "nis", "ypbind"),
    ("rsh_server", "The rsh service", "rsh-server", "rshd"),
]

MOUNTS = [
    ("/tmp", "tmp_separate", "/tmp is a separate filesystem"),
    ("/var", "var_separate", "/var is a separate filesystem"),
    ("/var/tmp", "var_tmp_separate", "/var/tmp is a separate filesystem"),
    ("/var/log", "var_log_separate", "/var/log is a separate filesystem"),
    ("/var/log/audit", "var_log_audit_separate", "/var/log/audit is a separate filesystem"),
    ("/home", "home_separate", "/home is a separate filesystem"),
]

MANUAL = {
    "cis": [
        ("account_review", "Human review of local accounts is outside a host read"),
        ("banner_approval", "The legal notice text is approved outside the host"),
        ("wireless", "Wireless interfaces are a hardware review"),
    ],
    "disa": [
        ("account_review", "Human review of local accounts is outside a host read"),
        ("documentation", "Operational procedure documents are outside a host read"),
    ],
    "nist": [
        ("program_management", "PM family controls are an organization review, not a host read"),
        ("planning", "PL family controls are an organization review, not a host read"),
        ("personnel", "PS family controls are an organization review, not a host read"),
        ("assessment", "CA family controls are an organization review, not a host read"),
        ("risk", "RA family controls are an organization review, not a host read"),
        ("supply_chain", "SR family controls are an organization review, not a host read"),
        ("incident_response", "IR family controls are an organization review, not a host read"),
        ("maintenance", "MA family controls are an organization review, not a host read"),
        ("media", "MP family controls are an organization review, not a host read"),
        ("physical", "PE family controls are an organization review, not a host read"),
        ("awareness", "AT family controls are an organization review, not a host read"),
        ("contingency", "CP family controls are an organization review, not a host read"),
    ],
    "pci": [
        ("policy_program", "The written security policy is outside a host read"),
        ("vendor_accounts", "Shared and vendor accounts are an organization review"),
        ("quarterly_scan", "External scanning is outside a host read"),
        ("card_data_storage", "Where card data is stored is an application review"),
    ],
    "hipaa": [
        ("workforce_clearance", "Workforce clearance is outside a host read"),
        ("transmission_policy", "The transmission policy document is outside a host read"),
        ("facility_access", "Facility access is outside a host read"),
    ],
    "nis2": [
        ("risk_management", "The risk-management process is outside a host read"),
        ("incident_handling", "The incident-handling process is outside a host read"),
        ("continuity", "Business continuity plans are outside a host read"),
        ("supply_chain", "Supply-chain security is outside a host read"),
        ("training", "Security training is outside a host read"),
        ("hr_security", "Personnel security is outside a host read"),
    ],
}


def yaml_quote(value):
    text = str(value)
    if text == "" or any(ch in text for ch in ":#{}[]&*!|>'\"%@` ") or text.lower() in ("yes", "no", "true", "false"):
        return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return text


def dump(policy):
    lines = []
    for key in ("id", "framework", "version", "title", "check", "key", "path", "package", "module", "needle", "bucket", "desired", "names", "mapped", "compare", "nonzero"):
        if key not in policy:
            continue
        value = policy[key]
        if isinstance(value, list):
            lines.append("%s:" % key)
            for item in value:
                lines.append("  - %s" % yaml_quote(item))
        else:
            lines.append("%s: %s" % (key, yaml_quote(value)))
    return "\n".join(lines) + "\n"


def add(bucket, framework, version, policy_id, title, check, extra, mapped=False):
    policy = {"id": policy_id, "framework": framework, "version": version, "title": title, "check": check}
    policy.update(extra)
    if mapped:
        policy["mapped"] = "yes"
    bucket.append(policy)


def version_only(framework, version):
    """Checks that exist in only one of the two supported releases."""
    if framework == "cis" and version == "8.1":
        return [("govern_function", "The Govern function from the CSF 2.0 alignment is reviewed outside the host", "manual", {"desired": "not measurable on the host"})]
    if framework == "nist" and version == "5.2.0":
        return [
            ("software_update_integrity", "Software update integrity from Release 5.2.0 is reviewed outside the host", "manual", {"desired": "not measurable on the host"}),
            ("unattended_upgrades", "Security updates can be applied automatically", "package", {"package": "unattended-upgrades", "desired": "installed"}),
        ]
    if framework == "pci" and version == "4.0.1":
        return [("targeted_risk_analysis", "A targeted risk analysis required by v4.0.1 is outside a host read", "manual", {"desired": "not measurable on the host"})]
    if framework == "hipaa" and version == "nprm-2025":
        return [
            ("asset_inventory_annual", "The 2025 proposal asks for an asset inventory at least every 12 months", "manual", {"desired": "not measurable on the host"}),
            ("access_termination_24h", "The 2025 proposal asks for access removal within 24 hours", "manual", {"desired": "not measurable on the host"}),
            ("restore_72h", "The 2025 proposal asks for restoration within 72 hours", "manual", {"desired": "not measurable on the host"}),
        ]
    if framework == "nis2" and version == "2024-2690":
        return [
            ("significant_incident", "Regulation 2024/2690 defines a significant incident outside a host read", "manual", {"desired": "not measurable on the host"}),
            ("unattended_upgrades", "Security updates can be applied automatically", "package", {"package": "unattended-upgrades", "desired": "installed"}),
        ]
    if framework == "disa" and version == "2026":
        return [("compilation_2026", "This row marks the 2026 STIG compilation", "manual", {"desired": "not measurable on the host"})]
    if framework == "disa" and version == "2025":
        return [("compilation_2025", "This row marks the 2025 STIG compilation", "manual", {"desired": "not measurable on the host"})]
    return []


def build():
    policies = []
    for framework, versions in VERSIONS.items():
        for version in versions:
            mapped = framework in ("hipaa", "nis2")
            for policy_id, title, check, extra in SSH:
                if framework == "pci" and policy_id in ("ssh_x11", "ssh_host_based", "ssh_client_alive", "ssh_login_grace"):
                    continue
                if framework == "hipaa" and policy_id not in ("ssh_root_login", "ssh_password_auth", "ssh_empty_passwords"):
                    continue
                if framework == "nis2" and policy_id not in ("ssh_root_login", "ssh_password_auth", "ssh_empty_passwords", "ssh_max_auth_tries"):
                    continue
                add(policies, framework, version, policy_id, title, check, extra, mapped)
            if framework in ("cis", "disa", "nist", "pci"):
                for policy_id, title, key, desired in SYSCTL:
                    extra = {"key": key, "desired": desired}
                    if key.endswith("rp_filter"):
                        extra["compare"] = "min"
                    add(policies, framework, version, policy_id, title, "sysctl", extra, mapped)
            elif framework in ("hipaa", "nis2"):
                for policy_id, title, key, desired in SYSCTL:
                    if policy_id in ("net_ipv4_ip_forward", "kernel_aslr"):
                        add(policies, framework, version, policy_id, title, "sysctl", {"key": key, "desired": desired}, mapped)
            if framework in ("cis", "disa", "nist", "pci", "hipaa"):
                for policy_id, title, path, desired in FILES:
                    kind = "owner" if policy_id.endswith("_owner") else "mode"
                    add(policies, framework, version, policy_id, title, kind, {"path": path, "desired": desired}, mapped)
            if framework in ("cis", "disa", "nist", "pci"):
                for policy_id, title, key, desired, bound in LOGIN:
                    add(policies, framework, version, policy_id, title, "login_" + bound, {"key": key, "desired": desired})
                for policy_id, title, package, desired in PACKAGES:
                    add(policies, framework, version, policy_id, title, "package", {"package": package, "desired": desired})
            if framework in ("cis", "disa"):
                for path, policy_id, title in MOUNTS:
                    add(policies, framework, version, policy_id, title, "separate_mount", {"path": path, "desired": "separate"})
            if framework in ("cis", "disa", "nist", "pci", "hipaa", "nis2"):
                add(policies, framework, version, "firewall_default", "The host firewall drops traffic that is not allowed", "firewall_default", {"desired": "drop"}, mapped)
                add(policies, framework, version, "logging_service", "A logging or audit service is running", "process", {"names": ["auditd", "rsyslogd", "systemd-journald"], "desired": "running"}, mapped)
                add(policies, framework, version, "time_sync", "A time synchronization service is running", "process", {"names": ["chronyd", "systemd-timesyncd", "ntpd"], "desired": "running"}, mapped)
            if framework in ("cis", "nist"):
                add(policies, framework, version, "aide_installed", "File integrity software is installed", "package", {"package": "aide", "desired": "installed"})
            if framework in ("cis", "disa", "nist", "pci"):
                for policy_id, title, check, extra in EXTRA:
                    add(policies, framework, version, policy_id, title, check, extra)
                for module_name in DISABLED_MODULES:
                    add(
                        policies,
                        framework,
                        version,
                        "module_%s" % module_name.replace("-", "_"),
                        "The %s kernel module is disabled" % module_name,
                        "module_disabled",
                        {"module": module_name, "desired": "disabled"},
                    )
                for policy_id, title, package, process in ABSENT_SERVICES:
                    add(policies, framework, version, policy_id + "_package", title + " package is absent", "package", {"package": package, "desired": "absent"})
                    add(policies, framework, version, policy_id + "_process", title + " is not running", "process", {"names": [process], "desired": "not running"})
            if framework in ("hipaa", "nis2"):
                add(policies, framework, version, "uid0_only_root", "Only root has user id 0", "uid0_only_root", {"desired": "root"}, mapped)
                add(policies, framework, version, "no_empty_password", "No account has an empty password", "no_empty_password", {"desired": "none"}, mapped)
                add(policies, framework, version, "pam_minlen", "Passwords have a minimum length", "pam_min", {"key": "minlen", "desired": "14"}, mapped)
            for policy_id, title in MANUAL[framework]:
                add(policies, framework, version, policy_id, title, "manual", {"desired": "not measurable on the host"}, mapped)
            for policy_id, title, check, extra in version_only(framework, version):
                add(policies, framework, version, policy_id, title, check, extra, mapped)
    return policies


def main():
    policies = build()
    for old in list(ROOT.glob("*/*.yml")) + list(ROOT.glob("*/*/*.yml")):
        old.unlink()
    for policy in policies:
        folder = ROOT / policy["framework"] / policy["version"]
        folder.mkdir(parents=True, exist_ok=True)
        (folder / (policy["id"] + ".yml")).write_text(dump(policy))
    print("wrote %d policies" % len(policies))


if __name__ == "__main__":
    main()
