#!/usr/bin/env python3
"""Account and SSH algorithm decisions do not need a live host."""

import importlib.util
import pathlib

PATH = pathlib.Path(__file__).resolve().parents[1] / "plugins" / "modules" / "policyflow_policies.py"
spec = importlib.util.spec_from_file_location("policyflow_policies", PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def host():
    return {
        "passwd": "root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000::/home/user:/bin/bash\n",
        "shadow": "root:!:1:0:99999:7:::\nuser:$6$hash:1:0:99999:7:::\n",
        "sshd": {"ciphers": "chacha20-poly1305@openssh.com,aes128-ctr"},
        "audit_rules": "",
        "login_defs": "UMASK 022\n",
        "run": lambda argv: (1, "", ""),
        "files": {},
    }


def test_only_root_uid0():
    result, observed = mod.evaluate({"check": "uid0_only_root", "desired": "root"}, host())
    assert result == "pass", observed


def test_second_uid0_fails():
    data = host()
    data["passwd"] += "toor:x:0:0::/:/bin/bash\n"
    result, observed = mod.evaluate({"check": "uid0_only_root", "desired": "root"}, data)
    assert result == "fail", observed
    assert "toor" in observed


def test_empty_password_fails():
    data = host()
    data["shadow"] += "blank::1:0:99999:7:::\n"
    result, observed = mod.evaluate({"check": "no_empty_password", "desired": "none"}, data)
    assert result == "fail" and "blank" in observed


def test_modern_ciphers_pass():
    result, observed = mod.evaluate(
        {"check": "ssh_banned", "key": "ciphers", "desired": "3des-cbc arcfour"},
        host(),
    )
    assert result == "pass" and observed == "none"


def test_weak_cipher_fails():
    data = host()
    data["sshd"]["ciphers"] = "aes128-ctr,3des-cbc"
    result, observed = mod.evaluate(
        {"check": "ssh_banned", "key": "ciphers", "desired": "3des-cbc arcfour"},
        data,
    )
    assert result == "fail" and "3des-cbc" in observed


def main():
    test_only_root_uid0()
    test_second_uid0_fails()
    test_empty_password_fails()
    test_modern_ciphers_pass()
    test_weak_cipher_fails()
    print("account tests passed")


if __name__ == "__main__":
    main()
