#!/usr/bin/env python3
"""Every policy file names a group from its own framework."""

import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1] / "policies"

ALLOWED = {
    "cis": {str(number) for number in range(1, 19)} | {"govern"},
    "nist": {"AC", "AT", "AU", "CA", "CM", "CP", "IA", "IR", "MA", "MP", "PE", "PL", "PM", "PS", "PT", "RA", "SA", "SC", "SI", "SR"},
    "pci": {str(number) for number in range(1, 13)},
    "hipaa": {
        "164.308(a)(3)", "164.308(a)(7)", "164.310(a)(1)", "164.312(a)(1)",
        "164.312(b)", "164.312(c)(1)", "164.312(d)", "164.312(e)(1)",
        "proposed-asset-inventory",
    },
    "disa": {"CAT-I", "CAT-II", "CAT-III", "unassigned"},
    "nis2": {letter for letter in "abcdefghij"} | {str(number) for number in range(1, 14)},
}


def fields(path):
    data = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith(" ") or ":" not in line:
            continue
        key, value = line.split(":", 1)
        data[key] = value.strip().strip('"')
    return data


def test_every_file_has_a_framework_group():
    files = list(ROOT.glob("*/*/*.yml"))
    assert files, "no policy files"
    for path in files:
        data = fields(path)
        assert data["framework"] in ALLOWED
        assert data["version"]
        assert data["category"] in ALLOWED[data["framework"]]
        assert data["category_title"]
        assert data["category_source"] in ("catalog", "stig")
        if data["category_source"] == "stig":
            assert data.get("reference")


def test_disa_severity_is_cited_or_left_open():
    cited = fields(ROOT / "disa" / "2026" / "telnet_absent.yml")
    assert cited["category"] == "CAT-I"
    assert cited["reference"] == "V-270647"
    assert cited["category_source"] == "stig"
    other = fields(ROOT / "disa" / "2026" / "ssh_root_login.yml")
    assert other["category"] == "unassigned"
    assert other["category_source"] == "catalog"


def test_version_specific_groups():
    assert fields(ROOT / "cis" / "8.1" / "govern_function.yml")["category"] == "govern"
    assert not (ROOT / "cis" / "8" / "govern_function.yml").exists()
    assert fields(ROOT / "nis2" / "2022-2555" / "incident_handling.yml")["category"] == "b"
    assert fields(ROOT / "nis2" / "2024-2690" / "incident_handling.yml")["category"] == "3"
    assert fields(ROOT / "hipaa" / "nprm-2025" / "asset_inventory_annual.yml")["category"] == "proposed-asset-inventory"


if __name__ == "__main__":
    test_every_file_has_a_framework_group()
    test_disa_severity_is_cited_or_left_open()
    test_version_specific_groups()
    print("category files ok")
