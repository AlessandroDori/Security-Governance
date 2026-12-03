"""LOADER sanity checks: valid input is accepted, malformed input is rejected with clear, located messages."""
import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

import model

ROOT = Path(__file__).resolve().parent.parent
RAW = json.loads((ROOT / "data" / "network.json").read_text(encoding="utf-8"))


def codes(raw):
    errs, _ = model.validate(raw)
    return [e.split()[0] for e in errs], errs


def test_original_input_is_valid():
    errs, warns = model.validate(RAW)
    assert errs == []
    assert warns == []


def test_counts_match_the_assignment():
    net, notes, _ = model.load_network()
    assert len(net.hosts) == 27 and len(net.mitigations) == 18 and len(net.trusts) == 9 and len(net.flows) == 10
    assert net.total_cost == 246700
    assert {n["id"] for n in notes if n["modifies_json"]} == {"A1", "A2", "A3", "A4", "A5"}


def test_unknown_zone_is_rejected():
    raw = copy.deepcopy(RAW)
    raw["network"]["hosts"][0]["zone"] = "nowhere"
    c, errs = codes(raw)
    assert "E032" in c and "H01" in " ".join(errs)


def test_duplicate_host_is_rejected():
    raw = copy.deepcopy(RAW)
    raw["network"]["hosts"][1]["id"] = "H01"
    assert "E031" in codes(raw)[0]


def test_bad_port_and_criticality_are_rejected():
    raw = copy.deepcopy(RAW)
    raw["network"]["hosts"][0]["services"][0]["port"] = 70000
    raw["network"]["hosts"][1]["criticality"] = 9
    c, _ = codes(raw)
    assert "E036" in c and "E033" in c


def test_vulnerability_on_missing_service_is_rejected():
    raw = copy.deepcopy(RAW)
    raw["network"]["hosts"][0]["vulnerabilities"][0]["service"] = "ghost"
    assert "E039" in codes(raw)[0]


def test_firewall_rule_with_wrong_zone_for_host():
    raw = copy.deepcopy(RAW)
    raw["network"]["firewall_rules"][0]["dst_zone"] = "corp-lan"          # H01 lives in dmz
    assert "E053" in codes(raw)[0]


def test_trust_and_mitigation_references_are_checked():
    raw = copy.deepcopy(RAW)
    raw["network"]["trust_relations"][0]["to_host"] = "H99"
    raw["network"]["mitigations"][0]["targets"] = [["H01", "CVE-0000-0000"]]
    raw["network"]["mitigations"][11]["trusts"] = ["T42"]
    c, _ = codes(raw)
    assert {"E061", "E083", "E085"} <= set(c)


def test_missing_section_and_wrong_types():
    raw = copy.deepcopy(RAW)
    del raw["network"]["firewall_rules"]
    assert "E012" in codes(raw)[0]
    assert codes([1, 2, 3])[0] == ["E010"]


def test_declared_total_cost_mismatch_is_a_warning():
    raw = copy.deepcopy(RAW)
    raw["total_mitigation_cost"] = 1
    errs, warns = model.validate(raw)
    assert errs == [] and warns and warns[0].startswith("W090")


def test_malformed_json_and_missing_file(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{ not json", encoding="utf-8")
    with pytest.raises(model.LoaderError) as exc:
        model.read_json(bad)
    assert "E001" in exc.value.messages[0] and "line" in exc.value.messages[0]
    with pytest.raises(model.LoaderError) as exc:
        model.read_json(tmp_path / "missing.json")
    assert "E000" in exc.value.messages[0]
    empty = tmp_path / "empty.json"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(model.LoaderError):
        model.read_json(empty)


def test_command_line_rejects_bad_file_with_status_2(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"network": {}}), encoding="utf-8")
    res = subprocess.run([sys.executable, str(ROOT / "script" / "loader.py"), str(bad)], capture_output=True, text=True)
    assert res.returncode == 2 and ("E011" in res.stderr or "E012" in res.stderr)


def test_reachability_semantics():
    net, _, _ = model.load_network()
    assert net.direct_reach(model.INTERNET, "H01", 443)
    assert not net.direct_reach(model.INTERNET, "H13", 445)           # the domain controller is not exposed
    assert net.direct_reach("H01", "H20", 3306)                       # the direct DMZ to DB flow
    assert net.direct_reach("H10", "H13", 445)                        # corp-lan reaches the DC
    assert not net.direct_reach("H09", "H21", 5432)                   # no rule corp-lan to db-zone
    assert net.can_reach(model.INTERNET, "H15", 8090)                 # only through the reverse proxy (A4)
    assert not net.direct_reach(model.INTERNET, "H15", 8090)
    assert all(net.trust_hops(t) for t in net.trusts.values())        # every declared trust is usable (A1, A2)
