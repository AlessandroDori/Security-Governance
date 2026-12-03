"""STRIDE and DFD sanity checks."""
import stride
from dfd import build_dfd
from model import load_network
from vuln import load_kb


def rows():
    net, _, _ = load_network()
    return net, stride.enumerate_threats(net, load_kb())


def test_table_has_the_required_columns_and_unique_ids():
    net, r = rows()
    assert len(r) > 50 and len({x["id"] for x in r}) == len(r)
    for key in ("element_id", "stride", "violated_property", "description", "trust_boundary_crossed", "cause", "feasibility_evidence"):
        assert all(x[key] != "" for x in r), key


def test_every_threat_has_a_cause_in_the_data():
    net, r = rows()
    for x in r:
        kind = x["cause"].split(":")[0]
        assert kind in {"cve", "mc", "trust", "flow", "data", "avail", "nolog", "time"}
        if kind == "cve":
            _, host, cve = x["cause"].split(":")
            assert any(v["cve"] == cve for v in net.hosts[host]["vulnerabilities"])
        if kind == "trust":
            assert x["cause"].split(":")[1] in net.trusts


def test_threats_that_cannot_occur_are_not_listed():
    net, r = rows()
    ids = {x["element_id"] for x in r}
    assert "H09" not in ids                       # only local components, nobody can reach it: no threat
    by = {(x["element_id"], x["stride"]) for x in r}
    assert ("F1", "I") not in by                  # HTTPS flow: no eavesdropping threat assumed
    assert ("F3", "I") in by                      # cleartext MySQL flow
    assert ("H22", "E") not in by and ("H22", "T") not in by     # fully patched HR database: no CVE-based threat


def test_undocumented_firewall_flows_are_detected():
    net = load_network()[0]
    els = build_dfd(net)
    undoc = {(e["src"], e["dst"]) for e in els if e["kind"] == "flow" and not e["documented"]}
    assert undoc == {("H03", "H13"), ("H06", "H15"), ("H01", "H20")}


def test_dfd_element_kinds():
    net = load_network()[0]
    els = build_dfd(net)
    kinds = {k: sum(1 for e in els if e["kind"] == k) for k in ("external", "process", "datastore", "flow", "trust")}
    assert kinds["external"] == 3 and kinds["datastore"] == 3 and kinds["trust"] == 9 and kinds["process"] + kinds["datastore"] == 27


def test_mitigation_links_are_consistent():
    net, r = rows()
    for x in r:
        for m in x["mitigations"].split(","):
            assert m == "none" or m in net.mitigations
    assert any("M07" in x["mitigations"] for x in r if x["cause"] == "cve:H13:CVE-2020-1472")
