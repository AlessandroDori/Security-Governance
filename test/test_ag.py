"""AG sanity checks: pre/postconditions, risk maths, enumeration consistency."""
import math
import random

import pytest

import ag as agmod
from model import INTERNET, load_network
from vuln import load_kb


@pytest.fixture(scope="module")
def world():
    net, _, _ = load_network()
    kb = load_kb()
    return net, kb, agmod.AttackGraph(net, kb)


def edges_of(ag, ref):
    return [e for e in ag.edges if e["ref"] == ref]


def test_postconditions_follow_the_cvss_rules(world):
    net, kb, ag = world
    by = {(s["ref"], s["target"]): s for s in agmod.steps(net, kb)}
    assert by[("CVE-2020-1472", "H13")]["grants"] == "root"           # remote privilege escalation
    assert by[("CVE-2021-26855", "H03")]["grants"] == "root"          # root account on the mail gateway
    assert by[("CVE-2017-0144", "H07")]["grants"] == "root"           # Windows OS service runs as SYSTEM (R1)
    assert by[("CVE-2017-5638", "H17")]["grants"] == "user"           # tomcat account
    assert by[("CVE-2012-2122", "H20")]["grants"] == "user"           # authentication bypass: database account
    assert by[("CVE-2016-5195", "H20")]["local"] and by[("CVE-2016-5195", "H20")]["grants"] == "root"


def test_steps_without_privilege_gain_are_not_edges(world):
    net, kb, ag = world
    refs = {s["ref"] for s in agmod.steps(net, kb)}
    assert "CVE-2021-43798" not in refs        # Grafana file read, integrity not affected
    assert "CVE-2018-15473" not in refs        # SSH user enumeration
    assert "CVE-2019-11510" in refs            # Pulse file read with high integrity impact


def test_preconditions(world):
    net, kb, ag = world
    # PR:L remote exploit (PrintNightmare) is never launched from the Internet
    assert not any(ag.states[e["src"]][0] == INTERNET for e in edges_of(ag, "CVE-2021-34527"))
    # a local exploit needs user on the same host and nothing else
    for e in edges_of(ag, "CVE-2016-5195"):
        assert ag.states[e["src"]] == ("H20", "user") and ag.states[e["dst"]] == ("H20", "root")
    # a trust that needs root on the source is only used from the root state
    for e in edges_of(ag, "T6"):
        assert ag.states[e["src"]] == ("H11", "root") and ag.states[e["dst"]] == ("H13", "root")
    # the Internet can attack H03 directly but cannot touch H13
    assert any(ag.states[e["src"]][0] == INTERNET for e in edges_of(ag, "CVE-2021-26855"))
    assert not any(ag.states[e["src"]][0] == INTERNET for e in edges_of(ag, "CVE-2020-1472"))


def test_strict_nvd_follows_the_nvd_class_of_the_apache_flaw(world):
    net, kb, ag = world
    assert edges_of(ag, "CVE-2021-41773")                       # A5: always a code-execution step
    strict = agmod.AttackGraph(net, kb, strict_nvd=True)
    # without A5 the step exists only if the record itself says code execution (current NVD record: yes;
    # offline KB: path traversal / file read only, so no step)
    assert bool(edges_of(strict, "CVE-2021-41773")) == (kb["CVE-2021-41773"]["exploit_class"] == "rce")


def test_goal_g2_has_a_single_step_path(world):
    net, kb, ag = world
    g2 = next(g for g in ag.goals if g["id"] == "G2")
    paths, trunc = ag.enumerate_paths(g2, 1)
    assert not trunc and len(paths) == 2 and all(len(p) == 1 for _sc, p in paths)


def test_risk_formula(world):
    net, kb, ag = world
    r = ag.goal_risks()
    for g in ag.goals:
        x = r[g["id"]]
        assert x["risk"] == pytest.approx(g["impact"] * math.exp(-x["mtao"] / ag.W))
    assert {g["id"]: g["impact"] for g in ag.goals} == {"G1": 10.0, "G2": 10.0, "G3": 8.0}


def test_dijkstra_equals_best_enumerated_path(world):
    net, kb, ag = world
    for g in ag.goals:
        paths, _ = ag.enumerate_paths(g, 6)
        best = min(ag.path_metrics(p)[0] for _sc, p in paths)
        assert best == pytest.approx(ag.goal_risks()[g["id"]]["mtao"])


def test_paths_are_irredundant(world):
    net, kb, ag = world
    g = next(x for x in ag.goals if x["id"] == "G3")
    paths, _ = ag.enumerate_paths(g, 6)
    assert paths
    for sc, p in paths:
        states = [ag.edges[p[0]]["src"]] + [ag.edges[i]["dst"] for i in p]
        assert len(states) == len(set(states))                          # no state twice
        for a, b in zip(p, p[1:]):
            assert ag.edges[a]["dst"] == ag.edges[b]["src"]              # consecutive
        assert ag.states[ag.edges[p[-1]]["dst"]][0] == "H21"


def test_enumeration_is_monotone_in_the_step_limit(world):
    net, kb, ag = world
    g = ag.goals[2]
    n5, _ = ag.enumerate_paths(g, 5, store=False)
    n6, _ = ag.enumerate_paths(g, 6, store=False)
    assert 0 < n5 < n6
    assert ag.enumerate_paths(g, 6, cap=10)[1] is True                  # the cap is reported, not silent


def test_surviving_paths_equal_reenumeration_after_mitigation(world):
    net, kb, ag = world
    g = ag.goals[1]
    paths, _ = ag.enumerate_paths(g, 4)
    dead, _s = ag.apply(["M07", "M12"])
    alive = [p for _sc, p in paths if not any((dead >> i) & 1 for i in p)]
    again, _ = ag.enumerate_paths(g, 4, dead=dead)
    assert len(alive) == len(again)


def test_mitigation_effects_on_the_graph(world):
    net, kb, ag = world
    dead, scale = ag.apply(["M07"])
    assert all((dead >> e["idx"]) & 1 for e in edges_of(ag, "CVE-2020-1472")) and scale == 1.0
    assert ag.apply(["M18"]) == (0, 1.0)                                 # detection only: no effect
    dead10, _ = ag.apply(["M10"])
    assert {ag.edges[i]["ref"] for i in range(len(ag.edges)) if (dead10 >> i) & 1} == {"CVE-2012-2122"}
    base = ag.goal_risks()
    edr = ag.goal_risks(["M14"])
    for g in base:
        assert edr[g]["mtao"] == pytest.approx(2 * base[g]["mtao"]) and edr[g]["risk"] < base[g]["risk"]


def test_adding_mitigations_never_increases_risk(world):
    net, kb, ag = world
    rnd = random.Random(1)
    ids = sorted(net.mitigations)
    for _ in range(60):
        a = rnd.sample(ids, rnd.randint(0, 8))
        b = a + rnd.sample([m for m in ids if m not in a], 2)
        ra, rb = ag.goal_risks(a), ag.goal_risks(b)
        assert all(rb[g]["risk"] <= ra[g]["risk"] + 1e-12 for g in ra)
