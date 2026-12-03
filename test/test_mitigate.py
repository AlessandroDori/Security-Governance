"""MITIGATE sanity checks: budgets, optimality, baselines, residual risk."""
import itertools
import random

import pytest

import mitigate as M
from ag import AttackGraph
from model import load_network
from vuln import load_kb


@pytest.fixture(scope="module")
def ev():
    net, _, _ = load_network()
    return M.Evaluator(AttackGraph(net, load_kb()))


def cands(ev):
    return [m for m in ev.ids if m != "M18"]


def test_budgets_are_30_and_60_percent_of_the_total(ev):
    assert ev.ag.net.total_cost == 246700
    assert 0.3 * 246700 == pytest.approx(74010) and 0.6 * 246700 == pytest.approx(148020)


def test_plans_respect_the_budget_and_the_exact_plan_is_not_beaten(ev):
    kb = load_kb()
    budget = 0.3 * ev.ag.net.total_cost
    opt, n = M.exact_optimum(ev, budget, cands(ev))
    assert sum(ev.cost[m] for m in opt) <= budget and n > 1000
    for plan in (M.greedy(ev, budget, cands(ev)), M.cvss_first(ev, kb, budget), M.coverage_per_euro(ev, budget)):
        assert sum(ev.cost[m] for m in plan) <= budget
        assert ev.key(opt) <= ev.key(plan)
    rnd = random.Random(7)                                              # random plans never beat the exact one
    for _ in range(300):
        pick = rnd.sample(cands(ev), rnd.randint(0, 9))
        if sum(ev.cost[m] for m in pick) <= budget:
            assert ev.key(opt) <= ev.key(pick)


def test_exact_equals_independent_brute_force_on_a_small_pool(ev):
    pool = ["M07", "M09", "M12", "M17", "M01", "M16"]
    budget = 20000
    best = min((c for r in range(len(pool) + 1) for c in itertools.combinations(pool, r)
                if sum(ev.cost[m] for m in c) <= budget), key=ev.key)
    got, _ = M.exact_optimum(ev, budget, pool)
    assert ev.key(got) == ev.key(best)


def test_model_improves_after_the_plan(ev):
    base = ev.evaluate([])
    opt, _ = M.exact_optimum(ev, 0.3 * ev.ag.net.total_cost, cands(ev))
    after = ev.evaluate(opt)
    assert after["obj1"] < base["obj1"]
    assert all(after["goal_risk"][g] <= base["goal_risk"][g] for g in base["goal_risk"])


def test_highest_cvss_patching_is_not_the_best_choice(ev):
    kb = load_kb()
    budget = 0.3 * ev.ag.net.total_cost
    opt, _ = M.exact_optimum(ev, budget, cands(ev))
    naive = M.cvss_first(ev, kb, budget)
    assert ev.evaluate(naive)["obj1"] > ev.evaluate(opt)["obj1"]
    # M09 (CVSS 8.1 and 7.8) is the only single mitigation that closes goal G1; no CVSS 10.0 patch does
    assert ev.evaluate(["M09"])["goal_risk"]["G1"] == 0.0
    for m in ("M03", "M06", "M07"):
        assert ev.evaluate([m])["goal_risk"]["G1"] > 0.0


def test_detect_only_has_no_effect_on_risk(ev):
    assert ev.evaluate(["M18"])["obj1"] == ev.evaluate([])["obj1"]


def test_fault_tolerant_plan_is_more_robust(ev):
    budget = 0.3 * ev.ag.net.total_cost
    opt, _ = M.exact_optimum(ev, budget, cands(ev))
    rob, _ = M.exact_optimum(ev, budget, cands(ev), M.robust_key)
    assert M.robust_key(ev, rob)[0] < M.robust_key(ev, opt)[0]
    assert ev.evaluate(rob)["obj1"] == pytest.approx(0.0)


def test_critical_elements_count_paths(ev):
    from ag import run
    ag, _res, paths = run(ev.ag.net, load_kb(), max_steps=5, growth=False)
    rows = M.critical_elements(ag, paths, load_kb())
    assert rows[0]["paths_broken"] >= rows[-1]["paths_broken"]
    top = rows[0]
    assert top["share_of_all_paths_pct"] > 50 and 0 <= top["share_G1_pct"] <= 100


def test_residual_coverage(ev):
    from stride import enumerate_threats
    threats = enumerate_threats(ev.ag.net, load_kb())
    cats, cov = M.residual(ev.ag.net, ["M07"], threats)
    assert sum(v["total"] for v in cats.values()) == len(threats)
    assert any(cov(t) for t in threats) and not all(cov(t) for t in threats)
