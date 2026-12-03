"""MITIGATE - apply mitigations to the attack graph, select a plan under a budget, compare methods.

Effect of a mitigation on the model: patch / fix_misconfig remove the steps that use the CVE or misconfiguration,
remove_trust removes trust steps, block_flow removes the steps whose network hop is blocked, scale_time (EDR) multiplies
every step time, detect_only changes nothing. Risk is then recomputed (see ag.py).

Objective (lexicographic, smaller is better):
    1. sum over goals of the goal risk (maximum over paths and attacker scenarios, as the assignment defines it)
    2. sum over (scenario, goal) pairs of the risk, so a plan that only closes the Internet-side paths is not ignored
    3. cost
Methods compared: CVSS-first patching, coverage per euro, greedy (risk reduction per euro), the exact optimum and the
exact fault-tolerant optimum (objective: worst risk if any one selected mitigation fails).
The exact optimum is a brute-force evaluation of every subset of the 17 mitigations that can change anything
(2^17 = 131 072 subsets, each evaluated exactly with Dijkstra); M18 (detect only) never changes the risk.

    python script/mitigate.py
Outputs: output/mitigation_plans.json, mitigation_comparison.csv, critical_elements.csv, residual_threats.csv,
         residual_summary.json, mitigation_pareto.png
"""
from __future__ import annotations

import csv
import itertools
import json
import time
from collections import Counter, defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from ag import AttackGraph, run
from stride import enumerate_threats
from model import OUT, load_network
from vuln import load_kb

BUDGETS = {"30%": 0.30, "60%": 0.60}


class Evaluator:
    """Exact, cached evaluation of any set of mitigations."""

    def __init__(self, ag):
        self.ag = ag
        self.ids = sorted(ag.net.mitigations)
        self.single = {m: ag.apply([m]) for m in self.ids}
        self.cost = {m: ag.net.mitigations[m]["cost"] for m in self.ids}
        self._cache = {}
        self.threats = enumerate_threats(ag.net, load_kb())
        self.cover = {m: {i for i, t in enumerate(self.threats) if m in t["mitigations"].split(",")} for m in self.ids}
        self.sev = [t["severity"] for t in self.threats]

    def covered_severity(self, ids):
        got = set()
        for m in ids:
            got |= self.cover[m]
        return sum(self.sev[i] for i in got)

    def combine(self, ids):
        mask, scale = 0, 1.0
        for m in ids:
            mk, sc = self.single[m]
            mask |= mk
            scale *= sc
        return mask, scale

    def evaluate(self, ids):
        mask, scale = self.combine(ids)
        key = (mask, scale)
        if key not in self._cache:
            sr = self.ag.scenario_risks(dead=mask, scale=scale)
            goal_ids = [g["id"] for g in self.ag.goals]
            gmax = {g: max(sr[s][g]["risk"] for s in sr) for g in goal_ids}
            gmtao = {g: min((sr[s][g]["mtao"] for s in sr if sr[s][g]["mtao"] is not None), default=None) for g in goal_ids}
            self._cache[key] = {"goal_risk": gmax, "goal_mtao": gmtao,
                                "scenario_risk": {s: {g: sr[s][g]["risk"] for g in goal_ids} for s in sr},
                                "obj1": sum(gmax.values()), "obj2": sum(sr[s][g]["risk"] for s in sr for g in goal_ids)}
        return self._cache[key]

    def key(self, ids):
        r = self.evaluate(ids)
        return (round(r["obj1"], 9), round(r["obj2"], 9), sum(self.cost[m] for m in ids))


def robust_key(ev, ids):
    """Fault-tolerant objective, lexicographic: (1) worst sum of goal risks if any ONE selected mitigation turns out
    to be ineffective (failed patch, incomplete roll-out, bypass); (2) the normal sum of goal risks; (3) more
    severity-weighted STRIDE threats covered; (4) lower cost."""
    ids = list(ids)
    base = ev.evaluate(ids)["obj1"]
    worst = max([ev.evaluate([x for x in ids if x != m])["obj1"] for m in ids] or [base])
    return (round(worst, 9), round(base, 9), -ev.covered_severity(ids), sum(ev.cost[m] for m in ids))


def exact_optimum(ev, budget, candidates, keyfn=None):
    keyfn = keyfn or (lambda e, ids: e.key(ids))
    best, best_key, n = None, None, 0
    for r in range(len(candidates) + 1):
        for combo in itertools.combinations(candidates, r):
            c = sum(ev.cost[m] for m in combo)
            if c > budget:
                continue
            n += 1
            k = keyfn(ev, combo)
            if best_key is None or k < best_key:
                best, best_key = combo, k
    return list(best), n


def greedy(ev, budget, candidates):
    chosen, spent = [], 0
    while True:
        cur = ev.evaluate(chosen)
        best_m, best_ratio = None, 0.0
        for m in candidates:
            if m in chosen or spent + ev.cost[m] > budget:
                continue
            new = ev.evaluate(chosen + [m])
            gain = (cur["obj1"] - new["obj1"]) + 1e-3 * (cur["obj2"] - new["obj2"])
            ratio = gain / max(ev.cost[m], 1)
            if gain > 1e-9 and ratio > best_ratio:
                best_m, best_ratio = m, ratio
        if best_m is None:
            return chosen
        chosen.append(best_m)
        spent += ev.cost[best_m]


def cvss_first(ev, kb, budget):
    """Patch the highest-CVSS vulnerabilities first (naive baseline); non-patch mitigations are not considered."""
    net = ev.ag.net
    scored = []
    for mid, m in net.mitigations.items():
        if m["type"] == "patch":
            top = max((kb[c]["base_score"] for _h, c in m["targets"]), default=0)
            scored.append((-top, m["cost"], mid))
    chosen, spent = [], 0
    for _s, c, mid in sorted(scored):
        if spent + c <= budget:
            chosen.append(mid)
            spent += c
    return chosen


def coverage_per_euro(ev, budget):
    """Naive baseline of the first report: number of targets covered divided by cost."""
    net = ev.ag.net
    scored = []
    for mid, m in net.mitigations.items():
        n = len(m.get("targets", [])) or len(m.get("flows", [])) or len(m.get("trusts", [])) or (1 if m["type"] == "scale_time" else 0)
        scored.append((-(n / m["cost"]), mid))
    chosen, spent = [], 0
    for _s, mid in sorted(scored):
        if spent + ev.cost[mid] <= budget:
            chosen.append(mid)
            spent += ev.cost[mid]
    return chosen


def surviving(path_masks, dead):
    return {g: sum(1 for pm in pms if not (pm & dead)) for g, pms in path_masks.items()}


def describe_plan(ev, ids, path_masks, base_counts, base_eval):
    mask, scale = ev.combine(ids)
    r = ev.evaluate(ids)
    surv = surviving(path_masks, mask)
    return {"mitigations": sorted(ids), "cost": sum(ev.cost[m] for m in ids), "goal_risk": r["goal_risk"],
            "goal_mtao": r["goal_mtao"], "scenario_risk": r["scenario_risk"], "surviving_paths": surv,
            "paths_removed_pct": {g: round(100 * (1 - surv[g] / base_counts[g]), 1) if base_counts[g] else 0.0 for g in surv},
            "risk_reduction_pct": {g: round(100 * (1 - r["goal_risk"][g] / base_eval["goal_risk"][g]), 1) for g in surv},
            "obj1": r["obj1"], "obj2": r["obj2"], "worst_if_one_fails": robust_key(ev, ids)[0],
            "threat_severity_covered_pct": round(100 * ev.covered_severity(ids) / sum(ev.sev), 1)}


def critical_elements(ag, all_paths, kb):
    """Single feature (CVE on a host, trust, misconfiguration, flow hop) contained in the most paths."""
    total = sum(len(v) for v in all_paths.values())
    per_goal_total = {g: len(v) for g, v in all_paths.items()}
    count, count_goal = Counter(), defaultdict(Counter)
    for gid, scored in all_paths.items():
        for (_risk, _nl, _sc, p, _mt, _lik, _pc) in scored:
            feats = set()
            for i in p:
                feats.update(ag.edges[i]["features"])
            for f in feats:
                count[f] += 1
                count_goal[f][gid] += 1
    rows = []
    for f, n in count.most_common():
        mask = 0
        for e in ag.edges:
            if f in e["features"]:
                mask |= 1 << e["idx"]
        risk = ag.goal_risks(dead=mask, scale=1.0)
        label = " ".join(str(x) for x in f)
        cvss = kb.get(f[2], {}).get("base_score", "") if f[0] == "cve" else ""
        rows.append({"element": label, "type": f[0], "paths_broken": n, "share_of_all_paths_pct": round(100 * n / total, 1),
                     **{f"share_{g}_pct": round(100 * count_goal[f][g] / per_goal_total[g], 1) for g in per_goal_total},
                     "cvss": cvss, **{f"risk_{g}_if_removed": round(v["risk"], 2) for g, v in risk.items()}})
    return rows


def residual(net, plan_ids, threat_rows):
    """Coverage of the STRIDE threats by a plan and a treatment for the uncovered ones."""
    ids = set(plan_ids)
    covered = lambda r: r["mitigations"] != "none" and bool(ids & set(r["mitigations"].split(",")))
    by_cat = defaultdict(lambda: [0, 0])
    for r in threat_rows:
        by_cat[r["stride_name"]][0] += 1
        by_cat[r["stride_name"]][1] += covered(r)
    return {k: {"total": v[0], "covered": v[1], "pct": round(100 * v[1] / v[0], 1)} for k, v in by_cat.items()}, covered


TREATMENT = [  # (predicate on the threat row, treatment, proposal)
    (lambda r: r["stride"] == "D" and r["element_id"].startswith(("H01", "H04", "F1", "F9", "H03", "H05", "H02", "H06")),
     "transfer", "buy Internet-facing DDoS protection (CDN / scrubbing service) and cyber insurance for lost sales; reduce exposure of H05 and H02 first"),
    (lambda r: r["stride"] == "D", "accept", "internal availability threats need a foothold the plan already removes; monitor and accept the residual"),
    (lambda r: r["stride"] == "R", "reduce", "forward logs of every host with criticality 3 or more to the central log server and protect it with write-once storage"),
    (lambda r: r["stride"] in "IT" and r["element_type"] == "flow", "reduce", "add TLS to HTTP, FTP and database flows (or replace FTP with SFTP); cost is configuration, not product"),
    (lambda r: r["element_type"] == "flow" and r["stride"] == "E", "avoid", "remove the undocumented firewall rule or document and review it; a flow nobody owns should not exist"),
    (lambda r: r["element_type"] == "external", "reduce", "enforce multi-factor authentication for VPN users and rate-limit customer sign-in; accept anonymous shoppers"),
    (lambda r: r["stride"] == "I", "reduce", "encrypt sensitive data at rest, rotate stored keys and credentials, minimise what each host stores"),
    (lambda r: r["stride"] == "S", "reduce", "replace shared or stored credentials with short-lived, per-host credentials"),
    (lambda r: True, "reduce", "apply the vendor patch or compensating control for the cause shown"),
]


def treat(r):
    for pred, kind, text in TREATMENT:
        if pred(r):
            return kind, text
    return "reduce", ""


def main():
    t0 = time.perf_counter()
    net, _n, _w = load_network()
    kb = load_kb()
    ag, res, all_paths = run(net, kb, growth=False)
    path_masks = {g: [sum(1 << i for i in p) for (_r, _nl, _sc, p, _mt, _l, _pc) in scored] for g, scored in all_paths.items()}
    base_counts = {g: len(v) for g, v in path_masks.items()}
    ev = Evaluator(ag)
    base_eval = ev.evaluate([])
    total = net.total_cost
    cands = [m for m in ev.ids if m != "M18"]                      # M18 never changes risk; it only costs money
    out = {"total_cost": total, "baseline": {"goal_risk": base_eval["goal_risk"], "goal_mtao": base_eval["goal_mtao"],
                                           "scenario_risk": base_eval["scenario_risk"], "paths": base_counts},
           "plans": {}, "all_mitigations_effect": {}}

    # single-mitigation effects
    for m in ev.ids:
        r = ev.evaluate([m])
        mask, _s = ev.single[m]
        out["all_mitigations_effect"][m] = {"cost": ev.cost[m], "name": net.mitigations[m]["name"], "type": net.mitigations[m]["type"],
                                            "goal_risk": r["goal_risk"], "paths_removed": {g: base_counts[g] - c for g, c in surviving(path_masks, mask).items()},
                                            "risk_reduction_total": round(base_eval["obj1"] - r["obj1"], 3)}
    # full-budget reference
    out["plans"]["all"] = describe_plan(ev, ev.ids, path_masks, base_counts, base_eval)

    for label, frac in BUDGETS.items():
        budget = frac * total
        t1 = time.perf_counter()
        opt, n_eval = exact_optimum(ev, budget, cands)
        t_opt = time.perf_counter() - t1
        t1 = time.perf_counter()
        gr = greedy(ev, budget, cands)
        t_gr = time.perf_counter() - t1
        t1 = time.perf_counter()
        rob, _n2 = exact_optimum(ev, budget, cands, robust_key)
        t_rob = time.perf_counter() - t1
        plans = {"exact": opt, "robust": rob, "greedy": gr, "cvss_first": cvss_first(ev, kb, budget),
                 "coverage_per_euro": coverage_per_euro(ev, budget)}
        out["plans"][label] = {"budget": budget, "subsets_evaluated": n_eval, "seconds_exact": round(t_opt, 2),
                               "seconds_robust": round(t_rob, 2), "seconds_greedy": round(t_gr, 3)}
        for name, ids in plans.items():
            out["plans"][label][name] = describe_plan(ev, ids, path_masks, base_counts, base_eval)

    # Pareto frontier over all subsets
    best_by_cost = {}
    for r in range(len(cands) + 1):
        for combo in itertools.combinations(cands, r):
            c = sum(ev.cost[m] for m in combo)
            k = ev.key(combo)
            if c not in best_by_cost or k < best_by_cost[c][0]:
                best_by_cost[c] = (k, combo)
    frontier, best = [], None
    for c in sorted(best_by_cost):
        k = best_by_cost[c][0]
        if best is None or (k[0], k[1]) < best:
            best = (k[0], k[1])
            frontier.append({"cost": c, "obj1": k[0], "mitigations": list(best_by_cost[c][1])})
    out["pareto"] = frontier

    # critical elements
    crit_rows = critical_elements(ag, all_paths, kb)
    with open(OUT / "critical_elements.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(crit_rows[0].keys()))
        w.writeheader()
        w.writerows(crit_rows)
    out["critical_top"] = crit_rows[:10]
    top_cvss = sorted((r for r in crit_rows if r["type"] == "cve" and r["cvss"] != ""), key=lambda r: (-float(r["cvss"]), -r["paths_broken"]))[:5]
    out["highest_cvss"] = top_cvss

    # residual risk
    with open(OUT / "threat_table.csv", encoding="utf-8") as fh:
        threats = list(csv.DictReader(fh))
    for r in threats:
        r["severity"] = int(r["severity"])
    res_out = {}
    for label in BUDGETS:
        ids = out["plans"][label]["robust"]["mitigations"]
        cats, cov = residual(net, ids, threats)
        res_out[label] = {"plan": ids, "by_stride": cats, "uncovered": sum(1 for r in threats if not cov(r)), "total": len(threats)}
    ids60 = out["plans"]["60%"]["robust"]["mitigations"]
    _c, cov60 = residual(net, ids60, threats)
    unc = sorted((r for r in threats if not cov60(r)), key=lambda r: (-r["severity"], r["id"]))
    with open(OUT / "residual_threats.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "element", "stride", "severity", "description", "treatment", "proposal"])
        for r in unc:
            kind, text = treat(r)
            w.writerow([r["id"], r["element_id"], r["stride_name"], r["severity"], r["description"], kind, text])
    res_out["treatment_counts_60"] = dict(Counter(treat(r)[0] for r in unc))
    res_out["treatment_by_stride_60"] = {k: dict(Counter(treat(r)[0] for r in unc if r["stride_name"] == k)) for k in sorted({r["stride_name"] for r in unc})}
    (OUT / "residual_summary.json").write_text(json.dumps(res_out, indent=1), encoding="utf-8")

    out["seconds_total"] = round(time.perf_counter() - t0, 1)
    (OUT / "mitigation_plans.json").write_text(json.dumps(out, indent=1), encoding="utf-8")

    with open(OUT / "mitigation_comparison.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["budget", "method", "mitigations", "cost_eur"] + [f"risk_{g['id']}" for g in ag.goals] +
                   [f"paths_{g['id']}" for g in ag.goals] + ["total_risk"])
        w.writerow(["0%", "before", "", 0] + [round(base_eval["goal_risk"][g["id"]], 2) for g in ag.goals] +
                   [base_counts[g["id"]] for g in ag.goals] + [round(base_eval["obj1"], 2)])
        for label in BUDGETS:
            for name in ("exact", "robust", "greedy", "cvss_first", "coverage_per_euro"):
                p = out["plans"][label][name]
                w.writerow([label, name, " ".join(p["mitigations"]), p["cost"]] + [round(p["goal_risk"][g["id"]], 2) for g in ag.goals] +
                           [p["surviving_paths"][g["id"]] for g in ag.goals] + [round(p["obj1"], 2)])

    # figure
    fig, ax = plt.subplots(figsize=(8, 4.6))
    xs = [f["cost"] / 1000 for f in frontier]
    ax.step(xs, [f["obj1"] for f in frontier], where="post", color="#2f5d8a", label="exact optimum (all subsets)")
    marks = {"exact": "o", "robust": "D", "greedy": "s", "cvss_first": "^", "coverage_per_euro": "x"}
    for label in BUDGETS:
        for name, mk in marks.items():
            p = out["plans"][label][name]
            ax.scatter(p["cost"] / 1000, p["obj1"], marker=mk, s=50, color="#d62728" if name == "exact" else "#555555", zorder=3,
                       label=name if label == "30%" else None)
        ax.axvline(out["plans"][label]["budget"] / 1000, color="#999999", ls=":")
        ax.text(out["plans"][label]["budget"] / 1000 + 1, ax.get_ylim()[1] * 0.97, f"budget {label}", fontsize=8, va="top")
    ax.set_xlabel("cost of the plan (thousand EUR)")
    ax.set_ylabel("sum of goal risks (G1+G2+G3, max 30)")
    ax.set_title("Residual risk against budget: exact optimum and heuristics")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT / "mitigation_pareto.png", dpi=150)
    plt.close(fig)

    print(f"MITIGATE: baseline risk {{{', '.join(g + ': ' + format(v, '.2f') for g, v in base_eval['goal_risk'].items())}}}, paths {base_counts}")
    for label in BUDGETS:
        print(f"  budget {label} = {out['plans'][label]['budget']:.0f} EUR  ({out['plans'][label]['subsets_evaluated']} subsets, "
              f"exact {out['plans'][label]['seconds_exact']}s)")
        for name in ("exact", "robust", "greedy", "cvss_first", "coverage_per_euro"):
            p = out["plans"][label][name]
            print(f"    {name:18s} {p['cost']:>7} EUR  risk {[round(v, 2) for v in p['goal_risk'].values()]} sum {p['obj1']:.2f}  "
                  f"worst-if-1-fails {p['worst_if_one_fails']:.2f}  paths {list(p['surviving_paths'].values())}  {' '.join(p['mitigations'])}")
    print(f"  total {out['seconds_total']} s")


if __name__ == "__main__":
    main()
