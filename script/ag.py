"""AG - multi-step attack graph, path enumeration and risk.

Model (NetSPA-style privilege graph): a state is (host, privilege) with privilege in {user, root}; the Internet is one
state. An edge is one attacker step: exploit of a CVE, abuse of a misconfiguration, or use of a trust relation. Each
step has a precondition function and a postcondition function derived from the CVSS 3.1 vector (see `steps()`).

Risk of a path:   MTAO       = sum of expected step times (hours), step time = base effort / success probability
                  likelihood = exp(-MTAO / W): chance to finish before the defenders' response window W (24 h)
                  impact     = 2 x criticality of the goal host x (1.0 root, 0.8 user)       (0..10)
                  risk       = likelihood x impact                                              (0..10)
Risk of a goal = maximum over all paths (and attacker scenarios). Because the risk decreases with MTAO the maximum is the
shortest path in time, computed exactly with Dijkstra (no enumeration needed). Path lists use bounded DFS enumeration.

    python script/ag.py [--max-steps 8] [--cap 2000000] [--strict-nvd] [--window 24]
Outputs: output/attack_paths.csv (best paths), attack_paths_all.csv.gz (all), attack_graph_summary.json, attack_edges.csv, attack_graph_<goal>.png, sensitivity.json
"""
from __future__ import annotations

import argparse
import csv
import heapq
import json
import math
import sys
import time
from collections import defaultdict

from model import INTERNET, OUT, PRIV, load_network
from vuln import MAX_EXPLOITABILITY, load_kb

BASE_HOURS = {"remote": 2.0, "lpe": 1.0, "trust": 0.5, "misconfig": 1.0}
MISCONF_P = {"default_credentials": 0.9, "weak_auth": 0.5}
TRUST_P = {"ssh-key": 0.9, "backup-agent-credentials": 0.9, "ci-deploy-key": 0.9, "runner-token": 0.9,
           "cached-domain-admin-credentials": 0.8, "domain-admin": 0.9, "db-credentials-in-config": 0.9}
NET_STATE = (INTERNET, "ext")


def steps(net, kb, strict_nvd=False):
    """Precondition / postcondition functions: one abstract step per vulnerability, misconfiguration or trust.

    A step dict holds: kind, ref, target, port, grants (postcondition), local (needs user on the target itself),
    foothold (needs an attacker already inside, i.e. a CVSS PR:L remote exploit), p (success probability), base (hours).
    Rules (CVSS-based): remote RCE gives the service account (root on Windows OS services and on root-run appliances);
    remote privilege escalation gives root; authentication bypass gives the account of the data service; a file read
    that also has high integrity impact is treated as service takeover, a pure read gives no privilege; user
    enumeration gives no privilege; a local attack vector needs user on the same host and gives root.
    """
    out = []
    for hid, h in net.hosts.items():
        for v in h.get("vulnerabilities", []):
            rec = kb.get(v["cve"])
            if not rec or "vector" not in rec:
                continue
            cls = rec["exploit_class"] if strict_nvd else net.effect_overrides.get(v["cve"], rec["exploit_class"])
            port = net.service_port(hid, v["service"])
            p = min(1.0, max(0.05, rec["exploitability"] / MAX_EXPLOITABILITY))
            root_service = net.is_windows(hid) or net.max_account_priv(hid) == "root"
            base = dict(kind="cve", ref=v["cve"], target=hid, port=port, p=p, cls=cls, service=v["service"])
            if cls in ("lpe", "local_other"):
                out.append(dict(base, grants="root", local=True, foothold=False, base=BASE_HOURS["lpe"]))
            elif port > 0 and cls == "rce":
                out.append(dict(base, grants="root" if root_service else "user", local=False,
                                foothold=rec["pr"] != "N", base=BASE_HOURS["remote"]))
            elif port > 0 and cls == "remote_privesc":
                out.append(dict(base, grants="root", local=False, foothold=rec["pr"] != "N", base=BASE_HOURS["remote"]))
            elif port > 0 and cls == "auth_bypass":
                out.append(dict(base, grants=net.max_account_priv(hid), local=False, foothold=rec["pr"] != "N",
                                base=BASE_HOURS["remote"]))
            elif port > 0 and cls == "file_read" and rec.get("impact_i") == "H":
                out.append(dict(base, grants=net.max_account_priv(hid), local=False, foothold=rec["pr"] != "N",
                                base=BASE_HOURS["remote"]))
            # file_read without integrity impact, info_leak: no privilege gained, no step
        for m in h.get("misconfigurations", []):
            port = net.service_port(hid, m["service"])
            kind = "default_credentials" if "default" in m["description"].lower() else "weak_auth"
            out.append(dict(kind="mc", ref=m["id"], target=hid, port=port, p=MISCONF_P[kind], cls=kind,
                            service=m["service"], grants=m["grants"], local=False, foothold=False, base=BASE_HOURS["misconfig"]))
    for tid, t in net.trusts.items():
        out.append(dict(kind="trust", ref=tid, target=t["to_host"], source=t["from_host"], port=0,
                        p=TRUST_P.get(t["type"], 0.8), cls=t["type"], service="", grants=t["grants"], local=False,
                        foothold=False, base=BASE_HOURS["trust"], requires=t.get("requires", "user on source")))
    return out


def hop_blocked(net, hop, spec):
    s, d, p = hop
    fs, fd, fp = spec
    return p == fp and (s == fs or net.zone_of(s) == fs) and (d == fd or net.zone_of(d) == fd)


class AttackGraph:
    def __init__(self, net, kb, strict_nvd=False, window=24.0):
        self.net, self.kb, self.W, self.strict = net, kb, window, strict_nvd
        self.edges, self.states, self.sid = [], [], {}
        self.out_edges = defaultdict(list)
        self._mask_cache = {}
        self._build()

    # ----------------------------------------------------------------- construction
    def _state(self, s):
        if s not in self.sid:
            self.sid[s] = len(self.states)
            self.states.append(s)
        return self.sid[s]

    def _add(self, src, dst, st, hops=(), any_hops=()):
        idx = len(self.edges)
        feats = [(st["kind"], st["target"], st["ref"]) if st["kind"] == "cve" else (st["kind"], st["ref"])]
        feats += [("hop",) + h for h in hops]
        e = dict(idx=idx, src=self._state(src), dst=self._state(dst), kind=st["kind"], ref=st["ref"], target=st["target"],
                 p=st["p"], t=st["base"] / st["p"], hops=list(hops), any_hops=list(any_hops), features=feats,
                 req_root=bool(st.get("requires", "").startswith("root")), lpe=st["local"],
                 label=st["ref"] + (f" via {hops[0][1]}" if len(hops) == 2 else ""))
        self.edges.append(e)
        self.out_edges[e["src"]].append(idx)

    def _build(self):
        net = self.net
        self._state(NET_STATE)
        for h in net.hosts:
            self._state((h, "user"))
            self._state((h, "root"))
        for st in steps(net, self.kb, self.strict):
            t = st["target"]
            if st["kind"] == "trust":
                s = st["source"]
                hops = net.trust_hops(net.trusts[st["ref"]])
                if not hops:
                    continue
                for sp in (("root",) if st["requires"].startswith("root") else ("user", "root")):
                    self._add((s, sp), (t, st["grants"]), st, any_hops=hops)
            elif st["local"]:
                self._add((t, "user"), (t, "root"), st)
            else:
                for src in [INTERNET] + list(net.hosts):
                    if src == t or (st["foothold"] and src == INTERNET):
                        continue
                    for alt in net.reach_alternatives(src, t, st["port"]):
                        for sp in (("ext",) if src == INTERNET else ("user", "root")):
                            self._add((src, sp), (t, st["grants"]), st, hops=alt)
        self.start_of = {}
        for sc in net.scenarios:
            self.start_of[sc["id"]] = NET_STATE if "entry_host" not in sc else (sc["entry_host"], sc["initial_privilege"])
        self.goals = []
        for g in net.goals:
            crit = net.hosts[g["host"]]["criticality"]
            impact = 2.0 * crit * (1.0 if g["privilege"] == "root" else 0.8)
            ok = [(g["host"], "root")] + ([(g["host"], "user")] if g["privilege"] == "user" else [])
            self.goals.append(dict(id=g["id"], host=g["host"], privilege=g["privilege"], impact=impact,
                                   states=[self.sid[x] for x in ok], description=g["description"]))

    # ----------------------------------------------------------------- mitigations
    def apply(self, mit_ids):
        """Return (dead-edge bitmask, time scale factor) for a set of mitigation ids."""
        key = tuple(sorted(mit_ids))
        if key in self._mask_cache:
            return self._mask_cache[key]
        mask, scale = 0, 1.0
        for mid in key:
            m = self.net.mitigations[mid]
            typ = m["type"]
            if typ == "scale_time":
                scale *= m["factor"]
                continue
            if typ == "detect_only":
                continue
            for e in self.edges:
                dead = False
                if typ == "patch":
                    dead = e["kind"] == "cve" and [e["target"], e["ref"]] in m["targets"]
                elif typ == "fix_misconfig":
                    dead = e["kind"] == "mc" and e["ref"] in m["targets"]
                elif typ == "remove_trust":
                    dead = e["kind"] == "trust" and e["ref"] in m["trusts"]
                elif typ == "block_flow":
                    if e["hops"]:
                        dead = any(hop_blocked(self.net, h, sp) for h in e["hops"] for sp in m["flows"])
                    elif e["any_hops"]:
                        dead = all(any(hop_blocked(self.net, h, sp) for sp in m["flows"]) for h in e["any_hops"])
                if dead:
                    mask |= 1 << e["idx"]
        self._mask_cache[key] = (mask, scale)
        return mask, scale

    # ----------------------------------------------------------------- exact risk
    def distances(self, dead=0, scale=1.0, starts=None):
        """Multi-source Dijkstra (time in hours) from the given scenario starts (default: all)."""
        dist = {}
        heap = []
        for s in (starts if starts is not None else self.start_of.values()):
            i = self.sid[s]
            dist[i] = 0.0
            heap.append((0.0, i))
        heapq.heapify(heap)
        while heap:
            d, u = heapq.heappop(heap)
            if d > dist.get(u, math.inf):
                continue
            for ei in self.out_edges[u]:
                if (dead >> ei) & 1:
                    continue
                e = self.edges[ei]
                nd = d + e["t"] * scale
                if nd < dist.get(e["dst"], math.inf):
                    dist[e["dst"]] = nd
                    heapq.heappush(heap, (nd, e["dst"]))
        return dist

    def scenario_risks(self, mit_ids=(), dead=None, scale=None):
        """Exact risk of every (scenario, goal) pair."""
        if dead is None:
            dead, scale = self.apply(mit_ids)
        return {sc: self.goal_risks(dead=dead, scale=scale, starts=[st]) for sc, st in self.start_of.items()}

    def goal_risks(self, mit_ids=(), dead=None, scale=None, starts=None):
        if dead is None:
            dead, scale = self.apply(mit_ids)
        dist = self.distances(dead, scale, starts)
        res = {}
        for g in self.goals:
            d = min((dist.get(s, math.inf) for s in g["states"]), default=math.inf)
            if math.isinf(d):
                res[g["id"]] = {"mtao": None, "likelihood": 0.0, "impact": g["impact"], "risk": 0.0}
            else:
                lik = math.exp(-d / self.W)
                res[g["id"]] = {"mtao": d, "likelihood": lik, "impact": g["impact"], "risk": lik * g["impact"]}
        return res

    # ----------------------------------------------------------------- enumeration
    def _dist_to_goal(self, goal, dead=0):
        """Minimum number of steps from each state to the goal (reverse BFS), for pruning."""
        rev = defaultdict(list)
        for e in self.edges:
            if not (dead >> e["idx"]) & 1:
                rev[e["dst"]].append(e["src"])
        dist = {s: 0 for s in goal["states"]}
        frontier = list(goal["states"])
        while frontier:
            nxt = []
            for v in frontier:
                for u in rev[v]:
                    if u not in dist:
                        dist[u] = dist[v] + 1
                        nxt.append(u)
            frontier = nxt
        return dist

    def enumerate_paths(self, goal, max_steps=8, cap=2000000, dead=0, store=True):
        """All irredundant paths from any scenario start to the goal, with at most max_steps steps.

        Irredundant: no state is visited twice, a host is never re-entered at user level after root, and a privilege
        escalation to root is only taken when the next step needs root or the root state is the goal.
        Returns (list of (scenario, edge tuple), truncated flag); with store=False the list is replaced by the
        number of paths found (used to show how the count grows with the step limit).
        """
        d2g = self._dist_to_goal(goal, dead)
        goal_states = set(goal["states"])
        found, truncated, counter = [], False, [0]

        def dfs(u, path, seen, rooted, via_lpe, sc):
            nonlocal truncated
            if truncated:
                return
            if u in goal_states and path:
                counter[0] += 1
                if store:
                    found.append((sc, tuple(path)))
                if counter[0] >= cap:
                    truncated = True
                return
            if len(path) >= max_steps:
                return
            for ei in self.out_edges[u]:
                if (dead >> ei) & 1:
                    continue
                e = self.edges[ei]
                v = e["dst"]
                if v in seen or v not in d2g or len(path) + 1 + d2g[v] > max_steps:
                    continue
                if via_lpe and not e["req_root"]:
                    continue                      # a gratuitous escalation: the next step does not need root
                host, priv = self.states[v]
                if priv == "user" and host in rooted:
                    continue
                seen.add(v)
                added = priv == "root"
                if added:
                    rooted.add(host)
                path.append(ei)
                dfs(v, path, seen, rooted, e["lpe"], sc)
                path.pop()
                if added:
                    rooted.discard(host)
                seen.discard(v)

        for sc, st in self.start_of.items():
            i = self.sid[st]
            if i not in d2g:
                continue
            rooted = {st[0]} if st[1] == "root" else set()
            dfs(i, [], {i}, rooted, False, sc)
        return (found if store else counter[0]), truncated

    def path_metrics(self, edge_tuple, scale=1.0):
        t = sum(self.edges[i]["t"] for i in edge_tuple) * scale
        p = 1.0
        for i in edge_tuple:
            p *= self.edges[i]["p"]
        return t, p

    def describe(self, sc, edge_tuple):
        e0 = self.edges[edge_tuple[0]]
        parts = [f"{self.states[e0['src']][0]}"]
        for i in edge_tuple:
            e = self.edges[i]
            host, priv = self.states[e["dst"]]
            parts.append(f"-[{e['label']}]-> {host}({priv})")
        return f"{sc}: " + " ".join(parts)


# --------------------------------------------------------------------------------------------------
def run(net, kb, max_steps=8, cap=2000000, strict=False, window=24.0, with_paths=True, growth=True):
    ag = AttackGraph(net, kb, strict, window)
    res = {"strict_nvd": strict, "window_hours": window, "states": len(ag.states), "edges": len(ag.edges),
           "max_steps": max_steps, "cap": cap, "goals": {}}
    t0 = time.perf_counter()
    risks = ag.goal_risks()
    res["dijkstra_seconds"] = round(time.perf_counter() - t0, 4)
    res["scenario_risk"] = {sc: {gid: {k: v[k] for k in ("mtao", "risk")} for gid, v in r.items()}
                            for sc, r in ag.scenario_risks().items()}
    all_paths = {}
    for g in ag.goals:
        entry = {"host": g["host"], "privilege": g["privilege"], "impact": g["impact"], "description": g["description"],
                 "exact": risks[g["id"]]}
        if with_paths:
            t0 = time.perf_counter()
            paths, trunc = ag.enumerate_paths(g, max_steps, cap)
            entry["enumeration_seconds"] = round(time.perf_counter() - t0, 3)
            entry["truncated"] = trunc
            scored = []
            for sc, p in paths:
                mt, pc = ag.path_metrics(p)
                lik = math.exp(-mt / window)
                scored.append((lik * g["impact"], -len(p), sc, p, mt, lik, pc))
            scored.sort(key=lambda x: (-x[0], -x[1], x[2], x[3]))
            all_paths[g["id"]] = scored
            entry["paths"] = len(scored)
            entry["by_length"] = {str(k): sum(1 for x in scored if -x[1] == k) for k in range(1, max_steps + 1)}
            entry["by_scenario"] = {sc: sum(1 for x in scored if x[2] == sc) for sc in ag.start_of}
            if growth:
                gr = {}
                for L in range(max_steps + 1, max_steps + 3):
                    t1 = time.perf_counter()
                    n, tr = ag.enumerate_paths(g, L, 5_000_000, store=False)
                    gr[str(L)] = {"paths": n, "seconds": round(time.perf_counter() - t1, 2), "truncated": tr}
                entry["growth_beyond_limit"] = gr
            if scored:
                entry["max_risk_enumerated"] = scored[0][0]
                entry["min_steps"] = min(-x[1] for x in scored)
        res["goals"][g["id"]] = entry
    return ag, res, all_paths


def write_paths_csv(ag, all_paths, out, limit):
    """attack_paths.csv = the `limit` best paths per goal (readable); attack_paths_all.csv.gz = every enumerated path."""
    import gzip
    header = ["goal", "rank", "scenario", "steps", "mtao_hours", "likelihood", "impact", "risk", "chain_success_prob", "route"]
    n_top = n_all = 0
    with open(out / "attack_paths.csv", "w", newline="", encoding="utf-8") as fh, \
            gzip.open(out / "attack_paths_all.csv.gz", "wt", newline="", encoding="utf-8", compresslevel=6) as gz:
        w, wg = csv.writer(fh), csv.writer(gz)
        w.writerow(header)
        wg.writerow(header)
        for gid, scored in all_paths.items():
            g = next(x for x in ag.goals if x["id"] == gid)
            for rank, (risk, nl, sc, p, mt, lik, pc) in enumerate(scored, 1):
                row = [gid, rank, sc, -nl, f"{mt:.2f}", f"{lik:.4f}", f"{g['impact']:.1f}", f"{risk:.3f}", f"{pc:.4f}",
                       ag.describe(sc, p)]
                wg.writerow(row)
                n_all += 1
                if rank <= limit:
                    w.writerow(row)
                    n_top += 1
    return n_top, n_all


def draw_goal(ag, gid, scored, path, top=3, context=60):
    """Host-level picture of the attack graph with the top paths of a goal highlighted."""
    from dfd import render_dot, _q
    net = ag.net
    colors = ["#d62728", "#ff7f0e", "#9467bd"]
    on_path = defaultdict(list)
    path_hosts = set()
    for k, (risk, nl, sc, p, mt, lik, pc) in enumerate(scored[:top]):
        for i in p:
            e = ag.edges[i]
            a, b = ag.states[e["src"]][0], ag.states[e["dst"]][0]
            on_path[(a, b)].append((k, e["label"]))
            path_hosts |= {a, b}
    pairs = defaultdict(set)
    for (risk, nl, sc, p, mt, lik, pc) in scored[:context]:        # context: steps of the best `context` paths
        for i in p:
            e = ag.edges[i]
            pairs[(ag.states[e["src"]][0], ag.states[e["dst"]][0])].add(e["ref"])
    hosts = {h for pr in pairs for h in pr if h != INTERNET}
    goal_host = next(g["host"] for g in ag.goals if g["id"] == gid)
    out = ["digraph ag { rankdir=LR; dpi=100; pad=0.3; nodesep=0.25; ranksep=0.9; labelloc=t; fontname=Helvetica; fontsize=12;",
           f'  label={_q(f"Attack graph (host level) - goal {gid}: top {top} paths highlighted; grey = steps of the best {context} paths")};',
           "  node [fontname=Helvetica, fontsize=9, shape=ellipse, style=filled, fillcolor=\"#eeeeee\", color=\"#999999\"]; "
           "edge [fontname=Helvetica, fontsize=8];",
           f'  {_q(INTERNET)} [shape=box, label="Internet", fillcolor="#dddddd"];']
    for zid in net.zones:
        members = [h for h in hosts if net.zone_of(h) == zid]
        if not members:
            continue
        out.append(f"  subgraph {_q('cluster_' + zid)} {{ label={_q(zid)}; style=dashed; color=\"#8888aa\"; fontsize=10;")
        for h in members:
            hl = h in path_hosts
            fill = "#ffd6d6" if h == goal_host else ("#fff2b3" if hl else "#eeeeee")
            out.append(f"    {_q(h)} [label={_q(h + chr(10) + net.hosts[h]['name'])}, fillcolor=\"{fill}\", "
                       f"color={_q('#000000' if hl else '#aaaaaa')}, penwidth={2 if hl else 1}];")
        out.append("  }")
    for (a, b) in pairs:
        if (a, b) in on_path:
            continue
        out.append(f"  {_q(a)} -> {_q(b)} [color=\"#cccccc\", arrowsize=0.5];")
    for (a, b), lst in on_path.items():
        for k, lab in sorted(set(lst)):
            out.append(f"  {_q(a)} -> {_q(b)} [color={_q(colors[k])}, penwidth=2.6, fontcolor={_q(colors[k])}, "
                       f"label={_q(f'P{k + 1}: ' + lab)}];")
    out.append("}")
    render_dot("\n".join(out), path)


def main(argv=None):
    ap = argparse.ArgumentParser(description="AG: attack graph, paths and risk")
    ap.add_argument("--max-steps", type=int, default=8)
    ap.add_argument("--cap", type=int, default=2000000)
    ap.add_argument("--strict-nvd", action="store_true", help="treat CVE-2021-41773 as file read only (no override A5)")
    ap.add_argument("--window", type=float, default=24.0)
    ap.add_argument("--csv-limit", type=int, default=2000, help="best paths per goal written to attack_paths.csv")
    args = ap.parse_args(argv)
    net, _n, _w = load_network()
    kb = load_kb()
    OUT.mkdir(parents=True, exist_ok=True)
    ag, res, all_paths = run(net, kb, args.max_steps, args.cap, args.strict_nvd, args.window)
    n_top, n_all = write_paths_csv(ag, all_paths, OUT, args.csv_limit)
    res["csv_rows_top"], res["csv_rows_all"] = n_top, n_all
    with open(OUT / "attack_edges.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["edge", "from", "to", "kind", "ref", "probability", "expected_hours", "hops"])
        for e in ag.edges:
            w.writerow([e["idx"], "%s(%s)" % ag.states[e["src"]], "%s(%s)" % ag.states[e["dst"]], e["kind"], e["ref"],
                        f"{e['p']:.3f}", f"{e['t']:.2f}", ";".join(f"{a}>{b}:{p}" for a, b, p in (e["hops"] or e["any_hops"]))])
    for gid, scored in all_paths.items():
        if scored:
            draw_goal(ag, gid, scored, OUT / f"attack_graph_{gid}.png")
            res["goals"][gid]["top3"] = [{"route": ag.describe(sc, p), "mtao": mt, "likelihood": lik,
                                          "risk": risk} for risk, nl, sc, p, mt, lik, pc in scored[:3]]
    # sensitivity: strict NVD reading and other response windows (exact risk only)
    sens = {}
    for label, strict, win in [("base", args.strict_nvd, args.window), ("strict_nvd", True, args.window),
                               ("window_12h", args.strict_nvd, 12.0), ("window_72h", args.strict_nvd, 72.0)]:
        a = AttackGraph(net, kb, strict, win)
        sens[label] = {"max": {gid: {"risk": round(v["risk"], 3), "mtao": None if v["mtao"] is None else round(v["mtao"], 2)}
                               for gid, v in a.goal_risks().items()},
                       "S1": {gid: {"risk": round(v["risk"], 3), "mtao": None if v["mtao"] is None else round(v["mtao"], 2)}
                              for gid, v in a.scenario_risks()["S1"].items()}}
    res["sensitivity"] = sens
    (OUT / "attack_graph_summary.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    print(f"AG: {res['states']} states, {res['edges']} edges, window {args.window} h, max {args.max_steps} steps")
    for gid, g in res["goals"].items():
        ex = g["exact"]
        print(f"  {gid} {g['host']} {g['privilege']}: paths={g.get('paths')} truncated={g.get('truncated')} "
              f"enum={g.get('enumeration_seconds')}s exact risk={ex['risk']:.2f} MTAO={ex['mtao']} min_steps={g.get('min_steps')}")
    for k, sv in sens.items():
        print(f"  sensitivity {k}: max {{{', '.join(g + ': ' + str(v['risk']) for g, v in sv['max'].items())}}}  "
              f"S1 {{{', '.join(g + ': ' + str(v['risk']) for g, v in sv['S1'].items())}}}")


if __name__ == "__main__":
    sys.exit(main())
