"""LOADER - parse and validate network.json, build the graph model, export reachability.

    python script/loader.py [path/to/network.json]

Exit status 0 = valid, 2 = rejected (every problem is printed, one per line, with a code and a location).
Outputs (output/): network_modified.json, assumptions.json, reachability_matrix.csv,
reachability_zone_matrix.csv, network_graph.json
"""
from __future__ import annotations

import csv
import json
import sys

import networkx as nx
from networkx.readwrite import json_graph

from model import INTERNET, OUT, LoaderError, load_network


def build_graph(net):
    """Graph of zones, hosts, services, permitted flows, trusts and documented data flows (MultiDiGraph)."""
    g = nx.MultiDiGraph()
    for zid, z in net.zones.items():
        g.add_node(zid, kind="zone", trusted=z["trusted"])
    g.add_node(INTERNET, kind="external", zone="internet")
    for hid, h in net.hosts.items():
        g.add_node(hid, kind="host", name=h["name"], zone=h["zone"], criticality=h["criticality"], os=h["os"])
        g.add_edge(hid, h["zone"], kind="member")
        for s in h["services"]:
            sid = f"{hid}:{s['name']}"
            g.add_node(sid, kind="service", product=s.get("product"), version=s.get("version"), port=s["port"])
            g.add_edge(hid, sid, kind="runs")
    for src in [INTERNET] + list(net.hosts):
        for dst in net.hosts:
            ports = net.reach_ports(src, dst)
            if ports:
                g.add_edge(src, dst, kind="reach", ports=sorted(ports), basis=sorted(set(ports.values())))
    for t in net.trusts.values():
        g.add_edge(t["from_host"], t["to_host"], kind="trust", id=t["id"], type=t["type"], grants=t["grants"])
    for f in net.flows:
        g.add_edge(f["src"], f["dst"], kind="flow", id=f["id"], protocol=f["protocol"], data=f["data"])
    return g


def export_matrices(net, out):
    hosts = list(net.hosts)
    with open(out / "reachability_matrix.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["src\\dst"] + hosts)
        for src in [INTERNET] + hosts:
            row = [src]
            for dst in hosts:
                ports = net.reach_ports(src, dst)
                row.append(" ".join(f"{p}{'*' if b == 'intra-zone' else ''}" for p, b in sorted(ports.items())))
            w.writerow(row)
    with open(out / "reachability_zone_matrix.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        zones = list(net.zones)
        w.writerow(["src_zone\\dst_zone"] + zones)
        for zs in zones:
            row = [zs]
            for zd in zones:
                ports = set()
                if zs != zd:
                    for r in net.rules:
                        if r["action"] == "allow" and r["src_zone"] == zs and r["dst_zone"] == zd:
                            ports |= set(r["ports"])
                row.append(" ".join(map(str, sorted(ports))))
            w.writerow(row)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    path = argv[0] if argv else None
    try:
        net, notes, warns = load_network(path)
    except LoaderError as exc:
        print(f"LOADER: input rejected - {len(exc.messages)} problem(s)", file=sys.stderr)
        for m in exc.messages:
            print("  " + m, file=sys.stderr)
        return 2
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "network_modified.json").write_text(json.dumps(net.raw, indent=1, ensure_ascii=False), encoding="utf-8")
    (OUT / "assumptions.json").write_text(json.dumps(notes, indent=1, ensure_ascii=False), encoding="utf-8")
    export_matrices(net, OUT)
    g = build_graph(net)
    (OUT / "network_graph.json").write_text(json.dumps(json_graph.node_link_data(g, edges="edges")), encoding="utf-8")
    print(f"LOADER: OK - {len(net.zones)} zones, {len(net.hosts)} hosts, {len(net.rules)} firewall rules, "
          f"{len(net.trusts)} trust relations, {len(net.flows)} data flows, {len(net.mitigations)} mitigations")
    for w in warns:
        print("  warning: " + w)
    print(f"  assumptions: {', '.join(n['id'] for n in notes)} "
          f"(changing the JSON: {', '.join(n['id'] for n in notes if n['modifies_json'])})")
    print(f"  graph: {g.number_of_nodes()} nodes, {g.number_of_edges()} edges")
    return 0


if __name__ == "__main__":
    sys.exit(main())
