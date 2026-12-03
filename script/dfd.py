"""DFD - build the data-flow-diagram model from the network and draw it.

    python script/dfd.py

Level-1 (automated): every element is derived from network.json (hosts -> processes / data stores, ext-* entities,
data flows F*, firewall rules between two named hosts that are missing from the flow inventory (U*), trust
relations T*, zones -> trust boundaries). Level-0 (by hand): the context diagram is authored explicitly in
`level0_by_hand()`; it does not read the JSON on purpose, as the assignment asks for a hand-made picture.
Outputs: output/dfd_level0.png, output/dfd_level1.png, output/dfd_elements.json
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from model import OUT, load_network

PORT_PROTO = {80: "HTTP", 443: "HTTPS", 8080: "HTTP", 8090: "HTTP", 22: "SSH", 3306: "MySQL", 5432: "PostgreSQL",
              389: "LDAP", 445: "SMB", 3389: "RDP", 5044: "Beats", 3000: "HTTP", 21: "FTP", 25: "SMTP", 53: "DNS"}
CLEARTEXT = {"HTTP", "FTP", "MYSQL", "POSTGRESQL", "LDAP", "SMTP", "SMB"}   # no TLS stated in the data (assumption R3)


def build_dfd(net):
    """Return the DFD model: a list of element dictionaries (external, process, datastore, flow, trust)."""
    els = []
    seen_ext = []
    for f in net.flows:
        for e in (f["src"], f["dst"]):
            if str(e).startswith("ext-") and e not in seen_ext:
                seen_ext.append(e)
    for e in seen_ext:
        els.append({"id": e, "kind": "external", "name": e[4:].capitalize(), "zone": "internet"})
    for hid, h in net.hosts.items():
        kind = "datastore" if "database" in h["role"].lower() else "process"
        els.append({"id": hid, "kind": kind, "name": h["name"], "zone": h["zone"], "criticality": h["criticality"],
                    "role": h["role"], "data": h.get("data_assets", [])})
    documented = set()
    for f in net.flows:
        proto = f["protocol"].upper()
        els.append({"id": f["id"], "kind": "flow", "src": f["src"], "dst": f["dst"], "protocol": f["protocol"],
                    "data": f["data"], "documented": True, "cleartext": proto in CLEARTEXT,
                    "src_zone": net.zone_of(f["src"]), "dst_zone": net.zone_of(f["dst"])})
        documented.add((f["src"], f["dst"]))
    n = 0
    trust_pairs = {(t["from_host"], t["to_host"]) for t in net.trusts.values()}
    for i, r in enumerate(net.rules):
        if r["action"] != "allow" or r["src_host"] == "*" or r["dst_host"] == "*":
            continue
        pair = (r["src_host"], r["dst_host"])
        if pair in documented or pair in trust_pairs:
            continue
        documented.add(pair)
        n += 1
        protos = sorted({PORT_PROTO.get(p, str(p)) for p in r["ports"]})
        els.append({"id": f"U{n}", "kind": "flow", "src": pair[0], "dst": pair[1], "protocol": "/".join(protos),
                    "ports": r["ports"], "data": "not in the flow inventory", "documented": False, "rule": i,
                    "cleartext": any(p.upper() in CLEARTEXT for p in protos),
                    "src_zone": net.zone_of(pair[0]), "dst_zone": net.zone_of(pair[1])})
    for tid, t in net.trusts.items():
        els.append({"id": tid, "kind": "trust", "src": t["from_host"], "dst": t["to_host"], "protocol": t["type"],
                    "data": t["type"], "grants": t["grants"], "requires": t.get("requires", "user on source"),
                    "src_zone": net.zone_of(t["from_host"]), "dst_zone": net.zone_of(t["to_host"]),
                    "usable": bool(net.trust_hops(t))})
    return els


def _q(text):
    return '"' + str(text).replace('\\', '\\\\').replace('"', '\\"') + '"'


def _attrs(**kw):
    return ", ".join(f"{k}={_q(v)}" for k, v in kw.items() if v is not None)


def render_dot(dot_text, path):
    """Run Graphviz `dot` (must be installed) and write a PNG."""
    exe = shutil.which("dot")
    if not exe:
        raise SystemExit("Graphviz 'dot' not found: install Graphviz (e.g. 'brew install graphviz' or 'apt install graphviz')")
    path = Path(path)
    res = subprocess.run([exe, "-Tpng", "-o", str(path)], input=dot_text.encode("utf-8"), capture_output=True)
    if res.returncode != 0:
        raise SystemExit("dot failed: " + res.stderr.decode("utf-8", "replace"))


def draw_level1(net, els, path):
    title = "ACME Retail - Level-1 DFD with trust boundaries (generated from network.json)"
    legend = ("box = external entity | ellipse = process (red: criticality 5, orange: 4) | cylinder = data store | "
              "solid = data flow F | dashed red = permitted flow missing from the inventory (U) | "
              "dotted blue = trust relation T | dashed frame = trust boundary")
    out = ["digraph dfd1 {", f'  rankdir=LR; compound=true; nodesep=0.35; ranksep=1.1; dpi=110; pad=0.3; labelloc=t;',
           f'  label={_q(title + chr(10) + legend)}; fontname=Helvetica; fontsize=11;',
           '  node [fontname=Helvetica, fontsize=10]; edge [fontname=Helvetica, fontsize=8];']
    by_zone = {}
    for e in els:
        if e["kind"] in ("external", "process", "datastore"):
            by_zone.setdefault(e["zone"], []).append(e)
    for zid, z in net.zones.items():
        members = by_zone.get(zid, [])
        if not members:
            continue
        color = "#2f5d8a" if z["trusted"] else "#b22222"
        out.append(f"  subgraph {_q('cluster_' + zid)} {{ label={_q('TRUST BOUNDARY: ' + zid + (' (trusted)' if z['trusted'] else ' (untrusted)'))}; "
                   f"style=dashed; color={_q(color)}; penwidth=2; fontsize=11;")
        for m in members:
            if m["kind"] == "external":
                out.append(f"    {_q(m['id'])} [{_attrs(label=m['name'], shape='box', style='filled', fillcolor='#e6e6e6')}];")
            elif m["kind"] == "datastore":
                out.append(f"    {_q(m['id'])} [{_attrs(label=m['id'] + chr(10) + m['name'], shape='cylinder', style='filled', fillcolor='#ffe9b3')}];")
            else:
                fill = {5: "#f4b6b6", 4: "#f9d3a6"}.get(m["criticality"], "#d8e8f7")
                out.append(f"    {_q(m['id'])} [{_attrs(label=m['id'] + chr(10) + m['name'], shape='ellipse', style='filled', fillcolor=fill)}];")
        out.append("  }")
    for e in els:
        if e["kind"] == "flow":
            style, color = ("solid", "#222222") if e["documented"] else ("dashed", "#cc0000")
            out.append(f"  {_q(e['src'])} -> {_q(e['dst'])} [{_attrs(label=e['id'] + ' ' + e['protocol'], style=style, color=color, fontcolor=color)}];")
        elif e["kind"] == "trust":
            out.append(f"  {_q(e['src'])} -> {_q(e['dst'])} [{_attrs(label=e['id'] + ' ' + e['protocol'], style='dotted', color='#1a5fb4', fontcolor='#1a5fb4', constraint='false')}];")
    out.append("}")
    render_dot("\n".join(out), path)


def level0_by_hand(path):
    """Hand-authored context diagram. Written explicitly, not derived from the JSON."""
    dot = """digraph dfd0 {
  rankdir=LR; dpi=130; pad=0.4; labelloc=t; fontname=Helvetica;
  label="ACME Retail - Level-0 DFD (context diagram, drawn by hand)";
  node [fontname=Helvetica, fontsize=11]; edge [fontname=Helvetica, fontsize=9];
  subgraph cluster_inet { label="Untrusted: Internet"; style=dashed; color="#b22222"; penwidth=2;
    cust [label="Customers", shape=box, style=filled, fillcolor="#e6e6e6"];
    part [label="Business partners", shape=box, style=filled, fillcolor="#e6e6e6"];
    emp  [label="Remote employees", shape=box, style=filled, fillcolor="#e6e6e6"]; }
  subgraph cluster_acme { label="ACME perimeter (DMZ plus internal zones)"; style=dashed; color="#2f5d8a"; penwidth=2;
    sys [label="0\nACME Retail\nIT system", shape=ellipse, style=filled, fillcolor="#d8e8f7", width=2.4, height=1.6];
    db  [label="Customer, finance\nand HR data", shape=cylinder, style=filled, fillcolor="#ffe9b3"]; }
  cust -> sys [label="orders (HTTPS)"];
  part -> sys [label="partner files (FTP)"];
  emp  -> sys [label="VPN session (HTTPS)"];
  sys -> db [label="records, invoices, backups", dir=both];
}
"""
    render_dot(dot, path)


def main():
    net, _n, _w = load_network()
    els = build_dfd(net)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "dfd_elements.json").write_text(json.dumps(els, indent=1), encoding="utf-8")
    level0_by_hand(OUT / "dfd_level0.png")
    draw_level1(net, els, OUT / "dfd_level1.png")
    kinds = {}
    for e in els:
        kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1
    print("DFD:", kinds, "-> output/dfd_level0.png, output/dfd_level1.png")


if __name__ == "__main__":
    main()
