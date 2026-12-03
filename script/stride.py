"""STRIDE - enumerate threats per DFD element, only where the network data makes them feasible.

    python script/stride.py

Every threat row carries the cause that makes it feasible (a CVE, a misconfiguration, a trust relation, a cleartext
protocol, a missing log path, ...). A category with no cause on an element produces no row, so threats that cannot
occur in this network are not listed. Output: output/threat_table.csv, output/threat_summary.json
"""
from __future__ import annotations

import csv
import json
from collections import Counter

from dfd import build_dfd
from model import INTERNET, OUT, load_network
from vuln import load_kb

PROPERTY = {"S": "Authenticity", "T": "Integrity", "R": "Non-repudiation", "I": "Confidentiality",
            "D": "Availability", "E": "Authorization"}
NAME = {"S": "Spoofing", "T": "Tampering", "R": "Repudiation", "I": "Information disclosure",
        "D": "Denial of service", "E": "Elevation of privilege"}
SENSITIVE = ("credential", "key", "pii", "payment", "ledger", "payroll", "hr-records", "password", "ad-database",
             "mailbox", "vpn", "secret", "token")


def source_zones(net, h):
    """Zones from which some host (or the Internet) can open a listening port of h."""
    zones = set()
    ports = list(net.listening(h).values())
    for src in [INTERNET] + list(net.hosts):
        if src != h and any(net.can_reach(src, h, p) for p in ports):
            zones.add(net.zone_of(src))
    return zones


def boundary_text(src_zones, dst_zone):
    crossing = sorted(z for z in src_zones if z != dst_zone)
    if not crossing:
        return "none (same zone)"
    return "; ".join(f"{z} -> {dst_zone}" for z in crossing)


def mitigations_for(net, cause):
    """Mitigation ids whose definition removes this cause."""
    out = []
    kind = cause[0]
    for mid, m in net.mitigations.items():
        t = m["type"]
        if kind == "cve" and t == "patch" and [cause[1], cause[2]] in m["targets"]:
            out.append(mid)
        elif kind == "mc" and t == "fix_misconfig" and cause[1] in m["targets"]:
            out.append(mid)
        elif kind == "trust" and t == "remove_trust" and cause[1] in m["trusts"]:
            out.append(mid)
        elif kind == "flow" and t == "block_flow":
            _, s, d, p = cause
            for fs, fd, fp in m["flows"]:
                if fp == p and fs in (s, net.zone_of(s)) and fd in (d, net.zone_of(d)):
                    out.append(mid)
        elif kind == "time" and t == "scale_time":
            out.append(mid)
    return sorted(set(out))


def enumerate_threats(net, kb):
    els = build_dfd(net)
    rows = []

    def add(element, cat, desc, cause, evidence, boundary, likelihood, crit):
        rows.append({"element_id": element["id"], "element": element.get("name") or element["id"],
                     "element_type": element["kind"], "zone": element.get("zone", ""), "stride": cat,
                     "stride_name": NAME[cat], "violated_property": PROPERTY[cat], "description": desc,
                     "cause": ":".join(str(c) for c in cause), "feasibility_evidence": evidence,
                     "trust_boundary_crossed": boundary, "likelihood": likelihood, "impact": crit,
                     "severity": likelihood * crit, "mitigations": ",".join(mitigations_for(net, cause)) or "none"})

    # ---------------- hosts (processes and data stores) ----------------
    for e in els:
        if e["kind"] not in ("process", "datastore"):
            continue
        h, host = e["id"], net.hosts[e["id"]]
        crit = host["criticality"]
        expo = net.exposure(h)
        srcz = source_zones(net, h)
        bound = boundary_text(srcz, host["zone"])
        lik_expo = {"internet": 3, "other-zone": 2, "intra-zone": 1, "none": 0}[expo]
        kind_txt = "data store" if e["kind"] == "datastore" else "process"
        trusts_in = [t for t in net.trusts.values() if t["to_host"] == h and net.trust_hops(t)]
        for v in host.get("vulnerabilities", []):
            rec = kb.get(v["cve"], {})
            cls = net.effect_overrides.get(v["cve"], rec.get("exploit_class", "unknown"))
            svc_port = net.service_port(h, v["service"])
            remote = svc_port > 0 and expo != "none" and cls in ("rce", "remote_privesc", "auth_bypass", "file_read", "info_leak")
            src_txt = f"reachable from {', '.join(sorted(srcz))}" if srcz else "no network path"
            tag = f"{v['cve']} ({rec.get('summary', 'no description')[:90]})"
            if cls == "rce" and remote:
                add(e, "T", f"Remote code execution on {kind_txt} {h} alters what the host runs: {tag}", ("cve", h, v["cve"]),
                    f"{v['cve']} on {v['service']} port {svc_port}; {src_txt}", bound, lik_expo, crit)
                add(e, "E", f"Code execution gives the attacker the rights of the service account on {h}",
                    ("cve", h, v["cve"]), f"same CVE; {src_txt}", bound, lik_expo, crit)
            elif cls == "remote_privesc" and remote:
                add(e, "E", f"Unauthenticated take-over of the domain controller secure channel: {tag}", ("cve", h, v["cve"]),
                    f"{v['cve']} on {v['service']}; {src_txt}", bound, lik_expo, crit)
                add(e, "S", f"Attacker impersonates a domain account to {h} without a password: {tag}", ("cve", h, v["cve"]),
                    f"{v['cve']}; {src_txt}", bound, lik_expo, crit)
            elif cls == "auth_bypass" and remote:
                add(e, "S", f"Login without the password: {tag}", ("cve", h, v["cve"]),
                    f"{v['cve']} on {v['service']} port {svc_port}; {src_txt}", bound, lik_expo, crit)
            elif cls in ("file_read", "info_leak") and remote:
                add(e, "I", f"Disclosure of files or account names through {tag}", ("cve", h, v["cve"]),
                    f"{v['cve']}; {src_txt}", bound, lik_expo, crit)
            elif cls in ("lpe", "local_other"):
                foothold = expo != "none" or trusts_in or any(
                    s.get("entry_host") == h for s in net.scenarios)
                if foothold:
                    add(e, "E", f"A local user becomes root on {h}: {tag}", ("cve", h, v["cve"]),
                        f"local {v['service']} component; the host can be reached ({expo}) or entered through a trust/scenario",
                        bound, max(lik_expo, 1), crit)
        for m in host.get("misconfigurations", []):
            if expo != "none" or any(s.get("entry_host") == h for s in net.scenarios):
                add(e, "S", f"{m['description']} on {h} lets anyone log in ({m['id']})", ("mc", m["id"]),
                    f"{m['id']} on {m['service']}; exposure {expo}", bound, max(lik_expo, 1), crit)
                add(e, "E", f"Access obtained through {m['id']} grants {m['grants']} rights on {h}", ("mc", m["id"]),
                    f"{m['id']} grants {m['grants']}", bound, max(lik_expo, 1), crit)
        for t in trusts_in:
            tz = boundary_text({net.zone_of(t["from_host"])}, host["zone"])
            add(e, "S", f"Stolen {t['type']} from {t['from_host']} lets the attacker act as a trusted client of {h} ({t['id']})",
                ("trust", t["id"]), f"trust {t['id']} usable: the holder can open {net.trust_hops(t)[0][2]} to {h}", tz, 2, crit)
            add(e, "E", f"Trust {t['id']} grants {t['grants']} rights on {h}", ("trust", t["id"]),
                f"requires {t.get('requires', 'user on source')}", tz, 2, crit)
        sensitive = [a for a in host.get("data_assets", []) if any(k in a for k in SENSITIVE)]
        if sensitive and expo != "none":
            add(e, "I", f"Sensitive data of {h} ({', '.join(sensitive)}) can be read once a service or account is compromised",
                ("data", h), f"data assets {sensitive}; exposure {expo}", bound, max(lik_expo, 1), crit)
        if expo in ("internet", "other-zone") and (crit >= 3 or expo == "internet"):
            ports = ", ".join(str(p) for p in net.listening(h).values())
            add(e, "D", f"Flooding or crashing the services of {h} (ports {ports}) makes it unavailable", ("avail", h),
                f"exposure {expo} and criticality {crit}", bound, lik_expo, crit)
        if crit >= 3 and "logging" not in host["role"].lower() and not net.logs_forwarded(h):
            add(e, "R", f"Actions on {h} cannot be attributed: no permitted path to the central log server",
                ("nolog", h), "no firewall rule allows h to reach the log server (port 5044)", "none", 2, crit)
        if "logging" in host["role"].lower():
            add(e, "T", f"Audit logs on {h} can be altered or deleted by an attacker who owns the host", ("data", h),
                "central log server holds audit-logs; its Log4j2 CVE is on the attack surface", bound, max(lik_expo, 1), crit)

    # ---------------- external entities ----------------
    for e in els:
        if e["kind"] != "external":
            continue
        flows = [f for f in els if f["kind"] == "flow" and f["src"] == e["id"]]
        for f in flows:
            dst = net.hosts[f["dst"]]
            add(e, "S", f"An attacker pretends to be {e['name']} towards {f['dst']} ({f['id']}, {f['protocol']})",
                ("flow", e["id"], f["dst"], 0), f"flow {f['id']} originates in an untrusted zone and is not tied to a verified identity",
                f"internet -> {dst['zone']}", 3, dst["criticality"])
            add(e, "R", f"{e['name']} can deny having sent the data of {f['id']} ({f['data']})", ("nolog", e["id"]),
                "no non-repudiation mechanism is declared for external entities", f"internet -> {dst['zone']}", 2, dst["criticality"])

    # ---------------- data flows ----------------
    for f in [x for x in els if x["kind"] == "flow"]:
        dz = f["dst_zone"]
        bound = boundary_text({f["src_zone"]}, dz)
        dst_h = net.hosts.get(f["dst"])
        crit = dst_h["criticality"] if dst_h else 3
        port = next((s["port"] for s in dst_h["services"] if s["port"] > 0), 0) if dst_h else 0
        label = f"{f['id']} {f['src']} -> {f['dst']} ({f['protocol']}, {f['data']})"
        if f.get("cleartext"):
            cause = ("flow", f["src"], f["dst"], port)
            add(f, "I", f"Eavesdropping on {label}", cause, f"protocol {f['protocol']} carries no TLS in the data (assumption R3)",
                bound, 2 if f["src_zone"] != dz else 1, crit)
            add(f, "T", f"Modification of messages in transit on {label}", cause, f"protocol {f['protocol']} has no integrity protection",
                bound, 2 if f["src_zone"] != dz else 1, crit)
        if f["src_zone"] == "internet":
            add(f, "D", f"Flooding {label} from the Internet", ("avail", f["dst"]), "flow is open to anonymous clients", bound, 3, crit)
        if not f["documented"]:
            add(f, "E", f"Permitted flow {f['id']} ({f['src']} -> {f['dst']}) is missing from the flow inventory and bypasses the "
                        "intended path, so nobody monitors or reviews it",
                ("flow", f["src"], f["dst"], f["ports"][0]), f"firewall rule {f['rule']} allows it", bound, 3, crit)

    # ---------------- trust relations as credential flows ----------------
    for t in [x for x in els if x["kind"] == "trust"]:
        if not t["usable"]:
            continue
        dst_h = net.hosts[t["dst"]]
        bound = boundary_text({t["src_zone"]}, t["dst_zone"])
        add(t, "S", f"Credential {t['protocol']} stored on {t['src']} is replayed against {t['dst']} ({t['id']})", ("trust", t["id"]),
            f"the holder can reach {t['dst']}; requires {t['requires']}", bound, 2, dst_h["criticality"])
        add(t, "E", f"{t['id']} gives {t['grants']} rights on {t['dst']} to whoever controls {t['src']}", ("trust", t["id"]),
            f"grants {t['grants']}", bound, 2, dst_h["criticality"])

    for i, r in enumerate(rows, 1):
        r["id"] = f"TH{i:03d}"
    return rows


def main():
    net, _n, _w = load_network()
    kb = load_kb()
    rows = enumerate_threats(net, kb)
    OUT.mkdir(parents=True, exist_ok=True)
    cols = ["id", "element_id", "element", "element_type", "zone", "stride", "stride_name", "violated_property", "description",
            "trust_boundary_crossed", "cause", "feasibility_evidence", "likelihood", "impact", "severity", "mitigations"]
    with open(OUT / "threat_table.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    by_cat = Counter(r["stride"] for r in rows)
    by_el = Counter(r["element_type"] for r in rows)
    uncovered = [r for r in rows if r["mitigations"] == "none"]
    summary = {"total": len(rows), "by_stride": {NAME[k]: by_cat.get(k, 0) for k in "STRIDE"},
               "by_element_type": dict(by_el), "elements_with_threats": len({r["element_id"] for r in rows}),
               "no_mitigation": len(uncovered),
               "no_mitigation_by_stride": dict(Counter(NAME[r["stride"]] for r in uncovered)),
               "top": sorted(rows, key=lambda r: (-r["severity"], r["id"]))[:12]}
    (OUT / "threat_summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print(f"STRIDE: {len(rows)} threats on {summary['elements_with_threats']} elements; by category {summary['by_stride']}")
    print(f"  without any mitigation in the catalogue: {len(uncovered)}")


if __name__ == "__main__":
    main()
