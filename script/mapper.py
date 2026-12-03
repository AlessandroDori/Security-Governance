"""MAPPER - link every vulnerability of the network to the attack libraries.

Primary chain  CVE -> CWE (NVD) -> CAPEC (CAPEC Related_Weaknesses) -> ATT&CK technique (CAPEC taxonomy mapping)
               -> tactic (ATT&CK kill-chain phase)
Alternative    CVE or misconfiguration -> exploit class (CVSS vector + text rules) -> ATT&CK technique chosen by the
chain          technique's own definition -> tactic. Always computed: it is the only chain for misconfigurations
               and it fills the gaps whenever a hop of the primary chain is missing.

Nothing is dropped: each item gets a status (FULL / PARTIAL / NONE) and the hop where the primary chain broke.
In 'snapshot' mode (no official files in data/libs) the outputs say so explicitly.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import time
import xml.etree.ElementTree as ET
from collections import OrderedDict, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from model import INTERNET, LIBS, OUT, load_network
from vuln import load_kb

TACTICS = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence",
           "privilege-escalation", "defense-evasion", "credential-access", "discovery", "lateral-movement",
           "collection", "command-and-control", "exfiltration", "impact"]

# STRIDE tag of a technique = STRIDE category of the property it violates in the target system.
STRIDE_BY_TECHNIQUE = {"T1190": "TE", "T1210": "ET", "T1068": "E", "T1133": "SE", "T1021": "E", "T1078": "SE",
                       "T1110": "S", "T1087": "I", "T1552": "I", "T1003": "I", "T1059": "TE"}
STRIDE_BY_TACTIC = {"reconnaissance": "I", "resource-development": "", "initial-access": "E", "execution": "TE",
                    "persistence": "T", "privilege-escalation": "E", "defense-evasion": "R", "credential-access": "SI",
                    "discovery": "I", "lateral-movement": "E", "collection": "I", "command-and-control": "T",
                    "exfiltration": "I", "impact": "TD"}
STRIDE_RATIONALE = (
    "A technique takes the STRIDE category of the security property it violates in the target. Exploiting a service "
    "alters what the host runs (Tampering) and gives rights the attacker should not have (Elevation of privilege); "
    "privilege escalation is Elevation of privilege; use of stolen, default or guessed accounts is Spoofing (and "
    "Elevation of privilege when the account is privileged); account and credential discovery is Information "
    "disclosure; log clearing and tool disabling is Repudiation; impact techniques are Tampering or Denial of "
    "service. Technique-specific rules are applied first, otherwise the union over the technique's tactics. "
    "Sub-techniques inherit the tag of their parent.")


def stride_tag(tech_id, tactics):
    parent = tech_id.split(".")[0]
    tag = STRIDE_BY_TECHNIQUE.get(tech_id) or STRIDE_BY_TECHNIQUE.get(parent)
    if tag is None:
        tag = "".join(sorted({c for t in tactics for c in STRIDE_BY_TACTIC.get(t, "")}))
    return "".join(dict.fromkeys(tag))


def alternative_techniques(cls, internet_exposed, credential_theft=False):
    """Documented class -> ATT&CK technique rule table (alternative chain).

    T1190 exploit of an Internet-facing application; T1210 exploit of a remote service from inside the network;
    T1068 exploit of a vulnerability to raise privileges on the same host; T1078.001 default accounts;
    T1110.001 password guessing; T1087 account discovery; T1552 unsecured credentials.
    """
    remote = "T1190" if internet_exposed else "T1210"
    table = {"rce": [remote], "remote_privesc": [remote], "auth_bypass": [remote], "file_read": [remote],
             "lpe": ["T1068"], "info_leak": ["T1087"], "default_credentials": ["T1078.001"],
             "weak_auth": ["T1110.001"], "local_other": ["T1068"], "unknown": []}
    out = list(table.get(cls, []))
    if cls == "file_read" and credential_theft:
        out.append("T1552")
    return out


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_capec_xml(path):
    """Parse an official CAPEC XML catalogue. Returns (capec dict, version, date)."""
    root = ET.parse(path).getroot()
    capec = {}
    for el in root.iter():
        if _local(el.tag) != "Attack_Pattern" or el.attrib.get("Status") == "Deprecated":
            continue
        rec = {"name": el.attrib.get("Name", ""), "cwe": [], "attack": []}
        for child in el.iter():
            tag = _local(child.tag)
            if tag == "Related_Weakness" and child.attrib.get("CWE_ID"):
                rec["cwe"].append(f"CWE-{child.attrib['CWE_ID']}")
            elif tag == "Taxonomy_Mapping" and child.attrib.get("Taxonomy_Name", "").upper() in ("ATTACK", "ATT&CK"):
                for sub in child:
                    if _local(sub.tag) == "Entry_ID" and sub.text:
                        t = sub.text.strip()
                        rec["attack"].append(t if t.startswith("T") else f"T{t}")
        capec[f"CAPEC-{el.attrib['ID']}"] = rec
    return capec, root.attrib.get("Version"), root.attrib.get("Date")


def parse_attack_stix(path):
    """Parse an ATT&CK Enterprise STIX 2.x bundle. Returns (techniques dict, version)."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    techniques, version = {}, None
    for o in data.get("objects", []):
        t = o.get("type")
        if t == "x-mitre-collection":
            version = o.get("x_mitre_version")
        if t != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if not ext:
            continue
        tactics = [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"]
        techniques[ext["external_id"]] = {"name": o["name"], "tactics": tactics}
    return techniques, version


def load_libs(libs_dir=None, force_snapshot=False):
    libs_dir = Path(libs_dir) if libs_dir else LIBS
    snap = json.loads((libs_dir / "offline_snapshot.json").read_text(encoding="utf-8"))
    libs = {"capec": snap["capec"], "attack": snap["attack"], "cwe_names": snap["cwe_names"],
            "capec_source": "snapshot", "attack_source": "snapshot", "pins": []}
    if not force_snapshot:
        capec_files = sorted(libs_dir.glob("capec*.xml"))
        attack_files = sorted(libs_dir.glob("enterprise-attack*.json"))
        if capec_files:
            f = capec_files[-1]
            capec, ver, date = parse_capec_xml(f)
            libs.update(capec=capec, capec_source="official")
            libs["pins"].append({"library": "CAPEC", "file": f.name, "version": ver, "release_date": date,
                                 "sha256": _sha256(f), "bytes": f.stat().st_size, "patterns": len(capec)})
        if attack_files:
            f = attack_files[-1]
            attack, ver = parse_attack_stix(f)
            libs.update(attack=attack, attack_source="official")
            libs["pins"].append({"library": "ATT&CK Enterprise", "file": f.name, "version": ver,
                                 "sha256": _sha256(f), "bytes": f.stat().st_size, "techniques": len(attack)})
    libs["mode"] = ("official" if libs["capec_source"] == libs["attack_source"] == "official"
                    else "snapshot" if libs["capec_source"] == libs["attack_source"] == "snapshot" else "mixed")
    if libs["mode"] != "official":
        libs["pins"].append({"library": "offline snapshot", "file": "offline_snapshot.json",
                             "version": "hand-written, unverified", "sha256": _sha256(libs_dir / "offline_snapshot.json")})
    return libs


def misconfig_class(desc):
    d = desc.lower()
    if "default" in d:
        return "default_credentials", ["CWE-1392"]
    if "lockout" in d or "password authentication" in d:
        return "weak_auth", ["CWE-307"]
    return "unknown", []


def map_all(net, kb, libs):
    cwe_to_capec = defaultdict(list)
    for cid, rec in libs["capec"].items():
        for cwe in rec["cwe"]:
            cwe_to_capec[cwe].append(cid)
    inst = []
    for hid, h in net.hosts.items():
        for v in h.get("vulnerabilities", []):
            inst.append((v["cve"], hid, v["service"], "cve"))
        for m in h.get("misconfigurations", []):
            inst.append((m["id"], hid, m["service"], "misconfig"))
    by_id = OrderedDict()
    for vid, hid, svc, kind in inst:
        by_id.setdefault(vid, {"kind": kind, "hosts": [], "service": svc})["hosts"].append(hid)

    rows = []
    for vid, info in by_id.items():
        hosts = info["hosts"]
        row = {"id": vid, "kind": info["kind"], "hosts": ";".join(hosts),
               "zones": ";".join(sorted({net.hosts[h]["zone"] for h in hosts})), "service": info["service"]}
        if info["kind"] == "cve":
            rec = kb.get(vid)
            if rec is None:
                row.update(cvss="", exploit_class="unknown", cwe="", cwe_source="none", cwe_confidence="")
                cwes, cls = [], "unknown"
            else:
                cls, cwes = rec.get("exploit_class", "unknown"), rec.get("cwe", [])
                row.update(cvss=rec.get("base_score", ""), exploit_class=cls, cwe=";".join(cwes),
                           cwe_source=rec["source"], cwe_confidence=rec.get("cwe_confidence", ""))
        else:
            desc = next(m["description"] for m in net.hosts[hosts[0]]["misconfigurations"] if m["id"] == vid)
            cls, cwes = misconfig_class(desc)
            row.update(cvss="n/a", exploit_class=cls, cwe=";".join(cwes), cwe_source="classification rule",
                       cwe_confidence="medium")

        valid = [c for c in cwes if c.startswith("CWE-")]
        capecs = list(OrderedDict.fromkeys(c for w in valid for c in cwe_to_capec.get(w, [])))
        attack_ids = list(OrderedDict.fromkeys(t for c in capecs for t in libs["capec"][c]["attack"] if t in libs["attack"]))
        broken, reason = "", ""
        if not valid:
            broken, reason = "CWE", f"the weakness list is {cwes if cwes else 'empty'}: there is no CWE to follow"
        elif not capecs:
            broken, reason = "CAPEC", f"no CAPEC pattern lists {', '.join(valid)} as a related weakness"
        elif not attack_ids:
            broken, reason = "ATT&CK", f"{', '.join(capecs)} carry no ATT&CK mapping present in the bundle"
        status = "FULL" if not broken else ("PARTIAL" if valid else "NONE")
        tactics_primary = list(OrderedDict.fromkeys(t for a in attack_ids for t in libs["attack"][a]["tactics"]))

        port = net.service_port(hosts[0], info["service"])
        exposed = any(net.can_reach(INTERNET, h, net.service_port(h, info["service"])) for h in hosts)
        cred = any(("credential" in a or "keys" in a) for h in hosts for a in net.hosts[h].get("data_assets", []))
        alt = [t for t in alternative_techniques(cls, exposed, cred) if t in libs["attack"]]
        final = OrderedDict((t, "primary") for t in attack_ids)
        for t in alt:
            final.setdefault(t, "alternative")
        final_tactics = list(OrderedDict.fromkeys(t for a in final for t in libs["attack"][a]["tactics"]))
        stride = "".join(dict.fromkeys("".join(stride_tag(a, libs["attack"][a]["tactics"]) for a in final)))
        row.update(
            capec=";".join(capecs), capec_names=" | ".join(libs["capec"][c]["name"] for c in capecs),
            attack_primary=";".join(attack_ids),
            attack_primary_names=" | ".join(libs["attack"][a]["name"] for a in attack_ids),
            tactics_primary=";".join(tactics_primary), chain_status=status, broken_at=broken, broken_reason=reason,
            attack_alternative=";".join(alt),
            attack_alternative_names=" | ".join(libs["attack"][a]["name"] for a in alt),
            internet_exposed=exposed, final_techniques=";".join(f"{t}({s})" for t, s in final.items()),
            final_tactics=";".join(final_tactics), stride=stride, mapped_any=bool(final))
        rows.append(row)
    return rows, inst


def summarize(rows, libs):
    cves = [r for r in rows if r["kind"] == "cve"]
    mcs = [r for r in rows if r["kind"] == "misconfig"]
    pct = lambda n, d: round(100 * n / d, 1) if d else 0.0
    s = {"mode": libs["mode"], "capec_source": libs["capec_source"], "attack_source": libs["attack_source"],
         "unique_cves": len(cves), "misconfigurations": len(mcs),
         "cve_with_cwe": sum(1 for r in cves if r["broken_at"] != "CWE"),
         "cve_with_capec": sum(1 for r in cves if r["capec"]),
         "cve_full_primary_chain": sum(1 for r in cves if r["chain_status"] == "FULL"),
         "cve_mapped_any_chain": sum(1 for r in cves if r["mapped_any"]),
         "mc_full_primary_chain": sum(1 for r in mcs if r["chain_status"] == "FULL"),
         "mc_mapped_any_chain": sum(1 for r in mcs if r["mapped_any"])}
    n = len(cves)
    for k in ("cve_with_cwe", "cve_with_capec", "cve_full_primary_chain", "cve_mapped_any_chain"):
        s[k + "_pct"] = pct(s[k], n)
    s["unmapped_or_partial"] = [{"id": r["id"], "hosts": r["hosts"], "status": r["chain_status"], "broken_at": r["broken_at"],
                                 "reason": r["broken_reason"], "fallback": r["attack_alternative"]}
                                for r in rows if r["chain_status"] != "FULL"]
    s["fully_unmapped"] = [r["id"] for r in rows if not r["mapped_any"]]
    s["stride_rationale"] = STRIDE_RATIONALE
    s["pins"] = libs["pins"]
    s["cwe_sources"] = sorted({r["cwe_source"] for r in rows})
    s["generated"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return s


def heatmap(net, rows, inst, libs):
    """Tactic x zone matrix of technique instances (one per vulnerable host and technique)."""
    final = {r["id"]: [x.split("(")[0] for x in r["final_techniques"].split(";") if x] for r in rows}
    zones = [z for z in net.zones if z != "internet"]
    grid = {t: {z: 0 for z in zones} for t in TACTICS}
    tech_by_tactic = {t: set() for t in TACTICS}
    for vid, hid, _svc, _kind in inst:
        z = net.hosts[hid]["zone"]
        for tech in final.get(vid, []):
            for tac in libs["attack"][tech]["tactics"]:
                if tac in grid:
                    grid[tac][z] += 1
                    tech_by_tactic[tac].add(tech)
    return zones, grid, tech_by_tactic


def write_outputs(net, rows, inst, libs, summary, out=OUT):
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "cve_mapping.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    (out / "mapping_summary.json").write_text(json.dumps(summary, indent=1, ensure_ascii=False), encoding="utf-8")
    (out / "libs_pinned.json").write_text(json.dumps({"mode": libs["mode"], "pins": libs["pins"]}, indent=1), encoding="utf-8")
    zones, grid, tbt = heatmap(net, rows, inst, libs)
    with open(out / "attack_heatmap.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["tactic"] + zones + ["total", "distinct_techniques"])
        for t in TACTICS:
            w.writerow([t] + [grid[t][z] for z in zones] + [sum(grid[t].values()), len(tbt[t])])
    data = [[grid[t][z] for z in zones] + [sum(grid[t].values())] for t in TACTICS]
    fig, ax = plt.subplots(figsize=(8.5, 6.2))
    im = ax.imshow(data, cmap="YlOrRd", aspect="auto", vmin=0)
    ax.set_xticks(range(len(zones) + 1), labels=zones + ["total"], fontsize=9)
    ax.set_yticks(range(len(TACTICS)), labels=TACTICS, fontsize=9)
    ax.xaxis.tick_top()
    top = max(map(max, data)) or 1
    for i, row in enumerate(data):
        for j, v in enumerate(row):
            ax.text(j, i, str(v) if v else "", ha="center", va="center", fontsize=9,
                    color="white" if v >= top * 0.6 else "black")
    ax.set_title(f"ATT&CK tactics x zones: technique instances (library mode: {libs['mode']})", fontsize=10, pad=34)
    fig.colorbar(im, ax=ax, fraction=0.03)
    fig.tight_layout()
    fig.savefig(out / "attack_heatmap.png", dpi=150)
    plt.close(fig)


def main(argv=None):
    ap = argparse.ArgumentParser(description="MAPPER: CVE -> CWE -> CAPEC -> ATT&CK -> tactic")
    ap.add_argument("--network", default=None)
    ap.add_argument("--snapshot", action="store_true", help="ignore downloaded libraries, use the offline snapshot")
    ap.add_argument("--out", default=str(OUT))
    args = ap.parse_args(argv)
    t0 = time.perf_counter()
    net, _notes, _w = load_network(args.network)
    kb = load_kb()
    libs = load_libs(force_snapshot=args.snapshot)
    rows, inst = map_all(net, kb, libs)
    summary = summarize(rows, libs)
    summary["seconds"] = round(time.perf_counter() - t0, 2)
    write_outputs(net, rows, inst, libs, summary, Path(args.out))
    print(f"MAPPER mode={libs['mode']}: {summary['unique_cves']} unique CVEs + {summary['misconfigurations']} misconfigurations")
    print(f"  CWE hop {summary['cve_with_cwe']}/{summary['unique_cves']}  CAPEC hop {summary['cve_with_capec']}  "
          f"full chain {summary['cve_full_primary_chain']} ({summary['cve_full_primary_chain_pct']}%)  "
          f"mapped by any chain {summary['cve_mapped_any_chain']} ({summary['cve_mapped_any_chain_pct']}%)")
    if libs["mode"] != "official":
        print("  NOTE: official CAPEC/ATT&CK files not found in data/libs/ -> run script/fetch_libs.py for real data")


if __name__ == "__main__":
    main()
