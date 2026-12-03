"""Vulnerability knowledge: CVSS 3.1 maths, exploit classification, offline KB and NVD cache loading.

Provenance: a value comes either from an NVD record downloaded by fetch_libs.py (data/libs/nvd/<CVE>.json,
source 'nvd') or from the offline knowledge base data/cve_kb.json (source 'kb-offline', NOT verified against NVD).
Every record carries its source so the report can state it.
"""
from __future__ import annotations

import json
import math
from pathlib import Path

from model import DATA, LIBS

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC = {"L": 0.77, "H": 0.44}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
MAX_EXPLOITABILITY = 8.22 * 0.85 * 0.77 * 0.85 * 0.85     # 3.887


def parse_vector(vec):
    parts = vec.split("/")
    if not parts[0].startswith("CVSS:3"):
        raise ValueError(f"not a CVSS v3 vector: {vec}")
    d = dict(p.split(":") for p in parts[1:])
    for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"):
        if k not in d:
            raise ValueError(f"vector {vec} lacks metric {k}")
    return d


def roundup(x):
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def exploitability(vec):
    m = parse_vector(vec)
    pr = (PR_C if m["S"] == "C" else PR_U)[m["PR"]]
    return 8.22 * AV[m["AV"]] * AC[m["AC"]] * pr * UI[m["UI"]]


def base_score(vec):
    m = parse_vector(vec)
    iss = 1 - (1 - CIA[m["C"]]) * (1 - CIA[m["I"]]) * (1 - CIA[m["A"]])
    imp = 6.42 * iss if m["S"] == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    if imp <= 0:
        return 0.0
    e = exploitability(vec)
    return roundup(min(imp + e, 10)) if m["S"] == "U" else roundup(min(1.08 * (imp + e), 10))


RULES = [  # (class, phrases that identify it in the NVD summary)
    ("rce", ("remote code execution", "command shell", "execute arbitrary code", "execute arbitrary commands",
             "code execution", "command execution", "opens a shell")),
    ("remote_privesc", ("elevation of privilege",)),
    ("auth_bypass", ("authentication bypass", "bypass authentication", "without knowing the password")),
    ("file_read", ("file read", "read arbitrary files", "path traversal", "directory traversal", "arbitrary local file")),
    ("info_leak", ("enumeration",)),
]


def classify(summary, vector):
    """Exploit class from the NVD summary and the CVSS attack vector (first matching rule wins).

    lpe = local privilege escalation; rce; remote_privesc; auth_bypass; file_read; info_leak.
    A local attack vector never counts as remote, whatever the text says.
    """
    text = summary.lower()
    av = parse_vector(vector)["AV"]
    if av == "L":
        return "lpe" if "privilege" in text else "local_other"
    for cls, needles in RULES:
        if any(n in text for n in needles):
            return cls
    return "unknown"


def parse_nvd_cve(doc):
    """Parse one NVD CVE API 2.0 response (the document returned for ?cveId=...)."""
    vulns = doc.get("vulnerabilities") or []
    if not vulns:
        raise ValueError("NVD document has no 'vulnerabilities' entry")
    cve = vulns[0]["cve"]
    out = {"id": cve["id"], "summary": "", "vector": None, "base_score": None, "cwe": []}
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            out["summary"] = d["value"]
            break
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30"):
        if metrics.get(key):
            # Primary score first; when NVD marks none as Primary (e.g. CVE-2020-1472), prefer NVD's own
            # assessment over a vendor (CNA) score, and only then take the first entry.
            prim = (next((m for m in metrics[key] if m.get("type") == "Primary"), None)
                    or next((m for m in metrics[key] if m.get("source") == "nvd@nist.gov"), None)
                    or metrics[key][0])
            out["vector"] = prim["cvssData"]["vectorString"]
            out["base_score"] = prim["cvssData"]["baseScore"]
            break
    cwes = []
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            if d.get("lang") == "en" and d["value"] not in cwes:
                cwes.append(d["value"])
    out["cwe"] = cwes
    return out


def load_kb(nvd_dir=None):
    """Return {cve: record, '_meta': {...}}. NVD cache files override the offline KB entry by entry."""
    raw = json.loads((DATA / "cve_kb.json").read_text(encoding="utf-8"))
    meta = raw.pop("_meta", {})
    kb = {}
    for cve, rec in raw.items():
        r = dict(rec)
        r["id"] = cve
        r["source"] = "kb-offline"
        kb[cve] = r
    nvd_dir = Path(nvd_dir) if nvd_dir else LIBS / "nvd"
    n_nvd = 0
    if nvd_dir.is_dir():
        for f in sorted(nvd_dir.glob("CVE-*.json")):
            try:
                rec = parse_nvd_cve(json.loads(f.read_text(encoding="utf-8")))
            except (ValueError, KeyError, json.JSONDecodeError):
                continue
            base = kb.get(rec["id"], {"id": rec["id"]})
            for k in ("summary", "vector", "base_score"):
                if rec.get(k):
                    base[k] = rec[k]
            if rec["cwe"]:
                base["cwe"] = rec["cwe"]
                base["cwe_confidence"] = "nvd"
            base["source"] = "nvd"
            kb[rec["id"]] = base
            n_nvd += 1
    for rec in kb.values():
        if rec.get("vector"):
            v = parse_vector(rec["vector"])
            rec["exploitability"] = exploitability(rec["vector"])
            rec["computed_score"] = base_score(rec["vector"])
            rec["av"], rec["pr"], rec["ac"] = v["AV"], v["PR"], v["AC"]
            rec["impact_c"], rec["impact_i"], rec["impact_a"] = v["C"], v["I"], v["A"]
            rec["exploit_class"] = classify(rec.get("summary", ""), rec["vector"])
    kb["_meta"] = dict(meta, nvd_records=n_nvd)
    return kb
