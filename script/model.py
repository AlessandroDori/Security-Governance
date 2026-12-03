"""Shared system model for the ACME Retail threat-modeling pipeline.

* strict loading and validation of network.json (numbered, located error messages)
* documented assumptions that (optionally) modify the model - every change is an explicit record
* firewall / reachability semantics shared by LOADER, STRIDE, AG and MITIGATE
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
OUT = ROOT / "output"
LIBS = DATA / "libs"

INTERNET = "INTERNET"          # pseudo host standing for "any external address"
PRIV = {"none": 0, "user": 1, "root": 2}

# Ports a trust relation can use, by credential type. Used to decide whether a trust is *usable*:
# the credential holder must be able to open one of these ports towards the target.
TRUST_PORTS = {
    "ssh-key": [22], "backup-agent-credentials": [22], "ci-deploy-key": [22], "runner-token": [443],
    "cached-domain-admin-credentials": [445, 389], "domain-admin": [445, 22],
    "db-credentials-in-config": [3306, 5432],
}


class LoaderError(Exception):
    """Raised when the input cannot be used. `.messages` lists every problem found."""

    def __init__(self, messages):
        self.messages = list(messages)
        super().__init__("\n".join(self.messages))


# --------------------------------------------------------------------------- #
# Loading + validation
# --------------------------------------------------------------------------- #
def read_json(path):
    path = Path(path)
    if not path.exists():
        raise LoaderError([f"E000 file not found: {path}"])
    text = path.read_text(encoding="utf-8")
    if not text.strip():
        raise LoaderError([f"E000 file is empty: {path}"])
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise LoaderError([f"E001 malformed JSON in {path.name}: {exc.msg} (line {exc.lineno}, column {exc.colno})"])


def _is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def validate(raw):
    """Return (errors, warnings). Any error makes the model unusable."""
    errs, warns = [], []

    def err(code, where, msg):
        errs.append(f"{code} {where}: {msg}")

    def warn(code, where, msg):
        warns.append(f"{code} {where}: {msg}")

    if not isinstance(raw, dict):
        return ["E010 <root>: top-level value must be a JSON object"], warns
    for key in ("network", "goals", "attacker_scenarios"):
        if key not in raw:
            err("E011", "<root>", f"missing required key '{key}'")
    net = raw.get("network")
    if not isinstance(net, dict):
        err("E011", "network", "must be an object")
        return errs, warns
    for key in ("zones", "hosts", "firewall_rules", "trust_relations", "data_flows", "mitigations"):
        if not isinstance(net.get(key), list):
            err("E012", f"network.{key}", "missing or not a list")
    if errs:
        return errs, warns

    zone_ids = set()
    for i, z in enumerate(net["zones"]):
        w = f"network.zones[{i}]"
        if not isinstance(z, dict) or "id" not in z:
            err("E020", w, "zone needs an 'id'")
            continue
        if z["id"] in zone_ids:
            err("E021", w, f"duplicate zone id '{z['id']}'")
        zone_ids.add(z["id"])
        if not isinstance(z.get("trusted"), bool):
            err("E022", w, "'trusted' must be true/false")

    host_ids, cves, misconf, host_zone = set(), set(), {}, {}
    for i, h in enumerate(net["hosts"]):
        w = f"network.hosts[{i}]"
        if not isinstance(h, dict) or "id" not in h:
            err("E030", w, "host needs an 'id'")
            continue
        hid = h["id"]
        w = f"host {hid}"
        if hid in host_ids:
            err("E031", w, "duplicate host id")
        host_ids.add(hid)
        host_zone[hid] = h.get("zone")
        if h.get("zone") not in zone_ids:
            err("E032", w, f"unknown zone '{h.get('zone')}' (known: {sorted(zone_ids)})")
        crit = h.get("criticality")
        if not _is_int(crit) or not 1 <= crit <= 5:
            err("E033", w, f"criticality must be an integer 1..5, got {crit!r}")
        if not isinstance(h.get("services"), list) or not h.get("services"):
            err("E034", w, "services must be a non-empty list")
            continue
        names = {}
        for j, s in enumerate(h["services"]):
            sw = f"{w}.services[{j}]"
            if not isinstance(s, dict) or not {"name", "port"} <= set(s):
                err("E035", sw, "service needs 'name' and 'port'")
                continue
            if not _is_int(s["port"]) or not 0 <= s["port"] <= 65535:
                err("E036", sw, f"port must be an integer 0..65535, got {s['port']!r}")
            names[s["name"]] = s["port"]
        for j, v in enumerate(h.get("vulnerabilities", [])):
            vw = f"{w}.vulnerabilities[{j}]"
            if not isinstance(v, dict) or "cve" not in v or "service" not in v:
                err("E037", vw, "vulnerability needs 'cve' and 'service'")
                continue
            if not str(v["cve"]).startswith("CVE-"):
                err("E038", vw, f"malformed CVE id '{v['cve']}'")
            if v["service"] not in names:
                err("E039", vw, f"service '{v['service']}' is not defined on this host (has {sorted(names)})")
            cves.add((hid, v["cve"]))
        for j, m in enumerate(h.get("misconfigurations", [])):
            mw = f"{w}.misconfigurations[{j}]"
            if not isinstance(m, dict) or not {"id", "description", "service", "grants"} <= set(m):
                err("E040", mw, "misconfiguration needs id, description, service, grants")
                continue
            if m["service"] not in names:
                err("E041", mw, f"service '{m['service']}' not defined on host")
            if m["grants"] not in ("user", "root"):
                err("E042", mw, "grants must be 'user' or 'root'")
            misconf[m["id"]] = hid
        for j, a in enumerate(h.get("accounts", [])):
            if not isinstance(a, dict) or a.get("privilege") not in ("user", "root"):
                err("E043", f"{w}.accounts[{j}]", "privilege must be 'user' or 'root'")

    for i, r in enumerate(net["firewall_rules"]):
        w = f"firewall_rules[{i}]"
        if not isinstance(r, dict):
            err("E050", w, "rule must be an object")
            continue
        for side in ("src", "dst"):
            z, h = r.get(f"{side}_zone"), r.get(f"{side}_host")
            if z not in zone_ids:
                err("E051", w, f"unknown {side}_zone '{z}'")
            if h != "*" and h not in host_ids:
                err("E052", w, f"unknown {side}_host '{h}'")
            elif h != "*" and host_zone.get(h) != z:
                err("E053", w, f"{side}_host {h} belongs to zone '{host_zone.get(h)}', not '{z}'")
        if r.get("action") not in ("allow", "deny"):
            err("E054", w, f"action must be allow/deny, got {r.get('action')!r}")
        ports = r.get("ports")
        if not isinstance(ports, list) or not ports or not all(_is_int(p) and 0 < p <= 65535 for p in ports):
            err("E055", w, f"ports must be a non-empty list of integers 1..65535, got {ports!r}")

    trust_ids = set()
    for i, t in enumerate(net["trust_relations"]):
        w = f"trust_relations[{i}]"
        if t.get("id") in trust_ids:
            err("E060", w, f"duplicate trust id {t.get('id')}")
        trust_ids.add(t.get("id"))
        for side in ("from_host", "to_host"):
            if t.get(side) not in host_ids:
                err("E061", w, f"unknown {side} '{t.get(side)}'")
        if t.get("grants") not in ("user", "root"):
            err("E062", w, "grants must be 'user' or 'root'")

    flow_ids = set()
    for i, f in enumerate(net["data_flows"]):
        w = f"data_flows[{i}]"
        if f.get("id") in flow_ids:
            err("E070", w, f"duplicate flow id {f.get('id')}")
        flow_ids.add(f.get("id"))
        for side in ("src", "dst"):
            e = f.get(side)
            if e not in host_ids and not str(e).startswith("ext-"):
                err("E071", w, f"{side} '{e}' is neither a host nor an 'ext-*' external entity")
        if not f.get("protocol"):
            err("E072", w, "missing protocol")

    mit_ids, total = set(), 0
    for i, m in enumerate(net["mitigations"]):
        w = f"mitigations[{i}]"
        if m.get("id") in mit_ids:
            err("E080", w, f"duplicate mitigation id {m.get('id')}")
        mit_ids.add(m.get("id"))
        if not _is_int(m.get("cost")) or m["cost"] < 0:
            err("E081", w, f"cost must be a non-negative integer, got {m.get('cost')!r}")
        else:
            total += m["cost"]
        typ = m.get("type")
        if typ not in ("patch", "block_flow", "remove_trust", "scale_time", "fix_misconfig", "detect_only"):
            err("E082", w, f"unknown mitigation type '{typ}'")
        if typ == "patch":
            for tgt in m.get("targets", []):
                if tuple(tgt) not in cves:
                    err("E083", w, f"patch target {tuple(tgt)} does not match any host vulnerability")
        if typ == "fix_misconfig":
            for tgt in m.get("targets", []):
                if tgt not in misconf:
                    err("E084", w, f"misconfiguration '{tgt}' does not exist")
        if typ == "remove_trust":
            for tid in m.get("trusts", []):
                if tid not in trust_ids:
                    err("E085", w, f"trust relation '{tid}' does not exist")
        if typ == "block_flow":
            for fl in m.get("flows", []):
                if len(fl) != 3 or not _is_int(fl[2]):
                    err("E086", w, f"flow {fl!r} must be [src, dst, port]")
                    continue
                for spec in fl[:2]:
                    if spec not in host_ids and spec not in zone_ids:
                        err("E087", w, f"flow endpoint '{spec}' is neither a host nor a zone")
        if typ == "scale_time" and not isinstance(m.get("factor"), (int, float)):
            err("E088", w, "scale_time needs a numeric 'factor'")
    if "total_mitigation_cost" in raw and raw["total_mitigation_cost"] != total:
        warn("W090", "total_mitigation_cost", f"declared {raw['total_mitigation_cost']} but mitigations sum to {total}")

    for i, g in enumerate(raw["goals"]):
        w = f"goals[{i}]"
        if g.get("host") not in host_ids:
            err("E091", w, f"unknown goal host '{g.get('host')}'")
        if g.get("privilege") not in ("user", "root"):
            err("E092", w, "privilege must be 'user' or 'root'")
    for i, s in enumerate(raw["attacker_scenarios"]):
        w = f"attacker_scenarios[{i}]"
        if "entry_host" in s and s["entry_host"] not in host_ids:
            err("E093", w, f"unknown entry_host '{s['entry_host']}'")
        if "entry_host" not in s and s.get("entry_zone") not in zone_ids:
            err("E094", w, f"unknown entry_zone '{s.get('entry_zone')}'")
    meta = raw.get("metadata", {})
    if isinstance(meta, dict) and meta.get("hosts") not in (None, len(host_ids)):
        warn("W095", "metadata.hosts", f"declares {meta['hosts']} hosts but {len(host_ids)} are defined")
    return errs, warns


# --------------------------------------------------------------------------- #
# Documented assumptions: the only place where the input is ever modified
# --------------------------------------------------------------------------- #
def build_assumptions(raw):
    """Return (modified_raw, assumptions). The original dict is not touched."""
    mod = copy.deepcopy(raw)
    net = mod["network"]
    hosts = {h["id"]: h for h in net["hosts"]}
    rules = net["firewall_rules"]
    ma = mod.setdefault("model_assumptions", {})
    notes = []

    ma["intra_zone_default"] = "allow"
    notes.append({
        "id": "A1", "kind": "policy", "modifies_json": True,
        "title": "Traffic inside a zone is not filtered (each zone is one flat network segment)",
        "rationale": ("firewall_rules contains only inter-zone rules, yet the declared trust relations T4 (H16 to H17) "
                      "and T7 (H13 to H14) are both intra-zone and could not work if intra-zone traffic were blocked. "
                      "We therefore model zones as flat segments. This is also the pessimistic choice for a threat "
                      "model, because it never hides a path. Segmenting inside zones is not among the 18 mitigations."),
        "evidence": "trust_relations T4 and T7 connect hosts of the same zone"})

    t8 = next((t for t in net["trust_relations"] if t["id"] == "T8"), None)
    if t8:
        src, dst = hosts[t8["from_host"]], hosts[t8["to_host"]]
        covered = any(r["src_zone"] == src["zone"] and r["src_host"] in ("*", src["id"]) and
                      r["dst_zone"] == dst["zone"] and r["dst_host"] in ("*", dst["id"]) and 22 in r["ports"]
                      for r in rules)
        if not covered:
            rules.append({"src_zone": src["zone"], "src_host": src["id"], "dst_zone": dst["zone"],
                          "dst_host": dst["id"], "ports": [22], "action": "allow", "assumption": "A2"})
            notes.append({
                "id": "A2", "kind": "missing-firewall-rule", "modifies_json": True,
                "title": f"Added firewall rule {src['id']} to {dst['id']} on port 22 (needed by trust T8)",
                "rationale": ("Trust T8 states that the domain-admin credentials held on the domain controller give root on the "
                              "jump host. A credential can only be used if its holder can reach the target, but no rule allows "
                              "traffic from server-lan to mgmt on SSH (the only server-lan to mgmt rule is H27 port 3000). "
                              "Without the rule T8 would be a dead edge and the analysis would silently ignore a relation the "
                              "data declares. The rule is the minimal change that makes the data self-consistent."),
                "evidence": f"trust T8 {t8['from_host']} to {t8['to_host']}; no allow rule server-lan to mgmt on port 22"})

    if not any(s.get("entry_host") == "H11" for s in mod["attacker_scenarios"]):
        mod["attacker_scenarios"].append({"id": "S3", "name": "Phished system administrator (admin workstation)",
                                          "entry_host": "H11", "initial_privilege": "user", "assumption": "A3"})
        notes.append({
            "id": "A3", "kind": "scenario", "modifies_json": True,
            "title": "Added attacker scenario S3: user-level foothold on H11",
            "rationale": ("H11 is the admin workstation with cached domain-admin credentials (trust T6) and mitigation M12 exists "
                          "to remove them. H11 exposes no service with a known CVE, so with only S1 and S2 trust T6 could never be "
                          "exercised and M12 would look useless. A phished administrator is the textbook way to obtain that "
                          "foothold, and it is the scenario the data was clearly built around."),
            "evidence": "H11 data asset 'domain-admin-credentials-cached'; trust T6; mitigation M12"})

    proxy = next((h for h in net["hosts"] if "reverse proxy" in h["role"].lower()), None)
    if proxy:
        targets = sorted({(r["dst_host"], p) for r in rules if r["src_host"] == proxy["id"]
                          and r["dst_host"] != "*" and r["action"] == "allow" for p in r["ports"]})
        tlabel = ", ".join(f"{h}:{p}" for h, p in targets)
        if targets:
            ma["relays"] = [{"proxy": proxy["id"], "in_ports": [s["port"] for s in proxy["services"] if s["port"] > 0],
                             "targets": [list(t) for t in targets]}]
            notes.append({
                "id": "A4", "kind": "traffic-relay", "modifies_json": True,
                "title": f"{proxy['id']} ({proxy['name']}) transparently relays HTTP to {tlabel}",
                "rationale": ("A reverse proxy publishes an internal application: a client reaches the back end without "
                              "compromising the proxy. The firewall rule from the proxy to the wiki exists for that purpose and "
                              "the proxy's role says so. Without this assumption the unauthenticated Confluence RCE would be "
                              "wrongly treated as unreachable from the Internet. Note that the relay also lets corp-lan reach "
                              "the wiki even when direct access is segmented (mitigation M11)."),
                "evidence": f"role '{proxy['role']}'; firewall rule {proxy['id']} to {tlabel}"})

    ma["effect_overrides"] = {"CVE-2021-41773": "rce"}
    notes.append({
        "id": "A5", "kind": "exploit-effect", "modifies_json": True,
        "title": "CVE-2021-41773 (Apache 2.4.49) is treated as code execution, not only as file read",
        "rationale": ("In the offline knowledge base CVE-2021-41773 is confidentiality-only (path traversal); the current NVD "
                      "record (C:H/I:H/A:H, 'remote code execution' in the description) already agrees with this assumption, "
                      "which therefore matters only when the NVD records are not available. The scenario names Apache "
                      "2.4.49 among the headline vulnerabilities and the web shop is the obvious Internet entry point; the "
                      "same flaw is exploited for code execution when CGI handling is enabled, and no CGI setting is given in "
                      "the data. We take the pessimistic reading and run a sensitivity analysis with the strict NVD reading "
                      "(AG option --strict-nvd), reported in the AG section."),
        "evidence": "scenario text in the assignment; H01 is the only web-facing host with an application CVE"})

    notes += [
        {"id": "R1", "kind": "model-rule", "modifies_json": False,
         "title": "Privilege gained by a remote code execution",
         "rationale": ("The account privilege listed on the host is used (www-data, tomcat give user; SYSTEM, admin, Administrator "
                       "give root). Exception: operating-system services on Windows hosts (SMB, RDP, Print Spooler) run as SYSTEM, "
                       "so exploiting them gives root even if the inventory lists an ordinary user account."),
         "evidence": "hosts H07, H08, H10 (Windows) and H03, H04, H13 (root accounts)"},
        {"id": "R2", "kind": "model-rule", "modifies_json": False,
         "title": "Time and probability of steps without a CVSS vector",
         "rationale": ("CVE steps use the CVSS 3.1 exploitability sub-score divided by its maximum (3.887) as success "
                       "probability. Misconfigurations and trust relations have no CVSS: fixed analyst estimates are used "
                       "(default credentials 0.9, SSH password guessing without lockout 0.5, credential reuse 0.8 to 0.9)."),
         "evidence": "no CVSS exists for MC1, MC2 and T1..T9"},
        {"id": "R3", "kind": "model-rule", "modifies_json": False,
         "title": "Database protocols are treated as unencrypted",
         "rationale": ("The data flows only name MySQL and PostgreSQL; no TLS is declared. Until the owner confirms otherwise, "
                       "STRIDE assumes cleartext for HTTP, FTP, MySQL and PostgreSQL, and protected channels for HTTPS and SSH."),
         "evidence": "data_flows F2, F3, F4, F8, F10"},
        {"id": "R4", "kind": "model-rule", "modifies_json": False,
         "title": "Scope of the two 'fully patched' claims",
         "rationale": ("The assignment calls the db-zone a patched distractor, but network.json lists CVEs on H20 and H21; only "
                       "H22 (role 'HR database (fully patched)') has none. The data prevails over the summary table: H20 and "
                       "H21 are analysed with their CVEs, H22 is the distractor."),
         "evidence": "hosts H20, H21, H22"},
    ]
    return mod, notes


# --------------------------------------------------------------------------- #
# Network object
# --------------------------------------------------------------------------- #
class Network:
    def __init__(self, raw):
        self.raw = raw
        n = raw["network"]
        self.hosts = {h["id"]: h for h in n["hosts"]}
        self.zones = {z["id"]: z for z in n["zones"]}
        self.rules = n["firewall_rules"]
        self.trusts = {t["id"]: t for t in n["trust_relations"]}
        self.flows = n["data_flows"]
        self.mitigations = {m["id"]: m for m in n["mitigations"]}
        self.goals = raw["goals"]
        self.scenarios = raw["attacker_scenarios"]
        ma = raw.get("model_assumptions", {})
        self.intra_zone_allow = ma.get("intra_zone_default", "deny") == "allow"
        self.relays = ma.get("relays", [])
        self.effect_overrides = ma.get("effect_overrides", {})
        self.total_cost = sum(m["cost"] for m in self.mitigations.values())

    def zone_of(self, h):
        if h == INTERNET or str(h).startswith("ext-"):
            return "internet"
        return self.hosts[h]["zone"]

    def listening(self, h):
        """name -> port of the network-facing services (port 0 = local component such as polkit or sudo)."""
        return {s["name"]: s["port"] for s in self.hosts[h]["services"] if s["port"] > 0}

    def service_port(self, h, svc):
        for s in self.hosts[h]["services"]:
            if s["name"] == svc:
                return s["port"]
        return 0

    def max_account_priv(self, h):
        return "root" if any(a["privilege"] == "root" for a in self.hosts[h].get("accounts", [])) else "user"

    def is_windows(self, h):
        return self.hosts[h]["os"].lower().startswith("windows")

    def direct_reach(self, src, dst, port):
        """Basis ('rule:<i>' or 'intra-zone') on which src may open dst:port, else None. First matching rule wins."""
        if src == dst:
            return None
        zs, zd = self.zone_of(src), self.zone_of(dst)
        for i, r in enumerate(self.rules):
            if (r["src_zone"] == zs and r["src_host"] in ("*", src) and r["dst_zone"] == zd
                    and r["dst_host"] in ("*", dst) and port in r["ports"]):
                return f"rule:{i}" if r["action"] == "allow" else None
        if self.intra_zone_allow and zs == zd and src != INTERNET:
            return "intra-zone"
        return None

    def reach_alternatives(self, src, dst, port):
        """Alternative ways src can open dst:port; each alternative is a list of (src, dst, port) hops.
        Direct access is one hop; a transparent reverse proxy (assumption A4) adds a two-hop alternative."""
        alts = []
        if self.direct_reach(src, dst, port):
            alts.append([(src, dst, port)])
        for relay in self.relays:
            p = relay["proxy"]
            if src in (p, dst) or dst == p:
                continue
            if [dst, port] in relay["targets"]:
                for in_port in relay["in_ports"]:
                    if self.direct_reach(src, p, in_port) and self.direct_reach(p, dst, port):
                        alts.append([(src, p, in_port), (p, dst, port)])
        return alts

    def can_reach(self, src, dst, port):
        return bool(self.reach_alternatives(src, dst, port))

    def reach_ports(self, src, dst):
        """Listening ports of dst that src can open directly (port -> basis)."""
        out = {}
        for port in self.listening(dst).values():
            basis = self.direct_reach(src, dst, port)
            if basis:
                out[port] = basis
        return out

    def exposure(self, h):
        """Where can this host be attacked from? 'internet' > 'other-zone' > 'intra-zone' > 'none'."""
        ports = list(self.listening(h).values())
        if any(self.can_reach(INTERNET, h, p) for p in ports):
            return "internet"
        for other in self.hosts:
            if other != h and self.zone_of(other) != self.zone_of(h) and any(self.can_reach(other, h, p) for p in ports):
                return "other-zone"
        if ports and self.intra_zone_allow and any(o != h and self.zone_of(o) == self.zone_of(h) for o in self.hosts):
            return "intra-zone"
        return "none"

    def trust_hops(self, t):
        """Concrete (src, dst, port) hops through which trust t can be exercised."""
        ports = TRUST_PORTS.get(t["type"], [22])
        return [(t["from_host"], t["to_host"], p) for p in ports
                if self.direct_reach(t["from_host"], t["to_host"], p)]

    def logs_forwarded(self, h):
        """Can host h ship logs to the central log server (port 5044)? (host with a role 'Central logging')."""
        for lid, lh in self.hosts.items():
            if "logging" in lh["role"].lower() and lid != h:
                return any(self.direct_reach(h, lid, s["port"]) for s in lh["services"] if s["port"] > 0)
        return False


def load_network(path=None, apply_assumptions=True, strict=True):
    """Load, validate and optionally apply the documented assumptions. Returns (Network, assumptions, warnings)."""
    path = Path(path) if path else DATA / "network.json"
    raw = read_json(path)
    errs, warns = validate(raw)
    if errs and strict:
        raise LoaderError(errs)
    notes = []
    if apply_assumptions:
        raw, notes = build_assumptions(raw)
        errs2, _ = validate(raw)
        if errs2:
            raise LoaderError(["internal: assumptions produced an invalid model"] + errs2)
    return Network(raw), notes, warns
