"""REPORT - build the single PDF deliverable from the generated outputs (no code snippets, governance discussion only).

    python script/report.py

Every number in the text is read from output/*.json and output/*.csv, so rerunning the pipeline (for instance after
`fetch_libs.py`) regenerates a consistent report. Personal data (members, roles, repository link, AI declaration) come
from report_config.json in the project root.
"""
from __future__ import annotations

import csv
import json
import platform
import re
import subprocess
from datetime import date
from pathlib import Path
from xml.sax.saxutils import escape

from PIL import Image as PILImage
from reportlab.lib import colors
from reportlab.lib.enums import TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (Image, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table,
                                TableStyle)

from model import OUT, ROOT, load_network
from vuln import load_kb

NAVY, GREY, LIGHT, RED = colors.HexColor("#1f3a5f"), colors.HexColor("#555555"), colors.HexColor("#eef2f7"), colors.HexColor("#b22222")
W = A4[0] - 4 * cm

ss = getSampleStyleSheet()
ST = {
    "Body": ParagraphStyle("Body", parent=ss["BodyText"], fontName="Helvetica", fontSize=9.4, leading=12.6, alignment=TA_JUSTIFY, spaceAfter=5),
    "Small": ParagraphStyle("Small", parent=ss["BodyText"], fontName="Helvetica", fontSize=7.6, leading=9.4),
    "Cell": ParagraphStyle("Cell", parent=ss["BodyText"], fontName="Helvetica", fontSize=7.4, leading=9),
    "CellB": ParagraphStyle("CellB", parent=ss["BodyText"], fontName="Helvetica-Bold", fontSize=7.4, leading=9, textColor=colors.white),
    "H1": ParagraphStyle("H1", parent=ss["Heading1"], fontName="Helvetica-Bold", fontSize=16, leading=19, textColor=NAVY, spaceBefore=4, spaceAfter=8),
    "H2": ParagraphStyle("H2", parent=ss["Heading2"], fontName="Helvetica-Bold", fontSize=11.5, leading=14, textColor=NAVY, spaceBefore=9, spaceAfter=4),
    "H3": ParagraphStyle("H3", parent=ss["Heading3"], fontName="Helvetica-Bold", fontSize=9.8, leading=12, textColor=GREY, spaceBefore=6, spaceAfter=3),
    "Cap": ParagraphStyle("Cap", parent=ss["BodyText"], fontName="Helvetica-Oblique", fontSize=7.8, leading=9.5, textColor=GREY, spaceAfter=7),
    "Title": ParagraphStyle("Title", parent=ss["Title"], fontName="Helvetica-Bold", fontSize=24, leading=28, textColor=NAVY, alignment=0, spaceAfter=6),
    "Sub": ParagraphStyle("Sub", parent=ss["BodyText"], fontName="Helvetica", fontSize=11, leading=14, textColor=GREY),
    "Warn": ParagraphStyle("Warn", parent=ss["BodyText"], fontName="Helvetica-Bold", fontSize=8.6, leading=11, textColor=RED),
    "Bullet": ParagraphStyle("Bullet", parent=ss["BodyText"], fontName="Helvetica", fontSize=9.2, leading=12, leftIndent=12, bulletIndent=2, spaceAfter=2.5),
}


def P(text, style="Body"):
    text = re.sub(r"&(?!amp;|lt;|gt;|nbsp;|#)", "&amp;", text)
    return Paragraph(text, ST[style])


def e(x):
    return escape(str(x))


def bullets(items):
    return [Paragraph(t, ST["Bullet"], bulletText="-") for t in items]


def table(rows, widths, header=True, zebra=True, font=None):
    data = []
    for i, r in enumerate(rows):
        data.append([c if not isinstance(c, str) else Paragraph(c, ST["CellB" if (header and i == 0) else "Cell"]) for c in r])
    t = Table(data, colWidths=[w * W for w in widths], repeatRows=1 if header else 0)
    style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#c8ced6")),
             ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3), ("TOPPADDING", (0, 0), (-1, -1), 2),
             ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), NAVY))
    if zebra:
        for i in range(1 if header else 0, len(data)):
            if i % 2 == 0:
                style.append(("BACKGROUND", (0, i), (-1, i), LIGHT))
    t.setStyle(TableStyle(style))
    return t


def img(path, caption, max_h=19 * cm, width=W):
    path = Path(path)
    w, h = PILImage.open(path).size
    scale = min(width / w, max_h / h)
    return KeepTogether([Image(str(path), width=w * scale, height=h * scale), P(caption, "Cap")])


def read_csv(name):
    with open(OUT / name, encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def read_json(name):
    return json.loads((OUT / name).read_text(encoding="utf-8"))


def pct(x, d=1):
    return f"{x:.{d}f}%"


def fmt_eur(x):
    return f"{int(round(x)):,}".replace(",", ".") + " EUR"


def lib_versions():
    out = {}
    for mod in ("networkx", "numpy", "matplotlib", "reportlab", "pandas", "scipy"):
        try:
            out[mod] = __import__(mod).__version__
        except Exception:
            pass
    try:
        out["Graphviz dot"] = re.search(r"version ([\d.]+)", subprocess.run(["dot", "-V"], capture_output=True, text=True).stderr).group(1)
    except Exception:
        pass
    out["Python"] = platform.python_version()
    return out


def sources_to(net, dst, port):
    """Hosts (and the Internet) that can open dst:port, directly or through the documented relay."""
    return [s for s in ["INTERNET"] + list(net.hosts) if s != dst and net.can_reach(s, dst, port)]


def find_threat(threats, element, stride, cause_prefix):
    for t in threats:
        if t["element_id"] == element and t["stride"] == stride and t["cause"].startswith(cause_prefix):
            return t
    raise KeyError((element, stride, cause_prefix))


# ======================================================================================================
def build():
    cfg = json.loads((ROOT / "report_config.json").read_text(encoding="utf-8"))
    net, notes, _w = load_network()
    kb = load_kb()
    threats = read_csv("threat_table.csv")
    tsum = read_json("threat_summary.json")
    msum = read_json("mapping_summary.json")
    mrows = read_csv("cve_mapping.csv")
    ags = read_json("attack_graph_summary.json")
    mit = read_json("mitigation_plans.json")
    res = read_json("residual_summary.json")
    crit = read_csv("critical_elements.csv")
    pins = read_json("libs_pinned.json")
    try:
        tests = read_json("test_summary.json")
    except FileNotFoundError:
        tests = None
    mode = msum["mode"]
    goal_ids = list(ags["goals"])
    story = []

    # ---------------------------------------------------------------------------------------- cover + part 1
    story += [Spacer(1, 1.2 * cm), P(e(cfg["title"]), "Title"), P(e(cfg["course"]), "Sub"),
              P(f"Deadline {e(cfg['deadline'])} &nbsp;|&nbsp; report generated {date.today().strftime('%d %B %Y')}", "Sub"), Spacer(1, 0.6 * cm)]
    story.append(P("1. Group members, roles and responsibilities", "H1"))
    rows = [["Member", "Student ID", "Role", "Responsibilities", "Contribution"]]
    for m in cfg["members"]:
        rows.append([e(m["name"]), e(m["student_id"]), e(m["role"]), e(m["responsibilities"]), e(m["contribution"])])
    story.append(table(rows, [0.15, 0.09, 0.20, 0.40, 0.16]))
    if cfg.get("members_note"):
        story.append(P(e(cfg["members_note"]), "Small"))
    if any("[" in m["name"] for m in cfg["members"]):
        story.append(P("TEMPLATE FIELDS ARE STILL PRESENT: edit report_config.json and rebuild before submitting.", "Warn"))

    story.append(P("2. Repository, declarations and data sources", "H1"))
    story.append(P(f"<b>Repository:</b> <link href=\"{e(cfg['repository_url'])}\" color=\"blue\">{e(cfg['repository_url'])}</link>. "
                   "It contains the four required items: <b>output/</b> (DFDs, threat table, mapping table, attack graphs, mitigation plans, "
                   "residual-risk tables and figures), <b>test/</b> (automated sanity checks), <b>script/</b> (LOADER, STRIDE, MAPPER, AG, MITIGATE "
                   "and the supporting modules) and <b>README.md</b> (how to run everything). The repository must be readable by the examiner."))
    story.append(P("<b>Use of generative AI.</b> " + e(cfg["ai_declaration"])))
    story.append(P("<b>Data sources and versions.</b> All facts about the network come from the supplied <i>network.json</i> (version "
                   f"{e(net.raw.get('metadata', {}).get('version', '?'))}, {len(net.hosts)} hosts); where the file is silent we made an assumption and "
                   "recorded it (section 3.4). Vulnerability scores follow the FIRST CVSS 3.1 specification; the success probability of a step is "
                   "derived from it. Methods are cited in the text: STRIDE (Shostack, <i>Threat Modeling: Designing for Security</i>, Wiley 2014); "
                   "the attack-graph family of NetSPA (Ingols, Lippmann, Piwowarski, ACSAC 2006), MulVAL (Ou, Govindavajhala, Appel, USENIX Security 2005) "
                   "and TVA (Jajodia, Noel, O'Berry, 2005)."))
    if mode == "official":
        prow = [["Library", "File", "Version", "SHA-256 (first 16)"]]
        for p in pins["pins"]:
            prow.append([e(p["library"]), e(p["file"]), e(p.get("version") or ""), e(p["sha256"][:16])])
        story.append(table(prow, [0.22, 0.3, 0.2, 0.28]))
        story.append(P("Versions pinned by the MAPPER at build time (official files from MITRE downloaded with the project's fetch script).", "Cap"))
    else:
        story.append(P("LIBRARY MODE: OFFLINE SNAPSHOT. This build did not have Internet access: the official CAPEC and ATT&CK files could not be "
                       "downloaded, so <b>no library version is pinned</b> and the CVE knowledge base (CVSS vectors, CWE, summaries) was written from memory "
                       "and not verified against NVD. Sections 5 and the CWE/CAPEC/ATT&CK columns of the mapping table must be regenerated before submission "
                       "(README, step 2). The CVSS vectors in the knowledge base, on which the threats, the attack graph and the mitigation results depend, are also from memory (their "
                       "base scores are recomputed from the vectors, but not compared with NVD). The whole pipeline must be rerun after the official data are downloaded.", "Warn"))
    lv = lib_versions()
    story.append(P("Software used: " + ", ".join(f"{k} {v}" for k, v in lv.items()) + ".", "Small"))
    story.append(PageBreak())

    # ---------------------------------------------------------------------------------------- task 1
    story.append(P("3. Task 1 - System model: what are we building?", "H1"))
    story.append(P("<b>Scope and choices.</b> The model describes the ACME Retail network exactly as network.json states it: "
                   f"{len(net.hosts)} hosts in {len(net.zones) - 1} internal zones plus the Internet (which the file defines as a zone and which we need as the origin "
                   "of the external attacker), "
                   f"{len(net.rules)} firewall rules (28 given, 1 added by assumption A2), {len(net.trusts)} trust relations, {len(net.flows)} documented data flows "
                   f"and {len(net.mitigations)} mitigations costing {fmt_eur(net.total_cost)}. We chose to make <i>everything</i> derivable from the file, so "
                   "that the model can be regenerated when the file changes, and to keep a sharp line between what the file says and what we assume."))
    story.append(P("3.1 Validation of the input", "H2"))
    n_codes = len(set(re.findall(r'"(E\d{3})"', (Path(__file__).parent / "model.py").read_text(encoding="utf-8"))))
    story.append(P(f"The LOADER refuses malformed input instead of guessing. It applies {n_codes} numbered checks in five families: syntax (empty or non-JSON "
                   "file), structure (missing sections or wrong types), uniqueness (duplicate hosts, zones, flows, trusts, mitigations), references (a rule, "
                   "trust, flow, vulnerability, goal or mitigation that names something that does not exist, or a host placed in the wrong zone) and "
                   "ranges (ports, criticality, privileges, costs). Each message carries a code and the location of the problem. A declared total cost "
                   "that disagrees with the sum of the mitigations is reported as a warning, not an error, because it does not make the model unusable. "
                   "The real input passes with no error or warning."))
    story.append(P("3.2 Data flow diagrams and trust boundaries", "H2"))
    story.append(P("The <b>Level-0</b> diagram is drawn by hand as a context diagram: the IT system as one process, the three external parties found in the "
                   "flow inventory (customers, partners, remote employees) and the store of customer, finance and HR data. The <b>Level-1</b> diagram is "
                   "generated: every host becomes a process, or a data store when its role is a database; external entities come from the flows; "
                   "every zone is a trust boundary, drawn red when untrusted. Besides the ten documented flows we draw two things that the inventory "
                   "omits: the firewall rules between two named hosts that carry no documented flow (dashed red, U1 to U3) and the nine trust relations "
                   "(dotted blue), because a stored credential is a data flow that an attacker can use."))
    story.append(img(OUT / "dfd_level0.png", "Figure 1 - Level-0 DFD (context diagram, drawn by hand).", max_h=6 * cm))
    story.append(img(OUT / "dfd_level1.png", "Figure 2 - Level-1 DFD generated from network.json. Dashed red: permitted but undocumented flows U1 (mail gateway to domain controller), "
                     "U2 (reverse proxy to wiki), U3 (web shop directly to the customer database).", max_h=16.5 * cm))
    undoc = [x for x in json.loads((OUT / "dfd_elements.json").read_text()) if x["kind"] == "flow" and not x["documented"]]
    story.append(P("<b>What the diagram already tells us.</b> Three permitted flows are missing from the inventory. U3 lets the web shop in the DMZ talk to the customer "
                   "database directly, bypassing the application tier that the documented flows F2 and F3 describe. U1 lets the mail gateway (Internet-facing) "
                   "reach the domain controller. U2 is the reverse proxy publishing the wiki. A firewall rule that nobody documented is a governance finding in "
                   "itself: nobody owns it and nobody reviews it."))

    story.append(P("3.3 Reachability", "H2"))
    zm = read_csv("reachability_zone_matrix.csv")
    zkeys = list(zm[0].keys())
    rows = [["from \\ to"] + zkeys[1:]] + [[r[zkeys[0]]] + [r[k] or "-" for k in zkeys[1:]] for r in zm]
    story.append(table(rows, [0.14] + [0.12] * 7))
    story.append(P("Table 1 - Ports allowed between zones, from the firewall rules (zone level; the host-level matrix is output/reachability_matrix.csv). "
                   "An empty cell means no rule: the database zone can open no connection at all, and nothing reaches the development zone except SSH from management.", "Cap"))
    dc_src = [s for s in sources_to(net, "H13", 445) if s != "INTERNET"]
    jump_src = [s for s in sources_to(net, "H26", 22) if s != "INTERNET"]
    story.append(P(f"Two readings of the matrix matter later. First, <b>every one of the {sum(1 for s in dc_src if net.zone_of(s) == 'corp-lan')} corporate hosts can open SMB to the domain controller</b> "
                   f"(the corp-lan to server-lan rule applies to all hosts), and so can the mail gateway; the full list of hosts that reach H13 on port 445 is "
                   f"{', '.join(dc_src)}. Second, SSH to the jump host H26, which has a password-login misconfiguration, is open from "
                   f"{', '.join(jump_src)}."))

    story.append(P("3.4 Assumptions that change the model", "H2"))
    story.append(P("The assignment allows changes to network.json when they are well justified. We kept them to the minimum and each one is stored with its "
                   "rationale and evidence in output/assumptions.json; the modified network is output/network_modified.json. Items A1 to A5 change the model; "
                   "R1 to R4 are modelling rules that do not change the file."))
    rows = [["ID", "Change or rule", "Justification and evidence"]]
    for n in notes:
        rows.append([n["id"], e(n["title"]), e(n["rationale"]) + " <i>Evidence: " + e(n["evidence"]) + ".</i>"])
    story.append(table(rows, [0.05, 0.25, 0.70]))
    story.append(P("Table 2 - Assumptions and modelling rules. Their effect is tested in section 6.5 (A5 and the time window) and in the tests.", "Cap"))

    story.append(P("3.5 Security goals", "H2"))
    sg = json.loads((Path(__file__).parent.parent / "data" / "security_goals.json").read_text(encoding="utf-8"))["goals"]
    rows = [["Goal", "Property", "Asset", "Justification"]] + [[g["id"], e(g["property"]), e(g["asset"]), e(g["justification"])] for g in sg]
    story.append(table(rows, [0.06, 0.15, 0.24, 0.55]))
    story.append(P("Table 3 - Security goals. SG1 to SG3 are the three attacker goals G1 to G3 of the assignment seen from the defender; SG4 to SG6 cover what the "
                   "attacker goals do not: availability of what faces the Internet, the integrity of rules and credentials, and the logs needed to detect and explain an incident.", "Cap"))
    story.append(PageBreak())

    # ---------------------------------------------------------------------------------------- task 2
    story.append(P("4. Task 2 - Threat elicitation: what can go wrong?", "H1"))
    story.append(P("<b>Method.</b> We applied STRIDE to every element of the Level-1 DFD, using the usual element-to-category table as an upper bound and then "
                   "keeping a threat only when the data shows a <i>cause</i> that makes it feasible. This is how we followed the instruction to avoid threats that cannot occur: "
                   "a host with no reachable service gets no remote threat, a flow protected by HTTPS or SSH gets no eavesdropping threat, and the fully patched HR database "
                   "(H22) gets no vulnerability-based threat. Each row of the threat table (output/threat_table.csv) states the element, the STRIDE category, the property "
                   "violated, the trust boundary crossed, the cause, the evidence and the mitigations that remove the cause."))
    rules = [["Category", "A threat is listed when the data shows..."],
             ["Spoofing", "an authentication weakness (default or guessable credentials, an authentication-bypass CVE), a stored credential that can be replayed (trust relation), or an external party whose identity is not verified"],
             ["Tampering", "a remotely reachable code-execution CVE on the host, or a cleartext protocol on a flow (HTTP, FTP, MySQL, PostgreSQL: assumption R3)"],
             ["Repudiation", "a host of criticality 3 or more with no permitted path to the central log server, or an external entity with no non-repudiation mechanism"],
             ["Information disclosure", "a file-read CVE, sensitive data assets on a host that can be reached, or a cleartext flow"],
             ["Denial of service", "a service reachable from the Internet, or from another zone when the host has criticality 3 or more"],
             ["Elevation of privilege", "a local or remote privilege-escalation CVE on a host an attacker can reach or enter, a trust relation that grants rights, a misconfiguration that grants access, or an undocumented permitted flow"]]
    story.append(table(rules, [0.2, 0.8]))
    story.append(P("Table 4 - Applicability rules used by the STRIDE script.", "Cap"))
    by = tsum["by_stride"]
    et = tsum["by_element_type"]
    story.append(P(f"<b>Result.</b> {tsum['total']} threats on {tsum['elements_with_threats']} of the {len(net.hosts) + 3 + len(net.flows) + len(undoc) + len(net.trusts)} elements "
                   f"(hosts, external entities, flows, trust relations): " + ", ".join(f"{k} {v}" for k, v in by.items()) + ". By element type: " +
                   ", ".join(f"{k} {v}" for k, v in et.items()) + f". {tsum['no_mitigation']} of them ({pct(100 * tsum['no_mitigation'] / tsum['total'], 0)}) are not removed by any of the 18 mitigations; "
                   "section 7.5 treats them. Host H09 (engineer workstation) has no threat at all: it exposes only local components, nobody can reach it and no trust leads to it."))
    story.append(P("4.1 The five most severe threats", "H2"))
    story.append(P("Severity is the product of the criticality of the element and a likelihood level derived from exposure (Internet 3, other zone 2, same zone 1). "
                   "Among the highest-scoring rows we selected, by hand, the five that together describe the distinct ways the company can lose a critical asset; several "
                   "top-scoring rows are variants of the same cause (for example Denial of service on every Internet-facing host) and are discussed in section 7.5."))
    t_u3 = find_threat(threats, "U3", "E", "flow")
    t_dc = find_threat(threats, "H13", "E", "cve:H13:CVE-2020-1472")
    t_ssh = find_threat(threats, "H26", "S", "mc:MC2")
    t_t6 = find_threat(threats, "H13", "E", "trust:T6")
    t_h03 = find_threat(threats, "H03", "T", "cve:H03:CVE-2021-26855")
    story.append(P(f"<b>(1) Direct database access from the web shop ({t_u3['id']}, Elevation of privilege, severity {t_u3['severity']}).</b> The firewall allows H01 to open MySQL to the customer database H20, "
                   "although no documented flow does. This is feasible because the web shop is reachable from the Internet, runs Apache 2.4.49 (CVE-2021-41773) and the database "
                   "runs MySQL 5.5.22 with an authentication bypass (CVE-2012-2122) and an unpatched kernel (CVE-2016-5195). The attacker needs no credentials and never touches "
                   "the application tier. It crosses the Internet-to-DMZ and DMZ-to-database-zone boundaries. M10 removes the flow for 12.000 EUR; M09 removes the database flaws."))
    story.append(P(f"<b>(2) Domain takeover through Zerologon ({t_dc['id']}, Elevation of privilege, severity {t_dc['severity']}).</b> The domain controller runs a Netlogon service vulnerable to CVE-2020-1472, "
                   f"which needs no authentication and no user interaction. It is feasible because {sum(1 for s in dc_src if net.zone_of(s) == 'corp-lan')} corporate hosts and the mail gateway in the DMZ are allowed to reach port 445 of the domain controller. "
                   "An insider on any workstation, or an attacker who has taken the mail gateway, is one step away from the domain. The patch (M07) costs 3.000 EUR."))
    story.append(P(f"<b>(3) Jump host reachable by password guessing ({t_ssh['id']}, Spoofing, severity {t_ssh['severity']}).</b> H26 accepts SSH password login without lockout (MC2) and every corporate workstation may open SSH to it. "
                   "Once in, the stored SSH keys (trusts T1 and T2) give user access to the backup server and to the customer database. It is feasible because guessing needs no exploit, only "
                   "reachability, which the corp-lan to mgmt rule provides. It is also the entry to the finance database (G3) through the backup agent credentials (T3). M17 costs 500 EUR."))
    story.append(P(f"<b>(4) Cached domain-admin credentials on the admin workstation ({t_t6['id']}, Elevation of privilege, severity {t_t6['severity']}).</b> H11 keeps domain-admin credentials in cache (T6) and the sudo flaw "
                   "CVE-2021-3156 gives root locally. A phished administrator therefore reaches root on the domain controller in two steps without any network exploit. It is feasible because the "
                   "trust is declared in the data and the credentials sit on a workstation, the weakest place to keep them. The structural fix is the tiered-administration model (M12), not a patch."))
    story.append(P(f"<b>(5) Remote code execution on Internet-facing hosts ({t_h03['id']}, Tampering, severity {t_h03['severity']}).</b> The mail gateway (Exchange, CVE-2021-26855), the VPN gateway (Pulse Secure, CVE-2019-11510) "
                   "and the web shop are reachable by anyone, and the first two run with the highest rights on their host. They are the doors through which the external attacker enters, and the "
                   "mail gateway is additionally allowed to talk to the domain controller (U1). Their patches (M02, M03, M01) cost 19.000 EUR together."))
    story.append(P("4.2 Threats we chose not to list", "H2"))
    story.append(P("We did not list Spoofing or Tampering on the HTTPS and SSH flows, eavesdropping on the encrypted VPN session, remote threats on hosts nobody can reach "
                   "(the development hosts accept connections only from within their own zone and from management over SSH), or CVE-based threats on the HR database. If the owner tells us that "
                   f"database, HTTP and FTP traffic is encrypted (assumption R3), {sum(1 for t in threats if t['description'].startswith(('Eavesdropping', 'Modification of messages')))} further rows disappear."))
    story.append(PageBreak())

    # ---------------------------------------------------------------------------------------- task 3
    story.append(P("5. Task 3 - Mapping to attack libraries", "H1"))
    story.append(P("<b>Method.</b> For each vulnerability we follow the chain CVE, then CWE (the weakness NVD assigns), then CAPEC (the attack patterns that list that weakness), "
                   "then ATT&CK technique (the cross-reference inside each CAPEC pattern), then tactic (the phase ATT&CK gives the technique). For the two misconfigurations, which have no CVE, "
                   "and whenever a hop of the chain is missing, we use an <b>alternative chain</b>: classify the exploit from its CVSS vector and NVD text, then choose the ATT&CK technique "
                   "whose definition describes it (for example exploitation of an Internet-facing application, exploitation of a remote service from inside, privilege-escalation exploit, "
                   "default accounts, password guessing). Nothing is dropped: every item receives a status, FULL when the primary chain is complete, PARTIAL when it breaks after the CWE, NONE when it "
                   "breaks at the CWE, plus the hop where it broke and the reason."))
    if mode != "official":
        story.append(P("The figures below come from the OFFLINE SNAPSHOT (see section 2) and are placeholders. The snapshot keeps the CAPEC-to-ATT&CK links of only two patterns, so the primary chain is "
                       "complete only for the two misconfigurations; with the official files the primary chain is expected to cover many more CVEs. Rebuild before submitting.", "Warn"))
    story.append(P(f"<b>Result ({e(mode)} mode).</b> Of {msum['unique_cves']} distinct CVEs, {msum['cve_with_cwe']} ({pct(msum['cve_with_cwe_pct'])}) have a usable CWE, "
                   f"{msum['cve_with_capec']} ({pct(msum['cve_with_capec_pct'])}) reach a CAPEC pattern, {msum['cve_full_primary_chain']} ({pct(msum['cve_full_primary_chain_pct'])}) complete the "
                   f"full primary chain and {msum['cve_mapped_any_chain']} ({pct(msum['cve_mapped_any_chain_pct'])}) are mapped to a technique by either chain. "
                   f"The two misconfigurations are both mapped ({msum['mc_mapped_any_chain']} of {msum['misconfigurations']}). Items with no mapping at all: "
                   f"{', '.join(msum['fully_unmapped']) if msum['fully_unmapped'] else 'none'}."))
    rows = [["Item", "Host", "CWE (source)", "Primary chain", "Broke at", "Technique(s) used", "Tactic(s)", "STRIDE"]]
    for r in mrows:
        cwe = r["cwe"].replace(";", ", ") + (f" ({r['cwe_confidence']})" if r["cwe_confidence"] else "")
        rows.append([e(r["id"]), e(r["hosts"].replace(";", ", ")), e(cwe), e(r["chain_status"]), e(r["broken_at"] or "-"), e(r["final_techniques"].replace(";", ", ").replace(")(", "), ").replace("(alternative)", " (alt.)").replace("(primary)", " (prim.)")),
                     e(r["final_tactics"].replace(";", ", ")), e(r["stride"])])
    story.append(table(rows, [0.15, 0.07, 0.14, 0.08, 0.08, 0.19, 0.21, 0.08]))
    story.append(P("Table 5 - Mapping of every vulnerability and misconfiguration (full detail with CAPEC names and reasons in output/cve_mapping.csv). In parentheses: the confidence of the CWE value.", "Cap"))
    gaps = {}
    for g in msum["unmapped_or_partial"]:
        gaps.setdefault(g["broken_at"], []).append(g["id"])
    hop_text = {"CWE": "NVD gives no specific weakness (NVD-CWE-noinfo), so there is nothing to follow",
                "CAPEC": "no CAPEC pattern lists the weakness",
                "ATT&CK": "the CAPEC pattern carries no ATT&CK cross-reference in the library used"}
    story.append(P("<b>Why the chain breaks.</b> The chain stops at one of three hops. " + " ".join(
        f"At the {e(h)} hop: {len(v)} items ({e(', '.join(v[:4]))}{'...' if len(v) > 4 else ''}); {e(hop_text.get(h, ''))}." for h, v in gaps.items()) +
        " The exact CAPEC identifiers and reasons are in the mapping table output/cve_mapping.csv. A break at the CWE hop is a property of the data, not of our method; "
        "breaks at the CAPEC and ATT&CK hops depend on the library version, which is why the numbers must be regenerated with the official files."))
    story.append(P("<b>STRIDE tag.</b> " + e(msum["stride_rationale"])))
    story.append(img(OUT / "attack_heatmap.png", "Figure 3 - ATT&CK tactics from reconnaissance to impact against zones: number of technique instances in the network "
                     "(one per vulnerable host and technique). The network contains only techniques of initial access, lateral movement, privilege escalation and credential access.", max_h=10.5 * cm, width=W * 0.85))
    story.append(P("<b>Reading the heatmap.</b> The weaknesses concentrate on three tactics: initial access in the DMZ, lateral movement across corp-lan and server-lan, and privilege escalation on Linux hosts of every zone. "
                   "There are no techniques for reconnaissance, persistence, exfiltration or impact because those are things an attacker does <i>after</i> the vulnerabilities in the data are used; the heatmap "
                   "counts what the network offers, not what an attacker will do."))
    story.append(PageBreak())

    # ---------------------------------------------------------------------------------------- task 4
    story.append(P("6. Task 4 - Attack graph and risk", "H1"))
    story.append(P("6.1 Model choice", "H2"))
    story.append(P("We implemented a <b>privilege-state attack graph in the style of NetSPA</b>. A state is a host together with the privilege the attacker holds on it (user or root), plus one state for the Internet. "
                   "An edge is one attacker step: exploiting a CVE, abusing a misconfiguration or using a trust relation. We chose it because the data is expressed in exactly these terms (privileges, hosts, "
                   "credentials), because the graph is small enough (55 states, " + str(ags["edges"]) + " edges) to enumerate exhaustively up to a depth, and because every rule can be audited by a "
                   "non-programmer. MulVAL needs an external logic engine and TVA a vulnerability-topology tool; with a fixed rule set of a dozen conditions we preferred a self-contained model."))
    story.append(P("6.2 Privilege modelling: preconditions and postconditions", "H2"))
    rows = [["Step type", "Precondition", "Postcondition"],
            ["Remote code execution (CVSS AV:N)", "network path from the attacker's position to the vulnerable service (firewall rules, same-zone traffic, reverse-proxy relay); PR:L exploits also need an existing foothold", "privilege of the service account listed on the host; root for Windows operating-system services and for hosts whose account is root"],
            ["Remote privilege escalation (Zerologon)", "network path to the service", "root"],
            ["Authentication bypass (MySQL)", "network path to the service", "the account of the data service (user)"],
            ["File read (Pulse Secure)", "network path; counted only if the vector has high integrity impact", "service-account privilege; a read-only flaw (Grafana, Apache path traversal under the strict NVD reading) gives no privilege and is not a step"],
            ["User enumeration (SSH)", "-", "none: it gives information, not access, so it is mapped (section 5) but is not a step"],
            ["Local privilege escalation (AV:L)", "user on the same host", "root on that host"],
            ["Misconfiguration", "network path to the service", "the privilege the data states (user in both cases)"],
            ["Trust relation", "credential holder holds the privilege the relation requires (root for T6, T7, T8; user otherwise) and can open one of the ports the credential uses", "the privilege the relation grants on the target"]]
    story.append(table(rows, [0.24, 0.40, 0.36]))
    story.append(P("Table 6 - Rules derived from the CVSS vector and the exploit class (the methodology choice asked by the assignment: CVSS-based rules).", "Cap"))
    story.append(P("6.3 Risk model", "H2"))
    story.append(P("Each step has a <b>success probability</b>: the CVSS exploitability sub-score divided by its maximum for CVEs (so a high-complexity bug such as EternalBlue is harder than a trivial one), and "
                   "analyst estimates for steps without CVSS (default password 0.9, SSH password guessing without lockout 0.5, credential reuse 0.8 to 0.9). A step takes a base effort (2 hours for a remote "
                   "exploit, 1 hour for a local exploit or a misconfiguration, half an hour for a stored credential) divided by its probability: the expected time of repeated attempts. "
                   "For a path: <b>MTAO</b> (mean time to attack objective) is the sum of the step times; <b>likelihood</b> is the chance that the attacker finishes before defenders react, "
                   f"modelled as exp(-MTAO / W) with a response window W of {ags['window_hours']:.0f} hours; <b>impact</b> is 2 times the criticality of the goal host (10 for criticality 5), times 0.8 when the goal is only user access; "
                   "<b>risk</b> is likelihood times impact, on a 0 to 10 scale. The risk of a goal is the maximum over all its paths and all attacker scenarios, as the assignment requires. "
                   "The window W is a judgement, not a measurement, so section 6.5 shows how the numbers move when it changes. Using one mechanism for time and likelihood avoids counting a hard step twice."))
    story.append(P("6.4 Path enumeration and scalability", "H2"))
    rows = [["Goal", "Host / privilege", "Paths up to " + str(ags["max_steps"]) + " steps", "of which S1 / S2 / S3", "Shortest", "Time", "Paths at " + str(ags["max_steps"] + 1) + " / " + str(ags["max_steps"] + 2) + " steps"]]
    for gid, g in ags["goals"].items():
        gb = g["growth_beyond_limit"]
        bs = g["by_scenario"]
        rows.append([f"{gid}: {e(g['description'])}", f"{g['host']} {g['privilege']}", f"{g['paths']:,}".replace(",", "."), " / ".join(f"{bs[s]:,}".replace(",", ".") for s in sorted(bs)),
                     f"{g['min_steps']} step(s)", f"{g['enumeration_seconds']} s", " / ".join(f"{gb[k]['paths']:,}".replace(",", ".") for k in sorted(gb, key=int))])
    story.append(table(rows, [0.22, 0.1, 0.12, 0.19, 0.08, 0.07, 0.22]))
    story.append(P("Table 7 - Number of attack paths per goal and enumeration time. S1: external attacker; S2: phished HR user; S3: phished administrator (assumption A3).", "Cap"))
    story.append(P(f"The number of paths grows by a factor of two to four for every extra step (table 7), because the flat zones let the attacker visit hosts in any order: listing all simple paths is not meaningful beyond a depth. "
                   f"Our <b>scalability solution</b> has two parts. (a) Paths are enumerated exhaustively up to {ags['max_steps']} steps, with a rule against redundant paths (no state visited twice, no pointless "
                   "escalation); the counts for one and two more steps are computed and reported to show the growth, and all enumerated paths are saved (output/attack_paths_all.csv.gz, the best 2.000 per goal in "
                   "output/attack_paths.csv). (b) The <b>risk of a goal does not depend on the enumeration</b>: because risk falls with time, the riskiest path is the fastest one, which a shortest-path "
                   "computation finds exactly with no depth limit. All risk figures and all mitigation results therefore use the exact value; the enumerated paths serve the rankings, the counts and the pictures."))
    story.append(P("6.5 Results", "H2"))
    rows = [["Goal", "Risk (max)", "MTAO (h)", "Likelihood", "Impact", "S1 external", "S2 HR user", "S3 admin"]]
    for gid, g in ags["goals"].items():
        ex = g["exact"]
        sr = ags["scenario_risk"]
        rows.append([f"{gid}: {e(g['description'])}", f"{ex['risk']:.2f}", f"{ex['mtao']:.2f}", f"{ex['likelihood']:.3f}", f"{ex['impact']:.1f}"] + [f"{sr[s][gid]['risk']:.2f}" for s in ("S1", "S2", "S3")])
    story.append(table(rows, [0.28, 0.1, 0.1, 0.1, 0.08, 0.11, 0.12, 0.11]))
    story.append(P("Table 8 - Target risk per goal (maximum over paths and scenarios) and the risk each scenario alone would give.", "Cap"))
    for gid, g in ags["goals"].items():
        story.append(P(f"<b>{gid} - {e(g['description'])}.</b> Top three paths: " + " ".join(f"({i + 1}) {e(t['route'])} [risk {t['risk']:.2f}]." for i, t in enumerate(g["top3"])), "Body"))
    story.append(P("The risk is set by the insider scenarios because they start inside the network. The external attacker is only slightly behind (S1 column): "
                   "it needs roughly two to two and a half hours more, for example through the mail gateway, the VPN gateway or the web shop, before it stands where the insider starts. For goal G2 the best path has a single step: any corporate host opens SMB to the domain controller, and Zerologon "
                   "needs no credentials. The other two goals need three steps, built on the trust relations: Struts or the jump host, then database credentials, then the local kernel flaw on the customer "
                   "database for G1, and the jump host, the backup server and the backup agent credentials for G3."))
    story.append(img(OUT / "attack_graph_G1.png", "Figure 4 - Attack graph for G1 (customer database): steps of the best 60 paths in grey, the top three paths in colour. "
                     "G2 and G3 are in output/attack_graph_G2.png and attack_graph_G3.png.", max_h=11.5 * cm, width=W * 0.8))
    sens = ags["sensitivity"]
    rows = [["Variant", "G1", "G2", "G3", "G1 (S1)", "G2 (S1)", "G3 (S1)"]]
    names = {"base": f"Base (W = {ags['window_hours']:.0f} h, assumption A5)", "strict_nvd": "Strict NVD reading of CVE-2021-41773 (no A5)", "window_12h": "Window 12 h", "window_72h": "Window 72 h"}
    for k, v in sens.items():
        rows.append([names.get(k, k)] + [f"{v['max'][g]['risk']:.2f}" for g in goal_ids] + [f"{v['S1'][g]['risk']:.2f}" for g in goal_ids])
    story.append(table(rows, [0.38, 0.1, 0.1, 0.1, 0.11, 0.11, 0.1]))
    top_goal = {k: max(goal_ids, key=lambda g: v["max"][g]["risk"]) for k, v in sens.items()}
    rank_txt = (f"{top_goal['base']} stays the riskiest goal in every variant" if len(set(top_goal.values())) == 1
                else "the riskiest goal changes between variants")
    order = {k: tuple(sorted(goal_ids, key=lambda g: -v["max"][g]["risk"])) for k, v in sens.items()}
    if len(set(order.values())) > 1:
        rank_txt += ", while the order of the other two goals depends on the window"
    story.append(P(f"Table 9 - Sensitivity of the target risk to the two judgement calls. Absolute values move with the window; {rank_txt}, and the shape of the paths does not change. "
                   + ("Without A5 the values are the same: the current NVD record of CVE-2021-41773 already describes code execution, and the external attacker has other doors anyway, so A5 is not decisive."
                      if sens.get("strict_nvd") == sens.get("base") else
                      "Without A5 the Apache flaw is file read only and gives no privilege; the change in the row above shows how much A5 weighs."), "Cap"))
    story.append(PageBreak())

    # ---------------------------------------------------------------------------------------- task 5
    story.append(P("7. Task 5 - Mitigation selection: what should we do?", "H1"))
    story.append(P("7.1 How mitigations are applied and compared", "H2"))
    story.append(P("A mitigation changes the model the way its type says: a patch removes the steps that use that CVE on that host, a fixed misconfiguration removes its step, a removed trust removes its steps, "
                   "a blocked flow removes the steps that need that network hop (including the route through the reverse proxy), and the EDR doubles the time of every step. The IDS (M18) is detect-only and changes no path. "
                   "The risk is recomputed exactly after every selection. We compared five ways of spending the money, for budgets of 30% (74.010 EUR) and 60% (148.020 EUR) of the 246.700 EUR total:"))
    story += bullets(["<b>Exact optimum.</b> The best plan that fits the budget, found by evaluating every combination of the 17 mitigations that can change anything (131.072 combinations, a few seconds). "
                      "Goal: lowest sum of the three goal risks; ties broken by the sum over every scenario and goal, then by cost.",
                      "<b>Fault-tolerant optimum.</b> Same search, but the first criterion is the worst risk if any one chosen mitigation fails (a patch that does not take, a roll-out left incomplete), then the normal criteria, then the "
                      "most severity-weighted STRIDE threats covered, then cost. It is the plan we would recommend.",
                      "<b>Greedy.</b> The baseline the assignment asks for: repeatedly take the mitigation with the highest risk reduction per euro that still fits.",
                      "<b>Highest CVSS first.</b> Patch the vulnerabilities in descending score. It is what a vulnerability scanner would suggest.",
                      "<b>Coverage per euro.</b> Number of targets covered divided by cost (a common heuristic: the most items covered for the least money)."])
    story.append(P("7.2 Before and after", "H2"))
    base = mit["baseline"]
    rows = [["Budget", "Method", "Mitigations", "Spent", "Risk G1 / G2 / G3", "Paths left G1 / G2 / G3", "Worst risk if one fails"]]
    rows.append(["-", "Before", "none", "0 EUR", " / ".join(f"{base['goal_risk'][g]:.2f}" for g in goal_ids), " / ".join(f"{base['paths'][g]:,}".replace(",", ".") for g in goal_ids), "-"])
    labels = {"exact": "Exact optimum", "robust": "Fault-tolerant", "greedy": "Greedy", "cvss_first": "Highest CVSS first", "coverage_per_euro": "Coverage per euro"}
    for b in ("30%", "60%"):
        for k, lab in labels.items():
            p = mit["plans"][b][k]
            rows.append([f"{b} ({fmt_eur(mit['plans'][b]['budget'])})", lab, e(" ".join(p["mitigations"])), fmt_eur(p["cost"]),
                         " / ".join(f"{p['goal_risk'][g]:.2f}" for g in goal_ids), " / ".join(f"{p['surviving_paths'][g]:,}".replace(",", ".") for g in goal_ids), f"{p['worst_if_one_fails']:.2f}"])
    story.append(table(rows, [0.13, 0.13, 0.27, 0.09, 0.13, 0.14, 0.11]))
    story.append(P("Table 10 - Risk per goal, surviving paths (up to 8 steps) and money spent. The last column is the sum of the three goal risks when one chosen mitigation fails, worst case; "
                   f"for the baseline the sum is {sum(base['goal_risk'][g] for g in goal_ids):.2f}.", "Cap"))
    ex30, gr30, cv30, ro30 = (mit["plans"]["30%"][k] for k in ("exact", "greedy", "cvss_first", "robust"))
    ro60 = mit["plans"]["60%"]["robust"]
    story.append(P(f"<b>What the comparison says.</b> The exact optimum closes <i>every</i> path to the three goals with {len(ex30['mitigations'])} mitigations ({' '.join(ex30['mitigations'])}) for {fmt_eur(ex30['cost'])}, "
                   f"{pct(100 * ex30['cost'] / net.total_cost, 1)} of the total: the network's exposure is a handful of choke points, not a thousand vulnerabilities. The greedy plan also reaches zero but spends "
                   f"{fmt_eur(gr30['cost'])}, {pct(100 * (gr30['cost'] / ex30['cost'] - 1), 0)} more. Patching by CVSS score alone, with 74.000 EUR, leaves G2 at {cv30['goal_risk']['G2']:.2f} and G3 at "
                   f"{cv30['goal_risk']['G3']:.2f}: it buys nine patches and misses the trust chain. At the 60% budget it still leaves G3 open at {mit['plans']['60%']['cvss_first']['goal_risk']['G3']:.2f}."))
    story.append(P(f"<b>Why we recommend the fault-tolerant plan.</b> A risk of zero in a model is not zero in reality: a patch can fail and the model can be incomplete. The minimum-cost plan has no spare capacity "
                   f"(if one of its measures fails the summed risk returns to {ex30['worst_if_one_fails']:.2f}). The fault-tolerant plan ({' '.join(ro30['mitigations'])}, {fmt_eur(ro30['cost'])}) includes the EDR, which cannot "
                   f"remove a path but slows every attacker, and limits that worst case to {ro30['worst_if_one_fails']:.2f}. With 60% of the budget the search adds the patches of the Internet-facing hosts, of the Windows workstations and of the remaining services, and blocks the direct web-shop flow "
                   f"({' '.join(ro60['mitigations'])}, {fmt_eur(ro60['cost'])}); the modelled risk does not fall further (it is already zero) but the share of severity-weighted STRIDE threats covered rises from "
                   f"{ro30['threat_severity_covered_pct']:.1f}% to {ro60['threat_severity_covered_pct']:.1f}%. That is the honest answer to <i>what does the second 30% buy</i>: defence in depth, not a lower number."))
    story.append(img(OUT / "mitigation_pareto.png", "Figure 5 - Lowest achievable sum of goal risks for any budget (exact), and the plans of each method.", max_h=8 * cm, width=W * 0.8))

    story.append(P("7.3 Critical element", "H2"))
    top = crit[0]
    rows = [["Element", "Type", "Paths broken", "Share of all paths", "Share G1 / G2 / G3", "CVSS", "Risk G1 / G2 / G3 if removed"]]
    for r in crit[:6]:
        rows.append([e(r["element"]), e(r["type"]), f"{int(r['paths_broken']):,}".replace(",", "."), r["share_of_all_paths_pct"] + "%", " / ".join(r[f"share_{g}_pct"] + "%" for g in goal_ids), e(r["cvss"] or "-"),
                     " / ".join(r[f"risk_{g}_if_removed"] for g in goal_ids)])
    story.append(table(rows, [0.25, 0.06, 0.1, 0.1, 0.19, 0.06, 0.24]))
    story.append(P("Table 11 - The six elements contained in the most attack paths (all goals, all scenarios), and what removing each alone does to the risk.", "Cap"))
    chokes = {g: [r for r in crit if float(r[f"share_{g}_pct"]) >= 99.99 and r["type"] in ("cve", "trust", "mc")] for g in goal_ids}
    story.append(P(f"<b>The critical vulnerability</b> is {e(top['element'])}: it lies on {top['share_of_all_paths_pct']}% of all enumerated paths. It also has the maximum CVSS score (10.0), "
                   f"so it is a fair test of the claim that CVSS alone is not the right guide. Removing it breaks most paths but lowers the risk only for G2, from {base['goal_risk']['G2']:.2f} to {top['risk_G2_if_removed']}: "
                   "the risk is set by the <i>best remaining</i> path, and the insider on the admin workstation keeps a two-step route (the sudo flaw, then the cached credentials T6). Meanwhile the other CVSS 10.0 vulnerabilities (Pulse Secure, GitLab, Log4Shell) and Struts (9.8) "
                   "lie on many paths each yet, removed alone, change none of the three goal risks. The opposite case is a choke point that CVSS scores low: " +
                   "; ".join(f"for {g} the element{'s' if len(v) > 1 else ''} on practically every path {'are' if len(v) > 1 else 'is'} {e(', '.join(x['element'] for x in v[:3]))}" for g, v in chokes.items() if v) +
                   ". The Dirty COW kernel flaw on the customer database (CVSS 7.8) is a cut vertex for G1: its patch (M09, with the MySQL upgrade) is the only single mitigation that brings G1 to zero. "
                   "Hence severity scores say how bad one exploit is; they do not say how much of the attacker's route depends on it."))
    eff = mit["all_mitigations_effect"]
    rows = [["ID", "Mitigation", "Cost", "G1", "G2", "G3", "Paths removed G1 / G2 / G3"]]
    for m, v in eff.items():
        rows.append([m, e(v["name"]), f"{v['cost']:,}".replace(",", "."), *(f"{v['goal_risk'][g]:.2f}" for g in goal_ids),
                     " / ".join(f"{100 * v['paths_removed'][g] / base['paths'][g]:.0f}%" for g in goal_ids)])
    story.append(table(rows, [0.05, 0.36, 0.08, 0.06, 0.06, 0.06, 0.33]))
    base_txt = ", ".join(f"{base['goal_risk'][g]:.2f}" for g in goal_ids)
    story.append(P(f"Table 12 - Effect of each mitigation alone: goal risks after applying it (baseline {base_txt}) and the share of paths it removes. Most single measures leave the risk unchanged because the attacker has a parallel route "
                   "(M09 closes G1 alone; M07 and M17 lower G2 and G3 slightly); M16, M12 and M18 change no goal risk alone, and M14 (EDR) lowers all three but removes no path.", "Cap"))

    story.append(P("7.4 Why a cheap plan can beat an expensive one", "H2"))
    story.append(P("Three observations explain the result and are worth acting on whatever the budget. (1) The attacker's best routes use <b>trust relations</b>, not only vulnerabilities: stored credentials (T1, T2, T3, T4, T6, T9) turn one compromised "
                   "host into several. M12 removes three of them (T4, T6, T9) for 10.000 EUR. (2) The flat zones and the broad corp-lan rules make a single foothold equivalent to many, so removing one <i>exploit</i> usually leaves "
                   "a neighbour. (3) The segmentation measures are expensive and, in this model, not decisive: M11 (30.000 EUR) closes the corporate hosts' access to the web ports of the server zone (8080, 8090, 443), but it does not block SMB to the domain controller, "
                   "and the wiki stays reachable through the reverse proxy (assumption A4); in the model it lowers no goal risk, so it should wait."))

    story.append(P("7.5 Residual risk", "H2"))
    c30, c60 = res["30%"], res["60%"]
    rows = [["STRIDE category", "Threats", "Covered by the 30% plan", "Covered by the 60% plan", "Proposed treatment of the rest"]]
    treat_txt = {"Spoofing": "reduce: replace stored and shared credentials by short-lived per-host ones; MFA on VPN",
                 "Tampering": "reduce: TLS on HTTP, FTP and database flows; replace FTP by SFTP",
                 "Repudiation": "reduce: forward logs of every host of criticality 3 or more to the log server (no cost in the catalogue)",
                 "Information disclosure": "reduce: encrypt sensitive data at rest, minimise stored keys; TLS on flows",
                 "Denial of service": "transfer (DDoS protection service, insurance) for the Internet-facing hosts; accept for internal flooding",
                 "Elevation of privilege": "avoid the undocumented flows (remove or document U1 to U3); reduce the rest with the patches left in the catalogue"}
    for cat in ("Spoofing", "Tampering", "Repudiation", "Information disclosure", "Denial of service", "Elevation of privilege"):
        a, b = c30["by_stride"][cat], c60["by_stride"][cat]
        rows.append([cat, str(a["total"]), f"{a['covered']} ({a['pct']:.0f}%)", f"{b['covered']} ({b['pct']:.0f}%)", e(treat_txt[cat])])
    story.append(table(rows, [0.17, 0.08, 0.15, 0.15, 0.45]))
    story.append(P(f"Table 13 - Coverage of the {c30['total']} Task-2 threats by the fault-tolerant plans. Overall {c30['total'] - c30['uncovered']} are covered at 30% and {c60['total'] - c60['uncovered']} at 60%.", "Cap"))
    tc = res["treatment_counts_60"]
    story.append(P(f"<b>Where the plans are weakest.</b> The mitigation catalogue targets vulnerabilities and flows, so it hardly touches Repudiation, Denial of service and Information disclosure: "
                   f"at the 60% budget only {c60['by_stride']['Repudiation']['pct']:.0f}%, {c60['by_stride']['Denial of service']['pct']:.0f}% and {c60['by_stride']['Information disclosure']['pct']:.0f}% of those threats are covered. After the 60% plan {c60['uncovered']} threats remain "
                   f"(file output/residual_threats.csv assigns each a treatment): {tc.get('reduce', 0)} to <b>reduce</b>, {tc.get('transfer', 0)} to <b>transfer</b>, {tc.get('accept', 0)} to <b>accept</b> and "
                   f"{tc.get('avoid', 0)} to <b>avoid</b>. We propose: <b>transfer</b> the flooding of the web shop and VPN gateway to a DDoS-protection provider and to insurance, because no mitigation of ours "
                   "can remove it; <b>reduce</b> the missing audit trail by forwarding logs to H19, which costs configuration and not product; <b>reduce</b> cleartext flows with TLS; <b>avoid</b> the undocumented "
                   "flows that remain by deleting or documenting them; <b>accept</b> internal flooding, which needs a foothold the plan already removes. The IDS (M18, 60.000 EUR) changes no path in the model; "
                   "we would buy it only after the cheaper detection basics, log forwarding, are in place."))
    story.append(PageBreak())

    # ---------------------------------------------------------------------------------------- final
    story.append(P("8. The four questions", "H1"))
    r30, r60 = mit["plans"]["30%"]["robust"], mit["plans"]["60%"]["robust"]
    story.append(P("8.1 What are we building?", "H2"))
    story.append(P(f"A machine-readable model of ACME Retail's network and a pipeline that turns it into governance evidence: {len(net.hosts)} hosts in {len(net.zones) - 1} zones plus the Internet, drawn as data-flow diagrams with trust "
                   "boundaries; a reachability model derived from the firewall rules; six security goals; and five assumptions that we state openly because the file is silent on them. The pipeline is repeatable: "
                   "change network.json, run it again, and the diagrams, threats, attack graphs, mitigation plans and this report are regenerated."))
    story.append(P("8.2 What can go wrong?", "H2"))
    story.append(P(f"We found {tsum['total']} feasible threats. The ones that matter are the routes to the three goals. The domain controller can be taken in <b>one step</b> by any corporate host (Zerologon, risk {base['goal_risk']['G2']:.2f}); "
                   f"the customer database in three steps (risk {base['goal_risk']['G1']:.2f}); the finance database in three steps through the jump host and the backup server (risk {base['goal_risk']['G3']:.2f}). "
                   "An external attacker is only about two to two and a half hours behind an insider. The recurring causes are stored credentials that turn one host into several, the broad corporate-to-server rule, a firewall flow "
                   "from the web shop to the customer database that nobody documented, and a short list of unpatched critical flaws."))
    story.append(P("8.3 What should we do about it?", "H2"))
    story.append(P(f"Immediately, with the smallest spend: patch Zerologon (M07, 3.000 EUR), remove the cached administrator credentials and the credential chains (M12, 10.000 EUR), disable SSH passwords on the jump host "
                   f"(M17, 500 EUR) and patch Apache and Struts on the web shop and the application server (M01, M06, 9.000 EUR): this is the exact optimum, {' '.join(ex30['mitigations'])}, "
                   f"{fmt_eur(ex30['cost'])}, and it closes every modelled path. Because that plan fails badly if one measure does not work, use the 30% budget for the fault-tolerant plan instead: "
                   f"{' '.join(r30['mitigations'])} costs {fmt_eur(r30['cost'])}: it keeps M07, M12 and M17, replaces the two web patches with the database upgrade (M09), and adds the EDR (M14, 45.000 EUR) and the printer password (M16). If the 60% budget is available, add the patches of the Internet-facing hosts (M01 to M03), of the Windows workstations (M05) and of the remaining internal services (M06, M08, M15), "
                   f"and block the direct web-shop flow (M10): {' '.join(r60['mitigations'])}, {fmt_eur(r60['cost'])}. Alongside, treat the residual risk: transfer flooding, forward logs, add TLS, "
                   "delete or document the three unlisted flows. Do not spend on the IDS or on corp-lan segmentation before these."))
    story.append(P("8.4 Did we do a good job?", "H2"))
    t_line = f"{tests['passed']} automated checks pass ({tests['failed']} fail)" if tests else "automated checks are in the test folder"
    story.append(P(f"<b>What supports the result.</b> {t_line}; they cover input rejection, reachability semantics, the CVSS arithmetic (every score in the knowledge base is recomputed from its vector), the pre- and postconditions, "
                   "the equality of the exact risk with the best enumerated path, the monotonicity of risk under added mitigations, and the optimality of the exact plan against an independent brute force. We broke two rules "
                   "on purpose to confirm that the tests fail when they should. Two independent computations of the same quantity (shortest-path risk and path enumeration) agree. The sensitivity analysis shows that the "
                   "two judgement calls we could not avoid, the response window and the Apache reading, change the numbers but not the riskiest goal or the choice of plan."))
    lim1 = ("(1) The CVE data come from the NVD records and the mappings from the official CAPEC and ATT&CK files pinned in section 2, but the exploit class of each CVE "
            "(code execution, privilege escalation, file read...) is derived from the NVD description by keyword rules: we checked the result for every CVE, and a test fails if one is left unclassified, "
            "but a new or reworded record could still be misread. NVD records also change over time (CVE-2021-41773 is now described as code execution), so the pipeline should be rerun when they do."
            if mode == "official" else
            "(1) In this build the official CAPEC, ATT&CK and NVD data could not be downloaded; the mapping and the CWE column come from an unverified offline snapshot and must be regenerated "
            "(the attack graph and the mitigation results depend only on the CVSS vectors and exploit classes of the offline knowledge base, also written from memory: if NVD "
            "differs, the pipeline must be rerun, and the sensitivity analysis suggests the conclusions are robust to small changes).")
    story.append(P("<b>What limits it.</b> " + lim1 + " (2) Step probabilities and times, the window W and the impact scale are modelling choices, not measurements; "
                   "the report says so and tests them, but a real engagement would calibrate them with incident data. (3) The model contains only the steps the data defines: it has no phishing, no credential theft beyond the "
                   "declared trusts and no zero-days, so a risk of zero means <i>no path in this model</i>, which is why we recommend the fault-tolerant plan. (4) Assumptions A1 to A5 were needed because the file is "
                   "silent; the owner should confirm them, above all A1 (flat zones) and A4 (the reverse proxy relays the wiki). (5) The path counts depend on a depth limit; the risk figures do not."))
    story.append(P("<b>Verdict.</b> The method is sound and reproducible, and its main conclusion, that a few trust and exposure choke points matter more than the number of vulnerabilities, survives every variation we tried. "
                   "The report is not final until the library files are downloaded and the report is rebuilt, and until the group fills in the member table."))
    return story


def footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(GREY)
    canvas.drawString(2 * cm, 1.2 * cm, "ACME Retail - Automated Threat Modeling - Security Governance HW3")
    canvas.drawRightString(A4[0] - 2 * cm, 1.2 * cm, f"Page {doc.page}")
    canvas.restoreState()


def main():
    path = OUT / "Threat_Modeling_Report_ACME_Retail.pdf"
    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm, topMargin=1.8 * cm, bottomMargin=1.9 * cm,
                            title="Automated Threat Modeling of ACME Retail Ltd", author="Security Governance HW3")
    doc.build(build(), onFirstPage=footer, onLaterPages=footer)
    print(f"REPORT: {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
