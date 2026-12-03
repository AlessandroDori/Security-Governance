"""MAPPER sanity checks."""
import json
from pathlib import Path

import mapper
import vuln
from model import load_network

SNAP_ONLY = dict(force_snapshot=True)


def test_cvss_formula_reproduces_known_scores():
    assert vuln.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert vuln.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert vuln.base_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H") == 7.8
    assert vuln.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N") == 5.3


def test_knowledge_base_scores_match_their_vectors():
    kb = vuln.load_kb()
    for cve, rec in kb.items():
        if cve != "_meta":
            assert rec["computed_score"] == rec["base_score"], cve


def test_exploit_classification():
    kb = vuln.load_kb()
    assert kb["CVE-2021-4034"]["exploit_class"] == "lpe"
    assert kb["CVE-2020-1472"]["exploit_class"] == "remote_privesc"
    assert kb["CVE-2012-2122"]["exploit_class"] == "auth_bypass"
    assert kb["CVE-2018-15473"]["exploit_class"] == "info_leak"
    assert kb["CVE-2021-44228"]["exploit_class"] == "rce"
    assert kb["CVE-2011-2523"]["exploit_class"] == "rce"            # vsftpd backdoor: "opens a shell"
    assert kb["CVE-2021-22205"]["exploit_class"] == "rce"           # GitLab: "remote command execution"
    assert kb["CVE-2021-43798"]["exploit_class"] == "file_read"     # Grafana: "directory traversal"


def test_no_cve_is_left_unclassified():
    kb = vuln.load_kb()
    assert not [c for c, r in kb.items() if c.startswith("CVE-") and r["exploit_class"] == "unknown"]


def test_every_vulnerability_is_reported_never_dropped():
    net, _, _ = load_network()
    rows, _ = mapper.map_all(net, vuln.load_kb(), mapper.load_libs(**SNAP_ONLY))
    ids = [r["id"] for r in rows]
    assert len([i for i in ids if i.startswith("CVE-")]) == 22 and {"MC1", "MC2"} <= set(ids)
    assert all(r["chain_status"] in ("FULL", "PARTIAL", "NONE") for r in rows)
    for r in rows:
        if r["chain_status"] != "FULL":
            assert r["broken_at"] and r["broken_reason"], r["id"]       # an explanation for every gap


def test_misconfigurations_use_the_alternative_chain():
    net, _, _ = load_network()
    rows, _ = mapper.map_all(net, vuln.load_kb(), mapper.load_libs(**SNAP_ONLY))
    mc = {r["id"]: r for r in rows if r["kind"] == "misconfig"}
    assert mc["MC1"]["attack_alternative"] == "T1078.001" and mc["MC2"]["attack_alternative"] == "T1110.001"
    assert all(r["mapped_any"] for r in mc.values())


def test_stride_tag_rule():
    assert mapper.stride_tag("T1190", ["initial-access"]) == "TE"
    assert mapper.stride_tag("T1110.001", ["credential-access"]) == "S"
    assert mapper.stride_tag("T1068", ["privilege-escalation"]) == "E"


def test_parsers_on_tiny_official_style_files(tmp_path):
    xml = tmp_path / "capec_latest.xml"
    xml.write_text('''<Attack_Pattern_Catalog Name="CAPEC" Version="9.9" Date="2099-01-01" xmlns="http://capec.mitre.org/capec-3">
<Attack_Patterns><Attack_Pattern ID="1" Name="Demo" Status="Draft"><Related_Weaknesses><Related_Weakness CWE_ID="22"/></Related_Weaknesses>
<Taxonomy_Mappings><Taxonomy_Mapping Taxonomy_Name="ATTACK"><Entry_ID>1190</Entry_ID></Taxonomy_Mapping></Taxonomy_Mappings></Attack_Pattern>
<Attack_Pattern ID="2" Name="Old" Status="Deprecated"/></Attack_Patterns></Attack_Pattern_Catalog>''', encoding="utf-8")
    capec, ver, date = mapper.parse_capec_xml(xml)
    assert ver == "9.9" and capec == {"CAPEC-1": {"name": "Demo", "cwe": ["CWE-22"], "attack": ["T1190"]}}
    stix = tmp_path / "enterprise-attack.json"
    stix.write_text(json.dumps({"objects": [
        {"type": "x-mitre-collection", "x_mitre_version": "99.0"},
        {"type": "attack-pattern", "name": "Exploit Public-Facing Application", "external_references": [{"source_name": "mitre-attack", "external_id": "T1190"}],
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}]},
        {"type": "attack-pattern", "name": "Old", "revoked": True, "external_references": [{"source_name": "mitre-attack", "external_id": "T0000"}]}]}), encoding="utf-8")
    att, ver = mapper.parse_attack_stix(stix)
    assert ver == "99.0" and list(att) == ["T1190"] and att["T1190"]["tactics"] == ["initial-access"]


def test_official_files_switch_the_mode_and_pin_versions(tmp_path):
    import shutil
    from model import LIBS
    shutil.copy(LIBS / "offline_snapshot.json", tmp_path / "offline_snapshot.json")
    (tmp_path / "capec_latest.xml").write_text('<Attack_Pattern_Catalog Version="1.0" Date="2099-01-01"><Attack_Patterns/></Attack_Pattern_Catalog>', encoding="utf-8")
    (tmp_path / "enterprise-attack.json").write_text(json.dumps({"objects": [{"type": "x-mitre-collection", "x_mitre_version": "2.0"}]}), encoding="utf-8")
    libs = mapper.load_libs(tmp_path)
    assert libs["mode"] == "official"
    assert {p["library"] for p in libs["pins"]} == {"CAPEC", "ATT&CK Enterprise"}
    assert all(len(p["sha256"]) == 64 for p in libs["pins"])


def test_nvd_record_is_parsed(tmp_path):
    doc = {"vulnerabilities": [{"cve": {"id": "CVE-2099-0001", "descriptions": [{"lang": "en", "value": "Remote code execution in X."}],
            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": 9.8}}]},
            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-94"}]}]}}]}
    rec = vuln.parse_nvd_cve(doc)
    assert rec["id"] == "CVE-2099-0001" and rec["base_score"] == 9.8 and rec["cwe"] == ["CWE-94"]
