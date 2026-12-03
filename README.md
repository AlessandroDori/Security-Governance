# ACME Retail - Automated Threat Modeling (Security Governance, HW3)

Pipeline that reads `data/network.json` and produces the system model, the STRIDE threat table, the CVE-to-ATT&CK mapping,
the attack graph with risk figures, the mitigation plans and one PDF report.

## Layout

| Folder / file | Content |
|---|---|
| `script/` | `loader.py` (LOADER), `dfd.py` + `stride.py` (STRIDE), `mapper.py` (MAPPER), `ag.py` (AG), `mitigate.py` (MITIGATE), supporting modules (`model.py`, `vuln.py`, `fetch_libs.py`), `report.py`, `run_all.py` |
| `test/` | 49 automated checks (pytest): input rejection, reachability, CVSS arithmetic, pre/postconditions, risk model, optimality of the exact plan |
| `output/` | everything the scripts write: DFDs (PNG), reachability matrices, threat table, mapping table, heatmap, attack paths and graphs, mitigation plans, residual risk, and the report PDF |
| `data/` | `network.json` (input), `security_goals.json`, `cve_kb.json` (offline CVE knowledge base), `libs/` (CAPEC and ATT&CK files) |
| `report_config.json` | members, roles, repository link and the generative-AI declaration used by the report |

## Requirements

Python 3.10+, `networkx`, `numpy`, `matplotlib`, `reportlab`, `Pillow`, `pytest`, and the **Graphviz `dot` binary** on the PATH
(`apt install graphviz` / `brew install graphviz`). The sources of the libraries and their versions are written to
`output/libs_pinned.json` and to the report.

## How to run

1. **Download the official libraries (needs Internet; do this first).**
   `python script/fetch_libs.py` downloads the CAPEC XML, the ATT&CK enterprise STIX bundle and the NVD record of each CVE into `data/libs/`.
   Options: `--capec-version`, `--attack-version`, `--no-nvd`. Without these files the MAPPER falls back to an **offline snapshot written from
   memory and marked unverified**; the report then shows a warning banner and no version is pinned.
2. **Run everything.** `python script/run_all.py` runs LOADER, DFD, STRIDE, MAPPER, AG, MITIGATE, the tests and the report.
   Use `--no-report` to skip the PDF. Each step can also be run alone, for example `python script/loader.py`.
3. **Read the result** in `output/`, starting with `Threat_Modeling_Report_ACME_Retail.pdf`.

Before submitting, edit `report_config.json` (members, roles, contributions, AI declaration) and run `python script/report.py`.

## Modelling choices in one paragraph

Zones are flat segments (A1); one firewall rule H13 to H26:22 is added so that trust T8 can be used (A2); an administrator-workstation
scenario S3 is added so that trust T6 can be exercised (A3); the reverse proxy H06 relays HTTP to the wiki (A4); CVE-2021-41773 is treated as code execution
(A5, with a sensitivity run). The attack graph is a privilege-state graph (host, user or root) whose edges are CVE exploits, misconfigurations and
trust relations; risk is computed exactly by shortest paths and the paths are enumerated up to 8 steps. Details and justifications are in
`output/assumptions.json` and in the report.

## Tests

`python -m pytest test -q` (run from the repository root).
