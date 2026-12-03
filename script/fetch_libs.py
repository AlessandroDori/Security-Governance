"""Download the attack libraries and NVD records used by MAPPER (needs Internet access).

    python script/fetch_libs.py                                  # latest CAPEC + ATT&CK Enterprise + NVD records
    python script/fetch_libs.py --capec-version 3.9 --attack-version 15.1   # pin explicit versions
    python script/fetch_libs.py --no-nvd                         # skip NVD

Sources
  CAPEC   https://capec.mitre.org/data/xml/                    (capec_latest.xml or capec_v<ver>.xml)
  ATT&CK  https://github.com/mitre-attack/attack-stix-data     (enterprise-attack/enterprise-attack[-<ver>].json)
  NVD     https://services.nvd.nist.gov/rest/json/cves/2.0     (set NVD_API_KEY for a higher rate limit)

Files are stored under data/libs/. MAPPER then switches from the offline snapshot to the official data
automatically and writes the versions and SHA-256 digests to output/libs_pinned.json.
"""
from __future__ import annotations

import argparse
import os
import sys
import time
import urllib.error
import urllib.request

from model import LIBS, load_network

CAPEC_BASE = "https://capec.mitre.org/data/xml/"
ATTACK_BASE = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"


def download(url, dest, headers=None, tries=3):
    req = urllib.request.Request(url, headers=headers or {"User-Agent": "acme-threat-model/1.0"})
    for attempt in range(1, tries + 1):
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                data = resp.read()
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            return len(data)
        except (urllib.error.URLError, TimeoutError) as exc:
            print(f"  attempt {attempt}/{tries} failed for {url}: {exc}", file=sys.stderr)
            time.sleep(3 * attempt)
    raise SystemExit(f"cannot download {url}; check the network or proxy settings")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--capec-version", help="e.g. 3.9 (default: latest)")
    ap.add_argument("--attack-version", help="e.g. 15.1 (default: latest)")
    ap.add_argument("--no-nvd", action="store_true")
    ap.add_argument("--no-capec", action="store_true")
    ap.add_argument("--no-attack", action="store_true")
    args = ap.parse_args(argv)
    if not args.no_capec:
        name = f"capec_v{args.capec_version}.xml" if args.capec_version else "capec_latest.xml"
        n = download(CAPEC_BASE + name, LIBS / name)
        print(f"CAPEC   -> data/libs/{name} ({n / 1e6:.1f} MB)")
    if not args.no_attack:
        name = f"enterprise-attack-{args.attack_version}.json" if args.attack_version else "enterprise-attack.json"
        n = download(ATTACK_BASE + name, LIBS / name)
        print(f"ATT&CK  -> data/libs/{name} ({n / 1e6:.1f} MB)")
    if not args.no_nvd:
        net, _, _ = load_network()
        cves = sorted({v["cve"] for h in net.hosts.values() for v in h.get("vulnerabilities", [])})
        key = os.environ.get("NVD_API_KEY")
        headers = {"User-Agent": "acme-threat-model/1.0"}
        if key:
            headers["apiKey"] = key
        pause = 0.7 if key else 6.5          # public limit: 5 requests per 30 s without a key
        for i, cve in enumerate(cves, 1):
            download(NVD_URL.format(cve=cve), LIBS / "nvd" / f"{cve}.json", headers)
            print(f"NVD     {i}/{len(cves)} {cve}")
            time.sleep(pause)
    print("done. Now run: python script/run_all.py")


if __name__ == "__main__":
    main()
