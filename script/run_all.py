"""Run the whole pipeline in order and rebuild the report.

    python script/run_all.py            # LOADER, DFD, STRIDE, MAPPER, AG, MITIGATE, report
    python script/run_all.py --no-report

Run `python script/fetch_libs.py` first (needs Internet) to use the official CAPEC, ATT&CK and NVD data;
without it MAPPER falls back to the offline snapshot and says so in every output.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from pathlib import Path

import ag
import dfd
import loader
import mapper
import mitigate
import stride


def step(name, fn, *args):
    t0 = time.perf_counter()
    print(f"\n=== {name} ===")
    rc = fn(*args)
    if rc not in (None, 0):
        raise SystemExit(f"{name} failed with status {rc}")
    print(f"--- {name}: {time.perf_counter() - t0:.1f} s")


def run_tests():
    root = Path(__file__).resolve().parent.parent
    t0 = time.perf_counter()
    res = subprocess.run([sys.executable, "-m", "pytest", "test", "-q"], cwd=root, capture_output=True, text=True)
    tail = res.stdout.strip().splitlines()[-1] if res.stdout.strip() else ""
    m = re.search(r"(\d+) passed", tail)
    f = re.search(r"(\d+) failed", tail)
    summary = {"passed": int(m.group(1)) if m else 0, "failed": int(f.group(1)) if f else 0,
               "seconds": round(time.perf_counter() - t0, 1), "line": tail}
    (root / "output" / "test_summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print(tail)
    return 0 if res.returncode == 0 else 1


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    step("LOADER", loader.main, [])
    step("DFD", dfd.main)
    step("STRIDE", stride.main)
    step("MAPPER", mapper.main, [])
    step("AG", ag.main, [])
    step("MITIGATE", mitigate.main)
    step("TESTS", run_tests)
    if "--no-report" not in argv:
        import report
        step("REPORT", report.main)


if __name__ == "__main__":
    main()
