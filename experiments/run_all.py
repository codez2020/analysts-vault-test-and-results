"""
experiments/run_all.py -- execute every experiment and regenerate every result file.

Usage:  cd experiments && PYTHONPATH=. python3 run_all.py [--quick]

Every number that appears in the whitepapers' "Experimental Evaluation" sections
is produced by this script. Nothing in the papers is hand-entered from memory.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "results")

EXPERIMENTS = [
    ("exp01", "exp01/evaluate.py", "Prompt-injection scanner: precision/recall by injection shape"),
    ("exp02a", "exp02/entropy_real.py", "Real-file entropy: does a threshold separate ciphertext?"),
    ("exp02b", "exp02/detector_eval.py", "Pre-encryption detector: naive rule vs fixed rule"),
    ("exp03", "exp03/evaluate.py", "Real secret scan + IAM census + IaC linter"),
    ("exp04", "exp04/evaluate.py", "MBAP parser, firmware entropy on real binaries, Modbus detection"),
    ("exp05", "exp05/evaluate.py", "OpenSSL capability, real cert inventory, code inventory, HNDL"),
]


def main() -> None:
    os.makedirs(RESULTS, exist_ok=True)
    env = dict(os.environ, PYTHONPATH=".")
    timings = []
    for key, script, desc in EXPERIMENTS:
        print("\n" + "#" * 78)
        print(f"# {key}  {script}")
        print(f"# {desc}")
        print("#" * 78)
        t0 = time.time()
        try:
            r = subprocess.run([sys.executable, script], env=env, timeout=1800)
            ok = r.returncode == 0
        except subprocess.TimeoutExpired:
            print(f"  TIMEOUT after 1800s")
            ok = False
        dt = time.time() - t0
        timings.append({"experiment": key, "script": script, "description": desc,
                        "ok": ok, "seconds": round(dt, 1)})
        print(f"-- {key} {'OK' if ok else 'FAILED'} in {dt:.1f}s")

    print("\n" + "=" * 78)
    print("SUMMARY")
    print("=" * 78)
    for t in timings:
        print(f"  {t['experiment']:<8} {'ok ' if t['ok'] else 'FAIL'}  {t['seconds']:>7.1f}s  "
              f"{t['description']}")
    with open(os.path.join(RESULTS, "_run_all_summary.json"), "w") as fh:
        json.dump({"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "python": sys.version.split()[0], "experiments": timings}, fh, indent=2)
    print(f"\n  wrote {RESULTS}/_run_all_summary.json")
    n_ok = sum(1 for t in timings if t["ok"])
    print(f"  {n_ok}/{len(timings)} experiments completed successfully")
    sys.exit(0 if n_ok == len(timings) else 1)


if __name__ == "__main__":
    main()
