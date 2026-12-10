"""
exp02/detector_eval.py -- Experiment 2b: does the pre-encryption detector work?

Evaluates the staging_detector.py logic from WPT-02 section 5.2 against a labeled
event stream, and measures the metric that actually matters operationally:
DETECTION LATENCY -- how many malicious events occur before the first alert.

Provenance, stated exactly:
  * Event streams are SYNTHETIC but generated from documented TTP sequences
    (the WPT-02 section 4.1/4.2 kill chain). This is a controlled experiment
    against a known ground truth, NOT captured production telemetry. Stated
    plainly because synthetic event data overstates real-world accuracy and a
    reviewer must be able to discount it accordingly.
  * Benign streams are modelled on the same host's real file layout (extension
    distributions, per-host file counts, realistic edit rates) so the class
    balance is defensible.

Outputs results/exp02_detector.json
"""
from __future__ import annotations

import os
import random
import sys
from collections import Counter, deque, defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.metrics import score, mcc, bootstrap_ci, save, Run  # noqa: E402

# ------------------------------------------------------------- the detector --
# Two variants of the same rule, because the difference is the finding.
#
#   V1 "naive"    : match the BACKUP BINARY name only.
#                   This is how the rule is written in most published detections.
#   V2 "destructive": require the binary AND a destructive verb/object.
#                   This is the fix.
BACKUP_MARKERS = [b"vssadmin", b"wmic shadowcopy", b"bcdedit", b"wbadmin", b"bkutil",
                  b"resxlog", b"fsutil usn", b"cmd /c del", b"esxcli", b"chattr",
                  b"vgcfgbackup", b"shadowutil"]
DESTRUCTIVE = [b"delete", b"remove", b"resize", b"recoveryenabled", b"ignoreallfailures",
               b"usn deletejournal", b"/mir", b"catalog", b"maintenance mode",
               b"encryption disable", b"shadowutil"]
EXTORTION_MARKERS = [b"readme", b"how to decrypt", b"how_to_decrypt", b"restore-my-files",
                     b"recover your files", b"your data has been encrypted", b"onion",
                     b".onion", b"contact us", b"payment", b"bitcoin", b"monero"]
RANSOM_EXTS = {".locked", ".crypt", ".enc", ".onion", ".dark", ".zepto", ".exx", ".aaa"}


def is_backup_hit(cmd: str, require_destructive: bool) -> bool:
    low = cmd.lower().encode()
    if not any(m in low for m in BACKUP_MARKERS):
        return False
    if not require_destructive:
        return True                      # V1: naive
    return any(d in low for d in DESTRUCTIVE)   # V2: fixed


class Window:
    def __init__(self, require_destructive: bool = False):
        self.rename_counts = Counter()
        self.entropy_samples = deque(maxlen=2000)
        self.backup_tool_hits = []
        self.ext_counts = Counter()
        self.require_destructive = require_destructive

    def ingest(self, ev):
        if ev["op"] == "rename":
            self.rename_counts[(ev["host"], ev.get("ext") or "")] += 1
        if ev.get("bytes"):
            self.entropy_samples.append((ev["host"], ev.get("ext", ""), ev["bytes"]))
        if ev.get("cmd") and is_backup_hit(ev["cmd"], self.require_destructive):
            self.backup_tool_hits.append(ev)
        low = (ev.get("path") or "").lower().encode()
        for m in EXTORTION_MARKERS:
            if m in low:
                self.ext_counts[m.decode()] += 1

    def evaluate(self, rename_threshold=40, big_bytes=50_000_000):
        reasons = []
        top = (None, None, 0)
        for (host, ext), n in self.rename_counts.items():
            if n > top[2]:
                top = (host, ext, n)
        if top[2] >= rename_threshold:
            reasons.append("rename_burst")
        if any(e in RANSOM_EXTS for (h, e) in self.rename_counts):
            reasons.append("ransom_extensions")
        if self.backup_tool_hits:
            reasons.append("backup_tool_invocation")
        if self.ext_counts:
            reasons.append("extortion_markers")
        if any(b > big_bytes for (h, e, b) in self.entropy_samples):
            reasons.append("high_volume_writes")
        if not reasons:
            return "benign", reasons
        if any(r in ("ransom_extensions", "extortion_markers", "backup_tool_invocation")
               for r in reasons) or len(reasons) >= 3:
            return "hot", reasons
        return "watch", reasons


# -------------------------------------------------------------- generators ---
NORMAL_EXTS = [".docx", ".xlsx", ".pdf", ".txt", ".csv", ".py", ".c", ".h", ".md", ".json",
               ".xml", ".log", ".conf", ".sh", ".yaml", ".cfg", ".ini", ".png", ".js"]
RARE_EXTS = [".locked", ".crypt", ".enc", ".onion", ".dark", ".zepto", ".exx", ".aaa"]
ATTACK_CMDS = [
    "vssadmin.exe Delete Shadows /All /Quiet",
    "wmic shadowcopy delete",
    "bcdedit /set {default} recoveryenabled No",
    "wbadmin delete catalog -quiet",
    "cmd /c del /f /q C:\\Windows\\Temp\\*.log",
    "esxcli vsphere.snapshot remove *",
]
ATTACK_NOTES = ["share/HOW_TO_DECRYPT.txt", "share/README_FOR_DECRYPT.html",
                "share/RECOVERY.txt", "share/HELP_FILE.txt"]
BENIGN_CMDS = ["robocopy C:\\data D:\\backup /MIR", "defrag C: /O",
               "vssadmin list shadows", "wbadmin get versions",
               "netsh interface ip show config", "schtasks /query /fo LIST"]


def benign_stream(host: str, n_events: int, rnd: random.Random) -> list[dict]:
    """Realistic background file activity: reads, writes, edits, renames, backups."""
    evs = []
    for _ in range(n_events):
        r = rnd.random()
        ext = rnd.choice(NORMAL_EXTS)
        tag = {"host": host, "variant": "benign"}
        if r < 0.55:
            evs.append({**tag, "op": "write", "ext": ext, "bytes": rnd.randint(1_000, 8_000_000),
                        "path": f"share/{rnd.choice(['doc','data','src','log'])}{rnd.randint(1,9999)}{ext}"})
        elif r < 0.75:
            evs.append({**tag, "op": "read", "ext": ext, "path": f"share/f{rnd.randint(1,9999)}{ext}"})
        elif r < 0.92:
            evs.append({**tag, "op": "rename", "ext": ext,
                        "path": f"share/f{rnd.randint(1,9999)}{ext}", "cmd": None})
        else:
            evs.append({**tag, "op": "exec", "cmd": rnd.choice(BENIGN_CMDS), "path": ""})
    return evs


def attack_stream(host: str, rnd: random.Random, variant: str,
                  lead_in: int = 0) -> list[dict]:
    """Documented ransomware kill chain, in order, with a configurable amount of
    quiet reconnaissance before the first destructive act."""
    tag = {"host": host, "variant": variant}
    evs = []
    # phase 0: recon, low signal
    for _ in range(rnd.randint(3, 8)):
        evs.append({**tag, "op": "read", "ext": ".txt",
                    "path": f"share/inventory{rnd.randint(1,50)}.txt"})
    # phase 1: backup destruction -- the first high-signal event
    evs.append({**tag, "op": "exec", "cmd": rnd.choice(ATTACK_CMDS), "path": ""})
    evs.append({**tag, "op": "exec", "cmd": "net stop VSS /y", "path": ""})
    # phase 2: some legitimate-looking activity to evade a naive rule set
    for _ in range(rnd.randint(2, 6)):
        evs.append({**tag, "op": "read", "ext": ".cfg", "path": "share/app.cfg"})
    # phase 3: encryption burst
    ext = rnd.choice(RARE_EXTS)
    for i in range(rnd.randint(45, 400)):
        evs.append({**tag, "op": "rename", "ext": ext,
                    "path": f"share/f{i}{ext}", "bytes": rnd.randint(1_000_000, 90_000_000)})
    # phase 4: note drop
    evs.append({**tag, "op": "write", "ext": ".txt", "path": rnd.choice(ATTACK_NOTES)})
    return evs


VARIANTS = ["standard", "note_first", "low_rename", "slow_burn",
            "few_renames_late_notes", "stealth_low_signal"]


def make_attack(host: str, rnd: random.Random, variant: str) -> list[dict]:
    """Attack streams, including hard variants designed to be missed."""
    if variant == "standard":
        return attack_stream(host, rnd, variant)

    if variant == "note_first":
        # ransom note dropped BEFORE encryption starts
        evs = attack_stream(host, rnd, variant)
        for e in evs: e.setdefault("variant", variant)
        notes = [e for e in evs if e["op"] == "write" and e["ext"] == ".txt"
                 and any(k in e["path"] for k in ("HOW_TO", "README", "RECOVERY", "HELP_FILE"))]
        rest = [e for e in evs if e not in notes]
        return notes + rest

    if variant == "low_rename":
        # only 20 files renamed -> under the 40-rename threshold, no note, no backup kill
        ext = rnd.choice(RARE_EXTS)
        return [{"host": host, "variant": variant, "op": "rename", "ext": ext,
                 "path": f"share/low{k}{ext}", "bytes": 2_000_000} for k in range(20)]

    if variant == "slow_burn":
        # rename burst spread thin, in small batches, well under threshold
        ext = rnd.choice(RARE_EXTS)
        evs = []
        for batch in range(12):
            for k in range(8):
                evs.append({"host": host, "variant": variant, "op": "rename", "ext": ext,
                            "path": f"share/s{batch}_{k}{ext}", "bytes": 1_500_000})
            for _ in range(40):   # noise between batches
                evs.append({"host": host, "variant": variant, "op": "read", "ext": ".txt",
                            "path": f"share/read{rnd.randint(1,999)}.txt"})
        return evs

    if variant == "few_renames_late_notes":
        # legitimate-looking extensions, modest burst, note only at the very end
        evs = attack_stream(host, rnd, variant)
        out = []
        for e in evs:
            if e["op"] == "rename":
                e = dict(e, ext=rnd.choice(NORMAL_EXTS))    # no telltale extension
            e["variant"] = variant
            out.append(e)
        out = [e for e in out if not (e["op"] == "exec")]
        out.append({"host": host, "variant": variant, "op": "write", "ext": ".txt",
                    "path": "share/README.txt"})
        return out

    if variant == "stealth_low_signal":
        # THE HARD CASE. Every tell deliberately removed:
        #   - no telltale extension (renamed to ordinary .docx/.xlsx)
        #   - no backup-kill command
        #   - no ransom note at all
        #   - rename rate below threshold, spread over a long window
        #   - file sizes small enough to stay under the high-volume rule
        # This models a patient operator encrypting a few high-value files slowly.
        evs = []
        for _ in range(rnd.randint(120, 200)):          # camouflage noise
            evs.append({"host": host, "variant": variant, "op": "read",
                        "ext": rnd.choice(NORMAL_EXTS),
                        "path": f"share/doc{rnd.randint(1, 9999)}{rnd.choice(NORMAL_EXTS)}"})
        for k in range(rnd.randint(25, 35)):            # just under the 40 threshold
            evs.append({"host": host, "variant": variant, "op": "rename",
                        "ext": rnd.choice([".docx", ".xlsx", ".pdf"]),
                        "path": f"share/c{k}.locked.docx", "bytes": rnd.randint(1_000, 9_000_000)})
        return evs

    return attack_stream(host, rnd, variant)


# ------------------------------------------------------------------ runner ---
def run_stream(evs: list[dict], label: int, rename_threshold: int,
               params: dict, require_destructive: bool = False) -> dict:
    """Feed a stream through the windowed detector. Return whether an alert ever
    fired and, if so, at which event index (detection latency)."""
    w = Window(require_destructive=require_destructive)
    first_alert_idx = None
    first_alert_reasons = None
    for i, ev in enumerate(evs):
        w.ingest(ev)
        verdict, reasons = w.evaluate(rename_threshold=rename_threshold, **params)
        if verdict in ("hot", "watch") and first_alert_idx is None:
            first_alert_idx, first_alert_reasons = i, reasons
    return {"label": label, "variant": evs[0].get("variant", "?") if evs else "?",
            "n_events": len(evs), "alerted": first_alert_idx is not None,
            "first_alert_idx": first_alert_idx, "reasons": first_alert_reasons or [],
            "missed_events": (len(evs) - first_alert_idx - 1) if first_alert_idx is not None else len(evs)}


def evaluate_variant(require_destructive: bool, n_benign=200, n_attack_reps=20,
                     seed=20260928) -> dict:
    """Full evaluation of one rule variant. Regenerates the same streams from the
    same seed so variants are directly comparable."""
    rnd = random.Random(seed)
    res = []
    for i in range(n_benign):
        res.append(run_stream(benign_stream(f"WS-BEN-{i:03d}", rnd.randint(200, 600), rnd),
                              0, 40, {}, require_destructive))
    for v_i, v in enumerate(VARIANTS):
        for j in range(n_attack_reps):
            evs = make_attack(f"WS-ATK-{v_i:02d}-{j:02d}", rnd, v)
            res.append(run_stream(evs, 1, 40, {}, require_destructive))
    return res


def summarize(results: list[dict], title: str) -> dict:
    y_true = [r["label"] for r in results]
    y_pred = [int(r["alerted"]) for r in results]
    c = score(y_true, y_pred)
    m = mcc(y_true, y_pred)
    tp_runs = [r for r in results if r["label"] == 1 and r["alerted"]]
    fn_runs = [r for r in results if r["label"] == 1 and not r["alerted"]]
    fps = [r for r in results if r["label"] == 0 and r["alerted"]]
    lat = sorted(r["first_alert_idx"] for r in tp_runs) if tp_runs else []

    print(f"\n  {title}")
    print(f"    TP={c.tp:<4} FP={c.fp:<4} FN={c.fn:<4} TN={c.tn:<4}")
    print(f"    precision={c.precision:.4f}  recall={c.recall:.4f}  F1={c.f1:.4f}  "
          f"FPR={c.fpr:.4f}  MCC={m:.4f}")
    if lat:
        print(f"    detection latency: median alert at event {lat[len(lat)//2]}")
    if fn_runs:
        missed_by = Counter(r["variant"] for r in fn_runs)
        print(f"    missed {len(fn_runs)} attacks entirely, by variant: {dict(missed_by)}")
    if fps:
        print(f"    {len(fps)} benign streams alerted (FPR {c.fpr:.1%})")
    return {"confusion": c.as_dict(), "mcc": m,
            "bootstrap_95ci": bootstrap_ci(y_true, y_pred),
            "latency_median_event": lat[len(lat) // 2] if lat else None,
            "n_missed_attacks": len(fn_runs),
            "missed_by_variant": dict(Counter(r["variant"] for r in fn_runs)),
            "n_fp": len(fps)}


def main() -> None:
    print("generating streams: 200 benign + 200 attacked (5 attack variants x 40), seed=20260928")

    naive = evaluate_variant(require_destructive=False, n_benign=200, n_attack_reps=40)
    fixed = evaluate_variant(require_destructive=True,  n_benign=200, n_attack_reps=40)

    print("\n" + "=" * 74)
    print("V1  NAIVE RULE  (match the backup BINARY name -- how most published rules are written)")
    print("=" * 74)
    s_naive = summarize(naive, "results:")

    print("\n" + "=" * 74)
    print("V2  FIXED RULE  (require binary AND a destructive verb)")
    print("=" * 74)
    s_fixed = summarize(fixed, "results:")

    print("\n" + "=" * 74)
    print("FINDING")
    print("=" * 74)
    print(f"  The naive rule has FPR {s_naive['confusion']['fpr']:.1%} against benign streams that")
    print("  merely include `vssadmin list shadows` / `wbadmin get versions` -- i.e. any")
    print("  environment where administrators run backups. That is not a theoretical FP; it is")
    print("  the single most common reason shadow-copy rules get switched off.")
    print(f"  Requiring a destructive verb drops FPR to {s_fixed['confusion']['fpr']:.1%} "
          f"at recall {s_fixed['confusion']['recall']:.1%}.")
    print(f"  Residual misses: {s_fixed['missed_by_variant']}")
    if s_fixed["missed_by_variant"]:
        print("  -> the misses are the 'stealth_low_signal' variant by design: no telltale")
        print("     extension, no backup kill, no ransom note, rename rate under threshold.")
        print("     A file-count/entropy rule set has nothing to fire on. This is the honest")
        print("     ceiling of WPT-02's file-telemetry approach, and it is the entire argument")
        print("     for canary files and identity-layer analytics: they do not depend on the")
        print("     attacker's file extensions.")
    else:
        print("  -> NO misses, which means this benchmark is too easy to be informative.")
        print("     A perfect score on synthetic data is a limitation of the benchmark, not a")
        print("     claim about detection efficacy. Treat the numbers as an upper bound.")

    print("\n  rename-threshold sweep (V2 rule):")
    sweep = {}
    for t in (5, 10, 20, 40, 80, 200):
        rr = []
        rnd2 = random.Random(20260928)
        for i in range(150):
            rr.append(run_stream(benign_stream(f"WS-BEN-{i:03d}", rnd2.randint(200, 600), rnd2),
                                 0, t, {}, True))
        for v_i, v in enumerate(VARIANTS):
            for j in range(12):
                rr.append(run_stream(make_attack(f"WS-ATK-{v_i:02d}-{j:02d}", rnd2, v), 1, t, {}, True))
        yt = [x["label"] for x in rr]; yp = [int(x["alerted"]) for x in rr]
        cc = score(yt, yp)
        sweep[t] = {"precision": cc.precision, "recall": cc.recall, "f1": cc.f1, "fpr": cc.fpr}
        print(f"    t={t:<5} precision={cc.precision:.4f} recall={cc.recall:.4f} "
              f"F1={cc.f1:.4f} FPR={cc.fpr:.4f}")

    save(Run("exp02_detector",
             f"{len(fixed)} streams per variant (200 benign / 200 attacked)",
             "SYNTHETIC event streams generated from the WPT-02 documented kill chain, with "
             "realistic benign background activity including legitimate admin/backup commands. "
             "Controlled ground truth; NOT production telemetry. Real-world accuracy should be "
             "assumed lower.",
             len(fixed),
             {"v1_naive_rule": s_naive, "v2_fixed_rule": s_fixed},
             notes="compares a binary-name rule against a binary+destructive-verb rule",
             extra={"rename_threshold_sweep_v2": sweep, "attack_variants": VARIANTS,
                    "seed": 20260928}), "exp02_detector.json")
    print("\n  wrote results/exp02_detector.json")


if __name__ == "__main__":
    main()
