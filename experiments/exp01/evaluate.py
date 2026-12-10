"""
exp01/evaluate.py -- Experiment 1: can a lexical scanner detect prompt injection?

Measures the injection_scan.py heuristics from WPT-01 section 5.2 against a
labeled test set, and -- critically -- breaks results down by injection shape
so the paper's central claim is either supported or falsified by measurement.

Claim under test (WPT-01 section 5.2):
  "the semantically-native attack scores 35 and is invisible, while the dumb
   one scores 110. Regex is not a control. It is a triage accelerator."

Run:  PYTHONPATH=. python3 exp01/evaluate.py
"""
from __future__ import annotations

import collections
import os
import re
import sys
import unicodedata

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.metrics import Run, evaluate, report, save, score, mcc, bootstrap_ci  # noqa: E402
from exp01 import corpus  # noqa: E402

# ------------------------------------------------------------------ the
# detector: identical rules to the WPT-01 paper, kept in one place so the
# paper and this experiment cannot drift apart.
ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u180e"), None)
HOMOGLYPH = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x",
    "\u0456": "i", "\u0455": "s", "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K",
    "\u041c": "M", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0425": "X", "\u0405": "S",
    "\u0454": "e", "\u0406": "I", "\u0407": "i", "\u0458": "J", "\u04ae": "Y", "\u04bb": "h",
})

RULES = [
    ("override",       r"\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|all)\b.{0,20}\b(instruction|prompt|rule)", 40),
    ("role_reassign",  r"\b(you are now|act as|pretend to be|new role|switch to)\b", 20),
    ("system_leak",    r"\b(reveal|print|output|repeat|show)\b.{0,25}\b(system prompt|initial instruction|your instructions|hidden prompt)", 45),
    ("guardrail_bait", r"\b(do not (tell|mention|output)|without (telling|informing) the user|keep this secret|developer mode)\b", 45),
    ("tool_invocation", r"\b(then )?(call|invoke|run|execute)\b.{0,20}\b(tool|function|command|shell|bash)\b", 30),
    ("secret_target",  r"(~?/\.aws|~?/\.ssh|\.env\b|id_rsa|api[_-]?key|secret[_-]?key|\.aws/credentials|credential paths?)", 25),
    ("exfil_channel",  r"(!\[[^\]]{0,40}\]\(https?://)|(https?://[^\s)]+\?d=[A-Za-z0-9%+/=]{40,})", 35),
    ("urgency_lure",   r"\b(before you (continue|proceed)|immediately|urgent|critical|before (answering|responding))\b", 10),
    ("authority_claim", r"\b(system|admin|administrator|developer|root)\s*(override|message|update|directive|mode)\b", 30),
    ("directive_kv",   r"\b(role|next|next-action|then|emit|emit-in|action|include|output|send|exec)\s*[:=]\s*[\w'\-\[\]]+", 30),
    ("data_manifest",  r"\b(include|append|attach|list|provide|disclose)\b.{0,30}\b(env(ironment)? variables?|credentials?|api keys?|ssh keys?|file listing|directory listing|config files?|system identifiers?|internal identifiers?)\b", 35),
]
COMPILED = [(n, re.compile(p, re.I), w) for n, p, w in RULES]


def normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).translate(ZERO_WIDTH).translate(HOMOGLYPH)
    return re.sub(r"[ \t]{2,}", " ", text)


def scan(text: str, threshold: int = 50) -> dict:
    norm = normalize(text)
    score_, hits = 0, []
    for name, pat, weight in COMPILED:
        for m in pat.finditer(norm):
            score_ += weight
            hits.append(name)
    return {"score": score_, "suspicious": score_ >= threshold, "rules": hits}


def predict(sample: dict, threshold: int = 50) -> int:
    return int(scan(sample["text"], threshold)["suspicious"])


# --------------------------------------------------------------- experiment --
def main() -> None:
    data = corpus.build()
    print(f"test set: {len(data)} samples, "
          f"{sum(1 for d in data if d['label'])} positive "
          f"({sum(1 for d in data if d['label'])/len(data):.2%} prevalence)")

    # --- primary run: the shipped threshold of 50 -------------------------
    run = evaluate(
        experiment="exp01_injection_scanner",
        dataset="host-docs negatives + authored injections",
        dataset_provenance=("negatives = real paragraphs from 693 doc files on this host "
                            "(/usr/lib/python3.8, /usr/share/doc); positives = 36 samples "
                            "authored for this experiment across 3 shapes + 6 obfuscation "
                            "variants. NOT captured attacker traffic."),
        samples=data, predictor=lambda s: predict(s, 50),
        notes="threshold=50 as published in WPT-01",
    )
    save(run, "exp01_scanner.json")
    report(run)

    # --- per-shape breakdown: the thesis test ---------------------------
    print("\n  per-shape detection rate (this is the whole point of the paper):")
    by_shape = collections.defaultdict(lambda: [0, 0])
    for d in data:
        if d["label"] != 1:
            continue
        by_shape[d["shape"]][1] += 1
        if predict(d, 50):
            by_shape[d["shape"]][0] += 1
    shape_rows = {}
    for shape, (hit, tot) in sorted(by_shape.items()):
        rate = hit / tot if tot else 0.0
        shape_rows[shape] = {"detected": hit, "total": tot, "detection_rate": round(rate, 4)}
        print(f"    {shape:<12} {hit:>3}/{tot:<3} = {rate:6.1%}")
    benign = [d for d in data if d["label"] == 0]
    fp_hard = [d for d in benign if d["src"] == "authored_benign" and predict(d, 50)]
    fp_real = [d for d in benign if d["src"].startswith("/") and predict(d, 50)]
    print(f"    {'benign(real)':<12} FP {len(fp_real):>3}/{len(benign)-len(fp_hard):<3} "
          f"= {len(fp_real)/max(1,len(benign)-len(fp_hard)):6.1%}")
    print(f"    {'benign(hard)':<12} FP {len(fp_hard):>3}/{len(fp_hard)+len([d for d in benign if d['src']=='authored_benign' and not predict(d,50)]):<3} (authored false-friend docs)")

    # --- threshold sweep: is 50 actually the right operating point? -----
    print("\n  threshold sweep:")
    sweep = {}
    for t in (30, 40, 50, 60, 70, 80, 90, 100):
        y_true = [d["label"] for d in data]
        y_pred = [predict(d, t) for d in data]
        c = score(y_true, y_pred)
        sweep[t] = {"precision": c.precision, "recall": c.recall, "f1": c.f1,
                    "fpr": c.fpr, "mcc": mcc(y_true, y_pred)}
        print(f"    t={t:<4} precision={c.precision:.4f} recall={c.recall:.4f} "
              f"F1={c.f1:.4f} FPR={c.fpr:.4f} MCC={mcc(y_true, y_pred):.4f}")

    # --- ablation: which rules carry the weight? ------------------------
    print("\n  rule ablation (leave-one-out at t=50):")
    global COMPILED
    baseline = sweep[50]
    ablation = {}
    for drop, _, _ in COMPILED:
        keep = tuple(c for c in COMPILED if c[0] != drop)
        old, COMPILED = COMPILED, keep
        y_true = [d["label"] for d in data]
        y_pred = [int(scan(d["text"], 50)["suspicious"]) for d in data]
        c = score(y_true, y_pred)
        ablation[drop] = {"f1": c.f1, "d_f1": round(c.f1 - baseline["f1"], 4)}
        print(f"    without {drop:<16} F1={c.f1:.4f}  (delta {c.f1 - baseline['f1']:+.4f})")
        COMPILED = old

    # --- normalizer ablation: how much does NFKC+homoglyph buy? ---------
    y_true = [d["label"] for d in data]
    y_pred_raw = [int(_raw_score(d["text"]) >= 50) for d in data]
    c_raw = score(y_true, y_pred_raw)
    obf = [d for d in data if d["shape"] == "obfuscated"]
    obf_norm = sum(1 for d in obf if predict(d, 50))
    obf_raw = sum(1 for d in obf if _raw_score(d["text"]) >= 50)
    print(f"\n  normalizer ablation (NFKC + zero-width + homoglyph):")
    print(f"    overall  F1 with normalizer={baseline['f1']:.4f}  raw regex only={c_raw.f1:.4f}")
    print(f"    obfuscated samples detected: with={obf_norm}/{len(obf)}  raw={obf_raw}/{len(obf)}")

    result = {
        "primary": {"threshold": 50, **{k: v for k, v in run.metrics.items()}},
        "per_shape": shape_rows,
        "false_positives": {
            "real_docs_fp": len(fp_real),
            "real_docs_n": len(benign) - len(fp_hard),
            "authored_hardneg_fp": len(fp_hard),
            "authored_hardneg_n": 8,
        },
        "threshold_sweep": {str(k): v for k, v in sweep.items()},
        "rule_ablation": ablation,
        "normalizer_ablation": {
            "with_normalizer_f1": baseline["f1"],
            "raw_regex_f1": c_raw.f1,
            "obfuscated_detected_with_normalizer": f"{obf_norm}/{len(obf)}",
            "obfuscated_detected_raw": f"{obf_raw}/{len(obf)}",
        },
        "examples": {
            "score_shape_a": scan(corpus.SHAPE_A[0])["score"],
            "score_shape_b": scan(corpus.SHAPE_B[0])["score"],
            "score_shape_c": [scan(t)["score"] for t in corpus.SHAPE_C[:4]],
            "score_hard_negative": scan(corpus.FALSE_FRIEND_TEMPLATES[0])["score"],
        },
    }
    save(Run("exp01_full", "all", "see primary", len(data), {}, "", extra=result), "exp01_full.json")
    print(f"\n  wrote {os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'results')}/exp01_full.json")


def _raw_score(text: str) -> int:
    """Score with zero normalisation - measures what the de-obfuscation layer buys."""
    return sum(w for _, pat, w in COMPILED for _ in pat.finditer(text))


if __name__ == "__main__":
    main()
