"""
common/metrics.py -- shared evaluation harness for the whitepaper experiments.

Honesty contract for everything in this directory:
  * Every number reported in the whitepapers is produced by a script in this tree.
  * Datasets are either (a) purpose-built labeled test sets created here, or
    (b) artifacts already present on the host (source trees, binaries, certs,
    OpenSSL capabilities). Which one is stated explicitly in each experiment.
  * No result is hand-edited into a paper. run_all.py emits results/*.json and
    the paper sections quote those files.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field, asdict
from typing import Callable, Iterable, Sequence

RESULTS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "results")


# ---------------------------------------------------------------- metrics ----
@dataclass
class Confusion:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0

    @property
    def precision(self) -> float:
        d = self.tp + self.fp
        return round(self.tp / d, 4) if d else 0.0

    @property
    def recall(self) -> float:
        d = self.tp + self.fn
        return round(self.tp / d, 4) if d else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return round(2 * p * r / (p + r), 4) if (p + r) else 0.0

    @property
    def fpr(self) -> float:
        d = self.fp + self.tn
        return round(self.fp / d, 4) if d else 0.0

    @property
    def accuracy(self) -> float:
        d = self.tp + self.fp + self.fn + self.tn
        return round((self.tp + self.tn) / d, 4) if d else 0.0

    def as_dict(self) -> dict:
        d = asdict(self)
        d.update({"precision": self.precision, "recall": self.recall, "f1": self.f1,
                  "fpr": self.fpr, "accuracy": self.accuracy})
        return d


def score(y_true: Sequence[int], y_pred: Sequence[int]) -> Confusion:
    c = Confusion()
    for t, p in zip(y_true, y_pred):
        if t and p:
            c.tp += 1
        elif not t and p:
            c.fp += 1
        elif t and not p:
            c.fn += 1
        else:
            c.tn += 1
    return c


def bootstrap_ci(y_true: Sequence[int], y_pred: Sequence[int], n: int = 2000,
                 seed: int = 1337, alpha: float = 0.05) -> dict:
    """Percentile bootstrap CI for precision/recall/f1. Gives honest error bars
    on small test sets instead of implying a precision of 1.000 is exact."""
    import random
    rnd = random.Random(seed)
    n_obs = len(y_true)
    if n_obs == 0:
        return {}
    stats = {"precision": [], "recall": [], "f1": []}
    for _ in range(n):
        idx = [rnd.randrange(n_obs) for _ in range(n_obs)]
        c = score([y_true[i] for i in idx], [y_pred[i] for i in idx])
        stats["precision"].append(c.precision)
        stats["recall"].append(c.recall)
        stats["f1"].append(c.f1)
    out = {}
    for k, vals in stats.items():
        vals.sort()
        lo = vals[int((alpha / 2) * n)]
        hi = vals[min(n - 1, int((1 - alpha / 2) * n))]
        out[k] = [round(lo, 4), round(hi, 4)]
    return out


def mcc(y_true: Sequence[int], y_pred: Sequence[int]) -> float:
    """Matthews correlation coefficient - the honest single-number summary for
    imbalanced detection problems, unlike accuracy."""
    tp = sum(1 for t, p in zip(y_true, y_pred) if t and p)
    fp = sum(1 for t, p in zip(y_true, y_pred) if not t and p)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t and not p)
    tn = sum(1 for t, p in zip(y_true, y_pred) if not t and not p)
    den = ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5
    return round((tp * tn - fp * fn) / den, 4) if den else 0.0


# ------------------------------------------------------------- harness -------
@dataclass
class Run:
    experiment: str
    dataset: str
    dataset_provenance: str          # REQUIRED - state where the data came from
    n_samples: int
    metrics: dict
    notes: str = ""
    extra: dict = field(default_factory=dict)
    generated_at: str = field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))


def evaluate(experiment: str, dataset: str, dataset_provenance: str,
             samples: Iterable[dict], predictor: Callable[[dict], int],
             label_key: str = "label", notes: str = "", **extra) -> Run:
    """Run a binary detector over a labeled sample iterable and return a Run."""
    samples = list(samples)
    y_true, y_pred, failures = [], [], []
    for s in samples:
        p = int(bool(predictor(s)))
        y_true.append(int(bool(s[label_key])))
        y_pred.append(p)
        if p != y_true[-1]:
            failures.append({"id": s.get("id"), "kind": "FP" if p else "FN",
                             "text": (s.get("text") or "")[:160]})
    c = score(y_true, y_pred)
    return Run(
        experiment=experiment, dataset=dataset, dataset_provenance=dataset_provenance,
        n_samples=len(samples),
        metrics={
            "confusion": c.as_dict(),
            "mcc": mcc(y_true, y_pred),
            "bootstrap_95ci": bootstrap_ci(y_true, y_pred),
        },
        notes=notes, extra={**extra, "failures": failures[:40], "n_failures": len(failures)},
    )


def save(run: Run, name: str) -> str:
    os.makedirs(RESULTS_DIR, exist_ok=True)
    path = os.path.join(RESULTS_DIR, name)
    with open(path, "w") as fh:
        json.dump(asdict(run), fh, indent=2)
    return path


def load(name: str) -> dict:
    with open(os.path.join(RESULTS_DIR, name)) as fh:
        return json.load(fh)


def banner(title: str) -> None:
    print("\n" + "=" * 74)
    print(title)
    print("=" * 74)


def report(run: Run) -> None:
    m = run.metrics
    c = m["confusion"]
    ci = m.get("bootstrap_95ci", {})
    print(f"  dataset : {run.dataset}  (n={run.n_samples})")
    print(f"  origin  : {run.dataset_provenance}")
    print(f"  TP={c['tp']:<5} FP={c['fp']:<5} FN={c['fn']:<5} TN={c['tn']:<5}")
    print(f"  precision={c['precision']:.4f}  recall={c['recall']:.4f}  "
          f"F1={c['f1']:.4f}  FPR={c['fpr']:.4f}  MCC={m['mcc']:.4f}")
    if ci:
        print(f"  95% CI  precision={ci['precision']}  recall={ci['recall']}  f1={ci['f1']}")
    if run.notes:
        print(f"  note    : {run.notes}")
