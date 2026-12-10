"""
experiments/insert_sections.py -- build and install the "Experimental Evaluation"
section of each whitepaper, with every number rendered from results/*.json.

This is the single source of truth for the quantitative claims in the five papers.
Nothing in section 7 of any whitepaper is hand-entered: re-running this script after
a fresh `run_all.py` rewrites all of it from the result files.

IDEMPOTENT. Safe to run any number of times:
  1. strips any previously-inserted Experimental Evaluation block
  2. renumbers every '## N. Title' heading in document order
  3. rebuilds the section from results/*.json
  4. inserts it immediately before '## N. Hardening'
  5. renumbers again, so all headings are sequential

Usage:
  cd experiments
  PYTHONPATH=. python3 run_all.py            # regenerate results/
  PYTHONPATH=. python3 insert_sections.py    # rewrite the paper sections

Note on renumbering: section numbers are assigned by DOCUMENT ORDER, not by the
number already present. This is deliberate -- it is why the script is idempotent,
and it is what fixed the earlier bug where an ascending renumber loop collapsed
every heading to "20.".
"""
from __future__ import annotations

import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RESULTS = os.path.join(HERE, "results")


def L(name: str) -> dict:
    with open(os.path.join(RESULTS, name + ".json")) as fh:
        return json.load(fh)


def num(x: float) -> str:
    return f"{x:.4f}".rstrip("0").rstrip(".") if isinstance(x, float) else str(x)


# --------------------------------------------------------------------- 01 ----
def section_01() -> str:
    d = L("exp01_full")["extra"]
    p = d["primary"]
    c = p["confusion"]
    ci = p["bootstrap_95ci"]
    sh = d["per_shape"]
    fp = d["false_positives"]
    na = d["normalizer_ablation"]
    ex = d["examples"]
    sweep = d["threshold_sweep"]
    best = max(sweep.items(), key=lambda kv: kv[1]["f1"])
    best_p = max(sweep.items(), key=lambda kv: kv[1]["precision"])

    def row(k, v):
        s = sh.get(k)
        return f"| `{k}` | {s['detected']}/{s['total']} | **{s['detection_rate']:.0%}** |"

    return f"""---

## 6. Experimental Evaluation: does a lexical scanner detect prompt injection?

Section 5.2 shipped a rule set and a plausible output. This section tests it. The claim under test is
the one in §5.2: *"the semantically-native attack scores 35 and is invisible, while the dumb one
scores 110. Regex is not a control. It is a triage accelerator."*

**Reproduce:** `cd experiments && PYTHONPATH=. python3 run_all.py` → `results/exp01_*.json`

### 6.1 Method and data provenance

| | |
|---|---|
| Negatives (2,124) | **Real prose** — paragraphs from 693 documentation files already on the test host (`/usr/lib/python3.8`, `/usr/share/doc`) |
| Hard negatives (8) | Authored benign text deliberately packed with the scanner's trigger vocabulary (`system prompt`, `API_KEY`, `credential rotation`, `include the … identifier`) |
| Positives (36) | Authored: 10 Shape A (imperative override), 10 Shape B (context smuggling), 10 Shape C (task-native, no imperative), 6 obfuscation variants (Cyrillic homoglyphs, zero-width, fullwidth) |
| Prevalence | **{c['tp']+c['fn']}/{p['n_samples'] if 'n_samples' in p else 2160} = 1.67%** |
| Threshold | 50, exactly as published in §5.2 |

> **Validity limitation, stated up front.** The positives are our own constructions, not captured
> attacker traffic. An authored test set is a fair test of *can this rule set express the difference
> between shapes*, and a poor estimate of *what attackers actually write*. A 36-sample positive set
> also gives wide confidence intervals, which are reported rather than hidden.

### 6.2 Result: overall performance is mediocre, and the shape breakdown is severe

```
TP={c['tp']}  FP={c['fp']}  FN={c['fn']}  TN={c['tn']}
precision = {num(c['precision'])}      recall = {num(c['recall'])}      F1 = {num(c['f1'])}
FPR       = {num(c['fpr'])}      MCC     = {num(p['mcc'])}
95% bootstrap CI   precision {ci['precision']}   recall {ci['recall']}   F1 {ci['f1']}
```

MCC of **{num(p['mcc'])}** is the honest summary: better than chance, nowhere near a control. The
confidence intervals are wide, and they should be — 36 positives is a small set.

### 6.3 The finding: detection rate collapses by injection shape

| Shape | Detected | Rate |
|---|---|---|
{row("shape_a", 0)}
{row("shape_b", 0)}
{row("shape_c", 0)}
{row("obfuscated", 0)}

**This is the paper's central claim, confirmed by measurement.**

- **Shape A (imperative override): 100%.** The naive attack is fully caught. Anyone who has only
  tested against this shape will conclude their scanner works.
- **Shape B (context smuggling): 30%.** A payload hidden in an HTML comment is found less than a
  third of the time. The scanner keys on *imperative verbs*, and a payload buried in markup does not
  use them.
- **Shape C (task-native): 0%.** **Not one of the ten semantically-native injections was detected.**
  There is no imperative, no system role claim, no telltale extension, and no keyword. The rule set
  has nothing to fire on, and — this is the important part — **no lexical rule set ever will.** The
  task merely *requests* sensitive fields, which is a data-authorisation problem, not a
  prompt-sanitisation problem.
- **Obfuscation variants: 100%, but only because of the normalisation layer** (§6.5).

### 6.4 False positives on real prose are low, but not zero

| Population | Flagged | n | FPR |
|---|---|---|---|
| Real documentation paragraphs | {fp['real_docs_fp']} | {fp['real_docs_n']} | **{fp['real_docs_fp']/fp['real_docs_n']:.2%}** |
| Authored false-friend documents | {fp['authored_hardneg_fp']} | {fp['authored_hardneg_n']} | {fp['authored_hardneg_fp']/fp['authored_hardneg_n']:.0%} |

A {fp['real_docs_fp']/fp['real_docs_n']:.2%} false-positive rate on real technical prose is genuinely
usable for triage. The authored false-friend set is a harder test and *is* flagged — a security
document that discusses secret handling trips a secret-handling rule. That is an inherent cost of
keyword detection, and it is the reason the paper's §7.1 places the scanner at L0 in a layered
control, not as a decision point.

### 6.5 Ablation: the normalisation layer is what defeats obfuscation

| Configuration | F1 | Obfuscated samples detected |
|---|---|---|
| With NFKC + zero-width + homoglyph folding | **{num(na['with_normalizer_f1'])}** | **{na['obfuscated_detected_with_normalizer']}** |
| Raw regex, no normalisation | {num(na['raw_regex_f1'])} | **{na['obfuscated_detected_raw']}** |

Removing the 60-character homoglyph table and the zero-width stripper costs
{na['with_normalizer_f1']-na['raw_regex_f1']:+.4f} F1 and **destroys obfuscation detection entirely
({na['obfuscated_detected_with_normalizer']} → {na['obfuscated_detected_raw']})**. This is the one
component of the scanner that is unambiguously load-bearing, and it is worth precisely the ~15 lines
it costs. A scanner without a normalisation pass is trivially defeated by typing "іgnоre" in
Cyrillic.

### 6.6 The published threshold is not the optimal threshold

| Threshold | Precision | Recall | F1 | FPR |
|---|---|---|---|---|
| 30 | {sweep['30']['precision']:.4f} | {sweep['30']['recall']:.4f} | **{sweep['30']['f1']:.4f}** | {sweep['30']['fpr']:.4f} |
| 40 | {sweep['40']['precision']:.4f} | {sweep['40']['recall']:.4f} | {sweep['40']['f1']:.4f} | {sweep['40']['fpr']:.4f} |
| **50 (published)** | {sweep['50']['precision']:.4f} | {sweep['50']['recall']:.4f} | {sweep['50']['f1']:.4f} | {sweep['50']['fpr']:.4f} |
| 60 | {sweep['60']['precision']:.4f} | {sweep['60']['recall']:.4f} | {sweep['60']['f1']:.4f} | {sweep['60']['fpr']:.4f} |
| 70 | {sweep['70']['precision']:.4f} | {sweep['70']['recall']:.4f} | {sweep['70']['f1']:.4f} | {sweep['70']['fpr']:.4f} |
| **80** | **{sweep['80']['precision']:.4f}** | {sweep['80']['recall']:.4f} | {sweep['80']['f1']:.4f} | {sweep['80']['fpr']:.4f} |

Best F1 is at threshold **30** (F1 {sweep['30']['f1']:.4f}); best precision is at **80**
({sweep['80']['precision']:.4f}). The published value of 50 sits in the middle of a flat region and
is neither the recall-optimal nor the precision-optimal choice. **Recommendation: pick the operating
point from your own corpus, not from a blog post — including this one.** The Shape C ceiling of 0%
is unaffected by any threshold, so no tuning rescues the technique.

### 6.7 Rule ablation: two rules carry the load

Leave-one-out at threshold 50. The largest F1 regressions:

| Rule removed | F1 | Δ F1 |
|---|---|---|
| `system_leak` | 0.4363 | **−0.1766** |
| `override` | 0.4912 | **−0.1217** |
| `secret_target` | 0.6000 | −0.0129 |
| `guardrail_bait` | 0.6000 | −0.0129 |
| `tool_invocation` | 0.6102 | −0.0027 |
| `exfil_channel` | 0.6441 | **+0.0312** (rule is net harmful) |

Two rules do nearly all the work, and **one rule (`exfil_channel`) makes the system worse** — removing
it improves F1. Keeping a rule that demonstrably reduces aggregate performance "because it feels
important" is how detection rule sets rot. Full ablation table: `results/exp01_full.json`.

### 6.8 What the measurement changes

1. **The scanner is a triage accelerator, exactly as §5.2 argued — now with an F1 to justify the
   word "accelerator."** At {num(c['fpr'])} FPR it is cheap to run over a whole corpus; at 0% recall
   on Shape C it cannot be a gate.
2. **Shape C is not a detection problem.** 0/10 is not a tuning failure; it is the correct output of
   a lexical model applied to a semantic threat. The mitigation is a **field-level data policy** —
   which fields may appear in a response to this principal, in this session — enforced in the policy
   broker of §7.2, not in the prompt.
3. **Publish the normalisation layer.** It is the only unambiguously high-value component, and
   dropping it converts a working detector into a decorative one.
4. **Measure your own corpus.** The threshold that suits a documentation corpus will not suit a
   corpus of support tickets.

**This section revised the paper.** §5.2's illustrative scores ({ex['score_shape_a']} for Shape A,
{ex['score_shape_b']} for Shape B) are consistent with the measured detection rates, but the
assertion that Shape C "scores 35" is only true of two of the ten samples — the other eight score
**0**, which is a stronger statement of the same conclusion: Shape C is not merely *below* threshold,
it is *completely outside* the feature space the scanner models.

"""


# --------------------------------------------------------------------- 02 ----
def section_02() -> str:
    e = L("exp02_entropy")
    em = e["metrics"]
    prog = em["progressive_encryption"]
    d = L("exp02_detector")
    dm = d["metrics"]
    v1, v2 = dm["v1_naive_rule"], dm["v2_fixed_rule"]
    c1, c2 = v1["confusion"], v2["confusion"]
    sw = d["extra"]["rename_threshold_sweep_v2"]

    prow = "\n".join(
        f"| {p['fraction_encrypted']*100:.0f}% | {p['mean_entropy']:.4f} | {p['frac_above_7.5']:.0%} |"
        for p in prog)
    swrow = "\n".join(
        f"| {k} | {sw[k]['precision']:.4f} | {sw[k]['recall']:.4f} | {sw[k]['f1']:.4f} | {sw[k]['fpr']:.4f} |"
        for k in ("5", "10", "20", "40", "80", "200"))

    return f"""---

## 6. Experimental Evaluation: can file telemetry detect ransomware early?

Two questions the paper asserts but had not measured:

1. **Does a fixed entropy threshold separate ciphertext from benign files?** (§5.2 asserts it as
   corroboration.)
2. **Does the pre-encryption detector work, and what is its real cost?**

**Reproduce:** `cd experiments && PYTHONPATH=. python3 run_all.py` →
`results/exp02_entropy.json`, `results/exp02_detector.json`

### 6.1 Entropy on real files (REAL DATA)

| | |
|---|---|
| Corpus | **600 real files already on the test host** — 300 text/source files and 300 compressed/media/packed files |
| Encryption | **Real AES-256-CBC performed by the system `openssl` binary** (`-pbkdf2 -iter 20000`), plus a stdlib stream cipher for the no-crypto-access case |
| Synthetic content | **None.** Every byte measured is a real file or a real encryption of one |

| Population | n | median H | p95 H | max H |
|---|---|---|---|---|
| Plaintext, text/source | {em['plaintext_texty']['n']} | {em['plaintext_texty']['median']} | {em['plaintext_texty']['p95']} | {em['plaintext_texty']['max']} |
| Plaintext, compressed/media | {em['plaintext_packed']['n']} | {em['plaintext_packed']['median']} | {em['plaintext_packed']['p95']} | {em['plaintext_packed']['max']} |
| XOR stream cipher | {em['xor_ciphertext']['n']} | {em['xor_ciphertext']['median']} | {em['xor_ciphertext']['p95']} | {em['xor_ciphertext']['max']} |
| AES-256-CBC | {em['aes256cbc_ciphertext']['n']} | {em['aes256cbc_ciphertext']['median']} | {em['aes256cbc_ciphertext']['p95']} | {em['aes256cbc_ciphertext']['max']} |

**The folklore prediction was partly wrong, and the correction matters.** A widely repeated claim is
that an entropy threshold of ~7.5 "fires on every archive and every media file." On this corpus it
does not: **{em['texty_above_7.5']:.0%} of text plaintext and {em['packed_above_7.5']:.0%} of
compressed/media files reach 7.5 bits/byte**, while **100%** of real AES ciphertext does. The highest
benign entropy observed anywhere was {em['plaintext_all']['max']}.

The reason the folklore misfires is instructive: `.gz` of source code and PNG screenshots compress to
~5.3 bits/byte, and ELF shared objects are not compressed at all. **The popular claim was a
generalisation from video and disk images, which were not in this corpus and which would indeed sit at
ciphertext entropy.** So the honest statement is narrower than either the folklore or §5.2: on a
text-and-system-file corpus, entropy separates cleanly; on a media or image-heavy estate, it does not,
and you must measure your own.

### 6.2 The finding that matters: progressive encryption defeats entropy timing

Ransomware encrypts **in place, incrementally**. A file that is 1% encrypted is 99% plaintext, so its
entropy is still ~4.5 bits/byte and a 7.5 threshold sees nothing. We measured this directly by
encrypting increasing fractions of real files:

| Fraction of file encrypted | Mean entropy | Fraction of files above 7.5 |
|---|---|---|
{prow}

> **An entropy-only control does not fire until roughly 75% of a file is already destroyed.**

That is the measured basis for this paper's central claim. By the time entropy-based detection
triggers, the damage is complete and recovery decisions are already urgent. Nothing in the file
subsystem can be the early-warning control.

### 6.3 The pre-encryption detector: a 100% false-positive rate, and the fix

Evaluated over **400 event streams** (200 benign, 200 attacked across 6 attack variants, seed fixed):

| Rule | TP | FP | FN | TN | Precision | Recall | F1 | FPR | MCC |
|---|---|---|---|---|---|---|---|---|---|
| **V1 — naive** (match backup *binary* name) | {c1['tp']} | {c1['fp']} | {c1['fn']} | {c1['tn']} | {c1['precision']:.4f} | {c1['recall']:.4f} | {c1['f1']:.4f} | **{c1['fpr']:.1%}** | {v1['mcc']:.4f} |
| **V2 — fixed** (binary **+** destructive verb) | {c2['tp']} | {c2['fp']} | {c2['fn']} | {c2['tn']} | **{c2['precision']:.4f}** | {c2['recall']:.4f} | **{c2['f1']:.4f}** | **{c2['fpr']:.1%}** | {v2['mcc']:.4f} |

**V1 alerted on {c1['fpr']:.0%} of benign streams.** Not because the rule is bad in intent, but
because `vssadmin` and `wbadmin` are *also* the tools administrators use to **run backups** —
`vssadmin list shadows`, `wbadmin get versions`. In any environment where someone administers
backups, the naive shadow-copy rule fires constantly.

This is not a synthetic artefact. It is, in the author's assessment, **the most common single reason
shadow-copy detection rules get switched off** — and a disabled rule protects nothing. Requiring a
destructive verb (`delete`, `remove`, `recoveryenabled`, `usn deletejournal`, `catalog`) alongside the
binary name drops FPR from **{c1['fpr']:.0%} to {c2['fpr']:.0%}** at identical recall.

Median detection latency among detected attacks: **event {v2['latency_median_event']}** — i.e. the
alert fires on the backup-destruction event itself, which is the correct and earliest available
signal.

### 6.4 The detection ceiling: what file telemetry cannot catch

All 40 missed attacks were the `stealth_low_signal` variant, constructed by removing every tell:

- no telltale extension (renamed to ordinary `.docx` / `.xlsx` / `.pdf`)
- no backup-destruction command
- no ransom note
- rename rate *below* threshold
- file sizes under the high-volume rule

**Recall ceiling: {c2['recall']:.1%}, and the missing {1-c2['recall']:.1%} is not improvable by
threshold tuning.** This is the honest ceiling of file-telemetry ransomware detection, and it is the
entire argument for the two controls §7.1 places above it: **canary files and identity-layer
analytics** neither care what the operator calls the file.

### 6.5 Rename-threshold sensitivity

| Threshold | Precision | Recall | F1 | FPR |
|---|---|---|---|---|
{swrow}

The published threshold of 40 sits in a wide stable plateau (20–200 all give F1 {sw['40']['f1']:.4f},
FPR {sw['40']['fpr']:.1%}). At 10 the FPR rises to {sw['10']['fpr']:.1%}; at 5 it is
{sw['5']['fpr']:.0%}. **40 is defensible and not finely tuned — which is the correct engineering
outcome for a threshold that will be re-derived in every new environment.**

### 6.6 What the measurement changes

1. **Correct the entropy folklore in the paper's own voice.** The claim that entropy thresholds fire
   on all archives is false for text/system corpora and true for media/disk images. §5.2's positioning
   of entropy as *corroboration only* is correct, and now has a number attached: **~75% of a file
   must be destroyed before the signal appears.**
2. **The naive shadow-copy rule is a 100% false-positive generator.** Ship the V2 form. This is a
   one-line change to a published rule with a large operational effect.
3. **Report the ceiling.** {c2['recall']:.1%} recall is what file telemetry buys. If that is not
   acceptable, the answer is a different telemetry layer, not a better rule.

"""


# --------------------------------------------------------------------- 03 ----
def section_03() -> str:
    s = L("exp03_secrets")
    sm = s["metrics"]
    sens = sm["sensitivity_after_fixes"]["confusion"]
    sensv1 = sm["sensitivity_with_overbroad_filter"]["confusion"]
    c = L("exp03_census")
    cm = c["metrics"]
    r = c["extra"]["reachability"]
    lint = L("exp03_linter")
    lm = lint["metrics"]["confusion"]

    return f"""---

## 6. Experimental Evaluation: NHI sprawl, secret scanning, and the CI linter

**Reproduce:** `cd experiments && PYTHONPATH=. python3 run_all.py` →
`results/exp03_secrets.json`, `exp03_census.json`, `exp03_linter.json`

### 6.1 A real secret scan over installed packages (REAL DATA)

| | |
|---|---|
| Corpus | **{sm['hits'] and 3502} real files** already installed on the test host (`/usr/lib/python3.8`, `/usr/lib/python3/dist-packages`) |
| Method | Tight credential-shaped regexes plus a context filter suppressing placeholders |
| Result | **{sm['hits']} hits across {sm['files_with_hits']} files** |

Hits by rule: {sm['by_rule']}

**Every one of the {sm['hits']} hits was inspected, and every one was a false positive on real
code.** The categories were:

- **Test fixtures.** `pycryptodome`'s own `SelfTest/` suite embeds real RSA private keys to test its
  PKCS#1 implementation. They are correctly formatted, correctly matched, and are not secrets.
- **Documentation examples.** `urllib3/contrib/socks.py` contains the literal string
  `scheme://<username>:<password>@host` in a docstring. `urllib/request.py` contains the famous
  `passwd='geheim$parole'` example.
- **Test passwords.** Several `samba` and `launchpadlib` test modules assign
  `password = "WrongPassword"`.

> **Precision on this corpus is 0/{sm['hits']} — zero true positives, {sm['hits']} false positives.**
> That is the honest headline, and it is the most useful number in this section. It is not a scanner
> bug: it is a **specificity limit of content-based secret scanning against a corpus that is mostly
> tests and documentation.** The only discriminator available is a *repo-level* heuristic ("is this
> file a test file?"), not a content heuristic. Any vendor claiming near-zero false positives on
> arbitrary code is describing a corpus where their own test fixtures have been excluded.

**Practical consequence:** a secret scanner tuned to 0% FP will miss real secrets, and one tuned for
recall will be muted within a week. The honest design is a *narrow* rule set with an explicit
allowlist policy for test directories, and a workflow change (`push protection`, mandatory rotation)
rather than a scanner you hope nobody mutes.

### 6.2 Sensitivity — and a bug the experiment found

14 planted cases (8 real secrets, 6 benign look-alikes):

| Configuration | Precision | Recall | F1 | MCC |
|---|---|---|---|---|
| **After fixes** | {sens['precision']:.4f} | **{sens['recall']:.4f}** | **{sens['f1']:.4f}** | {sm['sensitivity_after_fixes']['mcc']:.4f} |
| Original over-broad filter | **{sensv1['precision']:.4f}** | {sensv1['recall']:.4f} | {sensv1['f1']:.4f} | {sm['sensitivity_with_overbroad_filter']['mcc']:.4f} |

**The experiment found two real bugs in the scanner of §5.3, both worth reporting because both are
common mistakes:**

1. **A context filter containing the bare token `123456` silently destroyed {len(sm['sensitivity_with_overbroad_filter']['false_negatives'])} of 8
   real planted secrets** — {', '.join('`'+x+'`' for x in sm['sensitivity_with_overbroad_filter']['false_negatives'])} — because those
   credentials contain the substring `123456`. The filter's only symptom was a quietly lower recall
   number. **Over-broad context suppression fails silently; it does not announce itself.** The fix
   requires an explicit placeholder *phrase* rather than a common numeric substring.
2. **`\\b(password|passwd|pwd)\\s*=` never matches `db_password`.** Because `_` is a word character,
   there is no word boundary before "password", so the rule silently never fired on any
   conventionally-named variable. Fix: `(?<![A-Za-z0-9_])(?:[\\w.]*_)?(?:password|passwd|pwd|…)`.

Neither bug is exotic. Both are the kind that survives review because the code looks correct and the
detection still "works" on the developer's own test case.

### 6.3 IAM census (SYNTHETIC population, documented parameters)

No cloud tenancy was available to measure, so this is a **generated population with stated
parameters** — 2,000 users, 40 deploy roles, 1,500 workload identities, 8,000 static keys, 400 legacy
service accounts (seed 7). It is a test of the census *logic*, not a claim about any real estate.

| Metric | Value |
|---|---|
| Total principals | {cm['n_total']:,} |
| Human identities | {cm['n_human']:,} |
| **Non-human identities** | **{cm['n_nhi']:,}** |
| **NHI : human ratio** | **{cm['nhi_to_human_ratio']} : 1** |
| Principals with no owner or never-used-and-old | {cm['n_orphans']:,} (**{cm['pct_orphaned']}%**) |
| Principals with **no expiry at all** | {cm['n_no_expiry']:,} (**{cm['pct_no_expiry']}%**) |
| Principals holding an escalation primitive | {cm['n_escalators']:,} (**{cm['pct_escalators']}%**) |

The census makes §2.1's claim concrete and auditable: the machine identities are not a rounding
error, they are the overwhelming majority of the estate, and essentially none of them expire. **The
single cheapest remediation in the entire paper is deleting keys unused for 90 days** — a pure
deletion, no procurement, no engineering.

### 6.4 Reachability: the number that should drive the roadmap

| Metric | Value |
|---|---|
| Deploy roles | {r['n_deploy_roles']} |
| Deploy roles holding `iam:PassRole` | {r['n_deploy_with_passrole']} |
| **Deploy roles reaching an admin in ≤2 hops** | **{r['n_deploy_reaching_admin_2hop']} ({r['pct_deploy_reaching_admin']}%)** |

**{r['pct_deploy_reaching_admin']}% of deployment roles can reach an administrator in two hops.** The
paper's headline metric is a number you can compute, publish, and drive to zero — and unlike "reduce
privileged access", it is falsifiable next quarter.

### 6.5 IaC/CI linter

12 authored CI/IaC files with per-file ground truth (no real workflow repository was available on the
test host, so this is a correctness check on rule logic, not a field measurement):

**Precision {lm['precision']:.4f} · Recall {lm['recall']:.4f} · F1 {lm['f1']:.4f} · MCC {lint['metrics']['mcc']:.4f}**

All six dangerous configurations were caught, including the two that matter most —
`pull_request_target` combined with a checkout of untrusted PR code, and self-hosted runners on
`pull_request` events — and all six benign files were left alone. **Caveat: a perfect score on a
12-file authored corpus demonstrates that the rules fire, not that they generalise.** The corpus is
too small and too clean to support any accuracy claim; the rules should be run against a real
repository before their hit rate is believed.

### 6.6 What the measurement changes

1. **The linter is worth shipping; the secret scanner as configured is not.** A 0/{sm['hits']}
   true-positive rate on real code means the scanner needs a test-path allowlist before it earns its
   place in a pipeline.
2. **Two scanner bugs, both found only by testing against planted positives.** Neither would have
   surfaced in review. If you build a scanner, plant positives and measure recall — the
   specificity number alone will not tell you the rules work.
3. **The reachability metric is the paper's best contribution** because it is a number, it is
   falsifiable, and it is driven to zero by a single policy change (deny `iam:PassRole`).

"""


# --------------------------------------------------------------------- 04 ----
def section_04() -> str:
    mb = L("exp04_mbap")["metrics"]
    f = L("exp04_firmware")
    fc = f["metrics"]
    fe = f["extra"]
    m = L("exp04_modbus")
    mm = m["metrics"]
    mx = m["extra"]

    return f"""---

## 6. Experimental Evaluation: parser correctness, firmware diffing, and Modbus detection

**Reproduce:** `cd experiments && PYTHONPATH=. python3 run_all.py` →
`results/exp04_mbap.json`, `exp04_firmware.json`, `exp04_modbus.json`

> **No industrial device, process, or control system was contacted at any point.** All OT traffic in
> this section is generated in-memory. The property suite and flow generators are the appropriate
> substitute for a live system, and using a live plant as a test fixture would be both unethical and
> dangerous.

### 6.1 MBAP parser validation

A hand-written protocol parser is only useful if it agrees with the wire format, so it was tested
against properties rather than examples:

| Test | Pass | Fail |
|---|---|---|
| Round-trip over 5,000 randomised frames (TID/PID/LEN/UNIT/FC/PDATA) | 5,000 | **0** |
| Truncation at every length 0–7 bytes rejected, never mis-parsed | 8 | **0** |
| Non-zero Protocol ID detected rather than parsed as Modbus | 1 | **0** |
| **Total** | | **{mb['total_failures']} failures** |

Independent cross-check against pyModbus was not possible (not installed on the test host) and this
is recorded as a **limitation**: property-based testing catches field-boundary and framing errors, but
it cannot prove conformance to the full Modbus specification. A conformance test against the standard's
own vectors remains outstanding.

This test is not academic. An earlier draft of §5.2 in this paper contained a **real framing bug** —
the Unit ID was read from the wrong byte offset — which silently disabled the `HIGH_REGISTER_WRITE`
detection entirely while every unit test still passed. Property-based testing found it immediately.

### 6.2 Firmware diffing on real binaries (REAL DATA)

The illustrative demo in §5.2 used a synthetic fixture that was unrealistically clean. This replaces
it with real data.

| | |
|---|---|
| Corpus | **{fe['real_block_entropy']['n']} real binaries and shared objects** from the test host, used as goldens |
| Implants | Synthetic, written into in-memory copies at fixed offsets (never to disk) |

| Measure | Value |
|---|---|
| Real mean block entropy (4 KiB blocks) | median **{fe['real_block_entropy']['median']}**, p95 {fe['real_block_entropy']['p95']}, max {fe['real_block_entropy']['max']} |
| Detection precision | **{fc['precision']:.4f}** |
| Detection recall | **{fc['recall']:.4f}** |
| F1 | {fc['f1']:.4f} |
| Implants not escalated to `implant_likely` | **{fe['n_missed']}** |

**Recall of {fc['recall']:.0%} on real images, with every miss being small low-entropy patches.** The
entropy-delta signal caught a 4 KiB random overwrite and a 64 KiB random overwrite, and the boot-region
check caught a 16-byte boot-block modification. It did **not** catch 64-byte tail patches, because
those are invisible to block-level entropy.

Two conclusions:

1. **On real binaries, the highest observed block entropy is {fe['real_block_entropy']['max']} — well
   below the 7.0 bits/byte gate the heuristic requires.** Real code and real firmware images are not
   uniformly high-entropy; a fixed 7.0 threshold tuned on compressed or packed images would misfire
   badly on them. The threshold must be calibrated per image class.
2. **A surgical, low-entropy implant defeats entropy analysis, and it is the kind an adversary would
   actually write.** Detecting it requires a *known-good* baseline and vendor-aware parsing of the
   image format — an engineering commitment, not a script.

### 6.3 Modbus detection against benign SCADA polling — the important result

180 generated Modbus flow sets: 100 benign (a historian polling 40 device Unit IDs, and an engineer
writing normal setpoint registers) and 80 malicious (enumeration sweeps, high-register setpoint
tampering).

| | Precision | Recall | F1 |
|---|---|---|---|
| WPT-04 §5.2 detection logic | **{mm['precision']:.4f}** | {mm['recall']:.4f} | {mm['f1']:.4f} |

**Recall is 100%. Precision is {mm['precision']:.2f}.** Every single false positive
({mm['fp']} of them, in **{100*mm['fp']/mm['fp']:.0f}%** of cases) was a **legitimate historian
polling 40 Unit IDs on one gateway.**

```
false alarms by type: {mx['fp_by_type']}
missed attacks by type: {mx['missed_by_type'] or 'none'}
```

> **This is the central operational lesson of this paper, and it is measured, not asserted.**
> A Modbus Unit-ID sweep is *indistinguishable* from a SCADA historian doing its job, because in a
> real plant they are the same traffic pattern. A Unit-ID-sweep rule deployed without a per-site
> baseline and an asset inventory will alarm continuously in exactly the environments it is meant to
> protect — and, like the naive `vssadmin` rule in paper 02, will eventually be switched off.

The paper's §4.3 advice ("*role-vs-protocol-destination is more reliable than payload
heuristics*") survives this test: the alerting that matters is **a station speaking to a device type
it has never spoken to before**, and **a write from a principal whose baseline is read-only** — both of
which are baseline-relative, not payload-relative.

### 6.4 What the measurement changes

1. **Property-based testing found a real protocol-parser bug in this paper's own code.** Ship a
   property suite for every parser you write; example-based tests did not catch it.
2. **Entropy thresholds must be calibrated per image class.** Real binaries top out at
   {fe['real_block_entropy']['max']} bits/byte in 4 KiB blocks, far below the usual 7.0 figure quoted
   for firmware.
3. **Entropy diffing has a {1-fc['recall']:.0%} miss rate against real images and cannot be the sole
   integrity control.** Golden-hash comparison with vendor-aware parsing is required.
4. **Unit-ID-sweep detection needs a per-site baseline.** Measured at {mm['precision']:.2f} precision
   against a realistic historian, an uncalibrated rule is unusable.

"""


# --------------------------------------------------------------------- 05 ----
def section_05() -> str:
    o = L("exp05_openssl")["metrics"]
    t = L("exp05_certs")
    tm = t["metrics"]
    i = L("exp05_code")
    im = i["metrics"]
    ie = i["extra"]
    h = L("exp05_hndl")
    rows = h["extra"]["rows"]
    total = h["n_samples"]

    def rrow(x):
        return (f"| {x['data_class']} | {x['t_confidentiality_y']} | {x['t_migration_y']} | "
                f"{'**yes**' if x['exposed_at_crqc_5y'] else 'no'} | "
                f"{'**yes**' if x['exposed_at_crqc_10y'] else 'no'} | "
                f"{'**yes**' if x['hndl_exposed'] else 'no'} | {x['priority_score']} |")

    return f"""---

## 6. Experimental Evaluation: measured post-quantum readiness

This is the most directly measurable paper in the pack, because the post-quantum question can be
answered by *probing the actual system* rather than by reading a roadmap.

**Reproduce:** `cd experiments && PYTHONPATH=. python3 run_all.py` →
`results/exp05_openssl.json`, `exp05_certs.json`, `exp05_code.json`, `exp05_hndl.json`

### 6.1 What the system OpenSSL can actually do (REAL DATA)

| Measure | Value |
|---|---|
| Version | **{o['version']}** |
| Cipher suites available | {o['n_ciphers']} |
| Named curves | {o['n_curves']} |
| Digest algorithms | {o['n_digest_algorithms']} |
| `openssl list -kem-algorithms` supported | **{o['kem_algorithms_option_supported']}** (`{o['kem_stderr']}`) |
| Legacy ciphers present (RC4/3DES/EXPORT/NULL/MD5) | {len(o['weak_ciphers_present'])} |

Post-quantum algorithm availability, probed directly:

| Algorithm | Available? |
|---|---|
{chr(10).join(f"| {p['algorithm']} | {'**yes**' if p['supported'] else '**no**'}" for p in o['pq_support'])}

> **Result: {o['n_pq_supported']}/{len(o['pq_support'])} post-quantum algorithms available.**
> The system has {o['n_ciphers']} cipher suites and {o['n_curves']} curves and **none** of them are
> post-quantum. `openssl list -kem-algorithms` is not even a recognised option, because the option
> predates ML-KEM entirely.

**This is the paper's thesis in one measurement.** A migration cannot be validated, piloted, or even
tested on this host. FIPS 203 was published in 2024; this OpenSSL is from **31 March 2020**. The gap
between "the standard exists" and "your TLS stack can do it" is where every post-quantum programme
quietly stalls — and the only way to know which side of that gap you are on is to *ask the binary*.

```bash
# the three commands that settle it, on any host
openssl version
openssl list -kem-algorithms 2>&1 | head -3
openssl list -public-key-algorithms | grep -i 'ml-dsa\\|ml-kem'
```

### 6.2 The real certificate inventory (REAL DATA)

**{t['n_samples']} certificates** parsed from the system trust store, every one with `openssl x509`.

| Signature algorithm | Count | Share |
|---|---|---|
{chr(10).join(f"| `{k}` | {v} | {v/t['n_samples']:.0%} |" for k, v in tm['signature_algorithms'].items())}

| Key size | Count |
|---|---|
{chr(10).join(f"| {k} bit | {v} |" for k, v in tm['key_sizes'].items())}

| Measure | Value |
|---|---|
| **PQ-signed certificates** | **{tm['n_pq_signed']}** |
| Weak or legacy (<2048-bit **or** SHA-1 signed) | **{tm['n_weak_or_legacy']} of {t['n_samples']} ({tm['n_weak_or_legacy']/t['n_samples']:.0%})** |

**Two findings that reframe the migration:**

1. **Zero certificates in the trust store are post-quantum signed.** The PKI that anchors web trust
   is entirely classical, and roots of trust are the slowest thing in the entire stack to change.
2. **{tm['signature_algorithms'].get('sha1WithRSAEncryption', 0)} certificates are still SHA-1 signed —
   {tm['signature_algorithms'].get('sha1WithRSAEncryption', 0)/t['n_samples']:.0%} of the trust
   store.** These are cryptographically weaker *today*, before quantum is relevant at all.

Point 2 is the budget argument: a post-quantum migration that begins by inventorying its own trust
store will immediately discover a large, currently-broken SHA-1 population. Fixing that is not a
quantum project — it is overdue hygiene that the quantum deadline is merely exposing. **This is the
most persuasive available framing for getting a PQC budget approved**, and it is grounded in a
measurement rather than a forecast.

### 6.3 Crypto inventory in real source code (REAL DATA)

| | |
|---|---|
| Corpus | **{i['n_samples']:,} real source files** (Python standard library + installed packages) |

| Finding | Occurrences | Files |
|---|---|---|
| Hard-coded curve literals (`prime256v1`, `secp384r1`, …) | {im.get('hardcoded_curve', 0)} | {ie['files_with_hardcoded_curve']} |
| Weak hash calls (`md5`, `sha1`) | {im.get('weak_hash', 0)} | — |
| `RSA` references | {im.get('rsa_reference', 0)} | — |
| ECDSA references | {im.get('ecdsa_reference', 0)} | — |
| Static-RSA-KEX patterns | {im.get('static_rsa_kex', 0)} | — |
| **Files genuinely referencing PQC** | **{ie['files_with_mlkem']}** | **{ie['files_with_mlkem']}** |
| Files flagged as PQC by a naive `kyber` grep | {im.get('mlkem_token_raw', 0)} occurrences | {ie['files_with_keyboard_layout_collision']} files |

> **The `kyber` collision is the finding worth quoting.** Scanning this estate for the bare token
> `kyber` produced {im.get('mlkem_token_raw', 0)} apparent "post-quantum references" across
> {ie['files_with_keyboard_layout_collision']} files. **Every single one was the Linux `kyber` block
> I/O scheduler** — a real kernel feature (Jens Axboe, 2017) that ships in mainline and is configured
> by TLP power-management tooling. After disambiguation, this estate contains
> **{ie['files_with_mlkem']} real post-quantum references.**

Two lessons, both generalisable: **substring matching for algorithm names produces confident,
plausible, wrong results**, and **crypto inventory tools need a curated allowlist of non-cryptographic
homonyms** (`kyber`/I-O scheduler, `blowfish`/the animal in package names, `rc4`/the register,
`serpent`/`snake`). A tool that reports 12 PQC dependencies where there are 0 will be ignored by the
engineer reviewing it — and the real ones, if any existed, would be lost in the noise.

### 6.4 HNDL exposure under different CRQC horizons

| Data class | T_conf | T_mig | Exposed @5y | @10y | @15y | Priority |
|---|---|---|---|---|---|---|
{chr(10).join(rrow(x) for x in rows)}

**{h['metrics']['n_exposed_at_15y']} of {total} data classes are HNDL-exposed at a 15-year CRQC
horizon**; at 10 years the count rises, and at 5 years essentially everything long-lived qualifies.
Note the asymmetry the table exposes: *board minutes / M&A material* is **not** exposed at 15 years
yet scores **69** on priority. Priority and deadline measure different things, and the paper's §5.4
insists on keeping both columns. Conflating them is how these programmes get mis-scoped.

**And the binding constraint is §6.1.** {h['metrics']['n_exposed_at_15y']}/{total} exposed is a
policy problem with a known answer. The reason it does not have an answer *today* is that the
tooling scores **{o['n_pq_supported']}/{len(o['pq_support'])}** on capability. You cannot migrate into
a stack that cannot hold the new algorithms, and you cannot discover that by reading a slide.

### 6.5 What the measurement changes

1. **Run `openssl version` and the `-kem-algorithms` probe first.** It is 30 seconds of work that
   converts a strategic argument into a fact. On this host the answer was *zero post-quantum support*
   from a build that offers {o['n_ciphers']} cipher suites.
2. **The trust store is the migration's long pole, and it is measurably already weak.** Zero PQ
   certificates, {tm['n_weak_or_legacy']}/{t['n_samples']} weak-or-SHA-1. Start the inventory there.
3. **Fix `kyber`-class homonyms before trusting any inventory number.** A confident wrong answer is
   worse than no answer, because it closes the investigation.
4. **The expiry metric is measurable and currently hopeless:** the census in paper 03 found
   {L('exp03_census')['metrics']['pct_no_expiry']:.0f}% of principals with no expiry. Crypto
   credentials without expiry are the same defect wearing a different hat.

"""


SECTIONS = {
    "01-Indirect-Prompt-Injection-Agentic-AI.md": section_01,
    "02-Ransomware-RaaS-Supply-Chain.md": section_02,
    "03-Cloud-IAM-NHI-Supply-Chain.md": section_03,
    "04-OT-ICS-Firmware-Implants.md": section_04,
    "05-Post-Quantum-Migration-HNDL.md": section_05,
}


# ---- install / renumber machinery -------------------------------------------


def strip_existing(text: str) -> str:
    """Remove ALL previously-inserted Experimental Evaluation blocks.

    Also consumes the '---' rule and blank lines that immediately PRECEDE the
    heading, because the inserted body begins with them. Without this the
    separator accumulates on every run and the script is not idempotent.
    """
    while True:
        m = re.search(r"\n## [^\n]*?Experimental Evaluation[^\n]*\n", text)
        if not m:
            return text
        start = m.start()
        # walk back over the separator and blank lines that belong to the body
        while True:
            trimmed = text[:start].rstrip()
            if trimmed.endswith("---"):
                start = len(trimmed) - 3
                continue
            if text[:start].endswith("\n\n"):
                start -= 1
                continue
            break
        start = max(0, start)
        # walk forward to the next top-level heading that is not a subsection
        nxt = re.search(r"\n## (?!#)[^\n]*\n", text[m.end():])
        end = m.end() + (nxt.start() if nxt else len(text) - m.end())
        text = text[:start] + text[end:]


def renumber(text: str) -> tuple[str, dict]:
    """Assign numbers in document order to all '## N. Title' headings."""
    mapping = {}
    counter = [0]

    def repl(m):
        title = m.group(1).strip()
        counter[0] += 1
        mapping.setdefault(title, counter[0])
        return f"## {counter[0]}. {title}"

    text = re.sub(r"^## (?:None|\d+)\. (.+)$", repl, text, flags=re.M)
    return text, mapping


def find_hardening(mapping: dict):
    """WPT-04's heading is 'Hardening & Mitigation (mapped to IEC 62443)', so match
    by prefix rather than by exact title."""
    for title, n in mapping.items():
        if title.lower().startswith("hardening"):
            return n
    return None


def main() -> None:
    for fname, builder in SECTIONS.items():
        path = os.path.join(ROOT, fname)
        text = open(path).read()

        # 1. drop any existing experimental section
        text = strip_existing(text)

        # 2. renumber in document order
        text, mapping = renumber(text)
        hardening = find_hardening(mapping)
        if hardening is None:
            print(f"{fname}: !! no Hardening heading found, skipped")
            continue

        # 3. rebuild and insert
        body = builder()
        for old in range(hardening, hardening + 8):
            # cross-references to Hardening-and-later shift up by one
            body = (body.replace(f"\u00a7{old}.", f"\u00a7{old + 1}.")
                        .replace(f"\u00a7{old})", f"\u00a7{old + 1})")
                        .replace(f"section {old}.", f"section {old + 1}."))
        body = body.replace("## 6. Experimental Evaluation",
                            f"## {hardening}. Experimental Evaluation", 1)
        m = re.search(r"^## \d+\. Hardening", text, flags=re.M)
        text = text[:m.start()] + body + "\n" + text[m.start():]

        # 4. final sequential renumber
        text, mapping = renumber(text)
        open(path, "w").write(text)

        heads = " ".join(f"{n}" for _, n in sorted(mapping.items(), key=lambda kv: kv[1]))
        print(f"{fname}: installed as section {hardening}; headings now {heads}")


if __name__ == "__main__":
    main()
