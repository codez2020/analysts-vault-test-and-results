# The Analyst's Vault — 5 Cybersecurity Technical Whitepapers

**A field-ready whitepaper pack.** Five deep dives on the enigmas that are actually
keeping defenders awake in 2026. Written from the intrusion side of the wire, with
runnable Python in every single paper.

| # | Whitepaper | Core Enigma | Difficulty |
|---|------------|-------------|-----------|
| 01 | [The Trojan Horse in the Chat Window](whitepapers/01-indirect-prompt-injection/01-Indirect-Prompt-Injection-Agentic-AI.md) | Indirect prompt injection & agent tool-abuse | Hard |
| 02 | [Ransomware's Second Act](whitepapers/02-ransomware-raas-supply-chain/02-Ransomware-RaaS-Supply-Chain.md) | RaaS, triple extortion, eBPF/fileless, supply-chain blast radius | Hard |
| 03 | [Identities That Nobody Hired](whitepapers/03-cloud-iam-nhi-supply-chain/03-Cloud-IAM-NHI-Supply-Chain.md) | Non-human identity sprawl, CI/CD artifact poisoning, IAM privesc | Hard |
| 04 | [The Ghost in the Firmware](whitepapers/04-ot-ics-firmware-implants/04-OT-ICS-Firmware-Implants.md) | OT firmware implants, safety-vs-availability, IT/OT ransomware | Expert |
| 05 | [Decrypt the Future First](whitepapers/05-post-quantum-migration-hndl/05-Post-Quantum-Migration-HNDL.md) | Post-quantum migration, harvest-now-decrypt-later, crypto agility | Hard |

## How to use these templates

Each file is a **production-grade skeleton with the load-bearing parts already written**.
Structure is consistent, so you can drop your own engagement data straight in:

```
Front matter (YAML)        -> publication metadata, classification, CVSS, author
Abstract + Keywords         -> abstract, keywords, TL;DR for executives
1. Executive Summary        -> why this matters, in the language of the board
2. The Enigma               -> the hard problem, stated honestly
3. Threat Model             -> actors, TTPs, ATT&CK mapping, attack surface
4. Technical Anatomy        -> root causes, data flows, diagrams
5. Field Notes / Lab        -> hands-on PoC, runnable Python tooling
6. Detection Engineering    -> telemetry, Sigma/YARA/Suricata, hunting queries
7. Hardening & Mitigation   -> prioritized controls, mapped to NIST/OWASP/MITRE
8. Incident Response Play   -> decision tree, containment, eradication, recovery
9. Metrics & KPIs           -> what to actually measure
10. Conclusion & Roadmap    -> 30/60/90 day plan
Appendices                 -> IOCs, full code, glossary, references
```

## Authorship and scope statement

**Read this before citing, presenting, or submitting anything in this pack.**

- **No field experience, case data, or engagement history is claimed anywhere in these
  documents.** Where the text refers to incidents, it refers to the *documented public case class*,
  not to the author's own engagements. Where a scenario is constructed to explain a mechanism, it is
  **labelled illustrative**.
- **The quantitative claims are measured, not asserted.** Every number in the *Experimental
  Evaluation* section of each paper is produced by a script in `experiments/`, stored in
  `experiments/results/*.json` with a `dataset_provenance` field, and regenerates from a fixed seed.
  Each result file states explicitly whether its data was **real** (files, certificates, binaries
  already on the host) or **synthetic** (authored test sets, generated event streams, modelled
  populations). Do not blur that line.
- **What is real and what is synthetic is stated per measurement**, not once in a blanket note.
  A reader should be able to tell, from any single table, whether the numbers came from a real
  filesystem or a modelled one.
- **This is expert analysis with an experimental appendix, not peer-reviewed research.** There is no
  literature-review protocol, no ethics approval, and no independent reproducibility study. The
  code in this repository is the reproducibility package.
- **The reference lists name real standards, frameworks and research, but the bibliographic details
  have not been checked against primary sources.** Verify every reference before publishing or
  citing. A wrong citation is an integrity failure, not a typo.
- **The recommendations are framed for a defender's decision-making**, and the tone is deliberately
  direct. Where the analysis contradicts a common practice, the measurement is shown rather than
  asserted — including where the measurement contradicts the author.

## Editorial standards used across the pack

- **No exploit "just works" magic.** Every PoC states prerequisites and blast radius.
- **Defensive framing.** Attack code exists to prove detections fire and controls hold.
- **Claims are labelled** as MEASURED / DOCUMENTED / ILLUSTRATIVE / ASSESSED — never blended.
- **Every control is measurable** — a control without a detection is a wish.
- **Python everywhere.** Detection prototypes, log parsers, IOC extractors, emulators.
- **Measurements that contradict the paper's own rhetoric are reported, not hidden.** Several did;
  they are called out explicitly in the text.

## The experiments directory

```
experiments/
  run_all.py              executes everything, regenerates every result file
  common/metrics.py       precision/recall/F1/FPR/MCC + percentile bootstrap CIs
  exp01/                  prompt-injection scanner vs a labeled test set
  exp02/                  real-file entropy; pre-encryption detector rule comparison
  exp03/                  real secret scan over installed packages; IAM census; IaC linter
  exp04/                  MBAP parser validation; firmware entropy on real binaries; Modbus
  exp05/                  OpenSSL PQC capability; real CA-bundle inventory; HNDL scoring
  results/                JSON output, one file per measurement, with provenance
```

```bash
cd experiments && PYTHONPATH=. python3 run_all.py
```

Requires only Python 3.8+ and the system `openssl` binary. No network access, no third-party
packages, and — importantly — **no industrial device is ever contacted**.

---

## PDFs

`build/pdf/` holds 10 typeset PDFs: the five full whitepapers and the five articles.

| Document | Pages | Figures | Tables | Code blocks |
|---|---|---|---|---|
| WPT-01 Indirect Prompt Injection | 22 | 4 | 15 | 24 |
| WPT-02 Ransomware / RaaS | 21 | 5 | 15 | 17 |
| WPT-03 Cloud IAM / NHI | 23 | 7 | 14 | 14 |
| WPT-04 OT-ICS Firmware | 22 | 5 | 14 | 14 |
| WPT-05 Post-Quantum / HNDL | 24 | 4 | 18 | 16 |
| Article 01 Prompt-injection coverage | 5 | 1 | 5 | 3 |
| Article 02 Entropy detection lag | 5 | 1 | 5 | 2 |
| Article 03 Secret-scanner precision | 5 | 1 | 4 | 5 |
| Article 04 OT/ICS false positives | 5 | 1 | 6 | 4 |
| Article 05 Post-quantum readiness | 6 | 1 | 9 | 4 |

`build/pdf/` also holds `PUBLISHING-ROADMAP.pdf` (plus `-dark` and `-light`
variants), built from `PUBLISHING-ROADMAP.md` by `tools/build_roadmap.py`. That
roadmap is the submission plan, not part of the series.

Counts above are the build's own output. `tools/preflight.py` reports what still
blocks submission; at present that is only the author bio (see
`PUBLISHING-ROADMAP.md` §6.1), which needs the author and cannot be filled in
from data.

Figures total **25**: the five social-preview charts (one per document, reused as the
cover) plus the **20 architecture diagrams** rendered from the mermaid source in the
whitepapers. Every diagram is verified free of overlapping lines and characters —
see [`docs/DIAGRAM-GUIDE.md`](docs/DIAGRAM-GUIDE.md) for the full roadmap, the
bugs it fixed, and the tuning reference.

### Rebuilding

```bash
./tools/build_pdfs.sh          # full chain, ~3 minutes
```

The chain is strictly ordered and every step is traceable:

1. `experiments/run_all.py` — regenerate `results/*.json` from real data
2. `articles/make_images.py` — regenerate the 5 charts + `_manifest.json`
3. `tools/verify_numbers.py` — every number in the prose traces to the data
4. `tools/mermaid_render.py` — render the 20 diagrams
5. `tools/markdown_pdf.py` — typeset the 10 PDFs

Three stages are **gates**, so a regression fails the build rather than shipping:

| Gate | Catches |
|------|---------|
| `tools/verify_numbers.py` | a documented measurement that no longer matches the data, a figure substituted for a wrong one, or a number in the prose that traces to nothing |
| `tools/test_mermaid_render.py` | a diagram that dropped an edge or node, overlapping elements, text escaping its box |
| `tools/check_figure_size.py` | a figure that became too small to read once the PDF scales it to the page |

**No measurement in this repository is invented, and the build proves it.** That
claim is worth stating precisely, because the mechanism is *verification*, not
substitution:

- **Every figure and chart is generated** from `experiments/results/*.json`.
  Re-running step 1 regenerates them; nothing about them is typed by hand.
- **Numbers inside prose and markdown tables are written by hand**, but
  `tools/verify_numbers.py` re-checks each one against the JSON on every build.
  Three passes: 31 load-bearing measurements by exact match; an
  anti-substitution list pinning the headline figures so an *edited* number is
  caught even when a plausible one is derivable from the data; and a sweep that
  fails on any number in the prose that cannot be traced to the data at all.

So a hand-typed figure cannot silently drift from the measurement behind it: the
build fails. What the pipeline does *not* do is inject values into the text; it
verifies them. Re-run step 1 and the whole chain follows.

### Tooling notes

There is no pandoc, no LaTeX, and no headless browser on this host, so both tools
here are purpose-built:

- `tools/mermaid_render.py` — a focused renderer for the mermaid subset the
  whitepapers use (`graph TD`/`graph LR`, three node shapes, solid/dotted edges,
  labels inside or beside the arrow, edge chains, subgraphs, styles). Anything
  outside the subset degrades to a visible placeholder rather than failing
  silently. Geometry is in points at 1 unit = 1 point, so a box and the text
  inside it can never fall out of proportion; labels are measured with real
  glyph extents and wrapped to fit.
- `tools/markdown_pdf.py` — a direct Markdown → ReportLab converter covering YAML
  front matter, headings, tables, fenced code, blockquotes (safety notices are
  colour-coded amber), nested lists, images, and mermaid substitution. Code blocks
  are one-row-per-line tables so they split at line boundaries instead of jumping
  pages and leaving large gaps.

Also in `tools/`:

- `tools/verify_numbers.py` — the integrity gate. 31 tied checks (a named value in
  a results JSON must appear verbatim in a document) plus a sweep that fails on
  any number in the prose which cannot be traced to the data at all, including
  values legitimately derived from it. `--advisory` downgrades the sweep.
- `tools/preflight.py` — read-only submission check. Reports the author-bio
  blocker, reference defects and metadata gaps. Does not modify anything;
  `--set-status` refuses to promote a draft while blockers remain.
- `tools/build_roadmap.py` — builds `PUBLISHING-ROADMAP.pdf`.
- `tools/fix_section_numbering.py` — one-time heading repair, kept because
  `experiments/insert_sections.py` appends numbered subsections each run.

Requires `reportlab`, `matplotlib`, `Pillow`. `pdftoppm`/`qpdf` are optional, for
verification only.

## Classification banner

Templates ship with `classification: TLP:CLEAR` by default. Change per your org policy
before publishing externally. Attribution-mapping tables reference public reporting;
validate against your own threat intel before including in a legal or regulatory context.

---

## Running the labs

Every code block in every paper was **executed and verified** — the outputs shown in the papers are
real output from the real scripts, not illustrations.

- **Python 3.8+** (no third-party packages required for any lab; stdlib only).
- All labs are standalone: extract the block to a file and run it.
- Labs that are **intentionally offensive** (WPT-01 `vuln_agent.py`, the Modbus/framing builders,
  the Modbus sweep generator) are written for authorized testing and are noted inline. Do not point
  them at systems you do not own.
- WPT-04 runs `openssl`/`vssadmin`-style subprocess calls only in the illustrative collector; run it
  in a container.
- **OT safety:** WPT-04's tooling is designed to run on *mirrored* traffic and *offline bench* images.
  Never point it at a live controller, and never act on its output without the process safety owner.

### Extraction cheat-sheet

```bash
# pull a single lab out of a paper and run it
awk '/^```python$/{n++; out=("lab_" n ".py")} /^```$/{out=""} out{print > out}' 05-Post-Quantum-Migration-HNDL.md
python3 lab_4.py
```

### Verification status

| Paper | Labs | Executed | Documented output matches |
|---|---|---|---|
| 01 Prompt Injection | 6 | yes | yes |
| 02 Ransomware | 4 | yes | yes |
| 03 Cloud IAM | 5 | yes | yes |
| 04 OT/ICS | 4 | yes | yes |
| 05 Post-Quantum | 5 | yes | yes |

---

**Maintained by:** KARIM Baalouach — independent security researcher
**Contact:** bkarim_itsup@protonmail.com
**Last revision:** 2026-09-27
**License:** CC BY-NC-SA 4.0
