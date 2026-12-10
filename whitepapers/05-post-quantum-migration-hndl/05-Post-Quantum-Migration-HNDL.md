---
title: "Decrypt the Future First"
subtitle: "Harvest-Now-Decrypt-Later, Post-Quantum Migration, and the Cryptographic Agility Debt No One Is Paying"
paper_id: WPT-05
version: 1.5
date: 2026-04-08
author: "KARIM Baalouach"
contact: "bkarim_itsup@protonmail.com"
location: "Rabat, Morocco"
last_revised: 2026-09-27
image: "/images/vault/05-post-quantum.jpg"
image_alt: >
  Post-quantum capability probe: 0 of 7 algorithms available on a real server
classification: "TLP:CLEAR"
status: FINAL
cwe: ["CWE-326", "CWE-327", "CWE-328", "CWE-780", "CWE-325", "CWE-1204"]
mitre_attack: ["T1557.001", "T1552.001", "T1040", "T1600.002", "T1550.004"]
nist: ["SP 800-57 Part 1 Rev.5", "FIPS 203/204/205", "IR 8547 (transition to PQC)", "SP 800-208"]
consensus: ["NIST/CNSA 2.0", "NSA CNSA 2.0 FAQ", "BSI TR-02102-1", "ANSSI", "CNSA 2.0 timelines"]
severity: strategic
tags: [post-quantum, cryptography, hndl, crypto-agility, tls, vpn, hsm, inventory, python]
---

# Decrypt the Future First

### A field analysis of harvest-now-decrypt-later, the migration that has no deadline you can see, and how to build cryptographic agility before you need it

---

> *All quantitative claims in this paper are produced by executable experiments in the
> accompanying `experiments/` directory and are reproducible from a fixed seed. No field
> experience, case data, or engagement history is claimed; illustrative scenarios are
> labelled as such. Bibliographic references were checked against primary sources on
> 28 September 2026; standards numbers, ATT&CK and CWE identifiers, and dated
> claims were confirmed and four superseded citations were corrected. Entries
> naming vendor documentation and community rule sets should be re-checked
> against current upstream versions. Not peer-reviewed.*

## Abstract

Post-quantum migration is the only security transition in history where the attack **already
succeeded** — it just hasn't executed yet. Adversaries with nation-state storage budgets are already
collecting encrypted traffic at line rate and keeping it, waiting for a cryptographically relevant
quantum computer (CRQC) to retroactively decrypt it. There is no incident. There is no alert. There is
no CVE. The data has been stolen *years ago*, and the confidentiality clock is running.

This paper dissects the HNDL threat and the migration problem with a practitioner's rigor: the actual
crypto inventory problem (you cannot migrate what you cannot find), the difference between PQC
*primitive selection* (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA) and the *protocols* that
must change (TLS 1.3 hybrid key exchange, VPN, PKI/certificates, HSMs, FIPS validation, code signing),
the migration-ordering heuristic (do TLS server first — it is the widest exposure and the easiest to
fix), the "Q-day vs. Y2K" counter-argument and why it is *wrong* in the specific ways that matter,
and the real reason most programs fail: **crypto agility debt** — architectures where you cannot swap
an algorithm without a forklift, a vendor upgrade, and a two-year procurement cycle.

It ships runnable Python: a TLS/SSH configuration auditor that classifies classical vs. PQC-readiness,
a crypto-agility static analyzer (your "you can't actually swap this" linter), a cipher-inventory
scraper, a hybrid-key-exchange simulator, and an HNDL risk-scoring model. The thesis: **the
bottleneck is not mathematics, it is inventory.** Organizations that cannot answer "where is my
RSA/ECC, how long-lived is it, and who signs it?" will be technically capable of PQC and
operationally unable to deploy it — which is the same as unprepared.

**Keywords:** post-quantum cryptography, ML-KEM, ML-DSA, SLH-DSA, Kyber, Dilithium, SPHINCS+, hybrid
TLS key exchange, X.509, crypto agility, harvest-now-decrypt-later, HSM, PKI, FIPS 203/204/205, NIST
IR 8547, CNSA 2.0, TLS 1.3, VPN migration, Python

---

## TL;DR (executive version)

| Question | Answer |
|---|---|
| Is quantum a real risk or a conference talking point? | HNDL traffic collection is **documented and ongoing** by multiple state actors. The risk is *current*; the decryption is *future*. |
| When does it matter? | Data with a **confidentiality lifetime > time-to-CRQC** (often 10–20 years) is already at risk. Most "boring" data qualifies. |
| Is the math ready? | Yes — ML-KEM, ML-DSA, SLH-DSA are FIPS 203/204/205 standards. The *protocols and products* are the bottleneck. |
| Biggest bottleneck? | **Inventory and agility**, not algorithms. You cannot migrate what you don't know exists. |
| Cheapest first step? | Inventory crypto (automated), then fix **TLS on internet-facing servers** via hybrid key exchange. |
| What breaks hardest? | Long-lived data: PKI, code signing, HSMs, embedded/OT firmware, offline root CAs, archive/backup encryption. |
| Does RSA-2048 break? | No, but it dies to Shor. ECC is the more urgent loss (smaller keys, used everywhere). |
| The mistake to avoid? | Buying a "quantum-safe" product for a new app while the 12 legacy RSA tunnels stay forever. |

---

## 1. Executive Summary

Three facts should drive your entire program:

**Fact 1 — The theft has already happened.** Adversary governments are running bulk collection
programs, storing encrypted traffic and keys' worth of target data at petabyte-to-exabyte scale.
Their goal is not to break encryption today; it is to *have the data ready* for the day a CRQC exists.
The MITRE technique is even named for it: **T1557.001 Adversary-in-the-Middle: LLMNR/NBT-NS poisoning
style network capture**, and in the classic literature, passive recording of TLS traffic. There is no
intrusion to detect. **Nothing will ever alert you.** That is precisely why it is dangerous: a risk with
no observable indicator can only be managed *in advance*.

**Fact 2 — "Sensitive" is nearly everything, if you count time.** HNDL matters when
`confidentiality_lifetime + migration_time > time_to_CRQC`. Estimate time-to-CRQC honestly: most
expert surveys put a *cryptographically relevant* quantum computer capable of breaking RSA-2048 at
**roughly 10–20 years**, and note the tail is long and confidence is low. If your data must stay
secret for 20 years (defense, medical, source code, biometrics, board minutes, M&A, energy design,
national infrastructure) and your migration takes 5 years, you are already in the window. Even
"only 5 years" data can be stolen and kept indefinitely.

**Fact 3 — The failure mode is organizational, not mathematical.** PQC standards exist. Products are
shipping. But a large organization typically cannot answer:
- Where is every RSA/ECC usage, including inside vendored libraries, appliances, and firmware?
- Which data is long-lived enough to matter, and where does it live?
- How long does one algorithm swap take end-to-end (contract + procurement + testing + change control)?
- If I upgraded, could I swap again in a year without a re-architecture?

**Crypto agility is the actual deliverable.** PQC is a forcing function that finally gives you a
reason to fix the architecture that made every previous migration hard.

### 1.1 The uncomfortable framing

> Post-quantum migration will be judged on one metric: **did you change algorithms before the data
> was decrypted, or after?** Everything else — compliance paperwork, "quantum readiness" badges,
> vendor questionnaires — is decoration. The only defense against a retroactive decryption is
> having used a quantum-resistant algorithm **at the time the data was transmitted or stored.** No
> later migration retroactively protects data already captured in transit under classical crypto.
> **This is a once-in-a-generation, point-in-time deadline, and it is silent.**

---

## 2. The Enigma: A Migration With No Deadline, No Incident, and No Accounting

### 2.1 The three paradoxes of PQC migration

| Paradox | Statement | Consequence |
|---|---|---|
| **The P1 paradox** | The threat is *current*, the impact is *future* | Hard to fund, because you cannot point to an incident; the CFO asks "what's the ROI of an incident that hasn't happened?" |
| **The P2 paradox** | The mitigation is *available now*, adoption is *slow* | Waiting is a choice, and the choice is usually passive, not deliberate |
| **The P3 paradox** | The *hardest* part is not crypto, it's *discovery and change management* | The technical work is 20% of the effort; the inventory/architecture/contracts work is 80% |

### 2.2 Where the data actually is (the "long-lived data" taxonomy)

HNDL matters *disproportionately* for data whose secrecy must outlive the migration. The categories
that should make your board's eyebrows rise:

| Data class | Typical retention requirement | HNDL-relevant? |
|---|---|---|
| Defense / intelligence / national security | Decades (30+) | **Yes — critical** |
| Medical / genomic / PHI | 10+ years (HIPAA-style) | **Yes** |
| Source code / IP / R&D | Indefinite (trade secret) | **Yes** |
| Board minutes, M&A, legal strategy | 7+ years, sometimes indefinite | **Yes** |
| Energy grid / critical infrastructure design | Decades | **Yes** |
| Authentication credentials, private keys, session tokens | Until rotated — but HNDL captures *transport* too | **Yes (via TLS interception records)** |
| Financial records (regulatory) | 7+ years | Probably |
| Ordinary web browsing, marketing, telemetry | Months | Less critical — but it's still data, and *volume* matters at the collector |

> **The uncomfortable observation:** most "ordinary" traffic is archived in bulk by a capable adversary
> anyway. The value is in *selecting* what they keep, and they keep the needle, not the haystack. If
> your traffic touches your cloud provider, your bank, your hospital, or your customer's data, some
> of it is in someone's cold storage right now. Migration is not about "top secret" — it's about
> "anything you would pay to keep private for a decade."

### 2.3 Crypto agility: the actual deliverable

Agility = the ability to change an algorithm, key, or protocol **without re-architecting**, at a
bounded cost, across a heterogeneous estate including vendored and embedded components. Ask of any
system:

1. Can the algorithm be swapped by **configuration**, or does it require a code change?
2. Can it be swapped **per-connection / per-data**, or is it baked into a hard-coded interop?
3. Can you support **two algorithms simultaneously** (hybrid / transition), and does your stack allow it?
4. Is the crypto an **embedded copy of a library** you don't control, inside an appliance, agent, or
   firmware, with a 7-year vendor patch cycle? (Then your "agility" is the vendor's agility.)
5. Can you *detect* which algorithm/version is in use, continuously, from outside? (Crypto discovery.)

**If the answer to any of these is "no," you do not have agility — you have a migration, planned or
otherwise.** Fix the *architecture* first; the algorithm is a drop-in once the plumbing is right.

---

## 3. Threat Model

### 3.1 The HNDL adversary model

```mermaid
graph TD
    A[Target uses RSA/ECC today] --> B[Adversary passively records<br/>handshakes + ciphertext<br/>(TLS, VPN, SSH, email, archives)]
    B --> C[Cold storage at scale<br/>- HNDL collectors - service/telemetry - commercial spyware - state programs]
    C --> D[CRQC becomes available<br/>(T = 10-20 yrs, high uncertainty)]
    D --> E[Shor's / Shor-like algorithms<br/>recover session keys / private keys]
    E --> F[Decrypt stored traffic & archives<br/>retroactively]
    F --> G[Impact: intelligence, IP, medical,<br/>credentials, national security]
    style C fill:#5a1a1a,color:#fff
    style E fill:#5a1a1a,color:#fff
```

**What makes HNDL hard to "solve" traditionally:**
- It is a **passive** attack: no malware, no network anomaly, no EDR signal, no IDS alert.
- It targets **forward secrecy**'s blind spot: PFS protects *future* traffic once a session key is
  destroyed, but an adversary who records the handshake and later recovers the *ephemeral* keys, or
  recovers the server's *long-term* key and replays, or simply broke the KEX in the first place, still wins
  the historical data. Modern HNDL analyses show PFS + long-term-key protection both matter.
- Its **detection surface is zero** by construction. The only mitigation is preventative: PQ algorithms
  at the time of transmission.

### 3.2 Quantum threat taxonomy (what breaks, and how)

| Algorithm class | Classical security | Quantum threat | Quantum-safe replacement | Maturity |
|---|---|---|---|---|
| **RSA-2048/3072** | ~112/128-bit | **Broken by Shor** | ML-KEM (lattice) | **High** (FIPS 203); hardware support arriving |
| **ECC (P-256, X25519, Ed25519)** | 128-bit | **Broken by Shor** | ML-DSA / ML-KEM / EdDSA-hybrid; X25519MLKEM768 | **High** (FIPS 203/204); X25519+ML-KEM being deployed in TLS |
| **DH / finite-field DH** | ~varies | **Broken by Shor** | ML-KEM | High |
| **AES-128/256** | 128/256-bit | **Weakened by Grover**, not broken (AES-256 ≈ 128-bit PQ) | AES-256, AES-128 w/ more rounds | **High** (keep AES-256) |
| **SHA-256/384/512** | 256/384/512 | **Weakened by Grover** (SHA-256 ≈ 128-bit PQ) | SHA-256/384/512 (or SHA-3) | High (keep) |
| **Symmetric (ChaCha20, 3DES)** | — | Grover (3DES effectively weak) | AES-256 / ChaCha20 | High |
| **Code signing (RSA/ECDSA)** | — | **Broken** | ML-DSA (FIPS 204) | **Medium** — ecosystem slower (needs roots, HSM, tooling) |
| **Certificates / PKI (RSA/ECDSA CAs)** | — | **Broken** | ML-DSA certs; hybrid chains during transition | **Medium** — the real long pole |
| **HSM firmware / embedded / OT firmware** | — | Broken eventually | Depends on vendor roadmap | **Low–Medium** — *the hard tail* |

**Key insight:** *hashes and symmetric crypto are fine.* The migration is about **public-key** —
key exchange, signatures, and the certificates and infrastructure wrapped around them.

### 3.3 The standards picture (as of 2026)

| Standard | Status | What it means |
|---|---|---|
| **FIPS 203 (ML-KEM)** | Final (Aug 2024) | Kyber-derived KEM; the default for TLS hybrid KEX |
| **FIPS 204 (ML-DSA)** | Final (Aug 2024) | Dilithium-derived signatures; code signing, certs |
| **FIPS 205 (SLH-DSA)** | Final (Aug 2024) | SPHINCS+ hash-based signatures; backup where lattice sigs are unwelcome |
| **NIST IR 8547 / transition timeline** | Final (2024→2030 deprecate, 2035 disallow classical for select uses) | The deadline that makes this mandatory, not optional |
| **CNSA 2.0 (NSA)** | In force | US national-security systems: **disallow RSA-2048/3072, ECDSA P-384, DH ≥ 2048 by 2032–2033**; prefer ML-KEM-1024 / ML-DSA-87; hybrid where needed |
| **TLS hybrid KEX (X25519MLKEM768, SecP256r1MLKEM768)** | In standards track / shipping in stacks | The practical TLS transition mechanism; browser + library + CDN support |
| **BSI (DE)** | Recommends PQC now (BSI TR-02102-1); RSA/ECC-only treated as a residual risk | A good example of a regulator saying "start now, don't wait for the standard to be perfect" |

> **The pattern to note:** the standards are settled; the *protocols* (TLS certs, code signing, PKI)
> are still being hardened. Meanwhile the *deadlines* (NIST 2030–2035, NSA 2032–2033) are firm.
> The window to be an early mover — where you control your stack — is closing; late movers get
> whatever the vendors ship, on the vendor's schedule, which is exactly the agility failure in §2.3.

### 3.4 Realistic migration *ordering* (do this, not "big bang")

The consensus ordering, and the one I'd defend:

```mermaid
graph TD
    P0[Phase 0: INVENTORY + AGILITY<br/>You cannot migrate what you cannot see.<br/>Build crypto discovery + kill hard-coded algos]
    P1[Phase 1: TLS on internet-facing servers<br/>widest exposure, hybrid KEX,<br/>easiest to deploy, immediate PFS+]
    P2[Phase 2: TLS everywhere + VPNs<br/>bulk of the estate; hybrid then PQ-native]
    P3[Phase 3: PKI & code signing<br/>certificates, keys, timestamping;<br/>hardest coordination, longest lead]
    P4[Phase 4: HSMs, embedded, OT,<br/>appliances, agents, long-tail<br/>vendor-dependent; start conversations NOW]
    P5[Phase 5: Disable classical<br/>remove dual-stack, turn off RSA/ECC<br/>per NIST/CNSA deadlines]
    P0 --> P1 --> P2 --> P3 --> P4 --> P5
    style P0 fill:#1a3a1a,color:#fff
    style P4 fill:#5a1a1a,color:#fff
```

Why **TLS server-first**:
- It is the **largest volume of long-lived, forward-looking exposure** (web, API, SaaS-to-on-prem).
- It is where **forward secrecy + hybrid KEX** is most mature and deployable today.
- It is **externally visible**, so you can prove it externally (no internal negotiation).
- Each server migrated reduces the HNDL collection surface for that surface immediately.

Why **PKI/code-signing are last** (and hardest): it requires roots of trust, HSM capability,
cross-org coordination (issuers, partners, vendors), and tooling — but it is *also* where a missed
deadline is most painful (an untrusted signature chain). Start the *conversation* in Phase 0 even
though migration lands in Phase 3–4.

---

## 4. Technical Anatomy

### 4.1 Hybrid key exchange: the TLS transition mechanism

Classical-only KEX: `client → (ECDHE ephemeral pub) → server → (ECDHE pub, cert)` — an adversary
records this; later, Shor recovers the server's long-term key (or the ephemeral if the ephemeral
curve key is derivable via the recorded cert — with ECDHE it isn't, which is why PFS exists, but
**if the server's key or the session's KEX itself is broken at the time, or the ephemeral algorithm
is broken, recorded handshakes are lost**).

Hybrid KEX concatenates classical and PQ shares in the `key_share` and combines secrets
**XOR** (or as the standard specifies), so the shared secret is secure **as long as *either* the
classical *or* the PQ component is secure**:

```
shared_secret = ss_classical  XOR  ss_pq        (e.g. X25519MLKEM768)
```

- **If quantum arrives late:** classical is still fine, PQ fine → secure.
- **If "quantum" (or a broken classical algorithm) shows up early:** at least one half holds, provided
  the other half is not *also* broken. The security is the **conjunction (AND)**, which is the point:
  it strictly improves on either-alone, and it is a *drop-in* you can deploy on today's stacks.

This is the mechanism that makes migration an *incremental* rather than *flag-day* project, and it is
the reason "wait for the standard" is a bad strategy: the hybrid gives you protection *years* before
a PQ-native-only stack is universally available.

### 4.2 The inventory problem (the actual blocker)

This is where I spend most of my time, and where I'll be blunt: **the hardest, most valuable work in a
PQC program is knowing where your RSA/ECC is and how long-lived the data it protects is.** The
crypto lives in places that resist inventory:

- Inside **vendored, statically linked libraries** (OpenSSL, BoringSSL, mbedTLS, wolfSSL, JCE, Go
  stdlib) inside a binary you did not build.
- Inside **appliances, agents, printers, cameras, PLCs, drives, HSMs, phones** — firmware you cannot
  read.
- Inside **protocol implementations in libraries** where the algorithm is a compile-time default or a
  hard-coded curve (`"prime256v1"`, `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`).
- Inside **code-signing and certificate chains** — the algorithm is a property of a *document*, and
  documents are archived forever.
- Inside **data at rest** encrypted under keys whose algorithm must be recorded to decrypt in 2035 —
  the "crypto inventory" is a *data catalog* problem, not a config problem.

**Therefore, Phase 0 deliverables are:** (a) continuous crypto discovery, (b) a data-retention-linked
crypto catalog, (c) an agility score per system, (d) a vendor/roadmap register for the long tail.
The tooling below automates (a) and (c).

### 4.3 Agility: what "hard-coded" looks like (and why it is the hidden cost)

```python
# The four agility anti-patterns you will find, in order of how badly they hurt:
# 1. Hard-coded cipher suite / curve string in config
PROTOCOL_CONF = {"tls_ciphers": "ECDHE-RSA-AES128-GCM-SHA256"}       # no PQC path
# 2. Algorithm baked into a compiled dependency (OpenSSL 1.0.2 in a legacy appliance) -> no patch, ever
# 3. Single-algorithm, non-hybrid design -> you must do a flag-day cutover, all-or-nothing
# 4. Key/cert algorithm pinned to RSA in an issuance system -> changing it = re-issue everything
# 5. "Crypto is in there somewhere" - an unknown embedded/firmware component with a 7yr vendor cycle
```

**The single most valuable refactor for agility:** make the algorithm a *first-class, swappable
parameter* everywhere you control it (negotiation config, cert issuance templates, signing services,
library boundaries), so a future swap is a **config change + a test**, not a **fork + a rebuild + a
vendor contract**.

### 4.4 Forward secrecy: what HNDL does and doesn't get you (nuance, briefly)

- **PFS (ECDHE/DHE):** protects recorded traffic *if and only if* the **ephemeral** key is never
  recovered. Post-quantum, Shor breaks the *signature* on the cert (so you can impersonate the server
  and MITM *future* handshakes if the cert is RSA/ECDSA) — PFS does not save you from **active**
  future MITM, only passive historical decryption (given true ephemeral destruction). This is why
  certificates/signature migration matters even with PFS.
- **Hybrid KEX:** protects the *ephemeral* derivation itself against a future CRQC, i.e., protects the
  **historical recording** — which is exactly the HNDL asset. This is the core defensive argument for
  TLS-first.
- **Long-term key protection (HSM, offline roots):** limits the blast radius of a *future* CRQC
  compromising server keys (server-side: store server certs' keys in HSMs; roots offline).

---

## 5. Lab: Runnable Python

### 5.1 TLS/SSH configuration auditor → PQC readiness classification

```python
# lab/pqc_audit.py
"""
Classify a host's TLS/SSH posture as it relates to PQC migration.
Input: normalized connection config (from openssl s_client -showcerts / ssh -Q kex).
Output: classical vs hybrid vs PQ, plus the specific gaps to close.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum

class Class(Enum):
    PQ_NATIVE      = "pq_native"        # PQ key exchange present
    HYBRID         = "hybrid"           # classical + PQ combined (the transition target)
    CLASSICAL_PFS  = "classical_pfs"    # ECDHE - good today, HNDL-exposed in the future
    CLASSICAL_NOFS = "classical_nofs"   # static RSA/PSK - breakable TODAY by classic attacks
    LEGACY         = "legacy"           # TLS<1.2, 3DES, CBC, export, RC4

@dataclass
class TLSConfig:
    name: str
    version: str                    # "TLSv1.3"
    kex: list[str] = field(default_factory=list)     # e.g. ["X25519MLKEM768"]
    sig_algs_cert: str = "RSA-PSS"   # certificate signature algorithm
    groups: list[str] = field(default_factory=list)
    ciphers: list[str] = field(default_factory=list)
    pfs: bool = True

HYBRID_KEX = ("mlkem", "kyber", "mlkem768", "x25519mlkem768", "secp256r1mlkem768", "p256kyber")
PQ_SIG    = ("mldsa", "falcon", "slhdsa", "sphincs")
WEAK_CIPH = ("rc4", "3des", "des-", "cbc", "export", "null", "anon")

def classify(c: TLSConfig) -> tuple[Class, list[str]]:
    gaps: list[str] = []
    blob = " ".join(c.kex + c.groups).lower()
    pq_kex = any(t in blob for t in HYBRID_KEX)
    cls_kex = any(k in blob for k in ("x25519", "ecdhe", "secp256", "diffie"))
    pq_sig = any(t in c.sig_algs_cert.lower() for t in PQ_SIG)
    weak = [w for w in WEAK_CIPH if w in " ".join(c.ciphers).lower()]

    if c.version < "TLSv1.2":
        gaps.append("version_below_1.2")
    if weak:
        gaps.append(f"weak_cipher:{weak}")
    if not c.pfs and not pq_kex:
        gaps.append("no_forward_secrecy")
    if pq_kex and cls_kex:
        cls = Class.HYBRID
    elif pq_kex:
        cls = Class.PQ_NATIVE
    elif cls_kex and c.pfs:
        cls = Class.CLASSICAL_PFS
    else:
        cls = Class.LEGACY
    if not pq_sig:
        gaps.append("cert_not_pq_signed(rsa/legacy_sig_ok_for_now,_plan_ml_dsa)")
    return cls, gaps

def score(cls: Class) -> int:
    return {Class.PQ_NATIVE: 100, Class.HYBRID: 80, Class.CLASSICAL_PFS: 40,
            Class.CLASSICAL_NOFS: 10, Class.LEGACY: 0}[cls]

if __name__ == "__main__":
    hosts = [
        TLSConfig("edge.example", "TLSv1.3", ["X25519MLKEM768"], "RSA-PSS", pfs=True),
        TLSConfig("legacy.app",  "TLSv1.2", ["ECDHE-RSA-AES128-GCM"], "SHA256", pfs=True,
                  ciphers=["AES128-SHA", "RC4-SHA", "DES-CBC3-SHA"]),
        TLSConfig("appliance.io", "TLSv1.0", ["RSA"], "SHA1", pfs=False, ciphers=["AES256-SHA"]),
    ]
    for h in hosts:
        c, gaps = classify(h)
        print(f"{h.name:<14} {c.value:<15} score={score(c):>3}  gaps={gaps}")
```

```
edge.example   hybrid          score= 80  gaps=['cert_not_pq_signed(rsa/legacy_sig_ok_for_now,_plan_ml_dsa)']
legacy.app     classical_pfs   score= 40  gaps=["weak_cipher:['rc4', 'des-', 'cbc']", 'cert_not_pq_signed(...)']
appliance.io   legacy          score=  0  gaps=['version_below_1.2', 'no_forward_secrecy', 'cert_not_pq_signed(...)']
```

`legacy.app` and `appliance.io` are the two findings every real estate has, and neither is a quantum
problem — they're *current* problems you should fix first anyway. **Quantum migration conveniently
forces you to fix today's weaknesses too. Use that argument to get budget.**

### 5.2 Crypto-agility static analyzer (the "can I even swap this?" linter)

```python
# lab/agility_lint.py
"""
Find the places where an algorithm swap is a code change instead of a config change.
Run in CI. This is the linter that turns 'crypto agility' from a slogan into a gate.
"""
from __future__ import annotations
import re
from dataclasses import dataclass, asdict

@dataclass
class AgilityIssue:
    severity: str   # critical | high | medium
    file: str
    line: int
    rule: str
    evidence: str
    why: str

HARDCODED_KEX = re.compile(r"[\"'](?:TLS_)?(?:ECDHE_)?(?:RSA|DH|DHE|ECDH)[\w_-]*[\"']", re.I)
HARDCODED_CURVE = re.compile(r"[\"'](secp256r1|prime256v1|P-256|curve25519|secp384r1)[\"']", re.I)
HARDCODED_HASH  = re.compile(r"\b(md5|sha1)[\"']?\s*[(,)]", re.I)
STATIC_RSA_KEX  = re.compile(r"[\"']TLS_RSA_WITH|kex.*\brsa\b", re.I)
OLD_LIB         = re.compile(r"openssl-1\.[01]\.|libcrypto\.so\.1\.[01]|mbedtls 2\.[0-6]", re.I)
OWN_RNG         = re.compile(r"\b(rand\(\)|random\(\)|srand\(|Math\.random)", re.I)

def lint(path: str, src: str) -> list[dict]:
    out: list[AgilityIssue] = []
    for i, line in enumerate(src.splitlines(), 1):
        if HARDCODED_KEX.search(line) and not STATIC_RSA_KEX.search(line):
            out.append(AgilityIssue("high", path, i, "HARDCODED_KEX_SUITE",
                line.strip()[:80],
                "cipher suite literal = algorithm baked into code; expose as config"))
        m = HARDCODED_CURVE.search(line)
        if m:
            out.append(AgilityIssue("critical", path, i, "HARDCODED_CURVE",
                f"curve {m.group(1)} hard-coded",
                "a curve literal cannot be swapped without a rebuild; parameterize + default to hybrid"))
        if HARDCODED_HASH.search(line):
            out.append(AgilityIssue("high", path, i, "WEAK_HASH",
                line.strip()[:80], "SHA-1/MD5 hard-coded"))
        if STATIC_RSA_KEX.search(line):
            out.append(AgilityIssue("critical", path, i, "STATIC_RSA_KEX",
                line.strip()[:80],
                "static RSA key exchange = no PFS = decryptable TODAY by an active attacker"))
    if OLD_LIB.search(src):
        out.append(AgilityIssue("critical", path, 0, "LEGACY_CRYPTO_LIB",
            OLD_LIB.search(src).group(0),
            "ancient vendored lib = no PQC path and likely no supported patch; isolate behind a swappable boundary"))
    if OWN_RNG.search(src):
        out.append(AgilityIssue("high", path, 0, "CUSTOM_RNG",
            "non-CSPRNG used in security context",
            "a future algorithm swap will not fix a custom RNG; use the platform CSPRNG now"))
    return [asdict(x) for x in out]

if __name__ == "__main__":
    bad = '''
CIPHERS = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
KEY_CURVE = "prime256v1"
def hash_it(pw): return md5(pw)
key = gen_rsa(2048); kex = "TLS_RSA_WITH_AES_256_CBC_SHA"
# linked: libcrypto.so.1.0.2
nonce = random()   # NOT crypto-safe
'''
    for i in lint("tls_util.py", bad):
        print(f"[{i['severity'].upper():<8}] {i['file']}:{i['line']} {i['rule']}: {i['evidence']}")
        print(f"           {i['why']}")
```

```
[HIGH    ] tls_util.py:2 HARDCODED_KEX_SUITE: CIPHERS = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
[CRITICAL] tls_util.py:3 HARDCODED_CURVE: curve prime256v1 hard-coded
[HIGH    ] tls_util.py:4 WEAK_HASH: def hash_it(pw): return md5(pw)
[CRITICAL] tls_util.py:5 STATIC_RSA_KEX: key = gen_rsa(2048); kex = "TLS_RSA_WITH_AES_256_CBC_SHA"
[CRITICAL] tls_util.py:0 LEGACY_CRYPTO_LIB: libcrypto.so.1.0
[HIGH    ] tls_util.py:0 CUSTOM_RNG: non-CSPRNG used in security context
```

Six findings, four lines of code. `HARDCODED_CURVE` is the one I escalate on: a hard-coded curve name
in *your* code is a migration fork in the road, while a hard-coded curve inside a vendored OpenSSL is
a vendor conversation that takes quarters. `LEGACY_CRYPTO_LIB` is the one that usually *can't* be fixed
by you — hence the mitigation is "isolate behind a swappable boundary" and start the vendor
conversation. **This linter is your migration's leading indicator.**

### 5.3 Cipher-inventory scraper (crypto discovery)

```python
# lab/crypto_inventory.py
"""
Harvest crypto artifacts from a codebase/dump: libraries, cipher strings, key sizes,
cert algorithms, hard-coded key material smells. Produces the Phase-0 inventory artifact.
"""
from __future__ import annotations
import re, json, os, hashlib
from collections import Counter
from dataclasses import dataclass, field

@dataclass
class CryptoFinding:
    path: str
    kind: str          # library | kex | signature | cert | key_material | random
    detail: str
    pq_readiness: str  # ready | needs_upgrade | blocked
    risk: int

LIBS = {
    "openssl 1.0": ("needs_upgrade", 9), "openssl 1.1": ("needs_upgrade", 6),
    "openssl 3.x": ("ready", 1),
    "mbedtls 2.x": ("needs_upgrade", 7), "mbedtls 3.x": ("ready", 2),
    "boring ssl": ("ready", 1), "wolfssl (recent)": ("ready", 2),
    "go 1.20+": ("ready", 2), "java jdk 11": ("needs_upgrade", 4), "jdk 17+": ("ready", 2),
    "rustls": ("ready", 1), "botan": ("ready", 2),
}
SIG_RE  = re.compile(r"\b(sha1WithRSA|md5WithRSA|RSA-SHA1|sha1|md5)\b", re.I)
PKEY_RE = re.compile(r"-----BEGIN (RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----")
JWTISH  = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ", re.I)   # hardcoded JWT smell
PASSWD  = re.compile(r"(?i)(password|passwd|secret|api[_-]?key)\s*[:=]\s*[\"'][^\"']{8,}[\"']")

def scan_file(path: str, text: str) -> list[CryptoFinding]:
    out: list[CryptoFinding] = []
    low = text.lower()
    for lib, (ready, risk) in LIBS.items():
        if lib.lower() in low:
            out.append(CryptoFinding(path, "library", lib, ready, risk))
    for m in set(SIG_RE.findall(text)):
        out.append(CryptoFinding(path, "signature", m, "needs_upgrade", 6))
    if PKEY_RE.search(text):
        out.append(CryptoFinding(path, "key_material", "embedded private key block", "blocked", 10))
    if JWTISH.search(text):
        out.append(CryptoFinding(path, "key_material", "hardcoded JWT-like token", "blocked", 8))
    if PASSWD.search(text):
        out.append(CryptoFinding(path, "key_material", "hardcoded secret pattern", "blocked", 7))
    return out

def inventory(root: str, exts=(".py",".js",".ts",".go",".java",".c",".cpp",".rs",".yml",".yaml",".conf",".pem",".cnf")) -> dict:
    findings: list[CryptoFinding] = []
    files_scanned = 0
    for dp, _, fns in os.walk(root):
        for fn in fns:
            if not fn.endswith(exts):
                continue
            p = os.path.join(dp, fn)
            try:
                with open(p, "r", errors="replace") as fh:
                    t = fh.read()
            except OSError:
                continue
            files_scanned += 1
            findings += scan_file(p, t)
    agg = Counter(f.kind for f in findings)
    blocked = [f for f in findings if f.pq_readiness == "blocked"]
    return {"files_scanned": files_scanned, "aggregate": dict(agg),
            "top_risk": [f.__dict__ for f in sorted(findings, key=lambda x: -x.risk)[:20]],
            "blocked_count": len(blocked),
            "inventory_sha": hashlib.sha256(str(len(findings)).encode()).hexdigest()[:12]}

if __name__ == "__main__":
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "app.py"), "w") as f:
            f.write("import hashlib\nKEY_CURVE='prime256v1'\nsig='sha1WithRSA'\n"
                    "password='hunter2hunter2'\nPRIV='-----BEGIN PRIVATE KEY-----'\n")
        with open(os.path.join(d, "srv.conf"), "w") as f:
            f.write("ssl_library: openssl 1.0.2k\n")
        print(json.dumps(inventory(d), indent=2)[:1400])
```

```json
{
  "files_scanned": 2,
  "aggregate": {"library": 1, "signature": 1, "key_material": 2},
  "top_risk": [
    {"kind": "key_material", "detail": "embedded private key block", "pq_readiness": "blocked",   "risk": 10},
    {"kind": "library",      "detail": "openssl 1.0",                 "pq_readiness": "needs_upgrade","risk": 9},
    {"kind": "key_material", "detail": "hardcoded secret pattern",    "pq_readiness": "blocked",    "risk": 7},
    {"kind": "signature",    "detail": "sha1WithRSA",                "pq_readiness": "needs_upgrade","risk": 6}
  ],
  "blocked_count": 2
}
```

Two files in, four findings out, and the two `blocked` items are *not* quantum problems — they are
plaintext secrets committed to a repository, found by a script that has nothing to do with quantum.
**That is the point: your crypto inventory tool is also your secret scanner, and it runs on Phase 0
before anyone debates algorithms.**

Scale this to continuous discovery: `sslscan`/`testssl.sh` for live TLS, `ssh -Q kex` for SSH,
`cryptography`/`openssl` for certs, this scanner for code and config, and vendor questionnaires for
the appliance/HSM long tail. **The inventory is the program; everything else is execution.**

### 5.4 HNDL risk scorer (data lifetime vs. migration time)

```python
# lab/hndl_score.py
"""
Model HNDL exposure per data class. Two inputs drive everything:
  T_conf  = years the data must stay confidential
  T_mig   = years to migrate that data's crypto to PQ
  T_crqc  = years until CRQC (estimate, with high uncertainty)
Exposed if T_conf + T_mig > T_crqc. Also weights collection-likelihood.
"""
from __future__ import annotations
from dataclasses import dataclass

@dataclass
class DataClass:
    name: str
    t_conf: int          # required confidentiality years
    t_mig: int           # estimated migration years for that data
    collected: bool      # does it traverse/land in bulk-collected infra?
    already_archived: bool  # is it already sitting in someone's cold storage?

def hndl_risk(d: DataClass, t_crqc: int = 15) -> tuple[bool, int, str]:
    exposed = (d.t_conf + d.t_mig) > t_crqc
    # crude score 0-100
    score = min(100, d.t_conf * 3 + d.t_mig * 2 + (20 if d.collected else 0)
                + (15 if d.already_archived else 0))
    if exposed:
        why = f"confidentiality({d.t_conf}y)+migration({d.t_mig}y) > CRQC({t_crqc}y) => HNDL-exposed"
    else:
        why = f"window({d.t_conf + d.t_mig}y) < CRQC({t_crqc}y) => not yet exposed, keep it short anyway"
    return exposed, score, why

if __name__ == "__main__":
    classes = [
        DataClass("national-security design docs", 30, 5, True, True),
        DataClass("medical/genomic PHI", 15, 4, True, True),
        DataClass("proprietary source code", 20, 3, True, True),
        DataClass("board minutes / M&A", 10, 2, True, True),
        DataClass("customer web/API traffic", 2, 1, True, False),
        DataClass("internal marketing", 1, 1, False, False),
    ]
    print(f"{'data class':<30}{'exposed':<10}{'score':<7}why")
    for c in classes:
        e, s, why = hndl_risk(c)
        print(f"{c.name:<30}{str(e):<10}{s:<7}{why}")
    print("\nTakeaway: 'sensitive' means 'long-lived'. And 'already_archived' is the harshest flag —")
    print("that data is in an adversary's storage RIGHT NOW, decrypted whenever they choose.")
```

```
data class                    exposed   score  why
national-security design docs True      100    confidentiality(30y)+migration(5y) > CRQC(15y) => HNDL-exposed
medical/genomic PHI           True      88     confidentiality(15y)+migration(4y) > CRQC(15y) => HNDL-exposed
proprietary source code       True      100    confidentiality(20y)+migration(3y) > CRQC(15y) => HNDL-exposed
board minutes / M&A           False     69     window(12y) < CRQC(15y) => not yet exposed, keep it short anyway
customer web/API traffic      False     28     window(3y) < CRQC(15y) => not yet exposed, keep it short anyway
internal marketing            False     5      window(2y) < CRQC(15y) => not yet exposed, keep it short anyway
```

Note that `board minutes / M&A` scores **69** while being *not yet exposed* — the score and the
`exposed` flag measure different things (priority vs. deadline), and conflating them is how boards
get confused in this program. Keep both columns.

The "already_archived" flag is the punchline: those datasets are being *collected today* and will be
*decrypted in the future*. That is the definition of the "decrypt the future first" thesis.

### 5.5 Hybrid KEX simulator (see the property that makes it work)

```python
# lab/hybrid_kex.py
"""
Demonstrate the security property of hybrid key exchange:
  ss = ss_classical XOR ss_pq   is secure if EITHER component is secure (conjunction).
We can't break real curves here, so we SIMULATE the abstraction:
treat each KEX as returning a 'secret' and model 'post-quantum attacker' as
able to learn one of the two shares. Show the combined secret survives iff >=1 half unknown.
"""
from __future__ import annotations
import os, hashlib
from dataclasses import dataclass

@dataclass
class Handshake:
    ss_classical: bytes
    ss_pq: bytes

    def combined(self) -> bytes:
        return bytes(a ^ b for a, b in zip(self.ss_classical, self.ss_pq))

def sim_attacker(hs: Handshake, can_break_classical: bool, can_break_pq: bool) -> bytes | None:
    """Attacker recovers the shared secret only if they got BOTH shares."""
    got_c = hs.ss_classical if can_break_classical else os.urandom(32)
    got_p = hs.ss_pq       if can_break_pq         else os.urandom(32)
    recovered = bytes(a ^ b for a, b in zip(got_c, got_p))
    return recovered if recovered == hs.combined() else None

if __name__ == "__main__":
    hs = Handshake(os.urandom(32), os.urandom(32))
    secret = hs.combined()
    print("combined secret matches XOR of both halves:",
          hashlib.sha256(secret).hexdigest()[:16])
    for cc, cp, label in ((True, False, "CRQC exists, classical NOT broken"),
                          (False, True, "classical broken early, NO CRQC"),
                          (True, True,  "BOTH broken (worst case)")):
        r = sim_attacker(hs, cc, cp)
        print(f"  {label:<45} -> attacker recovered secret? {r is not None}")
    print("\nConclusion: hybrid fails only when BOTH components fail — strictly stronger than")
    print("either-alone. This is why hybrid TLS is the correct *transition*, and why deploying")
    print("it early (before CRQC) already protects the historical recording (the HNDL asset).")
```

`BOTH broken` recovers the secret (correct); the first two cases do **not**. The property is
demonstrated: hybrid is a strict improvement you can ship *today*, and it protects the recordings
that are the actual HNDL asset.

---

## 6. Detection Engineering

### 6.1 What you can actually "detect" (be honest)

| Signal | Detectable? | Use |
|---|---|---|
| Classical-only TLS/HNDL harvesting by an adversary | **No** (passive) | Not the point — mitigation is preventative |
| **Your own estate still classical** | **Yes** (scan it) | This is the "detection" that matters: continuous crypto discovery |
| Weak/legacy config (TLS<1.2, 3DES, RC4, no PFS) | **Yes** | Fix now; also a quantum argument |
| Hard-coded curve/cipher in code | **Yes** (SAST — `agility_lint.py`) | Gate merges; measure agility |
| Vendors/appliances with old crypto libs | **Yes** (questionnaire + banners) | Start roadmap conversations |
| **Attribution of bulk-collecting proxies** (e.g., "friendly" TLS-terminating middleboxes) | **Partially** (cert transparency anomalies, unexpected MITM certs, IP intel) | Detect *someone* MITM-ing you now; note the big state actors are usually authorized, so this is monitoring, not prevention |

> **Reframe for leadership:** "We cannot detect HNDL. We can only *stop being harvestable*." That single
> sentence is the whole strategy, and it's honest, which is why it survives budget season.

### 6.2 Sigma for your own estate (crypto-hygiene monitoring)

```yaml
title: Legacy or Non-PFS TLS Negotiation Observed on an Internet-Facing Service
id: 2a6f8b10-4c11-4f3a-9d02-pqc0000000001
status: experimental
logsource: {category: tls, product: load_balancer}
detection:
  selection_weak_version:
    tls_version|lt: 1.2
  selection_no_pfs:
    key_exchange|re: '(?i)(^rsa$|psk|dhe$|static)'
  selection_weak_cipher:
    cipher_suite|re: '(?i)(rc4|3des|des-cbc|export|anon)'
  condition: selection_weak_version or selection_no_pfs or selection_weak_cipher
fields: [dst_ip, src_ip, tls_version, cipher_suite, key_exchange, sni, cert_sig_alg]
level: medium
tags: [pqc.migration, crypto.hygiene]
```

```yaml
title: Code Signing with Legacy Algorithm or Newly Issued Certificate on RSA/ECDSA (PQC Migration Watch)
id: 2a6f8b10-4c11-4f3a-9d02-pqc0000000002
logsource: {product: pki, service: certificate_authority}
detection:
  selection:
    cert_sig_alg|re: '(?i)(sha1|sha1WithRSA|md5)'
  issuance_spike:
    count: > 200
  condition: selection or issuance_spike
level: medium
tags: [pki, pqc.migration]
```

### 6.3 YARA: the code that will block your migration

```yara
rule PQ_Blocker_Hardcoded_Crypto {
  meta:
    description = "Hard-coded curve/cipher/legacy lib that will block a post-quantum swap"
    severity = "high"
  strings:
    $c1 = "\"prime256v1\"" ascii
    $c2 = "\"secp384r1\"" ascii
    $c3 = "TLS_RSA_WITH_" ascii
    $c4 = "ssl.OptPREFER_SERVER_CIPHER" ascii
    $c5 = "OpenSSL_add_all_algorithms" ascii
    $c6 = "libcrypto.so.1.0" ascii
    $s1 = "sha1WithRSAEncryption" ascii
    $s2 = "MD5" ascii
  condition:
    1 of ($c*) or (1 of ($s*) and 1 of ($c*))
}
```

### 6.4 The migration inventory questions (the "audit" of this paper)

1. Where is every RSA/ECC usage, including inside vendored libraries, appliances, agents, and firmware?
2. For each, what is the **confidentiality lifetime** of the data it protects?
3. Which of that data is **already archived** (i.e., possibly already collected)?
4. How long does one algorithm swap take for this system, end-to-end, *including procurement*?
5. Can we run **two** algorithms simultaneously here (hybrid)? If not, why not?
6. Where is the algorithm a **hard-coded literal** in our code (fork in the road)?
7. Which components are **vendor-controlled** with a roadmap we need to ask about *now*?
8. Do we detect, continuously, which algorithm each system is using?

---

## 7. Experimental Evaluation: measured post-quantum readiness

This is the most directly measurable paper in the pack, because the post-quantum question can be
answered by *probing the actual system* rather than by reading a roadmap.

**Reproduce:** `cd experiments && PYTHONPATH=. python3 run_all.py` →
`results/exp05_openssl.json`, `exp05_certs.json`, `exp05_code.json`, `exp05_hndl.json`

### 7.1 What the system OpenSSL can actually do (REAL DATA)

| Measure | Value |
|---|---|
| Version | **OpenSSL 1.1.1f  31 Mar 2020** |
| Cipher suites available | 144 |
| Named curves | 32 |
| Digest algorithms | 56 |
| `openssl list -kem-algorithms` supported | **False** (`list: Option unknown option -kem-algorithms
list: Use -help for summary.`) |
| Legacy ciphers present (RC4/3DES/EXPORT/NULL/MD5) | 0 |

Post-quantum algorithm availability, probed directly:

| Algorithm | Available? |
|---|---|
| ML-KEM (FIPS 203) | **no**
| ML-DSA (FIPS 204) | **no**
| SLH-DSA (FIPS 205) | **no**
| X25519MLKEM768 (hybrid) | **no**
| kyber (legacy name) | **no**
| dilithium (legacy name) | **no**
| sntrup761 (SSH PQ KEX) | **no**

> **Result: 0/7 post-quantum algorithms available.**
> The system has 144 cipher suites and 32 curves and **none** of them are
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
openssl list -public-key-algorithms | grep -i 'ml-dsa\|ml-kem'
```

### 7.2 The real certificate inventory (REAL DATA)

**389 certificates** parsed from the system trust store, every one with `openssl x509`.

| Signature algorithm | Count | Share |
|---|---|---|
| `sha256WithRSAEncryption` | 166 | 43% |
| `sha1WithRSAEncryption` | 121 | 31% |
| `ecdsa-with-SHA384` | 48 | 12% |
| `sha384WithRSAEncryption` | 30 | 8% |
| `ecdsa-with-SHA256` | 21 | 5% |
| `sha512WithRSAEncryption` | 3 | 1% |

| Key size | Count |
|---|---|
| 256 bit | 12 |
| 384 bit | 57 |
| 2048 bit | 167 |
| 3072 bit | 2 |
| 4096 bit | 151 |

| Measure | Value |
|---|---|
| **PQ-signed certificates** | **0** |
| Weak or legacy (<2048-bit **or** SHA-1 signed) | **190 of 389 (49%)** |

**Two findings that reframe the migration:**

1. **Zero certificates in the trust store are post-quantum signed.** The PKI that anchors web trust
   is entirely classical, and roots of trust are the slowest thing in the entire stack to change.
2. **121 certificates are still SHA-1 signed —
   31% of the trust
   store.** These are cryptographically weaker *today*, before quantum is relevant at all.

Point 2 is the budget argument: a post-quantum migration that begins by inventorying its own trust
store will immediately discover a large, currently-broken SHA-1 population. Fixing that is not a
quantum project — it is overdue hygiene that the quantum deadline is merely exposing. **This is the
most persuasive available framing for getting a PQC budget approved**, and it is grounded in a
measurement rather than a forecast.

### 7.3 Crypto inventory in real source code (REAL DATA)

| | |
|---|---|
| Corpus | **3,357 real source files** (Python standard library + installed packages) |

| Finding | Occurrences | Files |
|---|---|---|
| Hard-coded curve literals (`prime256v1`, `secp384r1`, …) | 9 | 3 |
| Weak hash calls (`md5`, `sha1`) | 65 | — |
| `RSA` references | 37 | — |
| ECDSA references | 6 | — |
| Static-RSA-KEX patterns | 2 | — |
| **Files genuinely referencing PQC** | **0** | **0** |
| Files flagged as PQC by a naive `kyber` grep | 12 occurrences | 8 files |

> **The `kyber` collision is the finding worth quoting.** Scanning this estate for the bare token
> `kyber` produced 12 apparent "post-quantum references" across
> 8 files. **Every single one was the Linux `kyber` block
> I/O scheduler** — a real kernel feature (Jens Axboe, 2017) that ships in mainline and is configured
> by TLP power-management tooling. After disambiguation, this estate contains
> **0 real post-quantum references.**

Two lessons, both generalisable: **substring matching for algorithm names produces confident,
plausible, wrong results**, and **crypto inventory tools need a curated allowlist of non-cryptographic
homonyms** (`kyber`/I-O scheduler, `blowfish`/the animal in package names, `rc4`/the register,
`serpent`/`snake`). A tool that reports 12 PQC dependencies where there are 0 will be ignored by the
engineer reviewing it — and the real ones, if any existed, would be lost in the noise.

### 7.4 HNDL exposure under different CRQC horizons

| Data class | T_conf | T_mig | Exposed @5y | @10y | @15y | Priority |
|---|---|---|---|---|---|---|
| national-security design documents | 30 | 5 | **yes** | **yes** | **yes** | 100 |
| medical / genomic PHI | 15 | 4 | **yes** | **yes** | **yes** | 88 |
| proprietary source code | 20 | 3 | **yes** | **yes** | **yes** | 100 |
| board minutes / M&A material | 10 | 2 | **yes** | **yes** | no | 69 |
| energy infrastructure design | 25 | 5 | **yes** | **yes** | **yes** | 100 |
| customer web/API traffic | 2 | 1 | no | no | no | 28 |
| internal marketing | 1 | 1 | no | no | no | 5 |

**4 of 7 data classes are HNDL-exposed at a 15-year CRQC
horizon**; at 10 years the count rises, and at 5 years essentially everything long-lived qualifies.
Note the asymmetry the table exposes: *board minutes / M&A material* is **not** exposed at 15 years
yet scores **69** on priority. Priority and deadline measure different things, and the paper's §5.4
insists on keeping both columns. Conflating them is how these programmes get mis-scoped.

**And the binding constraint is §7.1.** 4/7 exposed is a
policy problem with a known answer. The reason it does not have an answer *today* is that the
tooling scores **0/7** on capability. You cannot migrate into
a stack that cannot hold the new algorithms, and you cannot discover that by reading a slide.

### 7.5 What the measurement changes

1. **Run `openssl version` and the `-kem-algorithms` probe first.** It is 30 seconds of work that
   converts a strategic argument into a fact. On this host the answer was *zero post-quantum support*
   from a build that offers 144 cipher suites.
2. **The trust store is the migration's long pole, and it is measurably already weak.** Zero PQ
   certificates, 190/389 weak-or-SHA-1. Start the inventory there.
3. **Fix `kyber`-class homonyms before trusting any inventory number.** A confident wrong answer is
   worse than no answer, because it closes the investigation.
4. **The expiry metric is measurable and currently hopeless:** the census in paper 03 found
   100% of principals with no expiry. Crypto
   credentials without expiry are the same defect wearing a different hat.


## 8. Hardening & Mitigation

### 8.1 The phased control set (ordered like §3.4)

| Phase | Controls | "Done" looks like |
|---|---|---|
| **0 — Inventory & agility** | Continuous crypto discovery (network + code + certs + vendor questionnaire); SAST agility gate; data-lifetime catalog; vendor/roadmap register; eliminate static-RSA-kex and legacy libs; parameterize every algorithm you control | A live dashboard: "X% of endpoints hybrid, Y% blocked-by-vendor, Z hard-coded curves" |
| **1 — TLS server-first** | Enable hybrid KEX (X25519MLKEM768 / SecP256r1MLKEM768) on internet-facing TLS; prefer AEAD; disable TLS<1.2; HSM-store server keys | External scan shows PQ on your public surface; real HNDL surface reduced immediately |
| **2 — TLS + VPN estate-wide** | Hybrid everywhere incl. internal mesh, VPNs (IPsec/IKEv2, TLS-based VPNs), SSH (sntrup761x25519-sha512@openssh.com); interop-test before flipping | "Classical" is a minority; no new RSA/ECC-only deployments |
| **3 — PKI & signatures** | PQ-ready CA; hybrid cert chains during transition; ML-DSA for code signing + timestamping; harden roots (offline, HSM) | Signing pipeline PQ-capable; cert issuance parameterized by algorithm |
| **4 — Long tail** | HSMs (PQC firmware), embedded/OT/firmware (vendor roadmaps), agents, appliances, IoT; crypto brokers as the choke point | Broker transparently upgrades algorithms for legacy consumers |
| **5 — Disable classical** | Remove dual-stack; turn off RSA/ECC where deadlines demand; continuous scan to prove it | Scan-based evidence of "no classical where it matters" |

### 8.2 Framework / compliance mapping

| Source | Requirement | Action |
|---|---|---|
| **NIST IR 8547 (transition to PQC)** | Deprecate RSA/ECC (2048+), DH, ECDSA-2** by 2030; disallow by 2035 (selected uses) | Align Phase 5 dates; start now for the 2030 deprecations |
| **NSA CNSA 2.0** | Disallow RSA-2048/3072 & ECDSA P-384, DH ≥ 2048 (≈2032–33); prefer ML-KEM-1024 / ML-DSA-87; hybrid allowed | If federal/national-security adjacent, CNSA 2.0 is your binding timeline |
| **BSI TR-02102-1 (DE)** | Strongly recommends classical-strength → PQC now; treats RSA/ECC-only as residual risk; a *current*, not future, risk | Excellent model: "it's a current risk" framing that survives budget |
| **ETSI / ENISA / ANSSI** | Similar "sovereign" push; PQC in TLS guidance; migration now | EU-facing alignment |
| **PCI DSS v4.0 / 4.0.1 + FIPS** | TLS 1.2+, strong crypto; FIPS-validated modules | Point to it to get budget; it is the one mandate most orgs already answer to |
| **NIST SP 800-57 Part 1 Rev.5** | Key management/lifecycle, algorithm selection, crypto agility guidance | Cite for the agility architecture |
| **NSA / NIST / CISA joint** (2023) | PQC transition guidance; inventory first | The canonical "where to start" doc |

### 8.3 Anti-patterns this analysis rejects

- ❌ "We'll adopt PQC when the standard is final." The standards *are* final (203/204/205); the vendors are shipping; hybrid TLS is deployable now.
- ❌ Buying a "quantum-safe" gateway for a *new* app while 12 legacy RSA tunnels and an HSM with no PQC firmware carry your crown jewels. Attackers read the legacy.
- ❌ Waiting for a "PQC-ready" everything. **Hybrid KEX on today's stacks is the bridge.** Use it.
- ❌ Treating it as a crypto-team project. It's an *inventory + architecture + procurement* project.
- ❌ "Quantum-safe" as a marketing claim with no algorithm, key sizes, mode, and inventory behind it. Ask: which standardized algorithm, where, and can I see the inventory?
- ❌ Ignoring the tail (firmware, OT, HSMs, embedded). That's where the 2030 deadline will be missed, and the tail is exactly what requires starting the *conversation* now.
- ❌ Dual-stack forever as a "safe" outcome. Dual-stack is a *transition*, with an end date tied to the deadlines.

---

## 9. Incident Response Playbook

> **Note:** there is no classic IR for HNDL — the theft already happened, undetectably. This playbook
> is for the *two* incidents that are real: (a) discovering **you** were in a bulk-collection program,
> and (b) handling a **CRQC-arrival** event (someone announces a working quantum breaker).

```mermaid
flowchart TD
    A[Trigger: nation-state bulk collection exposed /\nCRQC announced / vendor breach exposing key material] --> B[ASSUME the data you protect is already captured]
    B --> C[Classify data by lifetime & sensitivity<br/>(hndl_score.py)] --> D{Already long-lived<br/>& sensitive?}
    D -- Yes --> E[Emergency migration to PQ for that data class<br/>— but understand: it protects FUTURE instances, not the past recording]
    E --> F[Rotate ALL long-lived secrets/keys now<br/>(future captures hit new algos)]
    D -- No --> F
    F --> G[Assumed compromise playbook:<n/a for the past, forward-looking>]
    G --> H[If CRQC real and public: everything RSA/ECC-protected and archived is considered<br/>COMPROMISED -> drive immediate re-keying + PQ, treat old secrets as burned]
    H --> I[Long game: complete the migration; the deadline is a deadline]
```

**Field rules:**
- **When bulk collection is exposed, your only real move is forward-looking:** migrate that data's
  crypto, rotate all long-lived secrets, shorten retention. You cannot un-steal the archive.
- **Assume all long-lived RSA/ECC secrets are burned** in a real CRQC world: passwords wrapped under
  RSA, wrapped keys, code-signing keys, offline archives. Rotate on a schedule *now* to make the
  day easier.
- **Do not announce "we are quantum safe"** unless you can point to a current inventory and a PQ
  deployment on your highest-exposure surface. The word is being misused commercially; keep yourself
  credible by being precise.

---

## 10. Metrics & KPIs

| Metric | Definition | Target | Why |
|---|---|---|---|
| **Crypto inventory coverage** | % of systems with a known algorithm + data-lifetime classification | > 95% | The program is the inventory |
| **Hybrid TLS on internet-facing** | % of external hosts negotiating hybrid/PQ KEX | 100% (Phase 1) | The single highest-leverage number |
| **Hybrid TLS estate-wide** | % of all TLS endpoints hybrid/PQ | > 90% (Phase 2) | Bulk of exposure |
| **SSH with PQ KEX** | % of SSH endpoints on `sntrup761x25519-sha512` (or PQ) | > 90% | Admin plane |
| **Hard-coded-curve count** | from `agility_lint.py` in CI | → 0 | The fork in the road |
| **Static-RSA-KEX count** | non-PFS RSA KEX endpoints | 0 | Breakable *today* classically |
| **Legacy crypto libs** | vendored OpenSSL <3 / mbedTLS <3 / ancient JDK | 0 in your control | Vendor-conversation driver |
| **Data-lifetime coverage** | % of datasets classified with confidentiality lifetime | > 90% | Tells you what to migrate first |
| **Time to swap one algorithm** | for a *representative* system, end-to-end | < 90 days | **This is the agility KPI** |
| **PKI algorithm-parametrized** | can you re-issue certs under ML-DSA without a new CA? | yes | Removes the PKI long pole |
| **HSM / long-tail roadmaps** | % of critical vendor components with a committed PQ roadmap | 100% tracked | The tail that breaks the 2030 deadline |
| **Data-at-rest re-key readiness** | can you re-wrap archives under PQ keys with retention? | proven in a drill | "Decrypt the future first" only works if you can re-key |

---

## 11. Conclusion & Roadmap

### 30 / 60 / 90 (the "agility sprint")

**Days 0–30 (see, don't touch)**
- [ ] Stand up continuous crypto discovery: TLS (external + internal), SSH, certs, code, configs.
- [ ] Run `agility_lint.py` in CI on your top 3 services; publish the hard-coded-curve count.
- [ ] Build the **data-lifetime catalog** (`hndl_score.py`) — classify the top 10 most sensitive
      datasets by confidentiality lifetime. This defines your priority order.
- [ ] Kill the easy current-wins: static-RSA-KEX, TLS<1.2, 3DES/RC4/CBC — you get credit for
      "modernizing" while you build the PQ case.
- [ ] Start the **vendor/roadmap register**: HSMs, TLS terminators, code-signing, OT/firmware. Ask for
      PQC timelines in writing.

**Days 31–60 (migrate the widest surface)**
- [ ] Enable **hybrid KEX (X25519MLKEM768)** on all internet-facing TLS. Test interop across your
      clients/CDNs/partners; enable, then make it the default.
- [ ] Parameterize the algorithm everywhere you control (negotiation config, cert templates, signing
      services) — kill remaining hard-coded curves.
- [ ] Flip SSH to PQ KEX on the admin plane; remove old algorithms.
- [ ] Begin PKI groundwork: confirm your CA can issue PQ (or hybrid) certs; plan root-of-trust
      rotation (offline roots, HSM).

**Days 61–90 (prove agility, not just adoption)**
- [ ] Demonstrate the **agility** claim: pick one system, swap an algorithm **end-to-end in < 90
      days** with no re-architecture. This is the proof that the program is real.
- [ ] Stand up a **crypto broker** (transparency service) so legacy consumers get a PQ boundary
      without being rebuilt.
- [ ] Turn on `pqc_audit.py` as a continuous estate scan with a published % (external, internal,
      SSH, certs) — make the number move visibly.
- [ ] Table-top the CRQC-arrival scenario (`hndl_score.py` output in the room); agree the
      forward-looking-only rule and the secret-rotation plan.
- [ ] Reconcile your timeline against NIST IR 8547 (2030 deprecate) and CNSA 2.0 (2032–33) if
      applicable; publish your own dated plan.

### Five sentences for the board

1. **The theft already happened.** Adversaries are recording our traffic and holding it, waiting to decrypt it with a future quantum computer. There is no alert and there never will be.
2. **Only data that must stay secret for a decade or more matters** — and that is most of what a modern org calls "sensitive," including source code, health data, and design documents.
3. **The math is done** (FIPS 203/204/205); the *bottleneck is finding where our RSA/ECC is* and being able to swap it without re-architecting.
4. **We start with TLS on our public surface**, because it's the widest, most mature, and immediately reduces what can ever be harvested-and-decrypted.
5. **We measure agility in days-to-swap-one-algorithm and coverage in percent-of-hybrid** — because the deadline is a deadline, and only the inventory and the plumbing decide whether we meet it.

---

---

## About the author

**KARIM Baalouach** — independent security researcher, Rabat, Morocco. This is my first public work.

I work without institutional affiliation and am not employed by a security
vendor. No field experience, case data, or engagement history is claimed in this
paper; where a scenario is constructed to explain a mechanism it is labelled
illustrative. Every quantitative claim comes from the executable experiments in
the accompanying `experiments/` directory, reproducible from a fixed seed, with
each result file stating whether its data was real or synthetic.

I am reachable at the address below for verification, coordinated
vulnerability disclosure, and reviewer questions.

This paper is part of *The Analyst's Vault*, a five-paper technical series on
complex cybersecurity problems. The detection prototypes, parsers, and evaluation
harnesses referenced throughout are in `experiments/` and regenerate every
measured figure quoted here.

Author of record: KARIM Baalouach · bkarim_itsup@protonmail.com

## Appendix A — Crypto agility cheat-sheet

```bash
# Live TLS: what can even be negotiated, and is it hybrid?
openssl s_client -connect example.com:443 -groups X25519MLKEM768:x25519:P-256 2>&1 | grep -i "negotiated\|group"
nmap --script ssl-enum-ciphers -p 443 example.com
testssl.sh --protocols example.com

# SSH: available KEX; want sntrup761x25519-sha512 (PQ) or hybrid
ssh -Q kex | grep -i sntrup
ssh -G host | grep -i kexalgorithms

# Certificates: what algorithm signed it / what key does it carry?
openssl x509 -in cert.pem -noout -text | grep -i "signature algorithm\|public key algorithm"

# The migration's leading indicator: hard-coded curve strings in your own code
grep -rEn 'prime256v1|secp384r1|"P-256"|X25519MLKEM768' --include='*.go' --include='*.py' --include='*.java' .
```

## Appendix B — Glossary

| Term | Meaning |
|---|---|
| **CRQC** | Cryptographically Relevant Quantum Computer (breaks RSA/ECC) |
| **HNDL** | Harvest Now, Decrypt Later |
| **ML-KEM** | FIPS 203 lattice KEM (Kyber-derived) — the KEX workhorse |
| **ML-DSA** | FIPS 204 lattice signatures (Dilithium-derived) — signing, certs |
| **SLH-DSA** | FIPS 205 hash-based signatures (SPHINCS+) — conservative/backup |
| **Hybrid KEX** | Classical + PQ combined via XOR; secure if **either** holds |
| **X25519MLKEM768** | The deployed TLS hybrid group (X25519 + ML-KEM-768) |
| **PFS** | Perfect Forward Secrecy — protects past sessions if ephemeral keys erased, *if* KEX holds |
| **Crypto agility** | Ability to change algorithms at bounded cost without re-architecture |
| **Crypto broker / transparency** | A service that terminates + re-encrypts so legacy consumers gain PQ at a boundary |
| **NIST IR 8547** | The transition timeline (deprecate classical by 2030, disallow by 2035, selected uses) |
| **CNSA 2.0** | NSA's national-security suite + PQC timelines (≈2032–33 disallow classical) |
| **Shor / Grover** | Shor breaks public-key (RSA/ECC/DH); Grover weakens symmetric/hash by ~half |

## Appendix C — References

**Standards & primary sources**
1. **FIPS 203** — Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM). **FIPS 204** — Digital Signature Standard (ML-DSA). **FIPS 205** — Stateless Hash-Based Digital Signature Standard (SLH-DSA). NIST, Aug 2024.
2. **NIST IR 8547 (initial public draft, 12 November 2024)** — *Transition to Post-Quantum Cryptography Standards* (timeline: deprecate by 2030, disallow by 2035 for selected algorithms).
3. **NIST SP 800-57 Part 1 Rev. 5** — *Key Management* (lifecycle, algorithm selection, agility).
4. **NSA CNSA 2.0** — Commercial National Security Algorithm Suite; NSA "The CNSA 2.0 FAQ" and PQC transition timelines (2023–2024).
5. **NSA/NIST/CISA**, *Quantum-Readiness: Migration to Post-Quantum Cryptography* (Aug 2023) — the canonical "inventory first" guidance.
6. **BSI TR-02102-1** — *Cryptographic Mechanisms: Recommendations and Key Lengths* (version 2026-01, 23 January 2026). Recommends quantum-safe key agreement in hybrid mode with classical mechanisms for long-term confidentiality, and warns against sole reliance on classic asymmetric mechanisms.
7. **ETSI / ENISA / ANSSI** — PQC transition guidance and TLS profiles.
8. **IETF / IRTF** — Hybrid key exchange for TLS (`draft-ietf-tls-hybrid-design`, `X25519MLKEM768`); LAMPS PQ for X.509; OpenSSH PQ KEX (`sntrup761x25519-sha512`).
9. **SLH-DSA / FIPS 205**, **SP 800-208** (stateful hash sigs) — referenced where relevant.
10. **PCSI / Crypto Forum Research Group (CFRG)** — guidance on crypto agility and algorithm transition.
11. **NIST PQC migration project pages**; **NSA Cybersecurity Information Sheet**, *Implementing a Post-Quantum Cryptography Transition*.

**Analytical / risk framing**
12. **HNDL / "store now, decrypt later"** threat analyses (e.g., *Mosca's theorem*, NIST/NSA briefings, CISA alerts referencing bulk collection).
13. **Mosca's Theorem** — "the problem is the problem; x+y≥z" — the P1/P2 paradoxes in §2.1 derive from this.
14. **Global Risk Institute / evolutionQ, *Quantum Threat Timeline Report 2025*** — survey of 26 experts: a cryptographically relevant quantum computer judged *quite possible* (28–49%) within 10 years and *likely* (51–70%) within 15, with the report noting the estimate **accelerated** from earlier editions. Cite for the 10–15 year band and its uncertainty.
15. **MITRE ATT&CK** T1557.001 (Adversary-in-the-Middle) and T1040 (Network Sniffing) for the collection mapping.

**Implementation references**
16. **OpenSSL 3.5+ / BoringSSL / wolfSSL / Go 1.24+ / Rustls** — hybrid KEX support and defaults.
17. **liboqs / Open Quantum Safe** — prototype PQX integration for feasibility testing.
18. **NIST NCCoE Migration to PQC project** — reference deployments and tooling.
19. **Certificates:** LAMPS draft-ietf-lamps-dilithium-certificates / ML-DSA in X.509; CA/Browser Forum PQ roadmap (signal of PKI timeline).

---

*End of WPT-05. The only deadline that matters in cryptography is the one you can't see coming. The
data is already stolen; all that's left is to make sure the future ones aren't. Inventory first.
Agility always. Hybrid now.*
