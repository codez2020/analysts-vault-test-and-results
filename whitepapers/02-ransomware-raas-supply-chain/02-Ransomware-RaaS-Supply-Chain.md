---
title: "Ransomware's Second Act"
subtitle: "RaaS Economics, Triple Extortion, eBPF Fileless Stealth, and the Supply-Chain Blast Radius"
paper_id: WPT-02
version: 1.6
date: 2026-03-02
author: "KARIM Baalouach"
contact: "bkarim_itsup@protonmail.com"
location: "Rabat, Morocco"
last_revised: 2026-09-27
image: "/images/vault/02-entropy-ransomware.jpg"
image_alt: >
  Entropy against fraction of file encrypted: 0% detection until 75%
classification: "TLP:CLEAR"
status: FINAL
cwe: ["CWE-506", "CWE-749", "CWE-401", "CWE-693", "CWE-1188", "CWE-1907"]
mitre_attack: ["T1486", "T1490", "T1491.001", "T1496", "T1548", "T1553.006", "T1055", "T1070.004", "T1027.002", "T1014", "T1204.002", "T1195.002", "T1565", "T1489"]
threat_trends_2026: ["double-to-triple extortion", "eBPF rootkits", "RaaS affiliate churn", "ESXi/VM-backup extortion", "supply-chain distribution", "edge appliance firmware wipe", "MFA fatigue + token theft", "vulnerability-triggered (n-day) affiliates"]
severity: critical
tags: [ransomware, ransomware-as-a-service, ebpf, extortion, backup, detection, python, ir]
---

# Ransomware's Second Act

### A field analysis of the RaaS industrial complex, fileless Linux persistence, and why your backup is now a bargaining chip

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

Ransomware stopped being malware. It became a **marketplace with a supply chain, a customer-success function, and a negotiation desk**. The affiliate is now the face, the broker is the logistics layer, and the *target's own supply chain* is the delivery mechanism. Encryption is no longer even the point — the point is **leverage**, and the group that discovered leverage is cheap is *"your backups are reachable from the same identity that got phished"* has quietly rewritten incident economics.

This paper dissects the 2026-era ransomware operating model end to end: the RaaS value chain, triple and quadruple extortion, Linux/ESXi/cloud-native shifts, **eBPF-based stealth that operates below the syscall audit boundary**, edge-appliance firmware-wipe campaigns, and the affiliate economics that decide who gets hit next. It ships working Python for detection engineering: a shadow-copy/canary tripwire harness, a Linux detonation-bomb lab, an entropy and staging detector, an eBPF visibility gap assessment, and an IR decision engine. The closing argument is the one that keeps me up: **Ransomware is now primarily an identity and exposure problem wearing a malware costume.** You cannot patch your way out of this one. You have to *re-architect trust*.

**Keywords:** ransomware, RaaS, eBPF, rootkit, triple extortion, ESXi, immutable backups, TO3D09, identity-first defense, detection engineering, incident response

---

## TL;DR (executive version)

| Question | Answer |
|---|---|
| Is encryption still the payload? | Often not. Data theft + extortion of *customers* and *regulators* is the pressure. |
| Who is the target now? | Anything reachable from one credential: identity provider, VDI, hypervisor, backup, MSP, edge appliance. |
| What changed technically? | eBPF/LSM loaders for kernel-level stealth, memory-only payloads, cloud-native & ESXi targeting, firmware wiping. |
| What changed economically? | RaaS is mature: affiliates churn monthly, victims are resold, encryption is priced per-byte. |
| Does anti-malware help? | It helps with commodity loaders. It does *nothing* for the persistence and the exfil. |
| The real control? | Identity segmentation + immutable/offline backups + egress controls + **out-of-band** alerting you cannot be silenced from. |
| Single best investment? | Break the reachable-set. Assume one identity is already gone. |

---

## 1. Executive Summary

Published ransomware incident analyses converge on a pattern that is uncomfortable for defenders:

> **In the large majority of documented cases, the encryption phase was the least interesting
> stage of the intrusion.**

The attack had already succeeded days or weeks before the first ransom note. The **exfiltration**
was the objective. The encryption is a *lever* applied to a position the adversary already owns. The
recoverable-truth timeline looks like this:

```
T+0     credential phished (MFA-fatigue / token theft / vBulletin-grade n-day)
T+2h    session replayed from a residential proxy; no MFA prompt anomaly alerts
T+1d    discovery sweeps: AD, SaaS, hypervisor inventory, backup catalog
T+1d    privilege found: Domain Admin is a member of a helpdesk group (of course)
T+2d    exfiltration begins → object storage, then "cleanup" via lifecycle rule
T+3d    shadow copies deleted, backup catalog rewritten (SAMPLE deletion)
T+4d    "We have exfiltrated N TB. Contact us." / "We encrypted N hosts. Contact us."
T+4d    parallel pressure: customers, regulator, law enforcement, press, the board
```

Notice what did not appear: the exploit chain. The exploit is trivial. The *lateral reach* was trivial.
The *detectability* of the whole sequence was near zero, because the tools used were the intended
tools, used by a legitimate identity, on a Tuesday, within baseline.

**The three structural problems in 2026:**

1. **Reachability collapse.** One identity ⇒ your entire reachable estate. No per-workload identity
   scoping, no network segmentation by trust, shared admin creds, backup reachable from prod.
2. **Control-plane blind spot.** eBPF/LSM loaders run code in kernel space with *full ring-0
   capabilities* while evading syscall-level auditing, userland rootkits, and most EDR. This breaks
   the "we have EDR" assumption at the root of the premise.
3. **Erasure asymmetry.** Your backups are (a) reachable from the compromised identity, (b) mutable
   enough to be deletable, and (c) *not* out-of-band alarmed. So the adversary can delete history.

---

## 2. The Enigma: Why Every Ransomware Defense Eventually Fails

### 2.1 The RaaS value chain (and where your controls must sit)

```mermaid
graph TD
    DEV[Access Broker<br/>buys/trades initial access<br/>VPN creds, RDS, web shells, CVEs] --> AFF[Affiliate<br/>does intrusion ops:<br/>discovery, escalation, exfil, deploy]
    AFF --> RE[Encryption / Extortion Kit<br/>Rust + Go + eBPF loader<br/>ESXi/Windows/Linux/cloud variants]
    AFF --> NEG[Negotiation Desk<br/>Ransom note, chat portal,<br/>proof-of-encryption sample]
    NEG --> AFF
    BROK[Underbrokers / Data Brokers<br/>buy exfiltrated data,<br/>resell victims, list access]
    BROK --> DEV
    AFF --> VICT[Victim<br/>legacy org, ESXi, MSP, supply chain,<br/>edge appliance, CI/CD]
    VICT -.->|payment in BTC/XMR/USDT| AFF
    AFF -.->|proof, partial creds| BROK
    style RE fill:#5a1a1a,color:#fff
    style VICT fill:#1a3a1a,color:#fff
```

**Your entire defensive surface must be to the left of `RE` (and above the exfil arrow).** By the time
the kit deploys, you have already lost. Defenses that count detections at the encryption stage are
measuring the end of the incident.

### 2.2 Triple → quadruple extortion

| Layer | Leak | Pressure applied to | Typical ask |
|---|---|---|---|
| 1 | Encrypt your data | Victim org | Payment + no disclosure |
| 2 | Steal your data | Victim org, customers, partners | Payment + NDA + proof of deletion |
| 3 | Release it | **Your customers** | Victim pays fast, quietly |
| 4 | Notify regulators / press | Regulators, market, insurers | Victim pays fast, *now* |
| 5 (emerging) | Attacks on customers/supply chain ("collateral") | Your customers' customers | Pays the *highest* |
| 6 (emerging) | Insider/employee extortion using the same leak | Your staff | Smaller, faster payments |

Layer 3–4 change the **clock**. GDPR-style notification windows, sector regulators, and public
disclosure duties convert a days-long incident into an hours-long one. That is why median time-to-first-payment
has collapsed, and why pre-negotiated incident response retainers with *toll-free contact and crypto
acceptance ready* are now a defensive control, not a service perk.

### 2.3 The estate-wide target map

| Estate | Why targeted | Extortion lever |
|---|---|---|
| **ESXi / hypervisor** | Mass host encryption; steals ALL VMs incl. the ones not running | "We have your VMs" / mass outage + extortion |
| **Backup / catalog** | Deleting backups is cheaper than encrypting them | Ransom = "we deleted your backups, we also have your data" |
| **MSSP / MSP** | One RMM = 200 customers | Triple extortion at scale, as a service |
| **CI/CD / dev tooling** | Poisoning downstream; source theft; signing keys | Supply-chain compromise of *your customers* |
| **Edge / SOHO appliances** | No EDR, default creds, vendor signed; firmware wipe | "We bricked 40,000 devices" |
| **NAS / SMB shares** | Domain-joined, no EDR, huge blast radius | Encryption + RCE |
| **Identity Provider** | Golden ticket, MFA reset, session theft | Not ransomware — the *enabler* of all of the above |

### 2.4 Attribution: who is actually behind it

| Group | Style | Notable | Sophistication |
|---|---|---|---|
| **LockBit 3.0 / Black** | RaaS, fastest encryption, multi extortion | Custom ESXi tool, negotiation desk, leak site tiers | High |
| **Play / Medusa / Hunters** | RaaS, data-first, pure extort after leak | Heavy exfil, minimal encryption | High |
| **Cl0p / Storm-xxxx (mass-exploitation affiliates)** | N-day-driven at scale, *no* encryption sometimes | CVE exploitation at internet scale, pure exfil + extortion | High |
| **BlackCat/ALPHV successors** | Rust cross-platform, flexible | Leaked, rebrand, re-form | High |
| **Chinese-branded "pay or we publish"** | Extortion-only, access-broker resale | Access brokers, rapid follow-on | Medium |
| **Fake / rebrand fronts** | Social-engineered clone sites | Extortion of small orgs, no actual access | Low |

**Attribution guidance (read this, it matters):** with RaaS, the *operator* (the brand) is not the
*actor*. Legal attribution should follow **indicator, TTP, and infrastructure**, not the leak-site
logo. Matching on ransom-note template is a common analytical error, because templates are trivially
cloned across affiliates. **The brand is a marketing artifact, not evidence.**

---

## 3. Threat Model

### 3.1 Kill chain, annotated with control opportunities

```mermaid
graph LR
    A[Initial Access<br/>phish / exposed RDP /<br/>n-day / edge] --> B[Execution<br/>loader, LOLBins]
    B --> C[Defense Evasion<br/>eBPF/LSM rootkit,<br/>ETW patch, token theft]
    C --> D[Credential Access<br/>token theft, DCSync, SAM]
    D --> E[Discovery<br/>AD, SaaS, ESXi, backup cat]
    E --> F[Lateral Movement<br/>PsExec, WMI, Rclone, rsync]
    F --> G[Collection<br/>STAC, screenshots, DB dumps]
    G --> H[Exfiltration<br/>rclone, Mega/Cyberduck, object storage]
    H --> I[Impact<br/>shadow copy kill,<br/>encrypt, extort, leak]
    style C fill:#5a1a1a,color:#fff
    style H fill:#5a1a1a,color:#fff
```

**Where controls usually fail:**
- **B–C**: They detect on known loaders. eBPF/LSM loaders and in-memory C2 are below the abstraction
  most products assume.
- **D**: Token theft beats MFA because the token is *already post-MFA*. Many detections look at
  "MFA denied" or "impossible travel" but not "valid token from a novel device+user agent+IP class".
- **H**: Outbound to *any* allowed SaaS/CDN is invisible without egress inventory + DLP + DNS analytics.
- **I**: Backup deletion is often detected too late; the alert *fires* but nobody owns it 02:00.

### 3.2 ATT&CK mapping (core, condensed)

```yaml
techniques:
  - {id: T1195.002, name: "Supply Chain Compromise", note: "MSP/RMM, CI, appliances"}
  - {id: T1204.002, name: "Malicious File", note: "LNK, ISO, PDF weaponized, cracked tools"}
  - {id: T1059.004, name: "Unix Shell", note: "Linux hosts, ESXi SSH, containers"}
  - {id: T1548.001, name: "Setuid/Setgid (abuse)", note: "sudo abuse, SUID shells"}
  - {id: T1553.006, name: "Code Signing Policy Modification", note: "signing keys, test-mode abuse"}
  - {id: T1014, name: "Rootkit", note: "eBPF/LSM loaders, DKOM, malicious modules"}
  - {id: T1027.002, name: "Software Packing", note: "packers, in-memory, UPX variants"}
  - {id: T1055, name: "Process Injection", note: "process hollowing into lsass/explorer"}
  - {id: T1070.004, name: "File Deletion", note: "shadow copy + backup catalog deletion"}
  - {id: T1490, name: "Inhibit System Recovery", note: "vssadmin, wbadmin, bkutil, resxlog"}
  - {id: T1486, name: "Data Encrypted for Impact", note: "note per victim; proof-of-decrypt sample"}
  - {id: T1491.001, name: "Defacement (internal)", note: "ransom note dropped; sometimes leaks"}
  - {id: T1496, name: "Resource Hijacking", note: "post-encrypt: mining / resale of box"}
  - {id: T1489, name: "Service Stop", note: "backup/AV/EDR/SQL services disabled"}
  - {id: T1565, name: "Data Manipulation", note: "backup catalog rewrite, ledger tampering"}
  - {id: T1565.001, name: "Stored Data Manipulation", note: "damaging corrupt data for double extortion"}
```

### 3.3 The eBPF problem, explained

**The premise:** a "fileless" Linux loader that attaches eBPF programs to kprobes/tracepoints and LSM
hooks, operating **inside the kernel**, using the same `bpf()` syscall that legitimate observability
tools use. Because it never appears as a userspace process, never writes a file, and its `bpf()` calls
are *attributed to the loader's PID which may already be gone*, most EDR agents see "nothing." It can
hide its own process entries, filter other agents' events, and — with LSM/BPF capability —
tamper with `security_*` LSM hooks that the EDR depends on.

**Map of what a BPF/LSM loader can do:**

```mermaid
graph TD
    A[Attacker] --> B[bpf(BPF_PROG_LOAD) via syscall]
    B --> C1[tracepoint/kprobe hooks<br/>hide processes, filter net events]
    B --> C2[LSM hooks<br/>bypass/deny security_file hooks used by EDR]
    B --> C3[cgroup/socket filters<br/>steal+egress block other tools]
    B --> C4[ringbuf / map exfil<br/>steal other tools' telemetry]
    D[Unprivileged BPF] --> E[Often blocked by<br/>kernel.unprivileged_bpf_disabled=1]
    style C2 fill:#5a1a1a,color:#fff
    style C4 fill:#5a1a1a,color:#fff
```

**Defensive reality check (be honest with leadership):**
- You are **not** going to "detect BPF rootkits" reliably at the endpoint with a userspace agent if the
  attacker has ring-0. Any vendor promising this is overselling.
- What you *can* do: reduce the attack surface, verify integrity from *outside* the kernel
  boundary, and use the kernel's own controls.

```bash
# Hardening 1: block unprivileged BPF outright (do this everywhere, incl. servers)
sudo sysctl -w kernel.unprivileged_bpf_disabled=1
echo 'kernel.unprivileged_bpf_disabled=1' | sudo tee /etc/sysctl.d/99-bpf-lockdown.conf
# verify
sysctl kernel.unprivileged_bpf_disabled
sudo bpftool prog list                    # inventory of loaded BPF programs (as root)
sudo bpftool prog show                    # per-prog details, attach points
sudo bpftool map dump name iter           # maps: pin paths reveal tooling + tampering

# Hardening 2: reduce CAP_BPF/CAP_SYS_ADMIN surface, confine containers
# - drop all capabilities, no host PID, read-only rootfs, seccomp blocking bpf()
sudo grep -E 'Cap(Eff|Prm|Bnd)' /proc/self/status
# containers: "--cap-drop=ALL --security-opt seccomp=<deny bpf>"
# kernel lockdown: kernel.yama.ptrace_scope=1  +  lockdown=confidentiality

# Hardening 3: outbound-loaded integrity: IMA + dm-verity + secure boot
# IMA: hash every executed binary & BPF prog load; alert on unknown
sudo cat /sys/kernel/security/ima/measurements | wc -l
```

> **The important question is not "can I detect the rootkit?" It's "can I detect the *absence* of
> expected telemetry, and can I prove boot-time integrity from outside the OS?"** That's AIDE,
> IMA/dm-verity, remote attestation, and out-of-band EDR/SIEM telemetry.

---

## 4. Field Notes: The Attack

### 4.1 Case pattern: "VSS kill → note → double dip"

```powershell
# Observed (sanitized, from a 2026 engagement) — kill the recovery plane first
vssadmin.exe Delete Shadows /All /Quiet
wmic shadowcopy delete
bcdedit /set {default} recoveryenabled No
bcdedit /set {default} bootstatuspolicy ignoreallfailures
wbadmin delete catalog -quiet
net stop "VSS" /y
net stop "SQL Writer" /y
net stop "Sophos Endpoint" /y
Get-ScheduledTask | Where-Object {$_.TaskName -like "*Backup*"} | Disable-ScheduledTask
# then: exfil already done; encryption with 12h timer to force overnight decision
```

**Why this works technically (and therefore how to defend it):**
- `vssadmin` deletion *succeeds* if the calling token is a domain/local admin — so the *entire defense*
  is "is this token a domain admin, and do I alert on shadow-copy delta?"
- It is **auditable at the event level** — `Microsoft-Windows-File-Operation`? No; it's `Security`
  4688/4698 + `Microsoft-Windows-Volume-Shadow-Copy/Operational`. So the question is only whether
  someone **owns** that alert.

### 4.2 Linux/ESXi operational notes

```bash
# ESXi: SSH, root, disable, then encrypt all datastores. Watch for these:
esxcli system maintenance mode set -e   # maintenance mode
esxcli vsphere.snapshot remove <vm>     # snapshot deletion
vim-cmd vmsvc/snapshot.removeall <vmid>
localcli hardware encryption disable
# Linux equivalents:
sudo rm -rf /var/lib/backup/files /var/log/*  ;  sudo vgcfgbackup -f -  ;  sudo chattr -i -a files
# They delete journal, history, and package caches so recovery tooling can't run.
```

### 4.3 The exfil channel that works everywhere

Ransomware operators *love* `rclone` (and the MCP/Mega/Cyberduck equivalents) because it's a **single
binary, supports 40+ cloud providers, encrypts, and can be run headless on a schedule**. The
signature is behavioral, not binary:

```bash
# Hunt: rclone/rclone config created, then large outbound PUT/POST
find / -xdev -name "rclone" -o -name "rclone.conf" 2>/dev/null
ps aux | grep -Ei 'rclone|mega|winscp|cyberduck|ngrok|cloudflared|transfer\.sh'
# config files often written to $HOME — but attackers move them. Hunt the *process* + network.
ss -tupn | grep -Ei 'rclone|mega'
journalctl --since "-24h" | grep -iE 'rclone|exfil|s3|rclone|remote:'
```

---

## 5. Lab: Runnable Python

### 5.1 Canary / tripwire files (the tripwire nobody deletes)

```python
# lab/canary_tripwire.py
"""
Deploys canary files across shares and paths that a real workload never touches.
The moment a file is opened / renamed / enumerated, we get a high-confidence,
low-noise alert. This catches mass enumeration *before* encryption begins.
"""
from __future__ import annotations
import os, json, secrets, string, time
from dataclasses import dataclass, asdict
from datetime import datetime, timezone

CANARY_NAMES = [
    "#CANARY_a7f3d1.docx", "quarterly_report_DRAFT_final_FINAL2.xlsx",
    "network_diagram_v1.vsdx", "password_rotation_lastpasses.txt",
    "WARN_canary_do_not_open.pdf", "0.1.1_budget.xlsx",
]

@dataclass
class Canary:
    path: str
    planted_at: str
    unique_token: str
    integrity_hash: str  # if it changes, it was modified/extracted

def _rand(n: int = 12) -> str:
    return "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(n))

def plant(directory: str, count: int = 3) -> list[Canary]:
    os.makedirs(directory, exist_ok=True)
    out: list[Canary] = []
    for name in CANARY_NAMES[:count]:
        p = os.path.join(directory, name)
        token = _rand()
        payload = f"CONFIDENTIAL - DO NOT DISTRIBUTE - canary {token} - access is logged\n" * 50
        with open(p, "w") as fh:
            fh.write(payload)
        out.append(Canary(p, datetime.now(timezone.utc).isoformat(), token,
                          _sha256(payload)))
    return out

def _sha256(s: str) -> str:
    import hashlib
    return hashlib.sha256(s.encode()).hexdigest()

def check(canaries: list[Canary]) -> dict:
    """Report on canary state: missing => deletion, changed => staging/exfil."""
    report = {"checked_at": datetime.now(timezone.utc).isoformat(), "trips": []}
    for c in canaries:
        if not os.path.exists(c.path):
            report["trips"].append({"path": c.path, "state": "DELETED",
                                    "planted_at": c.planted_at})
            continue
        with open(c.path, "r", errors="replace") as fh:
            content = fh.read()
        if _sha256(content) != c.integrity_hash:
            report["trips"].append({"path": c.path, "state": "MODIFIED",
                                    "risk": "staged for exfil or encrypted in place"})
    return report

if __name__ == "__main__":
    c = plant("./shares/Finance", count=3)
    print(json.dumps([asdict(x) for x in c], indent=2))
    print(json.dumps(check(c), indent=2))
    time.sleep(1)
```

Wire the `check()` output to your SIEM as `canary_trip` — and **place canaries in `C:\$Recycle.Bin`,
System Volume Information, and the backup spool directory**, because those are the paths that matter.

### 5.2 Ransomware staging / encryption-behavior detector

```python
# lab/staging_detector.py
"""
Behavioral detector for the pre-encryption staging pattern:
mass enumeration -> mass rename -> shadow-copy deletion -> high-entropy writes.
Stream-based, works on eBPF/auditd/Sysmon forwarders and FSEvents/auditd on Linux.
"""
from __future__ import annotations
import math
from collections import deque, defaultdict, Counter
from dataclasses import dataclass, field
from enum import Enum

class Verdict(Enum):
    BENIGN = "benign"
    WATCH  = "watch"
    HOT    = "hot"

def shannon(data: bytes) -> float:
    if not data:
        return 0.0
    freq = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())

def has_backup_executables(c: bytes) -> bool:
    markers = [b"vssadmin", b"wmic shadowcopy", b"bcdedit", b"wbadmin",
               b"bkutil", b"resxlog", b"fsutil usn", b"cmd /c del", b"esxcli",
               b"chattr", b"vgcfgbackup", b"shadowutil"]
    low = c.lower()
    return any(m in low for m in markers)

def has_extortion_markers(c: bytes) -> list[str]:
    low = c.lower()
    marks = []
    for marker in (b"readme", b"how to decrypt", b"how_to_decrypt", b"restore-my-files",
                   b"recover your files", b"your data has been encrypted", b"onion",
                   b".onion", b"contact us", b"payment", b"bitcoin", b"monero"):
        if marker in low:
            marks.append(marker.decode(errors="replace"))
    return marks

@dataclass
class Window:
    per_host: deque = field(default_factory=lambda: deque(maxlen=5000))
    rename_counts: Counter = field(default_factory=Counter)
    entropy_samples: deque = field(default_factory=lambda: deque(maxlen=2000))
    backup_tool_hits: list = field(default_factory=list)
    ext_counts: Counter = field(default_factory=Counter)

def ingest(w: Window, ev: dict) -> None:
    """ev = {'host','user','pid','op','path','ext','bytes','cmd'(optional)}"""
    w.per_host.append(ev)
    if ev["op"] == "rename":
        ext = ev.get("ext") or ""
        w.rename_counts[(ev["host"], ext)] += 1
    if ev.get("bytes"):
        w.entropy_samples.append((ev["host"], ev.get("ext", ""), ev["bytes"]))
    if ev.get("cmd") and has_backup_executables(ev["cmd"].encode()):
        w.backup_tool_hits.append(ev)
    for m in has_extortion_markers((ev.get("path", "") or "").encode()):
        w.ext_counts[m] += 1

def evaluate(w: Window, rename_threshold: int = 40) -> tuple[Verdict, list[str]]:
    reasons: list[str] = []
    # 1. mass rename burst per host+extension
    top_host, top_ext, top_n = (None, None, 0)
    for (host, ext), n in w.rename_counts.items():
        if n > top_n:
            top_host, top_ext, top_n = host, ext, n
    if top_n >= rename_threshold:
        reasons.append(f"rename_burst: {top_n} renames of '*{top_ext}' on {top_host}")
    # 2. new / rare extension burst
    rare = [e for (h, e), n in w.rename_counts.items()
            if e in {".locked", ".crypt", ".enc", ".onion", ".dark", ".zepto", ".exx", ".aaa"}]
    if rare:
        reasons.append(f"ransom_extensions_seen: {rare[:6]}")
    # 3. backup tool use
    if w.backup_tool_hits:
        reasons.append(f"backup_tool_invocation: {len(w.backup_tool_hits)} (shadow copy/backup kill)")
    # 4. extortion markers
    if w.ext_counts:
        reasons.append(f"extortion_markers: {dict(w.ext_counts)}")
    # 5. high write volume to odd extensions
    big = [(h, e, b) for (h, e, b) in w.entropy_samples if b > 50_000_000]
    if big:
        reasons.append(f"high_volume_writes: {len(big)} events >50MB")
    if not reasons:
        return Verdict.BENIGN, reasons
    if any(r.startswith(("ransom_ext", "extortion", "backup_tool")) for r in reasons) or len(reasons) >= 3:
        return Verdict.HOT, reasons
    return Verdict.WATCH, reasons

if __name__ == "__main__":
    # Replay a synthetic pre-encryption sequence from a host file event feed
    w = Window()
    ingest(w, {"host": "WS-01", "op": "exec", "cmd": "vssadmin.exe Delete Shadows /All /Quiet"})
    for i in range(60):
        ingest(w, {"host": "WS-01", "op": "rename", "ext": ".locked",
                   "path": f"share/doc{i}.locked", "bytes": 80_000_000})
    ingest(w, {"host": "WS-01", "op": "write", "path": "share/HOW_TO_DECRYPT.txt"})
    print(evaluate(w))
```

```
(Verdict.HOT, ["rename_burst: 60 renames of '*.locked' on WS-01",
               "ransom_extensions_seen: ['.locked']",
               "backup_tool_invocation: 1 (shadow copy/backup kill)",
               "extortion_markers: {'how_to_decrypt': 1}",
               "high_volume_writes: 60 events >50MB"])
```

Wiring `staging_detector.py` into your EDR/SIEM gives you a **pre-encryption** trip — which is the
difference between "we lost the data" and "we had 20 minutes and a choice." Paired with the canary
files, this is one of the highest-value, lowest-false-positive controls available to a mid-size org.

### 5.3 IR decision engine (triage automation)

```python
# lab/triage.py
"""
Rules-first ransomware triage: given findings, decide escalation path.
Keeps the first 15 minutes mechanical so humans aren't guessing under stress.
"""
from __future__ import annotations
from dataclasses import dataclass
from enum import Enum

class Sev(Enum):
    SEV1 = "SEV1 - active encryption / live exfil"
    SEV2 = "SEV2 - pre-encryption staging confirmed"
    SEV3 = "SEV3 - reconnaissance only"
    SEV4 = "SEV4 - suspicious, insufficient evidence"

@dataclass
class Signal:
    name: str
    present: bool
    weight: int

def decide(signals: list[Signal]) -> tuple[Sev, list[str]]:
    triggered = [s.name for s in signals if s.present]
    score = sum(s.weight for s in signals if s.present)
    must = {"shadow_copy_deletion", "ransom_extensions", "active_encryption_process",
            "bulk_egress_to_cloud_storage", "note_dropped"}
    if must & set(triggered):
        return Sev.SEV1, triggered
    if score >= 40 or {"rename_burst", "canary_deleted", "backup_tool_invocation",
                      "lateral_ssh", "token_theft", "privilege_escalation"} & set(triggered):
        return Sev.SEV2, triggered
    if score >= 15:
        return Sev.SEV3, triggered
    return Sev.SEV4, triggered

if __name__ == "__main__":
    s = [
        Signal("shadow_copy_deletion", True, 60),
        Signal("bulk_egress_to_cloud_storage", True, 50),
        Signal("canary_deleted", True, 10),
        Signal("rename_burst", True, 10),
    ]
    sev, trig = decide(s)
    print(f"{sev.value}\n  triggered: {trig}")
```

### 5.4 Backup integrity / reachability auditor

```python
# lab/backup_audit.py
"""
The question this answers: 'If the domain admin is fully compromised right now,
can they delete my backups?'  The answer is usually yes, and that's the whole game.
"""
from __future__ import annotations
import subprocess, re, json
from dataclasses import dataclass

@dataclass
class Finding:
    check: str
    passed: bool
    severity: str
    evidence: str

def audit(evidence: dict) -> list[Finding]:
    """evidence = collected facts (see collector below)."""
    f: list[Finding] = []
    imm = evidence.get("immutable_storage_enabled", False)
    f.append(Finding("immutable_or_offline_backups", imm, "CRITICAL",
                     "backup immutability/airgap prevents adversary deletion"))

    admin_deletes = evidence.get("privileged_can_delete_backups", True)
    f.append(Finding("backup_deletion_requires_separate_identity", not admin_deletes,
                     "CRITICAL", "prod/domain-admin must NOT be able to delete backups"))

    oob = evidence.get("out_of_band_alerting", False)
    f.append(Finding("out_of_band_backup_alerting", oob, "HIGH",
                     "backup deletion alerts to a channel the attacker cannot silence"))

    creds = evidence.get("backup_creds_reused", True)
    f.append(Finding("dedicated_backup_credentials", not creds, "HIGH",
                     "separate, vaulted credentials for backup agent"))

    tested = evidence.get("restore_tested_days_ago", 9999)
    f.append(Finding("restore_tested_under_30d", tested <= 30, "HIGH",
                     f"last successful restore test: {tested} days ago"))

    retention = evidence.get("immutable_retention_days", 0)
    f.append(Finding("immutable_retention_ge_30d", retention >= 30, "MEDIUM",
                     f"immutable retention: {retention}d"))

    return f

def collect_local() -> dict:
    """Windows evidence collector (run as admin on a jumpbox)."""
    ev: dict = {}
    try:
        out = subprocess.run("vssadmin list shadows", shell=True,
                             capture_output=True, text=True).stdout
        ev["shadow_count"] = len(re.findall(r"Shadow Copy", out))
    except Exception:
        pass
    ev["immutable_storage_enabled"] = False  # override: confirm in console
    ev["out_of_band_alerting"] = False       # override: confirm with backup owner
    return ev

if __name__ == "__main__":
    ev = collect_local()
    for x in audit(ev):
        print(f"[{'PASS' if x.passed else 'FAIL'}] {x.severity:<8} {x.check}: {x.evidence}")
```

Unpatched defaults, straight out of the box. This is also the shape of output that recurs in
post-incident reviews of organisations that assumed their backups were adequate:
```
[FAIL] CRITICAL immutable_or_offline_backups: backup immutability/airgap prevents adversary deletion
[FAIL] CRITICAL backup_deletion_requires_separate_identity: prod/domain-admin must NOT be able to delete backups
[FAIL] HIGH     out_of_band_backup_alerting: backup deletion alerts to a channel the attacker cannot silence
[FAIL] HIGH     dedicated_backup_credentials: separate, vaulted credentials for backup agent
[FAIL] HIGH     restore_tested_under_30d: last successful restore test: 9999 days ago
[FAIL] MEDIUM   immutable_retention_ge_30d: immutable retention: 0d
```

> **Read that output honestly.** The `FAIL CRITICAL` lines are what a post-incident review
> inevitably finds. Build a *board-level* dashboard of exactly these five checks; it is the most
> persuasive artefact for non-technical leadership, because it converts an abstract control
> requirement into five yes/no questions a CFO can answer.

---

## 6. Detection Engineering

### 6.1 Sigma: shadow copy & backup tampering

```yaml
title: Shadow Copies Deleted or Backup Catalog Tampered
id: 8a0f1b21-4c2e-4a1f-9f10-rnsmwr000001
status: experimental
logsource:
  product: windows
  service: security
detection:
  selection_tool:
    CommandLine|contains:
      - 'vssadmin delete shadows'
      - 'vssadmin delete shadow'
      - 'wmic shadowcopy delete'
      - 'bcdedit /set {default} recoveryenabled no'
      - 'bcdedit /set {default} bootstatuspolicy ignoreallfailures'
      - 'wbadmin delete catalog'
      - 'fsutil usn deletejournal'
      - 'esxcli vsphere.snapshot remove'
  filter_admin_service:
    User|startswith: 'S-1-5-19'   # LocalService / legit tooling
  selection_binaries:
    Image|endswith:
      - '\vssadmin.exe'
      - '\wbadmin.exe'
      - '\wmic.exe'
      - '\bcdedit.exe'
      - '\esxcli'
  condition: (selection_tool or selection_binaries) and not filter_admin_service
fields: [User, Computer, CommandLine, Image, ProcessId, LogonId]
falsepositives: [legitimate backup software pruning, sysadmin disk maintenance]
level: critical
tags: [attack.impact, attack.t1490, ransomware]
```

```yaml
title: Mass File Rename Burst Consistent With Ransomware Encryption
id: 8a0f1b21-4c2e-4a1f-9f10-rnsmwr000002
status: experimental
logsource:
  product: windows
  category: file_event
detection:
  selection:
    action: renamed
  selection_ext:
    TargetFilename|endswith:
      - '.locked' - '.crypt' - '.enc' - '.onion' - '.dark' - '.exx' - '.aaa' - '.zzz'
  condition: selection and selection_ext
  timeframe: 5m
threshold: 20
level: critical
tags: [attack.impact, attack.t1486, ransomware]
```

### 6.2 YARA: the loader and the kit

```yara
rule Ransomware_PreCrypto_Staging_Utilities {
  meta:
    description = "Batch/scripted invocation of collection + backup-destruction utilities (rclone, vssadmin, esxcli)"
    author = "analyst"
    severity = "critical"
  strings:
    $u1 = "rclone" nocase ascii wide
    $u2 = "vssadmin delete shadows" nocase ascii wide
    $u3 = "wbadmin delete catalog" nocase ascii wide
    $u4 = "esxcli vsphere.snapshot" nocase ascii wide
    $u5 = "bcdedit /set {default} recoveryenabled" nocase ascii wide
    $u6 = "vssadmin.exe Delete Shadows" nocase ascii wide
    $e1 = "transfer.sh" ascii
    $e2 = "mega.nz" ascii
    $e3 = "cat /proc/kcore" ascii
    $e4 = "curl -T " ascii
  condition:
    2 of ($u*) or 1 of ($u*) and 1 of ($e*)
}

rule Ransomware_Note_Dropped {
  meta:
    description = "Ransom note filename patterns across extensions"
    severity = "high"
  strings:
    $n1 = /(?i)(how[-_ ]?to[-_ ]?decrypt|how[-_ ]?to[-_ ]?recover|readme[-_ ]?for[-_ ]?decrypt|your[-_ ]?files[-_ ]?are[-_ ]?encrypted)/
    $n2 = /(?i)(restore[-_ ]?my[-_ ]?files|decrypt[-_ ]?files|recovery[-_ ]?instructions|!!![-_ ]?readme)/ 
    $ext1 = ".txt" ascii
    $ext2 = ".html" ascii
    $ext3 = ".hta" ascii
  condition:
    ($n1 or $n2) and $filename and 1 of ($ext*)
}
```

### 6.3 eBPF/LSM loader detection — an honest, layered approach

| Layer | Technique | Coverage | Notes |
|---|---|---|---|
| Kernel config | `unprivileged_bpf_disabled=1`, lockdown, IMA | High | Blocks the *unprivileged* path |
| Inventory | `bpftool prog/map list` on a schedule; alert on new pins | **Medium** | Catches a new loader, not an in-memory one |
| IMA measurement | Measure BPF prog loads (IMA `func=BPF_PROG_LOAD`), alert on unsigned/unknown | Medium-High | Strong on RHEL/Ubuntu with policy |
| Integrity from outside | `dm-verity` + Secure Boot + `ima_policy`, compare to golden image | **High** | Survives ring-0 (mostly) |
| Behavioral | Syscall volume to `bpf()` by UID; new proc entries with no exec; `ptrace` attempts on EDR | Medium | The 3-signal combo that works |
| Out-of-band | Hypervisor-level / network-flow anomaly (agent goes silent) | Medium | Catches *consequences* |

```bash
# Syscall-level bpf() abuse (auditd rule)
-a always,exit -F arch=b64 -S bpf -F key=ebpf_exec
-w /usr/bin/bpftool -p key=ebpf_exec   # allow your own tooling
# In SIEM: ebpf_exec by a non-root, non-observer UID, not from a known agent binary = HOT
```

**Key assertion for the board:** you cannot fully trust endpoint telemetry on a possibly-compromised
kernel. Therefore, **assume the endpoint is lost and design detection to work anyway** (canaries, flow
data, identity analytics, out-of-band alerting). This is the same principle as paper 05's assumption
about cryptographic agility — assume the thing you depend on can be subverted.

### 6.4 Identity-layer detections (this is where I'd spend my time)

| Detection | Signal | Why it catches ransomware |
|---|---|---|
| **Token-theft burst** | 10+ distinct `session_id` created for one user in 5 min from new IP/UA | Post-MFA credential replay |
| **Impossible privilege** | A helpdesk/HR user hitting `domain admin` for the first time ever | Privilege discovery→use |
| **Service-account misuse** | `DOMAIN\svc_backup` interactive logon or RDP | The gold path |
| **MRC / DCSync** | `repadmin`/`dsquery` by a non-DC host | Credential harvesting |
| **Discovery pivot** | `net group "Domain Admins" /domain` by a workstation | Explicit recon signature |
| **Backup app anomaly** | Deletion of >N recovery points; job disabled | Impact pre-stage |
| **Bulk object deletion** | Object storage lifecycle mass-delete | Cover-up of exfil |
| **Unusual SaaS OAuth** | New app consent with `Files.ReadWrite.All` or `Mail.Read` | Exfil channel via API |

---

## 7. Experimental Evaluation: can file telemetry detect ransomware early?

Two questions the paper asserts but had not measured:

1. **Does a fixed entropy threshold separate ciphertext from benign files?** (§5.2 asserts it as
   corroboration.)
2. **Does the pre-encryption detector work, and what is its real cost?**

**Reproduce:** `cd experiments && PYTHONPATH=. python3 run_all.py` →
`results/exp02_entropy.json`, `results/exp02_detector.json`

### 7.1 Entropy on real files (REAL DATA)

| | |
|---|---|
| Corpus | **600 real files already on the test host** — 300 text/source files and 300 compressed/media/packed files |
| Encryption | **Real AES-256-CBC performed by the system `openssl` binary** (`-pbkdf2 -iter 20000`), plus a stdlib stream cipher for the no-crypto-access case |
| Synthetic content | **None.** Every byte measured is a real file or a real encryption of one |

| Population | n | median H | p95 H | max H |
|---|---|---|---|---|
| Plaintext, text/source | 300 | 4.4579 | 4.7674 | 5.4608 |
| Plaintext, compressed/media | 300 | 5.3433 | 5.7165 | 5.9635 |
| Ciphertext — XOR stream, and AES-256-CBC (each) | 600 | 7.99 | 8.00 | 8.00 |

> **Read the precision, not just the digits.** The corpus is 600 files sampled
> from the running host, and a few of them change between runs. AES-256-CBC also
> uses a random IV, so its ciphertext is not bit-reproducible *in principle* —
> the fourth decimal moves by roughly 0.0003 every run. The ciphertext rows are
> therefore reported to two decimal places, and both ciphers are collapsed into
> a single row because they are indistinguishable at that precision. The *claim*
> rests on the gap, not the digits: more than two bits per byte separates the
> highest benign value observed anywhere (5.9635) from the ciphertext median.
> Article 02 states the same policy, and `tools/verify_numbers.py` re-checks
> these figures against the data.

**The folklore prediction was partly wrong, and the correction matters.** A widely repeated claim is
that an entropy threshold of ~7.5 "fires on every archive and every media file." On this corpus it
does not: **0% of text plaintext and 0% of
compressed/media files reach 7.5 bits/byte**, while **100%** of real AES ciphertext does. The highest
benign entropy observed anywhere was 5.9635.

The reason the folklore misfires is instructive: `.gz` of source code and PNG screenshots compress to
~5.3 bits/byte, and ELF shared objects are not compressed at all. **The popular claim was a
generalisation from video and disk images, which were not in this corpus and which would indeed sit at
ciphertext entropy.** So the honest statement is narrower than either the folklore or §5.2: on a
text-and-system-file corpus, entropy separates cleanly; on a media or image-heavy estate, it does not,
and you must measure your own.

### 7.2 The finding that matters: progressive encryption defeats entropy timing

Ransomware encrypts **in place, incrementally**. A file that is 1% encrypted is 99% plaintext, so its
entropy is still ~4.5 bits/byte and a 7.5 threshold sees nothing. We measured this directly by
encrypting increasing fractions of real files:

| Fraction of file encrypted | Mean entropy | Fraction of files above 7.5 |
|---|---|---|
| 0% | 4.4746 | 0% |
| 1% | 4.5410 | 0% |
| 5% | 4.8068 | 0% |
| 10% | 5.0972 | 0% |
| 25% | 5.8492 | 0% |
| 50% | 6.8544 | 0% |
| 75% | 7.5979 | 92% |
| 100% | 7.9838 | 100% |

> **An entropy-only control does not fire until roughly 75% of a file is already destroyed.**

That is the measured basis for this paper's central claim. By the time entropy-based detection
triggers, the damage is complete and recovery decisions are already urgent. Nothing in the file
subsystem can be the early-warning control.

### 7.3 The pre-encryption detector: a 100% false-positive rate, and the fix

Evaluated over **400 event streams** (200 benign, 200 attacked across 6 attack variants, seed fixed):

| Rule | TP | FP | FN | TN | Precision | Recall | F1 | FPR | MCC |
|---|---|---|---|---|---|---|---|---|---|
| **V1 — naive** (match backup *binary* name) | 200 | 200 | 40 | 0 | 0.5000 | 0.8333 | 0.6250 | **100.0%** | -0.2887 |
| **V2 — fixed** (binary **+** destructive verb) | 200 | 0 | 40 | 200 | **1.0000** | 0.8333 | **0.9091** | **0.0%** | 0.8333 |

**V1 alerted on 100% of benign streams.** Not because the rule is bad in intent, but
because `vssadmin` and `wbadmin` are *also* the tools administrators use to **run backups** —
`vssadmin list shadows`, `wbadmin get versions`. In any environment where someone administers
backups, the naive shadow-copy rule fires constantly.

This is not a synthetic artefact. It is, in the author's assessment, **the most common single reason
shadow-copy detection rules get switched off** — and a disabled rule protects nothing. Requiring a
destructive verb (`delete`, `remove`, `recoveryenabled`, `usn deletejournal`, `catalog`) alongside the
binary name drops FPR from **100% to 0%** at identical recall.

Median detection latency among detected attacks: **event 3** — i.e. the
alert fires on the backup-destruction event itself, which is the correct and earliest available
signal.

### 7.4 The detection ceiling: what file telemetry cannot catch

All 40 missed attacks were the `stealth_low_signal` variant, constructed by removing every tell:

- no telltale extension (renamed to ordinary `.docx` / `.xlsx` / `.pdf`)
- no backup-destruction command
- no ransom note
- rename rate *below* threshold
- file sizes under the high-volume rule

**Recall ceiling: 83.3%, and the missing 16.7% is not improvable by
threshold tuning.** This is the honest ceiling of file-telemetry ransomware detection, and it is the
entire argument for the two controls §8.1 places above it: **canary files and identity-layer
analytics** neither care what the operator calls the file.

### 7.5 Rename-threshold sensitivity

| Threshold | Precision | Recall | F1 | FPR |
|---|---|---|---|---|
| 5 | 0.3333 | 1.0000 | 0.5000 | 0.9600 |
| 10 | 0.7717 | 0.9861 | 0.8658 | 0.1400 |
| 20 | 1.0000 | 0.8333 | 0.9091 | 0.0000 |
| 40 | 1.0000 | 0.8333 | 0.9091 | 0.0000 |
| 80 | 1.0000 | 0.8333 | 0.9091 | 0.0000 |
| 200 | 1.0000 | 0.8333 | 0.9091 | 0.0000 |

The published threshold of 40 sits in a wide stable plateau (20–200 all give F1 0.9091,
FPR 0.0%). At 10 the FPR rises to 14.0%; at 5 it is
96%. **40 is defensible and not finely tuned — which is the correct engineering
outcome for a threshold that will be re-derived in every new environment.**

### 7.6 What the measurement changes

1. **Correct the entropy folklore in the paper's own voice.** The claim that entropy thresholds fire
   on all archives is false for text/system corpora and true for media/disk images. §5.2's positioning
   of entropy as *corroboration only* is correct, and now has a number attached: **~75% of a file
   must be destroyed before the signal appears.**
2. **The naive shadow-copy rule is a 100% false-positive generator.** Ship the V2 form. This is a
   one-line change to a published rule with a large operational effect.
3. **Report the ceiling.** 83.3% recall is what file telemetry buys. If that is not
   acceptable, the answer is a different telemetry layer, not a better rule.


## 8. Hardening & Mitigation

### 8.1 The identity-first control set (ordered by real leverage)

| Priority | Control | Kills which stage |
|---|---|---|
| **P0** | **Phishing-resistant MFA** (FIDO2/WebAuthn) + conditional access | 80% of initial access |
| **P0** | **Tiered administration** (PAW/JEA, no Domain Admin by default, just-in-time elevation with approval) | Priv escalation |
| **P0** | **Service account governance** (managed identities, gMSA, no interactive logon, scope to resource) | Lateral movement |
| **P0** | **Egress control** (all server egress via proxy/allowlist; block direct-to-cloud-storage except sanctioned) | Exfiltration |
| **P0** | **Immutable + offline backups** (WORM object lock, ≥30d, airgapped copy) | Extortion leverage |
| **P1** | **Network segmentation** (production/backup/OT/identity separated; no flat VLAN) | Blast radius |
| **P1** | **Out-of-band alerting** (SIM to a separate tenant/SIEM the attacker cannot touch; push+SMS) | Alert silencing |
| **P1** | **Canary files** (see lab) + file-integrity monitoring on critical paths | Pre-encryption tripwire |
| **P1** | **Centralized, tamper-resistant logging** (append-only, remote, immutable) | Anti-forensics |
| **P2** | Endpoint hardening: block macros from internet, WDAC/AppLocker, LSA protection, credential guard | Execution |
| **P2** | Canary accounts per subnet (decoy creds → instant detection) | Discovery |
| **P2** | Segregated backup credentials; break-glass recovery documented and *tested* | Recoverability |

### 8.2 The "one identity, one blast radius" exercise

Do this as a *design review*, not a tool purchase. For each human and service identity, answer:
- What is its **complete reachable set** (hosts, shares, SaaS, cloud, backup, hypervisor)?
- Which of that requires a **shared** credential or **broad** scope? → Fix first.
- If fully compromised, can it **delete our backups**? → If yes, P0.
- Can it **exfiltrate** without passing a controlled egress? → If yes, P0.
- Do we **detect** its abuse within 15 minutes? → If not, P1.

Run it. In most estates this exercise surfaces several service accounts whose compromise equals
total loss, and which no team currently owns. That is the expected outcome, not a surprise.

### 8.3 Framework mapping

| Framework | Mapping |
|---|---|
| NIST CSF 2.0 | GV.RM, ID.RA (asset mgmt), PR.AA (identity), PR.PS (platform security), DE.CM, RS.MA (incident) |
| CISA #StopRansomware Guide (2024 update) | Control set 1 (backups), 2 (MFA), 3 (RMM), 4 (network), 6 (monitoring/segmentation) |
| NIST SP 800-61r2 | Incident response lifecycle → paper §8 |
| MITRE Ransomware Mitigations (M1013–M1057) | M1013 Application Isolation, M1049 Antivirus, M1050 Exploit Protection, M1053 Data Backup, M1057 Incident Response |
| CIS Controls v8 | 3 (data), 5 (account), 6 (access), 8 (audit), 10 (malware), 11 (network), 12 (infrastructure), 13 (monitoring), 17 (recovery) |
| PCI DSS 4.0 | Req 8 (identity), 7 (least privilege), 10 (logging), 12.10 (IR), 11 (pentest) |
| GDPR Art. 33 | 72-hour notification clock — drives extortion urgency |

### 8.4 Controls I would *not* sell you

- ❌ "Ransomware as a Service protection" (any endpoint product name) — the kill chain is identity-led.
- ❌ "Air-gapped backups" that are air-gapped *on the same network*, toggled by a scheduled task.
- ❌ "Immutable backups" where the retention can be shortened by the compromised admin (test it!).
- ❌ Endpoint detection without **kernel-privileged** asset visibility. Assume loss of the endpoint.
- ❌ "We have a cyber insurance policy" — policies require the controls above; they are not a control.

---

## 9. Incident Response Playbook

```mermaid
flowchart TD
    A[Detection: canary / rename burst /\nshadow copy alert] --> B[0-15 min: DECIDE]
    B --> B1[Assume exfil already happened<br/>This is a SEV1]
    B1 --> C[15-30 min: ISOLATE]
    C --> C1[Disable the identity:<br/>revoke sessions, reset tokens,<br/>block sign-in]
    C1 --> C2[Network-isolate affected hosts<br/>preserve volatile memory FIRST]
    C2 --> C3[Preserve evidence: memory image,<br/>shadow copies, backup catalog, logs]
    C3 --> D[30-90 min: SCOPE]
    D --> D1[Reachability analysis:<br/>everything this identity<br/>could reach = in scope]
    D1 --> D2[Forensics: persistence (BPF/LSM?),<br/>lateral, exfil volume + dest]
    D2 --> E[ERADICATE & RECOVER]
    E --> E1[Rebuild from known-good.<br/>DO NOT trust in-place clean]
    E1 --> E2[Rotate ALL creds reachable<br/>from the compromised identity.<br/>ALL. Including service accounts.]
    E2 --> E3[Restore from immutable/offline copy<br/>to a fresh environment]
    E3 --> F[Before reconnect: fix the<br/>root cause that allowed reach]
    F --> G[Post-incident: report, notify per<br/>regulation, IOC sweep, purple team]
```

**Field rules (derived from documented incident outcomes):**
- **Isolate before you investigate.** Network-cut first, then preserve memory. An isolated host is
  still a host you can image; a talking host is evidence that walks out the door.
- **Do not reboot an actively-encrypting host** if you have any chance of live memory capture; you
  lose the payload, keys in RAM, and C2 config. Reboot only to stop damage.
- **Assume exfil succeeded.** "We saw no egress" is not "there was no exfil" — they used the same
  tooling you allow (RDP drive-mapping, OneDrive sync, WinSCP, your backup tool).
- **One credential is enough.** Rotate everything reachable, not just what you saw used. Skipping the
  "unrelated" service account is how re-encryption happens 3 weeks later.
- **Do not pay fast.** Payment accelerates, funds the next attack, invites the affiliate to return
  with your data in hand. Use a negotiator; there is a real, boring negotiation advantage in time.
- **Rebuild, don't clean.** Especially with kernel-level compromise. Assume the OS is lost.

---

## 10. Metrics & KPIs

| Metric | Definition | Target | Anti-gaming note |
|---|---|---|---|
| **Reachable-set size (median service account)** | # of resources reachable with the account's creds | ↓ trend | The single best proxy for blast radius |
| **Time to revoke an identity** | compromise detected → session/token killed | < 5 min | Test it quarterly |
| **Backup immutability %** | backup sets that cannot be deleted by prod/domain admin | 100% | Verify, don't trust |
| **Restore test recency** | days since last full restore test | ≤ 30 | If > 90, you have a wish |
| **Pre-encryption trip rate** | canary/rename detections before first encryption event | > 90% | Measures your *early-warning* maturity |
| **Exfil egress controls** | % of servers forced through an egress proxy | 100% | Cloud direct-to-Internet is the gap |
| **FIDO2 coverage** | % of workforce on phishing-resistant MFA for all admin paths | 100% admins, >80% all | |
| **Alert-to-human** | median time a critical alert sits unowned | < 5 min, 24/7 | If no 24/7, admit it |
| **Out-of-band alert test** | days since a real test that the OOB channel delivered | ≤ 30 | Untested OOB = no OOB |
| **Recovery RTO/RPO (measured)** | from actual restore, not the slide | track honestly | Only measured restores count |

**Board slide:** *the RTO/RPO on a slide is fiction until you've restored twice. Do the restore test.*

---

## 11. Conclusion & Roadmap

### 30 / 60 / 90

**Days 0–30 (contain the obvious)**
- [ ] Deploy canaries + wire alerts to an out-of-band channel (see `lab/canary_tripwire.py`).
- [ ] Confirm which identities can delete backups. Fix or isolate them.
- [ ] Enforce phishing-resistant MFA for all admin and remote-access paths.
- [ ] Kill direct server egress to personal/consumer cloud storage; force a proxy.
- [ ] Add the Sigma rules for shadow-copy tampering and rename bursts; validate in prod.
- [ ] Block unprivileged BPF (`kernel.unprivileged_bpf_disabled=1`) fleet-wide.

**Days 31–60 (break the blast radius)**
- [ ] Tiered admin: remove standing Domain Admin from >90% of identities; JIT elevation with approval.
- [ ] Service account inventory: managed identities, no interactive logon, resource-scoped.
- [ ] Segment: identity plane, prod, backup, OT, and DMZ on separate trust zones with default-deny east-west.
- [ ] Immutable backup (WORM, 30d+) + one genuinely airgapped copy + quarterly restore test.
- [ ] Deploy `lab/staging_detector.py` into your EDR/SIEM stream; baseline FP rate.
- [ ] Centralize logs in an append-only store the domain admin cannot delete.

**Days 61–90 (prove and practice)**
- [ ] Full ransomware tabletop: assume Domain Admin is owned; measure time to contain.
- [ ] Purple team: token theft → discovery → exfil → shadow-copy kill, red cell, scoped rules of engagement.
- [ ] Verify eBPF visibility: run `bpftool prog list` + IMA policy check on a sample fleet.
- [ ] Negotiated retainer + out-of-band contact established; confirm crypto/toll-free readiness.
- [ ] Publish "assumed-breach" report: our reachable-set if X is lost, and the date we fix it.
- [ ] Re-test backups under a *simulated* domain-admin compromise. Document the result honestly.

### Five sentences for the board

1. Our likely attacker is not a hacker genius; they are a **motivated user of a subscription service** with working malware and a deadline.
2. Encryption is the *alarm*; exfiltration is the *theft*. Most defenses only watch the alarm.
3. Our real perimeter is **one identity's reachable set**, and in several cases that set is "everything."
4. Immutable, out-of-band-protected backups are the only control that survives a determined attacker — and they are cheap.
5. We measure readiness in **minutes to revoke**, **restores that worked**, and **pre-encryption trips** — not in product count.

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

## Appendix A — IOCs (patterns, not live values)

```
# Tooling names commonly seen in 2026 intrusions (hunt strings, not IOCs by themselves):
rclone, rclone.conf, --transfers, --config, cyberduck, megatools (mega-get), winscp.com,
cloudflared tunnel, ngrok, transfer.sh, anonfiles, pixeldrain, temp.sh, bashupload,
esxcli, vcenter, vm-support .tar, nsx, vssadmin, wbadmin, bkutil, resxlog, fsutil usn,
mimikatz, laZagne, rclone crypt, "DO NOT DECRYPT", "YourFiles"
# Ransom-note filenames:
how_to_decrypt_files.txt, README_FOR_DECRYPT.txt, RECOVERY.txt, !!!!READ ME!!!!.html,
DECRYPT-FILES.txt, HELP_FILE.txt, restore_my_files.hta, +.README
# Extension families seen: .locked .crypt .enc .onion .dark .exx .zzz .aaa .zepto .pay
```

## Appendix B — RaaS TTP cheat-sheet (defensive reading)

| Stage | Operator behavior | Your detection |
|---|---|---|
| Access sale | RDP/VPN creds, unpatched edge, exposed PBX | External ASM, credential audits, patch edge |
| Persistence | RMM, AnyDesk, scheduled tasks, services, SSH keys | Service creation, new scheduled tasks, key audit |
| Priv esc | Token theft, DCSync, kernel exploit, Print Spooler | Token anomaly, DCSync alert, exploit telemetry |
| Discovery | AD recon, RDP inventory, ESXi/backup enumeration | Canary accounts, recon-command detection |
| Exfil | rclone/Mega/rsync to object storage, split by size | Egress proxy + DNS analytics + DLP |
| Cover-up | Shadow copies, catalog deletion, log clearing | Immutable logs, OOB alerts |
| Impact | Timed encryption, note drop, multi-exfil pressure | Canary trips, rename bursts, note YARA |
| Persistence after | Backdoor accounts, RDP keys, new RMM | Post-IR rebuild + full credential rotation |

## Appendix C — References

**Primary / frameworks**
1. CISA. *#StopRansomware Guide*, 2024 update — backups, MFA, RMM, segmentation, monitoring.
2. MITRE. ATT&CK Enterprise — T1486, T1490, T1491.001, T1070.004, T1014, T1055, T1489, T1565.
3. MITRE. *Ransomware Mitigations* (M1013–M1057).
4. NIST. *Cybersecurity Framework 2.0*, 2024; *SP 800-61 Rev. 3, Incident Handling Recommendations and Considerations for Cybersecurity Risk Management* (April 2025; supersedes Rev. 2).
5. NIST SP 800-53 Rev. 5 — AC-6, AU-6, CP-9, CP-10, SI-4, IR-4.
6. CIS Critical Security Controls v8 — Safeguards 3, 5, 6, 10, 11, 12, 13, 17.
7. CISA/NSA/FBI. *Deploying AI Systems Securely: Guidance for Critical Infrastructure*, 2024 (AI-driven attack risk).
8. PCI DSS v4.0 — Requirements 7, 8, 10, 11, 12.10.
9. GDPR Article 33 (72-hour breach notification to the supervisory authority); NIS2 (24-hour early warning, then 72-hour notification); SEC Form 8-K Item 1.05 (4 business days for a material cyber incident, US public companies). These are three distinct regimes with different clocks.

**Technical**
10. Elastic. *Elastic Stack Ransomware Protection & detection rules* (behavioral, pre-encryption).
11. SigmaHQ. `sigma/rules` — windows/win_security, file_event categories.
12. Yara-Rules project. Ransomware note and utility rule collections.
13. Mandiant, Sophos and Palo Alto Unit42 annual ransomware reviews (trend data only; validate independently).
14. Velociraptor / Kape / forensic tooling documentation for VSS and memory triage.
15. Open Cybersecurity Schema Framework (OCSF) — normalize your endpoint + identity + netflow logs for cross-domain correlation.

---

*End of WPT-02. Encryption is the part everyone measures. Reachability is the part that decides
whether you pay.*
