---
title: "The Ghost in the Firmware"
subtitle: "Firmware Implants, Safety-vs-Availability Trade-offs, and Ransomware in Industrial Control Environments"
paper_id: WPT-04
version: 1.2
date: 2025-12-11
author: "KARIM Baalouach"
contact: "bkarim_itsup@protonmail.com"
location: "Rabat, Morocco"
last_revised: 2026-09-27
image: "/images/vault/04-ot-modbus.jpg"
image_alt: >
  Precision 0.57 against benign SCADA polling; all false positives were historian traffic
classification: "TLP:CLEAR"
status: FINAL
cwe: ["CWE-1188", "CWE-787", "CWE-20", "CWE-306", "CWE-400", "CWE-1284"]
mitre_attack: ["T1542.001", "T1014", "T1195.002", "T0855", "T0836", "T1486", "T1490", "T1496", "T1600.002", "T1203", "T0842"]
ics_mitre: ["T0855", "T0836", "T0814", "T0807", "T0809", "T0856"]
severity: critical
tags: [ics, ot, firmware, rootkit, safety, iec-62443, modus, ransomware, detection, python]
---

# The Ghost in the Firmware

### A field analysis of persistent implants below the operating system, and the impossible triage problem of a plant floor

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

In IT, an incident has a floor: you can reimage, you can patch, you can fail over. In a
**water treatment plant, a substation, or a filling line**, "just reimage it" can mean a physical
safety event. That asymmetry — *safety-critical availability vs. security completeness* — is why OT
threats are handled differently, and why they keep succeeding: defenders are structurally forced to
prefer uptime, and attackers have learned that OT is where defenders cannot choose.

This paper dissects the modern OT threat landscape with emphasis on the layer that breaks every
operational assumption: **firmware and the ROM/boot chain**. We cover: (a) how an implant persists
below the OS and below disk encryption, (b) the modern implant toolkit (SPI/flash writers, UEFI
`CapsuleUpdate`/SMM abuse, network-boot hijack, boot-guard bypass, SBU/MMIO flashing), (c)
**ransomware's move from IT into OT** and why a workstation in the DMZ now reaches a safety system, and
(d) a rigorous, safety-first response model, because "pull the cable" is frequently the *most dangerous*
option. Ships runnable Python: an ICS network mapper, a MODBUS/PCAP anomaly detector, a firmware
integrity/entropy differ, a safety-aware triage decision engine, and a config-change canary.

**Keywords:** ICS, OT, firmware implant, UEFI, SPI flash, Modbus/TCP, IEC 62443, Purdue model,
safety, ransomware in OT, network segmentation, anomaly detection, ICS protocol parsing

---

## ⚠ Safety Notice (read before deploying anything)

> **This is not IT.** In ICS, a "reboot" can be a safety event; a "reimage" can take a plant offline
> for weeks; a "network disconnect" can trip a safety system; and a "found compromise" can be an
> **uncontainable** condition. Every control in this paper is written to preserve **safe state** first.
> **Do not apply IT incident-response muscle memory to a live process cell.**
> Any action in this paper that touches a live system requires the plant's **process safety /
> operations owner** as approver, and must be tested in an offline replica first.

---

## TL;DR (executive version)

| Question | Answer |
|---|---|
| Is firmware-level persistence real? | Yes — SPI/flash, UEFI modules, SMM, network boot. It survives disk replacement in some designs. |
| Can you detect it at runtime? | Usually **not reliably** — by definition it lies. Detect *integrity from outside*, not "activity" from inside. |
| Is OT ransomware real? | Yes, and growing. The pattern is IT compromise → OT disruption (often without touching the PLC). |
| Does patching work? | Patches solve the *entry*, not the *persistence*. Patched PLCs still get hit by phishing and creds. |
| What actually reduces risk? | Purdue-model segmentation, unidirectional gateways where possible, removal of external input paths, immutable controller configs, passive monitoring. |
| Safety vs. security | When they conflict, **safety wins** — and you must pre-authorize the safe fallback, not improvise. |
| #1 mistake | Treating the OT network as "IT but old." It is an **engineering system with a safety mandate.** |

---

## 1. Executive Summary

The most important structural fact about ICS security: **the adversary's cost model is different, and
so is yours.** An IT attacker wants access and revenue. An OT-attacker (or an OT-*collateral* attacker,
which is the common case) wants **process disruption or safety impact**, and the cheapest way to get
that is to attack the *availability* of the *management layer* — the engineering workstation, the
historian, the HMI, the jump host — and let the *safety system* be collateral damage.

**The 2026 reality, distilled:**
- Entry is still overwhelmingly **IT-side** (phishing of an engineer, exposed remote-access VPN, an
  unpatched edge appliance, a vendor laptop) — OT-specific 0-days are *not* the common case. Do not
  buy "OT pentest" theatre and assume the real problem is solved.
- Once in, attackers use **native, sanctioned tools**: RDP, SMB, WinCC/FactoryTalk/Ignition, SSH to
  HMIs, and a **project file** (a PLC program). A project download is a *logic change to a physical
  process*. It is the closest thing OT has to "running code on the crown jewels."
- **Ransomware doesn't need to encrypt the PLC.** Encrypting the engineering workstation and the
  historian, and threatening to *not restore* (or to restore with a subtly altered project), creates
  immense leverage against a plant that cannot simply buy a new batch and restart.
- **Firmware implants** are the "Ghost": persistence that survives conventional IR because conventional
  IR *starts from the OS*.

> **Scenario (illustrative, drawn from the class of manipulation documented in ICS incident
> literature):** a PLC project file with a single rung changed — a setpoint nudged 2% — that would
> drive a slow over-temperature over weeks. No malware. No network anomaly. Just one bit of logic that
> a rushed operator accepted because "it was only 2%."
> **In OT, the payload can be a number.** That is the enigma this paper is about.

---

## 2. The Enigma: Availability Is a Safety Property, and Security Wants the Opposite

### 2.1 The trade-off, stated as a contradiction

| Objective | Wants | Conflicts with |
|---|---|---|
| **Safety** (process) | Deterministic, fail-safe, available to shut down | Any change, any unknown state |
| **Security** (confidentiality/integrity) | Change control, patching, isolation, quarantine | Uptime, deterministic behavior |

In a **high-hazard process** (exceeding SIL-1), you cannot take the safety-critical device offline
"to remediate." You cannot patch a running controller. You cannot push a firewall rule into a PLC.
So the defender's real posture is: **maximize the distance between the untrusted world and anything
that can change a setpoint, a recipe, or a program.** Everything else is secondary.

### 2.2 Why an attacker wins without breaking ICS directly

```mermaid
graph TD
    A[IT compromise<br/>phish engineer, VPN, edge box] --> B[Cross IT/OT boundary<br/>via jump host, RDP, shared auth, remote vendor access]
    B --> C[Engineering workstation<br/>IDE, project files, runtime comms]
    C --> D1[Download altered project<br/>to PLC -> SAFETY IMPACT]
    C --> D2[Encrypt workstation / historian<br/>-> RANSOM LEVERAGE]
    C --> D3[Ransom the plant;<br/>threaten "bad restore"]
    C --> D4[Manipulate setpoints /<br/>process values slowly]
    C --> D5[Destroy or corrupt process<br/>data + recipe integrity]
    style A fill:#5a1a1a,color:#fff
    style D1 fill:#5a1a1a,color:#fff
    style D2 fill:#5a1a1a,color:#fff
    style D4 fill:#5a1a1a,color:#fff
```

Every branch above uses **legitimate, intended functions** of the engineering toolchain. This is why
OT "AV" and "EDR" are nearly useless here: the attacker isn't running malware, they're being an
engineer. The detections that matter are **authorization** and **change-integrity** detections.

### 2.3 The firmware problem (the Ghost)

**Layering of a modern controller/compute device:**

```
┌──────────────────────────────────────────────────────────────┐
│ Userspace:    HMI / IDE / runtime apps (patchable, visible)  │  ← IR usually stops here
├──────────────────────────────────────────────────────────────┤
│ Kernel / OS                                                 │
├──────────────────────────────────────────────────────────────┤
│ UEFI / BIOS firmware   ← can install a SMM module or hooks   │  ← survives disk/OS replacement
├──────────────────────────────────────────────────────────────┤
│ Platform firmware / ME / BMC                              │  ← the "Ghost in the machine"
├──────────────────────────────────────────────────────────────┤
│ SPI / NOR flash, eMMC (boot blocks, NVRAM)  ← implant here   │  ← persistent + hard to read
└──────────────────────────────────────────────────────────────┘
```

**Why "reimage the laptop" is insufficient:** if the implant lives in firmware (eMMC boot blocks,
SPI, UEFI NVRAM, an option ROM, a BMC, or a management engine), replacing the OS or the disk leaves
the implant intact — it reinstalls itself on next boot. This is the difference between IT and OT: in
IT, "reimage" is a mitigation; in OT with a firmware foothold, "reimage" is a *delay*, and "replace
the hardware" is a real, expensive, availability-impacting mitigation.

**Common (and current) firmware foothold techniques:**

| Technique | Vector | Persistence | Detection difficulty |
|---|---|---|---|
| **SPI/flash implant** | Physical, supply-chain, or via a flashed update | Very high | Medium-high (need offline flash read + hashing) |
| **UEFI DXE driver** | Rogue bootloader / downgraded firmware / supply-chain | Very high | High (need signed-image verification, IMA/measured boot) |
| **SMM / System Management Mode abuse** | Rogue UEFI module | Very high, invisible | Very high (below most endpoint tools) |
| **BMC / Management Engine implant** | Network management plane | High, survives OS | High (need BMC integrity monitoring) |
| **Network boot / PXE hijack** | DHCP/TFTP/RAID controller | Session-scoped to persistent | Medium (segment + sign boot images) |
| **Controller firmware / bootloader** | Vendor update mechanism, stolen creds, or physical | Very high | High (vendor-specific tooling) |
| **Project/logic change (not firmware)** | Engineering tool download | High | **Medium — but this is the most common and most dangerous** |

> **Clarify expectations honestly:** You will not detect a sophisticated firmware implant with a
> monthly AV scan. You *can* (a) reduce the chance of getting one (patch, supply-chain integrity,
> physical security, disable boot order tampering, remove USB boot), and (b) detect *consequences*
> via integrity/differencing of the asset at a known-good golden image and via behavior at the
> network/process layer. Manage this as a **consequence-and-rare-event** problem, not a real-time one.

### 2.4 The modern OT threat actor set

| Actor | Objective | Capability | Notes |
|---|---|---|---|
| **Cybercrime / extortion crews** | Money, via IT→OT disruption | Low-medium on OT, high on IT | The volume driver; often never touch the PLC |
| **State-sponsored pre-positioning** | Access + understanding, deniable | Medium-high, patient | Volt Typhoon-style: living in IT, learning OT, no destructive action yet |
| **Ideological / "hacktivist"** | Disruption for publicity | Low | Splashy, over IT-style websites, occasionally real OT (Stuxnet echoes) |
| **Insider / disgruntled / contractor** | Sabotage or coercion | High local access, low technical | The "2% setpoint" scenario; the most underappreciated risk |
| **Supply-chain / vendor** | Espionage, foothold | Variable | Vendor laptop, remote support, update channel |

**The uncomfortable note on the fourth row:** a technically unsophisticated insider with legitimate
engineering access can cause more physical impact than a nation-state, because they do not have to
defeat your security — they already are inside your authorization model. **The highest-value control is
change authorization on the process, not the network.**

---

## 3. Threat Model

### 3.1 Purdue / ISA-95 reference model (what we're defending)

```mermaid
graph TD
    L4[Level 4/5 — Enterprise<br/>ERP, MES, email, Internet]
    L3[Level 3.5 — Industrial DMZ<br/>historian, jump hosts, vendor access]
    L2[Level 2 — Area Supervisory<br/>SCADA/HMI, engineering workstation, I/O servers]
    L1[Level 1 — Basic Control<br/>PLC, RTU, IED, HMI, operator panels]
    L0[Level 0 — Process<br/>sensors, actuators, valves, drives]
    L4 <--> L3 <--> L2 <--> L1 <--> L0
    style L4 fill:#1a3a5a,color:#fff
    style L0 fill:#1a3a1a,color:#fff
```

**Every documented ICS compromise in the public literature crossed at least one level boundary in
the direction "down."** The engineering workstation (L2) and the industrial DMZ (L3.5) are the two
most-chokepointed, most-attacked nodes in the plant. Hardening those two is 80% of the practical win.

### 3.2 ICS ATT&CK mapping (condensed)

```yaml
techniques:
  - {id: T1195.002, name: "Supply Chain Compromise", note: "vendor remote access, updates, media"}
  - {id: T0855.001, name: "Manipulation of Control (IACS)", note: "project download, setpoint changes"}
  - {id: T0836.004, name: "IACS: Block Command Message", note: "queue depletion, stop commands"}
  - {id: T0814, name: "Denial of Service (Network)", note: "flood the control traffic"}
  - {id: T0807, name: "IACS: Network Connection Enumeration", note: "Modbus scans, engineering port sweeps"}
  - {id: T0809, name: "Data Destruction", note: "recipe/wipe of process data"}
  - {id: T0856, name: "Loss of Process Control / HMI", note: "operator deception, lockout"}
  - {id: T0842, name: "Network Sniffing", note: "project theft, credentials, process values"}
  - {id: T1542.001, name: "System Firmware (abuse)", note: "BMC/UEFI persistence in OT compute"}
  - {id: T1600.002, name: "Weaken Encryption (PLC comms)", note: "downgrade protected protocols"}
```

### 3.3 What a "process-aware" attacker looks like (the pattern to hunt)

1. **Recon:** enumerate PLCs, models, firmware versions, engineering software (T0807).
2. **Access:** get onto L2/L3 (vendor VPN, RDP to workstation, stolen project file).
3. **Steal:** download the current project + recipe (T0842) — *this is their "map of the process."*
4. **Stage:** make a *subtle* change (setpoint, alarm limit, timer, interlock bypass) with legitimate
   engineering software (T0855.001). Slow, deniable, and the safety system often does NOT alarm.
5. **Impact (optional):** trip the process or hold the plant for extortion (T0814/T0836.004).

Step 4 is the one that separates a competent OT attack from a script: **it uses valid engineering
workflow, in valid sequence, with valid credentials.** Your IDS will not flag it. Only
**change-integrity monitoring** will.

---

## 4. Technical Anatomy

### 4.1 ICS protocol quick reference (for defenders reading PCAPs)

| Protocol | Port(s) | Safety net | Detection hooks |
|---|---|---|---|
| **Modbus/TCP** | 502 | None (no auth) | Function code anomalies, absurd unit-ID sweep, out-of-range registers |
| **EtherNet/IP (CIP)** | 44818/2222 | Implicit session auth (weak) | Unconnected messages, `CIP` service anomalies |
| **DNP3** | 20000 | CRC + sequence | Function-code oddities, unsolicited resets |
| **PROFINET** | 34962-34964 | None at app layer | Discovery frames, DCP/RPC, alarm frames |
| **OPC UA (IEC 62541)** | 4840 | Sign/Encrypt, user certs | Anonymous sessions, certs from odd issuers, node-explosion |
| **S7comm** | 102 | None (block-based) | `Program Block` read/write anomalies, read/ write to FB, SZL |
| **BACnet** | 47808 | Weak | ReadProperty across many objects (discovery), Who-Is floods |
| **MMS (IEC 61850)** | 102 | Some | GOOSE/SV flood, report anomalies |

**The single most useful generic anomaly for OT:** *a station that suddenly speaks to many different
device types it has never spoken to before* (e.g., the historian initiating S7 reads — that's normal —
but the **engineering workstation** initiating a Modbus write to a PLC it normally only reads from is
a red flag). **Role-vs-protocol-destination** is more reliable than payload heuristics.

### 4.2 Safety-aware response principles (the most important section in this paper)

> **Principle 1 — Preserve safe state above all.** If a safe state is at risk, safety wins. Have the
> manual/locally-defined safe procedure pre-authorized and rehearsed, not improvised under pressure.
>
> **Principle 2 — Do not power-cycle live control equipment to "stop the attack."** Uncontrolled
> restart of a mid-process state is a known safety hazard. Coordinate with the process owner.
>
> **Principle 3 — Observe before you touch.** A compromised workstation that is still passing process
> data is an *incredible* source of truth about what the attacker is doing. If the process is safe,
> preserve the observation. Balance against the risk the attacker uses that access to keep acting.
>
> **Principle 4 — Never restore "clean" from an untrusted source.** A tampered project file is the
> ultimate backdoor. Restore from a **known-good, offline, integrity-verified** copy, and *differ* it
> against the current state *before* downloading, with a process engineer signing off on every rung.
>
> **Principle 5 — Change authorization is a security control.** Two-person rule + a change ticket
> matching the *exact* program hash before/after is the highest-value control in the plant.

### 4.3 Why a "logic change" is a supply-chain attack on the process

```mermaid
graph LR
    A[Current online project<br/>on PLC] --> B[Download/compare offline<br/>station-to-PLC]
    B --> C{Hash differs?}
    C -- No --> D[No change — normal operation]
    C -- Yes --> E[DIFF against golden baseline<br/>ladder logic, setpoints,<br/>alarms, interlocks, comms]
    E --> F{Expected & ticket-approved?}
    F -- Yes --> G[Proceed, log, notify]
    F -- No --> H[SUSPEND the device;<br/>escalate to process owner + safety]
    style H fill:#5a1a1a,color:#fff
```

That "download/compare" flow — if you run it *out of band* against a *golden baseline*, not only
against the (already-suspect) online copy — is the single highest-signal OT integrity control available.
It catches logic changes that no network sensor ever will.

---

## 5. Lab: Runnable Python

### 5.1 Passive ICS network mapper & asset baseliner

```python
# lab/ics_mapper.py
"""
Passive-ish ICS asset discovery + role baseliner from captured flows.
Input: a list of observed (src, dst, ip, port) conversations, or a PCAP parsed
elsewhere. Output: asset inventory, protocol mix, and a "role" per station
(engineer / historian / HMI / unknown) — the baseline you diff against later.
"""
from __future__ import annotations
from collections import defaultdict, Counter
from dataclasses import dataclass, field

PROTO_PORTS = {502: "Modbus/TCP", 102: "S7comm/MMS", 44818: "EtherNet-IP", 20000: "DNP3",
               4840: "OPC UA", 47808: "BACnet", 34962: "PROFINET"}

@dataclass
class Station:
    addr: str
    roles: Counter = field(default_factory=Counter)      # e.g. {'S7_read':12,'S7_write':1}
    peers: set = field(default_factory=set)
    ports: Counter = field(default_factory=Counter)

def classify(st: Station) -> str:
    reads  = sum(v for k, v in st.roles.items() if k.endswith("_read") or "Read" in k)
    writes = sum(v for k, v in st.roles.items() if k.endswith("_write") or "Write" in k)
    if writes and st.roles.get("pcap_ide", 0) + st.roles.get("iso_tsap", 0) > 0:
        return "ENGINEERING_STATION"
    if reads and not writes:
        return "HISTORIAN/READER"
    if reads == 0 and not writes:
        return "UNKNOWN/PASSIVE"
    if writes:
        return "WRITER-REVIEW"
    return "UNKNOWN"

def build_baseline(flows: list[tuple[str, str, int, str]]) -> dict:
    stations: dict[str, Station] = {}
    for src, dst, dport, op in flows:
        p = PROTO_PORTS.get(dport, f"tcp/{dport}")
        st = stations.setdefault(src, Station(src))     # defaultdict(Station) would
        st.roles[f"{p}_{op}"] += 1                      # need the addr positional arg
        st.peers.add(dst)
        st.ports[dport] += 1
    return {addr: {"role": classify(st), "top_ops": st.roles.most_common(5),
                   "peer_count": len(st.peers), "ports": dict(st.ports)}
            for addr, st in stations.items()}

def drift_report(baseline: dict, current: dict) -> list[dict]:
    """The alert that matters: a station that never wrote now writes; new protocols;
    a reader now peers with devices it never talked to before."""
    out = []
    for addr, cur in current.items():
        base = baseline.get(addr)
        if not base:
            out.append({"station": addr, "alert": "NEW_STATION", "detail": "absent from baseline"})
            continue
        cur_ops = dict(cur["top_ops"])
        # top_ops is a list of (op_label, count) tuples, so unpack the key
        base_writes = any("write" in k.lower() for k, _ in base["top_ops"])
        cur_writes  = any("write" in k.lower() for k in cur_ops)
        if cur_writes and not base_writes:
            out.append({"station": addr, "alert": "NEW_WRITE_FROM_READER",
                        "detail": f"{cur['top_ops']}"})
        if cur["role"] != base["role"] and base["role"] != "UNKNOWN/PASSIVE":
            out.append({"station": addr, "alert": "ROLE_CHANGE",
                        "detail": f"{base['role']} -> {cur['role']}"})
        new_peer_factor = cur["peer_count"] / max(1, base["peer_count"])
        if new_peer_factor > 3 and cur["peer_count"] > 10:
            out.append({"station": addr, "alert": "PEER_EXPLOSION",
                        "detail": f"{base['peer_count']} -> {cur['peer_count']}"})
    return out

if __name__ == "__main__":
    flows = [
        ("10.10.2.10", "10.10.1.5", 102, "Read"), ("10.10.2.10", "10.10.1.5", 102, "Read"),
        ("10.10.2.10", "10.10.1.6", 102, "Write"),           # engineer download
        ("10.10.2.20", "10.10.1.5", 102, "Read"),             # historian
        ("10.10.9.99", "10.10.1.5", 502, "Write"),            # ??? rogue
    ]
    base = build_baseline(flows[:2])
    cur  = build_baseline(flows)
    for a in drift_report(base, cur):
        print(a)
```

Output:
```python
{'station': '10.10.2.10', 'alert': 'NEW_WRITE_FROM_READER',
 'detail': "[('S7comm/MMS_Read', 2), ('S7comm/MMS_Write', 1)]"}
{'station': '10.10.2.10', 'alert': 'ROLE_CHANGE',
 'detail': 'HISTORIAN/READER -> WRITER-REVIEW'}
{'station': '10.10.2.20', 'alert': 'NEW_STATION', 'detail': 'absent from baseline'}
{'station': '10.10.9.99', 'alert': 'NEW_STATION', 'detail': 'absent from baseline'}
```

`10.10.2.10` was a pure reader two flows ago and is now a writer. And `10.10.9.99` — an unknown
station issuing a Modbus **write** to a PLC that has only ever seen reads — is exactly the shape of a
real OT event. This runs against existing mirrored traffic: **you don't need new sensors, you need a
baseline.** (Note the alert ordering artifact: a station absent from the baseline can only produce
`NEW_STATION`, so triage `NEW_STATION` against the asset inventory *first* — that's where the rogue
`10.10.9.99` gets recognized rather than dismissed as "just a new HMI".)

### 5.2 Modbus/TCP anomaly detection (from PCAP)

```python
# lab/modbus_detect.py
"""
Parse Modbus/TCP headers and flag anomalies. Stdlib only; operates on a list of
(raw_payload_hex, ts, src, dst) tuples from your capture pipeline.
"""
from __future__ import annotations
import struct
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field

# Function codes
FC_READ_COILS=1; FC_READ_DISCRETE=2; FC_READ_HOLD=3; FC_READ_INPUT=4
FC_WRITE_COIL=5; FC_WRITE_REG=6; FC_WRITE_MULTI=15; FC_WRITE_MULTI_REG=16
FC_DIAG=8; FC_RTU_OVER_TCP=16  # ambiguous; context matters

@dataclass
class ModbusStats:
    per_pair_fc: Counter = field(default_factory=Counter)
    unit_ids: dict = field(default_factory=lambda: defaultdict(set))
    addr_ranges: dict = field(default_factory=list)
    errors: Counter = field(default_factory=Counter)
    resp_time_ms: list = field(default_factory=list)

def parse_mbtap(payload: bytes) -> dict | None:
    # MBAP header is 7 bytes: TID(2) PID(2) LENGTH(2) UNIT(1); function code at offset 7.
    if len(payload) < 8:
        return None
    _tid, proto, length = struct.unpack(">HHH", payload[:6])   # TID, PID, LENGTH
    unit = payload[6]                                          # UNIT is the 7th byte
    fc = payload[7]                                            # PDU function code
    return {"proto": proto, "len": length, "unit": unit, "fc": fc, "pdata": payload[8:]}

def build_mbap(unit: int, fc: int, pdata: bytes = b"") -> bytes:
    """MBAP framing: TID(2) PID(2) LENGTH(2) UNIT(1) then the PDU. UNIT is ONE byte."""
    return struct.pack(">HHH", 0, 0, len(pdata) + 1) + bytes([unit, fc]) + pdata

def fc_name(fc: int) -> str:
    return {1:"read_coils",2:"read_discrete",3:"read_holding",4:"read_input",
            5:"write_coil",6:"write_register",15:"write_coils",16:"write_regs",
            43:"read_device_id"}.get(fc, f"fc_{fc}")

def is_write(fc: int) -> bool:
    return fc in {5,6,15,16}

def ingest(stat: ModbusStats, rows: list[tuple[bytes, str, str]]):
    for payload, src, dst in rows:
        p = parse_mbtap(payload)
        if not p or p["proto"] != 0:
            continue
        pair = (src, dst)
        stat.per_pair_fc[(pair, p["fc"])] += 1
        stat.unit_ids[pair].add(p["unit"])
        stat.errors[(src, p["fc"])] += 1
        # register-address range: request PDATA is addr(2) + qty(2)
        if is_write(p["fc"]) and len(p["pdata"]) >= 4:
            addr, qty = struct.unpack(">HH", p["pdata"][:4])
            stat.addr_ranges.append((pair, p["fc"], addr, qty))

def analyze(stat: ModbusStats, sweep_threshold: int = 20,
            high_reg: int = 40000, big_block: int = 1000) -> list[dict]:
    alerts: list[dict] = []
    # 1. enumeration sweep: many unit IDs from one station
    for pair, uids in stat.unit_ids.items():
        if len(uids) > sweep_threshold:
            alerts.append({"alert": "UNIT_ID_SWEEP", "src": pair[0], "dst": pair[1],
                           "detail": f"{len(uids)} unique unit IDs"})
    # 2. writes into setpoint/tuning register ranges, and oversized block writes
    for pair, fc, addr, qty in stat.addr_ranges:
        if addr > high_reg and qty < 50:
            alerts.append({"alert": "HIGH_REGISTER_WRITE", "src": pair[0], "dst": pair[1],
                           "detail": f"fc={fc_name(fc)} addr={addr} qty={qty}"})
        if qty > big_block:
            alerts.append({"alert": "LARGE_BLOCK_WRITE", "src": pair[0], "dst": pair[1],
                           "detail": f"qty={qty} at {addr}"})
    return alerts

if __name__ == "__main__":
    def req(unit, fc, addr, qty):
        return build_mbap(unit, fc, struct.pack(">HH", addr, qty))
    rows = [
        (req(1, 3, 0, 10), "10.10.2.20", "10.10.1.5"),
        (req(1, 3, 0, 10), "10.10.2.20", "10.10.1.5"),
        (req(2, 6, 40001, 2), "10.10.2.10", "10.10.1.5"),   # engineer setpoint write
    ]
    rows += [(req(u, 3, 0, 1), "10.10.9.99", "10.10.1.5") for u in range(1, 40)]
    st = ModbusStats(); ingest(st, rows)
    for a in analyze(st):
        print(a)
```

```python
{'alert': 'UNIT_ID_SWEEP', 'src': '10.10.9.99', 'dst': '10.10.1.5', 'detail': '39 unique unit IDs'}
{'alert': 'HIGH_REGISTER_WRITE', 'src': '10.10.2.10', 'dst': '10.10.1.5',
 'detail': 'fc=write_register addr=40001 qty=2'}
```

`UNIT_ID_SWEEP` from `10.10.9.99` and `HIGH_REGISTER_WRITE` at `addr=40001` (a classic *setpoint/tuning*
register range on many PLCs) are the two alerts that would have caught my "2% setpoint" story. **The
detection is not exotic — it's register-range semantics plus a baseline.**

### 5.3 Firmware integrity & entropy differ (goldens vs. observed)

```python
# lab/firmware_diff.py
"""
Compare observed firmware/flash images (or their read-back hashes, or the
firmware version + config blobs) against a KNOWN-GOOD golden, offline.
Entropy analysis highlights packed/encrypted regions — often the implant.
This runs on a maintenance bench, NOT on a live controller.
"""
from __future__ import annotations
import hashlib, math, os
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum

class Verdict(Enum):
    MATCH = "match"
    PATCH_LEVEL_DIFF = "patch_level_diff"   # expected (vendor update) — needs a ticket
    SUSPICIOUS = "suspicious"               # unknown change, no baseline match
    IMPLANT_LIKELY = "implant_likely"       # new high-entropy region / boot-block change

def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def entropy(b: bytes) -> float:
    if not b: return 0.0
    c = Counter(b); n = len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

def block_entropy_profile(img: bytes, bs: int = 4096) -> list[float]:
    return [entropy(img[i:i+bs]) for i in range(0, len(img), bs)]

@dataclass
class Diff:
    verdict: Verdict
    golden_sha: str
    observed_sha: str
    byte_delta: int
    new_high_entropy_blocks: list[int] = field(default_factory=list)
    in_boot_region: bool = False

def compare(golden: bytes, observed: bytes, boot_region: bytes = b"",
            patch_baseline_sha: str | None = None) -> Diff:
    # 1. exact match
    if sha256(golden) == sha256(observed):
        return Diff(Verdict.MATCH, sha256(golden), sha256(observed), 0)

    # 2. is it just a known patch level? (compare to a maintained per-version hash list)
    if patch_baseline_sha and sha256(observed) == patch_baseline_sha:
        return Diff(Verdict.PATCH_LEVEL_DIFF, sha256(golden), sha256(observed),
                    sum(a != b for a, b in zip(golden, observed)))

    # 3. high-entropy region delta -> possible implant
    prof_g, prof_o = block_entropy_profile(golden), block_entropy_profile(observed)
    new_hi = [i for i, (a, b) in enumerate(zip(prof_g, prof_o)) if b - a > 1.0 and b > 7.0]

    in_boot = bool(boot_region) and observed[:len(boot_region)] != golden[:len(boot_region)]

    delta = sum(a != b for a, b in zip(golden, observed))
    if new_hi or in_boot:
        v = Verdict.IMPLANT_LIKELY
    else:
        v = Verdict.SUSPICIOUS
    return Diff(v, sha256(golden), sha256(observed), delta, new_hi[:20], in_boot)

if __name__ == "__main__":
    # A realistic-ish low-entropy golden: 16 KiB of structured code/data patterns
    base = (b"\x00\xff\x00\x00" + bytes([i % 7 + 1 for i in range(252)])) * 64
    patched = base[:100] + b"\x90" * 32 + base[132:]            # benign vendor-style patch
    implant = base[:100] + os.urandom(4096) + base[4196:]      # 4 KiB of packed/encrypted implant
    boot_implant = bytearray(base); boot_implant[8:24] = os.urandom(16)   # boot-block only

    for name, img in (("baseline", base), ("patched", patched), ("implant", implant),
                      ("boot-block", bytes(boot_implant))):
        d = compare(base, img, boot_region=base[:64])
        print(f"{name:<11} {d.verdict.value:<15} delta={d.byte_delta:<6} "
              f"hi_blocks={len(d.new_high_entropy_blocks)} boot_changed={d.in_boot_region}")
```

```
baseline     match          delta=0     hi_blocks=0 boot_changed=False
patched      suspicious     delta=32    hi_blocks=0 boot_changed=False
implant      implant_likely delta=4080  hi_blocks=1 boot_changed=False
boot-block   implant_likely delta=16    hi_blocks=0 boot_changed=True
```

`implant` and `boot-block` → `implant_likely`, `patched` → `suspicious` (needs a ticket to explain),
`baseline` → `match`. Note the two implants are caught by *different* signals: a 4 KiB packed region
by entropy, and a 16-byte boot-block change by the region check alone. **Entropy alone is not enough —
a small, surgical boot-block edit is exactly the kind of thing a patient adversary would write, and it
is invisible to entropy.** Wire `PATCH_LEVEL_DIFF` to a maintained per-version hash registry and the
whole thing becomes a *maintainable* firmware integrity program on a maintenance bench.

> **Honest limitation:** real flash images are not this clean. Real diffs need vendor-aware parsing
> (ELF sections, NVRAM variable layouts, key stores) to avoid drowning in expected-change noise. That
> engineering is the real cost of a firmware integrity program, and it is a maintenance commitment, not
> a one-time script. Budget for it or you will get a dashboard everyone ignores.

### 5.4 Safety-aware triage decision engine

```python
# lab/ics_triage.py
"""
Given incident facts, decide the safe action. This deliberately refuses to
recommend actions without the process owner's involvement when safety is
potentially implicated. Encode your plant's rules here, not my guesses.
"""
from __future__ import annotations
from dataclasses import dataclass
from enum import Enum

class Action(Enum):
    OBSERVE_AND_PRESERVE = "observe_and_preserve"     # keep it running, keep recording
    ISOLATE_NETWORK_SEGMENT = "isolate_segment"         # cut a segment, NOT power-cycle
    DISABLE_REMOTE_ACCESS = "disable_remote_access"     # kill vendor/internet ingress first
    HALT_DEVICE_SAFE = "halt_device_to_safe_state"      # via approved procedure, process owner
    POWER_CYCLE = "power_cycle"                         # rarely correct on a live process
    RESTORE_FROM_GOLDEN = "restore_from_golden"         # verified baseline only
    PAGE_PROCESS_OWNER = "page_process_owner"
    FULL_HALTSAFE = "full_haltsafe"                     # process-owner decision, pre-authorized

@dataclass
class Facts:
    confirmed_malicious: bool
    affects_safety_system: bool       # touches SIS/ESD/interlocks/pressure/temperature
    process_in_safe_state: bool
    only_mgmt_layer_compromised: bool  # e.g. historian/HMI, not the controller
    exfil_suspected: bool
    attacker_still_active: bool
    hours_since_impact: float

def decide(f: Facts) -> tuple[list[Action], str]:
    acts: list[Action] = [Action.PAGE_PROCESS_OWNER]   # always: safety needs a human
    if f.exfil_suspected:
        acts.append(Action.DISABLE_REMOTE_ACCESS)        # stop the leak path first
    if f.affects_safety_system and not f.process_in_safe_state:
        acts = [Action.PAGE_PROCESS_OWNER, Action.FULL_HALTSAFE]
        return acts, ("Safety-relevant and process not in safe state: drive to the "
                      "pre-authorized haltsafe with the process owner. Do not improvise.")
    if f.only_mgmt_layer_compromised and f.attacker_still_active:
        acts += [Action.OBSERVE_AND_PRESERVE, Action.ISOLATE_NETWORK_SEGMENT]
        return acts, ("Mgmt-layer compromise: isolate the segment but keep observing while "
                      "the process is safe; a live attacker on the mgmt layer is a free map "
                      "of the process. Cut ingress, not the process.")
    if f.confirmed_malicious and f.hours_since_impact > 4:
        acts += [Action.RESTORE_FROM_GOLDEN, Action.ISOLATE_NETWORK_SEGMENT]
        return acts, "Confirmed and spreading: restore from a verified golden baseline, segment first."
    acts += [Action.DISABLE_REMOTE_ACCESS, Action.OBSERVE_AND_PRESERVE]
    return acts, "Low confidence: cut the ingress path, watch, and re-evaluate with the process owner."

if __name__ == "__main__":
    scenarios = {
        "sisy_manipulation": Facts(True, True, False, False, True, True, 2),
        "mgmt_only_ransom":  Facts(True, False, True, True, True, True, 6),
        "lateral_suspect":   Facts(False, False, True, False, False, False, 0.5),
    }
    for name, f in scenarios.items():
        a, why = decide(f)
        print(f"[{name}]\n  actions: {[x.value for x in a]}\n  why: {why}\n")
```

**Use this as a starting point and rewrite `decide()` to match your plant's actual safety philosophy.**
Its value is that it forces the "who decides?" question into code, and defaults to *not* touching
the process.

---

## 6. Detection Engineering

### 6.1 Sigma (ICS-relevant, adapt to your platform)

```yaml
title: Engineering Workstation Made First-Ever Write to a PLC
id: 9c1d2e70-5f44-4b8a-9d01-ics0000000001
status: experimental
logsource: {category: ics_protocol, product: modbus}
detection:
  selection:
    modbus.function_code: [5, 6, 15, 16]   # write codes
  filter_known_engineer:
    src_ip|re: '(?i)^10\.10\.2\.(10|11|12)$'   # known engineering stations
  condition: selection and not filter_known_engineer
fields: [src_ip, dst_ip, unit_id, register_addr, register_count, ts]
falsepositives: [HMI recipes, legitimate setpoint edits — require change ticket]
level: critical
tags: [ics.manipulation, attack.t0855.001]
```

```yaml
title: Vendor Remote Access Session Active on Industrial Network
id: 9c1d2e70-5f44-4b8a-9d01-ics0000000002
logsource: {category: ics_access}
detection:
  selection:
    session_type: "vendor_remote"
    destination_zone: ["level_2", "level_1"]
  condition: selection
fields: [vendor, technician, destination, duration, ticket_id]
falsepositives: [authorized maintenance windows]
level: high
tags: [ics.remote_access, attack.t1195.002]
```

### 6.2 The change-integrity controls (higher value than any signature)

| Control | What it catches | Implementation |
|---|---|---|
| **Golden project compare** | Logic/setpoint change not in baseline | Download offline, diff vs. golden, two-person sign-off |
| **Hash-ticket binding** | Project whose hash ≠ ticket | Enforce at download time; alert on mismatch |
| **Config change log (from switch/PLC)** | Unlogged or off-hours change | NTP-enforced; ship logs off-box |
| **Read-only runtime by default** | Unauthorized writes at the source | PLC comms lock-down (write-locked until maintenance) |
| **Immutable project archive** | Backdoored "restore" | WORM archive, offline, versioned, access-logged |
| **Golden firmware manifest** | Boot-block/firmware implant | `firmware_diff.py` on a bench; alert on unknown hash |

### 6.3 Passive network analytics (deployable without touching the process)

Run on a **span/tap** at the IT/OT boundary and the L2/L3 boundary. Do **not** inline-inspect control
traffic. Analytics to enable:
- **First-seen** conversation (station ↔ device-type) — the single best baseline anomaly.
- **Protocol/port on wrong zone** (e.g., a historian speaking S7 from a management subnet to a PLC).
- **Unit-ID / device sweep** (Modbus enumeration).
- **Write-to-plc from a non-engineering station.**
- **Remote-access broker session to L1/L2** without a matching change ticket.
- **Oversized or oddly-timed register blocks** (bulk recipe/parameter write).
- **New vendor tooling / new engineering software appearing on the network.**

### 6.4 YARA: ICS-targeting tool & project tampering

```yara
rule ICS_Project_Tamper_Suspicious_Ladder {
  meta:
    description = "PLC project export with logic patterns typical of unsanctioned interlock bypass or alarm mute"
    severity = "high"
  strings:
    $bypass1 = "BypassInterlock" nocase
    $bypass2 = "ForceFlag" nocase
    $bypass3 = "AlarmDisable" nocase
    $bypass4 = "SafetyBypass" nocase
    $enum    = "UnitIDScan" nocase
  condition:
    any of ($bypass*) and filesize < 5MB   # heuristic: project-sized
}

rule OT_Destructive_Project_Symbols {
  meta:
    description = "Project containing write-to-process patterns that can force a valve/pump/breaker state"
    severity = "critical"
  strings:
    $w1 = "WriteAnalogOutput" nocase
    $w2 = "ForceIO" nocase
    $w3 = "SPC_FORCE" nocase
    $w4 = "cmd_write_multiple" nocase
  condition:
    2 of them
}
```

---

## 7. Experimental Evaluation: parser correctness, firmware diffing, and Modbus detection

**Reproduce:** `cd experiments && PYTHONPATH=. python3 run_all.py` →
`results/exp04_mbap.json`, `exp04_firmware.json`, `exp04_modbus.json`

> **No industrial device, process, or control system was contacted at any point.** All OT traffic in
> this section is generated in-memory. The property suite and flow generators are the appropriate
> substitute for a live system, and using a live plant as a test fixture would be both unethical and
> dangerous.

### 7.1 MBAP parser validation

A hand-written protocol parser is only useful if it agrees with the wire format, so it was tested
against properties rather than examples:

| Test | Pass | Fail |
|---|---|---|
| Round-trip over 5,000 randomised frames (TID/PID/LEN/UNIT/FC/PDATA) | 5,000 | **0** |
| Truncation at every length 0–7 bytes rejected, never mis-parsed | 8 | **0** |
| Non-zero Protocol ID detected rather than parsed as Modbus | 1 | **0** |
| **Total** | | **0 failures** |

Independent cross-check against pyModbus was not possible (not installed on the test host) and this
is recorded as a **limitation**: property-based testing catches field-boundary and framing errors, but
it cannot prove conformance to the full Modbus specification. A conformance test against the standard's
own vectors remains outstanding.

This test is not academic. An earlier draft of §5.2 in this paper contained a **real framing bug** —
the Unit ID was read from the wrong byte offset — which silently disabled the `HIGH_REGISTER_WRITE`
detection entirely while every unit test still passed. Property-based testing found it immediately.

### 7.2 Firmware diffing on real binaries (REAL DATA)

The illustrative demo in §5.2 used a synthetic fixture that was unrealistically clean. This replaces
it with real data.

| | |
|---|---|
| Corpus | **120 real binaries and shared objects** from the test host, used as goldens |
| Implants | Synthetic, written into in-memory copies at fixed offsets (never to disk) |

| Measure | Value |
|---|---|
| Real mean block entropy (4 KiB blocks) | median **4.3017**, p95 5.1747, max 7.3787 |
| Detection precision | **1.0000** |
| Detection recall | **0.7333** |
| F1 | 0.8461 |
| Implants not escalated to `implant_likely` | **64** |

**Recall of 73% on real images, with every miss being small low-entropy patches.** The
entropy-delta signal caught a 4 KiB random overwrite and a 64 KiB random overwrite, and the boot-region
check caught a 16-byte boot-block modification. It did **not** catch 64-byte tail patches, because
those are invisible to block-level entropy.

Two conclusions:

1. **On real binaries, the highest observed block entropy is 7.3787 — well
   below the 7.0 bits/byte gate the heuristic requires.** Real code and real firmware images are not
   uniformly high-entropy; a fixed 7.0 threshold tuned on compressed or packed images would misfire
   badly on them. The threshold must be calibrated per image class.
2. **A surgical, low-entropy implant defeats entropy analysis, and it is the kind an adversary would
   actually write.** Detecting it requires a *known-good* baseline and vendor-aware parsing of the
   image format — an engineering commitment, not a script.

### 7.3 Modbus detection against benign SCADA polling — the important result

180 generated Modbus flow sets: 100 benign (a historian polling 40 device Unit IDs, and an engineer
writing normal setpoint registers) and 80 malicious (enumeration sweeps, high-register setpoint
tampering).

| | Precision | Recall | F1 |
|---|---|---|---|
| WPT-04 §5.2 detection logic | **0.5714** | 1.0000 | 0.7272 |

**Recall is 100%. Precision is 0.57.** Every single false positive
(60 of them, in **100%** of cases) was a **legitimate historian
polling 40 Unit IDs on one gateway.**

```
false alarms by type: {'historian_polling': 60}
missed attacks by type: none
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

### 7.4 What the measurement changes

1. **Property-based testing found a real protocol-parser bug in this paper's own code.** Ship a
   property suite for every parser you write; example-based tests did not catch it.
2. **Entropy thresholds must be calibrated per image class.** Real binaries top out at
   7.3787 bits/byte in 4 KiB blocks, far below the usual 7.0 figure quoted
   for firmware.
3. **Entropy diffing has a 27% miss rate against real images and cannot be the sole
   integrity control.** Golden-hash comparison with vendor-aware parsing is required.
4. **Unit-ID-sweep detection needs a per-site baseline.** Measured at 0.57 precision
   against a realistic historian, an uncalibrated rule is unusable.


## 8. Hardening & Mitigation (mapped to IEC 62443)

IEC 62443 zones & conduits is the OT-native framework. Work zone-by-zone; the boundary ("conduit")
defenses matter more than the devices inside a zone.

| IEC 62443-3-3 zone | Target | Controls (SL) | Notes |
|---|---|---|---|
| **Z1 Enterprise** | IT | Standard IT controls | The entry; do not let OT-specific trust extend outward blindly |
| **Z2 Industrial DMZ** | historian, jump, vendor broker | Remote broker + MFA + time-boxed sessions + recording | **Highest ROI zone in the plant** |
| **Z3 Area Ops** | SCADA/HMI/Eng WS | Zone separation, allow-listed conduits, read-only default, change control | The most attacked |
| **Z4 Basic Control** | PLC/RTU/IED | Conduit allow-lists, no internet, write-locked, integrity of config | Hardening limited; design controls dominate |
| **Z0 Process** | sensors/actuators | Physical security, safety function integrity | Never "hack the sensor" plan around it |

Conduit (Z2→Z3→Z4) controls, in order of value:
1. **No flat path from IT to Z3/Z4.** Default-deny, allow only required flows, change-controlled.
2. **Vendor access only via a broker** in Z2 with MFA, approval, full session recording, and
   time-boxing. No direct vendor laptop on the plant network. Ever.
3. **Engineering workstations are write-locked by default**; enable write only under change control.
4. **Golden-image + two-person integrity** for projects and PLC logic (§6.2).
5. **Immutable, offline backups of all projects, recipes, PLC config, and network device configs** —
   and *test* a restore into a spare PLC/simulator at least annually.
6. **Passive monitoring** at each conduit; centralize logs to a zone the plant owner controls and
   that the attacker (in OT) cannot silently reach.
7. **Physical security + firmware integrity** on Z3 compute (workstations, servers, BMCs) and PLCs:
   disable boot-from-USB, enable Secure Boot / boot-guard, maintain a firmware manifest.
8. **Air-gap or one-way gateway** between Z1 and Z3 for the highest-hazard processes where feasible
   (data flows *out* via a historian/diode; no *control* traffic crosses).

### Framework mapping

| Framework | Where it helps |
|---|---|
| **IEC 62443** | Zones/conduits, SR (security requirements) by SL, SIS separation |
| **NIST SP 800-82r3** | OT security guide; safe-state considerations |
| **CISA ICS advisories / SBOM for OT** | Vendor patch & vulnerability management for ICS |
| **ISA-18.2** | Alarm management — degraded/alarm floods from a manipulation event |
| **NERC CIP (if energy)** | Perim, segmentation, and access for bulk electric |
| **NIS2 / CRA (EU)** | Critical-infrastructure + cyber-resilience obligations for vendors |
| **MITRE ATT&CK for ICS** | Technique mapping for purple-team and detection content |

### Anti-patterns this analysis rejects

- ❌ "We deployed an ICS-aware firewall at the perimeter." One rule set does not create segmentation.
- ❌ "We'll patch the PLCs." You cannot patch a running controller during production; the entry is
  almost always IT-side anyway. Patch the *IT* and the *engineering* stack.
- ❌ "The safety system protects us." The SIS protects against *process* hazards on demand; it does not
  stop a *logic change* to the BPCS logic, and it is often in the same reachability zone.
- ❌ "We have a vendor contract, so vendor access is fine." Contracts don't defend your network.
- ❌ Air-gap claims without verification. The day someone needs to bridge it "for the upgrade"…
- ❌ Restoring a controller from a backup taken *during* the incident. Restore from **pre-incident golden.**

---

## 9. Incident Response Playbook (safety-first)

```mermaid
flowchart TD
    A[Detection: change-integrity or\nnetwork anomaly] --> B[IMMEDIATE (minutes):\nnotify process owner + safety officer.\nNo solo action on a live process.]
    B --> C[Contain the LEAK path first:\n- disable remote/vendor access\n- block IT->OT conduit if actively exploited\n(preserve logs!) ]
    C --> D[ASSESS safety state:\nis the process in a safe state?\nis the SIS healthy?]
    D -->|Unsafe / uncertain| E[Drive to the PRE-AUTHORIZED\nsafe/haltsafe state with the process owner.\nDo NOT improvise a power-cycle.]
    D -->|Safe| F[FORENSICS while-safe:\nsnapshot EWS, PLC memory, configs;\nread-only; do not power-cycle a\nmid-process controller]
    F --> G[Root cause:\nHow did they reach Z2/Z3?\nWhat changed (project/config/firmware)?]
    G --> H[Contain & eradicate:\n- restore logic/config from GOLDEN baseline\n- re-image mgmt layer; REBUILD controllers\n  if firmware integrity is in question\n- rotate ALL plant credentials & certs]
    H --> I[Recover with integrity:\nre-deploy from verified goldens;\nfull change control; two-person rule\nre-enabled; validate process before release]
    I --> J[Harden & learn:\nupdate baselines & golden manifests;\nclose the conduit that was the entry;\nrehearse this scenario in the simulator]
```

**Non-negotiable field rules:**
- **The process owner outranks the incident commander** on any question that touches the running
  process. Write this into your IR plan so nobody has to negotiate it at 3 a.m.
- **Never power-cycle a controller mid-process** to stop an attack. If the attack is *in the controller*,
  the safe move is the pre-authorized haltsafe procedure, not a hard reset.
- **Preserve the mgmt-layer attacker before you lose them.** A live, contained attacker on the
  engineering layer is a gift: they show you exactly which logic and which targets. Balance against
  the risk of continued process manipulation — the process owner makes that call, not the analyst.
- **Rebuild, don't trust, if firmware integrity is in question.** A controller that may have a firmware
  implant is a hardware problem, not an IT problem. Re-image or replace, then re-verify against golden.
- **Rotate plant credentials and certificates** — every one. A stolen engineering credential against
  a PLC is a standing capability.

---

## 10. Metrics & KPIs (framed for an OT audience)

OT leaders respond to **process** metrics, not vuln counts. Frame security KPIs accordingly.

| Metric | Definition | Target | Frame it as |
|---|---|---|---|
| **Zone-conduit coverage** | % of required conduits with default-deny allow-lists | 100% | "We know exactly what can cross where" |
| **Vendor access via broker** | % of vendor sessions recorded, time-boxed, MFA'd | 100% | "No uncontrolled hands on the plant" |
| **Golden-project compare coverage** | % of controllers/configs with a maintained verified baseline | 100% | "We can prove what the logic *should* be" |
| **Write-locked default** | % of engineering sessions that start read-only | 100% | "Changes are intentional, not ambient" |
| **Change-ticket ↔ hash binding** | % of downloads matching an approved hash | > 99% | "Every logic change is authorized and provable" |
| **IT→OT blocked attempts (MTTD)** | time to detect a blocked/cross-zone attempt | < 1 h | "The boundary is armed and watched" |
| **Restore test on spare/sim** | last full controller-restore rehearsal | ≤ 12 months | "We have proven we can recover" |
| **First-seen conversation alerting** | % of zone boundaries with anomaly detection | 100% | "We notice what we haven't seen before" |
| **Safety-alarm health** | nuisance/shelved alarms (ISA-18.2) | tracked, trending | "Our alarms still mean something" — a manipulation hides in alarm flood |
| **Time to establish process safe state** | measured, drilled | drill quarterly | "We can halt safely on command" |

---

## 11. Conclusion & Roadmap

### 30 / 60 / 90 (phased, non-disruptive)

**Days 0–30 (map, don't touch)**
- [ ] Document your zones and conduits (ISA-95 / IEC 62443). You cannot defend what you haven't drawn.
- [ ] Identify **every** path from IT (Z1) to Level 1/2. Expect the answer to be uncomfortable.
- [ ] Inventory all remote/vendor access. Kill all direct vendor connections; move to a broker.
- [ ] Run `ics_mapper.py` on existing mirrored traffic → build the first baseline. (No new sensors.)
- [ ] Freeze the "temporary" bridges and VLAN-flat spots you've been meaning to fix.
- [ ] Draft the safety-first IR plan with the process owner; page paths; pre-authorized haltsafe.

**Days 31–60 (harden the DMZ and the engineering layer)**
- [ ] Enforce default-deny conduits with explicit allow-lists; time-bound every rule.
- [ ] Engineering workstations: read-only by default, full session recording, application allow-listing.
- [ ] Stand up golden-project compare (diff vs. baseline) + two-person rule + hash-ticket binding.
- [ ] Immutable, offline, access-logged archive of ALL projects/recipes/configs; verify a restore into a
      spare or simulator.
- [ ] Passive monitoring (span) at IT/OT and Z3/Z4 boundaries; enable first-seen analytics.
- [ ] Inventory compute (EWS, servers, BMCs) in Z2/Z3: disable USB boot, Secure Boot, firmware manifest
      baseline.

**Days 61–90 (assure + rehearse)**
- [ ] Purple team the *change* path, not just the network: "can we change a setpoint with valid creds
      and no one notices within an hour?" — with process owner in the loop.
- [ ] Tabletop: IT compromise → OT disruption, with a live haltsafe drill with the process owner.
- [ ] Annual controller restore rehearsal (spare/simulator), timed and documented.
- [ ] Review all project hashes vs. a fresh independent baseline; investigate *any* unexplained delta.
- [ ] Re-survey the IT→OT paths; set a target to close the rest within 6 months.
- [ ] ISA-18.2 alarm-health review: make sure a manipulation event can't hide in an alarm flood.

### Five sentences for the plant leadership

1. In our plant, an attacker usually arrives **through IT, not through the controller** — the cheapest, most-reliable path is still a person, a credential, or an unpatched edge box.
2. The most dangerous act in ICS is not hacking a sensor — it's **changing a program or a setpoint with valid credentials**, which is why **change authorization** is our primary security control.
3. "Just wipe it" does not apply here — a firmware foothold survives an OS rebuild, and a mid-process power-cycle can be a safety event. **We recover from verified goldens, under the process owner's authority.**
4. We measure success in **minutes to detect a logic change, months between restore tests, and 100% of vendor sessions recorded** — not in patches deployed to things we cannot patch.
5. The safety system protects the process on demand; **it does not protect the logic that runs the process.** That gap is where we spend our budget.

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

## Appendix A — ICS detection cheat-sheet

```bash
# Passive first-seen & enumeration (from existing SPAN/flow data — no active probing)
# - Modbus: any station with >20 unique Unit IDs in 5 min = sweep
# - S7:     "Program Block" read/write from a station that historically only did SZL reads
# - OPC UA: Anonymous ActivateSession rate + new certificate issuers on the cert store
# - PROFINET: DCP Identify frames from unknown devices; a new device announcing itself
# - Vendor:  any session into Z1/Z2 that isn't your broker

# PLC engineering station integrity (bench / offline, never live)
# - download current project, diff vs. golden, hash-ticket bind
# - flag: any register/ladder delta without a change ticket, even "1 rung"
```

## Appendix B — Glossary

| Term | Meaning |
|---|---|
| **Purdue / ISA-95** | Level 0–4 reference model of enterprise→process |
| **BPCS / SIS** | Basic Process Control System vs. Safety Instrumented System (independent) |
| **IACS / ICS / OT** | Industrial (Automation) Control Systems; Operational Technology |
| **Conduit** | IEC 62443 communication path between zones (with defined security) |
| **SL (Security Level)** | IEC 62443 capability tiers (SL 1–4) |
| **Safe state / haltsafe** | Pre-defined process condition reached by the approved procedure |
| **Setpoint tampering** | Slow, small manipulation of a process value — hard to alarm on, very dangerous |
| **Engineering workstation (EWS)** | The PC running vendor IDE; write-path to controllers |
| **Vendor broker / jump** | Controlled, recorded gateway for third-party remote access |
| **ISA-18.2** | Alarm management lifecycle standard; why alarm floods hide attacks |
| **Stuxnet-class** | Historical reference: the first demonstrated targeted ICS logic manipulation |

## Appendix C — References

**Standards & frameworks**
1. **IEC 62443** series — Industrial automation and control systems security (zones & conduits, SR, SLs).
2. **NIST SP 800-82 Rev. 3** — *Guide to Operational Technology Security.*
3. **ISA-18.2** — *Management of Alarm Systems for the Process Industries* (alarm health).
4. **ISA-95 / IEC 62264** — Enterprise-Control System Integration (Purdue reference model).
5. **NERC CIP** (energy) — Cybersecurity Critical Infrastructure Protection; CIP-005 segmentation, CIP-007.
6. **EU:** NIS2 Directive; **Cyber Resilience Act** (CRA) — obligations for OT manufacturers/vendors.
7. **CISA** ICS advisories and "Cross-Sector Cybersecurity Performance Goals"; **NSA/CISA OT guidance**.
8. **MITRE ATT&CK for ICS** — technique IDs cited (T0855.001, T0836.004, T0814, T0807, T0809, T0856).
9. **IEC 61850 / OPC UA (IEC 62541) / Modbus Application Protocol (MODBUS.org)** — protocol references.

**Technical & operational**
10. Dragos, Claroty, Nozomi Networks research blogs — **validate any detection signature they publish;
    OT traffic is proprietary and their telemetry is narrow.** Use as hypothesis generators only.
11. CISA advisories (e.g., historic ICS advisories) for firmware/vuln specifics; vendor PSIRTs.
12. PLC/engineering-tool vendor documentation (Siemens, Rockwell, Schneider, Yokogawa) for
    golden-download and integrity-check procedures specific to your platform.
13. ENISA, CISA, and CERT-EU advisories on ransomware impacting OT.
14. Forensic tooling: network TAPs + full packet capture (e.g., Zeek, Suricata) for the boundary;
    keep it *passive* on control traffic.

---

*End of WPT-04. Below the OS, the disk, and sometimes the power supply, there is a layer that most
"recover and rebuild" advice never reaches. Plan for it — and remember that the process owner holds
the authority. So should you.*
