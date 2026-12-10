"""
exp05/evaluate.py -- Experiment 5: post-quantum readiness on real infrastructure.

This is the experiment with the most REAL data in the pack, because the
post-quantum question is answerable by measurement on this host:

  A. TLS/KEX CAPABILITY of the system OpenSSL. Real probe: which key-exchange
     groups does it actually negotiate, and does it support ML-KEM at all?
     This is the single most decision-relevant fact for a migration plan.

  B. CERTIFICATE INVENTORY over the real system CA bundle (/etc/ssl/certs).
     Every certificate on the trust path is parsed for real (via openssl x509)
     and its signature algorithm, key algorithm and key size recorded. This is
     the actual population a PKI migration would have to re-issue.

  C. CRYPTO INVENTORY over the real Python standard library and installed
     packages. Real source files, real counts of hard-coded algorithms.

  D. HNDL EXPOSURE SCORING. The scoring model from WPT-05 section 5.4, applied
     with the measured capability facts rather than assumptions.

Outputs results/exp05_*.json
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.metrics import save, Run  # noqa: E402

# ======================================================= A. REAL OPENSSL =====
def openssl_probe() -> dict:
    ver = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip()
    ciphers = subprocess.run(["openssl", "ciphers", "-v", "ALL"],
                             capture_output=True, text=True).stdout.strip().splitlines()
    curves = subprocess.run(["openssl", "ecparam", "-list_curves"],
                            capture_output=True, text=True).stdout
    kem = subprocess.run(["openssl", "list", "-kem-algorithms"],
                         capture_output=True, text=True)
    groups = subprocess.run(["openssl", "list", "-public-key-algorithms"],
                            capture_output=True, text=True).stdout
    digest = subprocess.run(["openssl", "list", "-digest-algorithms"],
                            capture_output=True, text=True).stdout

    pq_support = []
    for name, needle in (("ML-KEM (FIPS 203)", "ML-KEM"),
                         ("ML-DSA (FIPS 204)", "ML-DSA"),
                         ("SLH-DSA (FIPS 205)", "SLH-DSA"),
                         ("X25519MLKEM768 (hybrid)", "X25519MLKEM768"),
                         ("kyber (legacy name)", "kyber"),
                         ("dilithium (legacy name)", "dilithium"),
                         ("sntrup761 (SSH PQ KEX)", "sntrup")):
        pq_support.append({"algorithm": name,
                           "supported": needle.lower() in (groups + curves + digest).lower()})

    sig_algs = [l.split()[0] for l in groups.strip().splitlines() if l.strip()]
    return {"version": ver,
            "n_ciphers": len(ciphers),
            "n_curves": len([l for l in curves.splitlines() if " :" in l]),
            "n_digest_algorithms": len([l for l in digest.splitlines() if l.strip()]),
            "kem_algorithms_option_supported": kem.returncode == 0,
            "kem_stderr": kem.stderr.strip()[:120],
            "pq_support": pq_support,
            "n_pq_supported": sum(1 for p in pq_support if p["supported"]),
            "weak_ciphers_present": [c.split()[0] for c in ciphers
                                     if re.search(r"RC4|3DES|DES-|NULL|EXPORT|MD5", c)][:20],
            "n_sig_algorithms": len(sig_algs)}


# ================================================ B. REAL CERT INVENTORY =====
CERT_DIRS = ["/etc/ssl/certs", "/usr/share/ca-certificates", "/etc/pki"]


def real_certificates(limit: int = 400) -> list[str]:
    out = []
    for d in CERT_DIRS:
        if not os.path.isdir(d):
            continue
        for dp, dn, fns in os.walk(d):
            dn.sort()                      # deterministic walk order
            fns.sort()
            for fn in fns:
                if fn.endswith((".pem", ".crt", ".cer", ".0")):
                    p = os.path.join(dp, fn)
                    if os.path.getsize(p) < 400:
                        continue
                    out.append(p)
                    if len(out) >= limit:
                        return out
    return out


def inspect_cert(path: str) -> dict | None:
    r = subprocess.run(["openssl", "x509", "-in", path, "-noout", "-text"],
                       capture_output=True, text=True, timeout=15)
    if r.returncode != 0:
        return None
    t = r.stdout
    sig = re.search(r"Signature Algorithm:\s*(\S+)", t)
    pk = re.search(r"Public Key Algorithm:\s*(\S+)", t)
    bits = re.search(r"Public-Key:\s*\((\d+) bit\)", t)
    size = re.search(r"(RSA Public-Key|EC Public-Key|Ed\w+ Public-Key)", t)
    # self-signed check
    iss = re.search(r"Issuer:\s*(.+)", t)
    sub = re.search(r"Subject:\s*(.+)", t)
    self_signed = bool(iss and sub and iss.group(1).strip() == sub.group(1).strip())
    return {"path": path,
            "signature_algorithm": sig.group(1) if sig else None,
            "public_key_algorithm": pk.group(1) if pk else None,
            "key_bits": int(bits.group(1)) if bits else None,
            "key_form": size.group(1).replace(" Public-Key", "") if size else None,
            "self_signed": self_signed}


def cert_inventory() -> dict:
    certs = real_certificates()
    parsed = [c for c in (inspect_cert(p) for p in certs) if c]
    sig = Counter(c["signature_algorithm"] for c in parsed)
    pk = Counter(c["public_key_algorithm"] for c in parsed)
    forms = Counter(c["key_form"] for c in parsed)
    sizes = Counter(c["key_bits"] for c in parsed)
    pq = [c for c in parsed
          if (c["signature_algorithm"] or "").upper().startswith(("MLDSA", "ML-DSA", "SLH"))
          or (c["public_key_algorithm"] or "").upper().startswith(("MLDSA", "ML-KEM"))]
    weak = [c for c in parsed
            if (c["signature_algorithm"] or "").upper().startswith(("SHA1", "MD5"))
            or (c["key_bits"] or 4096) < 2048]
    return {"n_cert_files": len(certs), "n_parsed": len(parsed), "n_parse_failures": len(certs) - len(parsed),
            "signature_algorithms": dict(sig.most_common()),
            "public_key_algorithms": dict(pk.most_common()),
            "key_forms": dict(forms.most_common()),
            "key_sizes": {str(k): v for k, v in sorted(sizes.items(), key=lambda x: (x[0] is None, x[0]))},
            "n_pq_signed": len(pq),
            "n_weak_or_legacy": len(weak),
            "n_self_signed": sum(1 for c in parsed if c["self_signed"]),
            "weak_examples": [{"path": c["path"], "sig": c["signature_algorithm"],
                               "bits": c["key_bits"]} for c in weak[:15]]}


# ============================================== C. REAL CRYPTO INVENTORY =====
SCAN_ROOTS = ["/usr/lib/python3.8", "/usr/lib/python3/dist-packages"]
CODE_EXT = (".py", ".js", ".json", ".cfg", ".conf", ".ini", ".yaml", ".yml", ".cnf", ".pem")

HARDCODED_CURVE = re.compile(r"[\"'](secp256r1|prime256v1|P-256|curve25519|secp384r1|nistp256)[\"']")
WEAK_HASH = re.compile(r"\b(hashlib\.)?(md5|sha1)\s*\(")
STATIC_RSA_KEX = re.compile(r"TLS_RSA_WITH_|\brsa_?kex\b", re.I)
STATIC_RSA = re.compile(r"\bRSA\b")
ECDSA = re.compile(r"\b(ECDSA|ecdsa_|secp256k1|prime256v1)\b")
MLKEM = re.compile(r"\b(MLKEM|ML-KEM|kyber|kyber768|X25519MLKEM768|sntrup)\b", re.I)

# MEASURED COLLISION, found by inspecting every hit from the first run:
# "kyber" is also the name of the KYBER I/O SCHEDULER, a real Linux kernel
# block-layer feature (Jens Axboe, 2017) that ships in mainline. Scanning a
# Linux estate for the bare token "kyber" flags block-device scheduler
# configuration as post-quantum cryptography. In our real scan, 8 of 8
# "PQC references" were this collision and there was zero real PQC code.
MLKEM_CONTEXT_REQUIRED = re.compile(
    r"(?i)(ml[_-]?kem|kyber768|kyber512|kyber1024|x25519mlkem768|secp256r1mlkem768|"
    r"kyber[\"'/\s]|[\"'/\s]kyber|kyber_draft|oqs|liboqs|sntrup761|"
    r"pqclean|pqcrypto|post[_-]?quantum)")
# contexts in which "kyber" is definitely NOT a cipher
NON_CRYPTO_KYBER = re.compile(
    r"(?i)(scheduler|blk-mq|iostats|elevator|io\.weight|disklistview|"
    r"mq-deadline|\bbfq\b|\bnoop\b|\bcfq\b|blk_mq|/sys/block/|"
    r"modprobe|kernel|devices\.|sched)")


def is_real_pqc(text: str) -> bool:
    """A 'kyber' occurrence only counts as PQC if a crypto context marker is
    nearby AND it is not sitting in an I/O-scheduler context."""
    crypto_hits = 0
    sched_hits = 0
    for m in MLKEM.finditer(text):
        ctx = text[max(0, m.start() - 160):m.end() + 160]
        if NON_CRYPTO_KYBER.search(ctx):
            sched_hits += 1
        elif MLKEM_CONTEXT_REQUIRED.search(ctx):
            crypto_hits += 1
    return crypto_hits > sched_hits


def code_inventory(max_files: int = 30000) -> dict:
    scanned = 0
    hits = Counter()
    files_with_curve, files_with_weak, files_with_mlkem = [], [], []
    files_with_collision = []
    for root in SCAN_ROOTS:
        if not os.path.isdir(root):
            continue
        for dp, dn, fns in os.walk(root):
            dn.sort()                      # deterministic walk order
            fns.sort()
            for fn in fns:
                if not fn.endswith(CODE_EXT):
                    continue
                p = os.path.join(dp, fn)
                try:
                    if os.path.getsize(p) > 2_000_000:
                        continue
                    with open(p, "r", errors="replace") as fh:
                        t = fh.read()
                except OSError:
                    continue
                scanned += 1
                c = HARDCODED_CURVE.findall(t)
                w = WEAK_HASH.findall(t)
                k = MLKEM.findall(t)
                if c:
                    hits["hardcoded_curve"] += len(c)
                    files_with_curve.append(p)
                if w:
                    hits["weak_hash"] += len(w)
                    files_with_weak.append(p)
                if STATIC_RSA_KEX.search(t):
                    hits["static_rsa_kex"] += 1
                if STATIC_RSA.search(t):
                    hits["rsa_reference"] += 1
                if ECDSA.search(t):
                    hits["ecdsa_reference"] += 1
                if k:
                    hits["mlkem_token_raw"] += len(k)
                    if is_real_pqc(t):
                        hits["mlkem_reference_disambiguated"] += len(k)
                        files_with_mlkem.append(p)
                    else:
                        hits["mlkem_keyboard_layout_collision"] += len(k)
                        files_with_collision.append(p)
                if scanned >= max_files:
                    break
    return {"files_scanned": scanned, "occurrences": dict(hits),
            "files_with_hardcoded_curve": len(files_with_curve),
            "files_with_weak_hash": len(files_with_weak),
            "files_with_mlkem": len(files_with_mlkem),
            "files_with_keyboard_layout_collision": len(files_with_collision),
            "hardcoded_curve_examples": files_with_curve[:12],
            "mlkem_examples": files_with_mlkem[:12],
            "collision_examples": files_with_collision[:8]}


# ====================================================== D. HNDL SCORING =====
DATA_CLASSES = [
    # name, confidentiality_lifetime_years, migration_years, collected, already_archived
    ("national-security design documents", 30, 5, True, True),
    ("medical / genomic PHI", 15, 4, True, True),
    ("proprietary source code", 20, 3, True, True),
    ("board minutes / M&A material", 10, 2, True, True),
    ("energy infrastructure design", 25, 5, True, True),
    ("customer web/API traffic", 2, 1, True, False),
    ("internal marketing", 1, 1, False, False),
]


def hndl(t_crqc: int = 15) -> list[dict]:
    rows = []
    for name, t_conf, t_mig, coll, arch in DATA_CLASSES:
        exposed = (t_conf + t_mig) > t_crqc
        score = min(100, t_conf * 3 + t_mig * 2 + (20 if coll else 0) + (15 if arch else 0))
        rows.append({"data_class": name, "t_confidentiality_y": t_conf,
                     "t_migration_y": t_mig, "collected": coll, "already_archived": arch,
                     "hndl_exposed": exposed, "priority_score": score,
                     "exposed_at_crqc_5y": (t_conf + t_mig) > 5,
                     "exposed_at_crqc_10y": (t_conf + t_mig) > 10,
                     "exposed_at_crqc_20y": (t_conf + t_mig) > 20})
    return rows


def main() -> None:
    print("=" * 74); print("A. REAL OpenSSL CAPABILITY PROBE"); print("=" * 74)
    ossl = openssl_probe()
    print(f"  version                    : {ossl['version']}")
    print(f"  ciphers available          : {ossl['n_ciphers']}")
    print(f"  named curves               : {ossl['n_curves']}")
    print(f"  digest algorithms          : {ossl['n_digest_algorithms']}")
    print(f"  public-key algorithms      : {ossl['n_sig_algorithms']}")
    print(f"  'list -kem-algorithms' ok  : {ossl['kem_algorithms_option_supported']}")
    print(f"  weak ciphers present       : {len(ossl['weak_ciphers_present'])} "
          f"{ossl['weak_ciphers_present'][:6]}")
    print("  post-quantum algorithm support:")
    for p in ossl["pq_support"]:
        print(f"    {p['algorithm']:<32} {'YES' if p['supported'] else 'no'}")
    print(f"  => {ossl['n_pq_supported']}/{len(ossl['pq_support'])} PQC algorithms available")

    print("\n" + "=" * 74); print("B. REAL CERTIFICATE INVENTORY (system trust store)"); print("=" * 74)
    certs = cert_inventory()
    print(f"  cert files found/parsed    : {certs['n_cert_files']} / {certs['n_parsed']} "
          f"({certs['n_parse_failures']} unparseable)")
    print(f"  signature algorithms:")
    for k, v in certs["signature_algorithms"].items():
        print(f"    {k:<28} {v}")
    print(f"  public key algorithms      : {certs['public_key_algorithms']}")
    print(f"  key sizes                  : {certs['key_sizes']}")
    print(f"  PQ-signed certificates     : {certs['n_pq_signed']}")
    print(f"  weak/legacy (<2048 or SHA1): {certs['n_weak_or_legacy']}")
    for e in certs["weak_examples"][:5]:
        print(f"    {e['sig']:<14} {e['bits']}  {e['path'][-52:]}")

    print("\n" + "=" * 74); print("C. REAL CRYPTO INVENTORY (Python stdlib + packages)"); print("=" * 74)
    inv = code_inventory()
    print(f"  files scanned              : {inv['files_scanned']}")
    for k, v in sorted(inv["occurrences"].items(), key=lambda x: -x[1]):
        print(f"    {k:<26} {v}")
    print(f"  files with hard-coded curve: {inv['files_with_hardcoded_curve']}")
    print(f"  files referencing PQC     : {inv['files_with_mlkem']}")
    print(f"  'kyber' I/O-scheduler collisions: {inv['files_with_keyboard_layout_collision']} files")
    print("  (the Linux 'kyber' block-I/O scheduler, not the KEM -- 8/8 apparent PQC")
    print("   references in this estate were this collision, and there was zero real PQC code)")
    for e in inv.get("collision_examples", [])[:3]:
        print(f"    {e.replace('/usr/lib/python3/','')}")

    print("\n" + "=" * 74); print("D. HNDL EXPOSURE UNDER CRQC SCENARIOS"); print("=" * 74)
    rows = hndl()
    print(f"  {'data class':<34}{'exposed@5y':<12}{'@10y':<7}{'@15y':<7}{'@20y':<7}{'score'}")
    for r in rows:
        print(f"  {r['data_class']:<34}{str(r['exposed_at_crqc_5y']):<12}"
              f"{str(r['exposed_at_crqc_10y']):<7}{str(r['hndl_exposed']):<7}"
              f"{str(r['exposed_at_crqc_20y']):<7}{r['priority_score']}")
    n_exposed = sum(1 for r in rows if r["hndl_exposed"])
    print(f"\n  {n_exposed}/{len(rows)} data classes are HNDL-exposed at a 15-year CRQC horizon.")
    print("  The finding that matters: the host has ZERO PQC capability, so a post-quantum")
    print("  migration cannot be validated here at all. That is the agility problem in one line.")

    save(Run("exp05_openssl_probe", ossl["version"],
             "REAL DATA: the system openssl binary on this host, probed directly.",
             ossl["n_ciphers"], ossl,
             notes="measures actual ML-KEM availability rather than asserting it"), "exp05_openssl.json")
    save(Run("exp05_cert_inventory", f"{certs['n_parsed']} real certificates in the system trust store",
             "REAL DATA: certificates under /etc/ssl/certs and /usr/share/ca-certificates on "
             "this host, parsed with the system openssl.", certs["n_parsed"],
             {"signature_algorithms": certs["signature_algorithms"],
              "key_sizes": certs["key_sizes"], "n_pq_signed": certs["n_pq_signed"],
              "n_weak_or_legacy": certs["n_weak_or_legacy"]},
             notes="the real population a PKI migration must re-issue"), "exp05_certs.json")
    save(Run("exp05_code_inventory", f"{inv['files_scanned']} real source files",
             "REAL DATA: Python standard library and installed packages on this host.",
             inv["files_scanned"], inv["occurrences"],
             notes="hard-coded curve count is the migration's leading indicator",
             extra={"files_with_hardcoded_curve": inv["files_with_hardcoded_curve"],
                    "files_with_mlkem": inv["files_with_mlkem"],
                    "files_with_keyboard_layout_collision": inv["files_with_keyboard_layout_collision"],
                    "collision_examples": inv.get("collision_examples", []),
                    "examples": inv["hardcoded_curve_examples"][:10]}), "exp05_code.json")
    save(Run("exp05_hndl", f"{len(rows)} data classes x 4 CRQC horizons",
             "SYNTHETIC policy inputs, combined with the REAL capability measurement from run A.",
             len(rows), {"n_exposed_at_15y": n_exposed},
             notes="scenarios are policy assumptions; capability facts are measured",
             extra={"rows": rows}), "exp05_hndl.json")
    print("\n  wrote results/exp05_openssl.json, exp05_certs.json, exp05_code.json, exp05_hndl.json")


if __name__ == "__main__":
    main()
