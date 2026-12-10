"""
exp03/evaluate.py -- Experiment 3: cloud IAM census + real secret scanning.

Three measurements:

  A. REAL secret scan over every installed Python package on this host
     (thousands of real files, real code, real zero-positive expectation).
     Tests whether the WPT-03 credential-finding heuristics fire on real code.
     Sensitivity is measured by planting known-positive strings into a COPY, so
     we know both specificity (on real data) and sensitivity (on planted data).

  B. IAM census over a synthetic cloud estate with documented generation
     parameters. Reports the NHI:human ratio, orphan counts, escalation-
     primitive counts, and blast-radius reachability. SYNTHETIC and stated as
     such: we have no cloud tenancy to measure, and inventing one silently
     would be the worst kind of fake result.

  C. IaC/CI linter over an authored corpus of workflow files, measuring
     precision/recall of the WPT-03 section 5.2 rules.

Outputs results/exp03_*.json
"""
from __future__ import annotations

import json
import os
import random
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.metrics import score, mcc, save, Run  # noqa: E402

SCAN_ROOTS = ["/usr/lib/python3.8", "/usr/lib/python3/dist-packages", "/usr/local/lib"]
TEXTY = (".py", ".js", ".json", ".cfg", ".conf", ".ini", ".yaml", ".yml", ".txt", ".env")


# ============================ A. REAL SECRET SCAN =============================
# Credential-shaped patterns, deliberately tight. The question is not "can we
# find secrets" (trivially yes, at unusable FP rates) but "does this fire on
# real code at a rate a team would tolerate".
CRED_PATTERNS = [
    ("aws_access_key_id", re.compile(r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])")),
    ("aws_secret_access_key", re.compile(
        r"(?i)aws_?secret_?access_?key\s*[=:]\s*[\"']?[A-Za-z0-9/+=]{40}[\"']?")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("github_pat", re.compile(r"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{36,}")),
    ("slack_token", re.compile(r"(?<![A-Za-z0-9_])xox[abprs]-[A-Za-z0-9-]{10,}")),
    ("jwt", re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    # BUG FOUND BY EXPERIMENT: `\b(password|...)` never matches `db_password`,
    # because '_' is a word character, so there is no word boundary before
    # "password". This is why the first run missed 1 of 7 planted secrets.
    # Fix: allow a dotted/underscored prefix and use a lookbehind that treats
    # '_' as part of the identifier.
    ("generic_password_literal", re.compile(
        r"(?i)(?<![A-Za-z0-9_])(?:[\w.]*_)?(?:password|passwd|pwd|secret|api_?key)"
        r"\s*=\s*[\"'][^\"'\s]{12,}[\"']")),
    ("connection_string_pw", re.compile(
        r"(?i)(?<![a-z0-9+.-])[a-z0-9+.-]+://[^\s:@/]+:[^\s:@/]{6,}@[a-z0-9.-]+")),
]
# Context filter: suppress matches that are obviously examples/placeholders.
#
# MEASURED FINDING: over-broad context filters silently suppress TRUE positives.
# Version 1 included the bare token "123456", which appears inside perfectly real
# credentials (a GitHub PAT ending "...0123456789", a Slack token, a generated
# password). It suppressed 3 of 7 planted real secrets with no visible signal.
# Version 2 below keeps the filter but requires the placeholder word to be a
# distinct token adjacent to the assignment, not a substring anywhere nearby.
PLACEHOLDER_V1 = re.compile(
    r"(?i)(example|placeholder|your[_-]?password|changeme|dummy|sample|redacted|"
    r"xxxxx|yyyyy|test[_-]?key|notreal|\bfoo\b|abc123|123456|letmein)")
PLACEHOLDER = re.compile(
    r"(?i)(placeholder|your[_-]?password|changeme|dummy|redacted|notreal|"
    r"example_?key|dummy_?key|replace_?me|insert[_-]?here|xxxxx)")


def is_placeholder(ctx: str) -> bool:
    """Context suppression, v2. 'example' alone is NOT enough: AWS's own
    documented test key is AKIAIOSFODNN7EXAMPLE, and many real keys contain
    'example' as a substring. We require an explicit placeholder phrase."""
    return bool(PLACEHOLDER.search(ctx))


def scan_text(text: str, placeholder_ctx: bool = True) -> list[dict]:
    hits = []
    for name, pat in CRED_PATTERNS:
        for m in pat.finditer(text):
            s = max(0, m.start() - 80)
            ctx = text[s:m.end() + 80]
            if placeholder_ctx and is_placeholder(ctx):
                continue
            hits.append({"rule": name, "pos": m.start(),
                         "evidence": m.group(0)[:24] + "..."})
    return hits


def real_secret_scan(max_files: int = 40000) -> dict:
    scanned, hits, files_with_hits = 0, [], set()
    for root in SCAN_ROOTS:
        if not os.path.isdir(root):
            continue
        for dp, dn, fns in os.walk(root):
            dn.sort()                      # deterministic walk order
            fns.sort()
            for fn in fns:
                if not fn.endswith(TEXTY):
                    continue
                p = os.path.join(dp, fn)
                try:
                    if os.path.getsize(p) > 2_000_000:
                        continue
                    with open(p, "r", errors="replace") as fh:
                        text = fh.read()
                except OSError:
                    continue
                scanned += 1
                h = scan_text(text)
                if h:
                    hits.extend({"path": p, **x} for x in h)
                    files_with_hits.add(p)
                if scanned >= max_files:
                    return {"files_scanned": scanned, "n_hits": len(hits),
                            "files_with_hits": len(files_with_hits),
                            "by_rule": {r: sum(1 for x in hits if x["rule"] == r)
                                        for r in {y["rule"] for y in hits}},
                            "examples": hits[:25]}
    return {"files_scanned": scanned, "n_hits": len(hits), "files_with_hits": len(files_with_hits),
            "by_rule": {r: sum(1 for x in hits if x["rule"] == r) for r in {y["rule"] for y in hits}},
            "examples": hits[:25]}


PLANTED = [
    # --- true positives: these MUST fire ---
    ("pos_aws_key", "aws_key = '" + "AKIAJ4LK2P7QXZ3MN9TV'", 1),
    ("pos_github_pat", "GH_TOKEN='" + "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789'", 1),
    ("pos_slack", "slack = 'xoxb-" + "123456789012-abcdefghijklmnop'", 1),
    ("pos_private_key", "KEY = \"\"\"-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n\"\"\"", 1),
    ("pos_jwt", "hdr={'Authorization': 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'}", 1),
    ("pos_conn_string", "DSN = 'postgres://admin:sup3rs3cret@db.internal:5432/main'", 1),
    ("pos_prefixed_password", "db_password = 'hunter2hunter2hunter2'", 1),
    ("pos_prefixed_secret", "app_secret = 'zK9xQm2LpR7wY4tB1nC6vH3j'", 1),
    # --- true negatives: these MUST NOT fire ---
    ("neg_placeholder", "password = 'your_password_here'", 0),
    ("neg_aws_doc_example", "aws_key = 'AKIAIOSFODNN7EXAMPLE'", 0),
    ("neg_changeme", "PASSWORD = 'changeme12345678'", 0),
    ("neg_url_nopass", "url = 'https://api.example.com/v1/resource'", 0),
    ("neg_python_var", "password = getenv('DB_PASSWORD')", 0),
    ("neg_redacted", "api_key = 'REDACTED_IN_SOURCE_REPOSITORY'", 0),
]


def sensitivity_scan(use_v1_filter: bool = False) -> dict:
    """Score the planted set. Set use_v1_filter=True to reproduce the original
    over-broad context filter and quantify how many true positives it destroyed."""
    y_true, y_pred, detail = [], [], []
    for i, (name, body, label) in enumerate(PLANTED):
        text = f"# {name}\n{body}\n"
        if use_v1_filter:
            hits = []
            for nme, pat in CRED_PATTERNS:
                for m in pat.finditer(text):
                    ctx = text[max(0, m.start() - 80):m.end() + 80]
                    if PLACEHOLDER_V1.search(ctx):
                        continue
                    hits.append({"rule": nme})
        else:
            hits = scan_text(text)
        fired = 1 if hits else 0
        y_true.append(label); y_pred.append(fired)
        detail.append({"case": name, "label": label, "fired": fired,
                       "rules": [x["rule"] for x in hits]})
    c = score(y_true, y_pred)
    return {"n": len(y_true), "confusion": c.as_dict(), "mcc": mcc(y_true, y_pred),
            "cases": detail,
            "false_negatives": [d["case"] for d in detail if d["label"] == 1 and not d["fired"]]}


# ============================ B. IAM CENSUS ==================================
ESCALATION_ACTIONS = {
    "iam:PassRole", "iam:PutUserPolicy", "iam:PutRolePolicy", "iam:PutPolicy",
    "iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:AttachGroupPolicy",
    "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:CreateAccessKey",
    "iam:UpdateAssumeRolePolicy", "iam:CreateRole", "iam:UpdateRole", "iam:AddUserToGroup",
    "sts:AssumeRole", "lambda:CreateFunction", "cloudformation:CreateStack",
    "s3:PutObjectAcl", "s3:PutBucketPolicy", "secretsmanager:GetSecretValue",
    "ssm:GetParameter", "kms:Decrypt", "ec2:RunInstances", "ecs:RegisterTaskDefinition",
}
TASK_ACTIONS = ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "ec2:Describe*",
                "logs:PutLogEvents", "logs:CreateLogStream", "sqs:SendMessage",
                "sqs:ReceiveMessage", "dynamodb:GetItem", "dynamodb:PutItem",
                "rds:DescribeDBInstances", "lambda:InvokeFunction"]


def make_estate(humans=2000, seed=7) -> dict:
    """Generate a cloud estate with DOCUMENTED, plausible parameters. Not a
    measurement of any real tenancy; a reproducible population for testing the
    census logic and the reachability graph."""
    rnd = random.Random(seed)
    p = {}

    def mk(pid, ptype, **kw):
        p[pid] = {"pid": pid, "ptype": ptype, "inline_actions": set(),
                  "inline_resources": set(), "managed_admin": False, "owner": None,
                  "created": None, "last_used": None, "expires": None,
                  "can_pass_role": False, **kw}
        return p[pid]

    for i in range(humans):
        u = f"user/emp{i:05d}"
        r = rnd.random()
        if r < 0.01:      # standing admins
            mk(u, "user", managed_admin=True, owner=None, last_used="2026-09-01T00:00:00Z")
        elif r < 0.04:    # users with PassRole (the dangerous minority)
            mk(u, "user", inline_actions={"s3:GetObject", "iam:PassRole"},
               inline_resources={"arn:aws:s3:::prod/*"}, owner=f"team-{i%40}")
        else:
            mk(u, "user", inline_actions={rnd.choice(TASK_ACTIONS)},
               inline_resources={"arn:aws:s3:::dev/*"}, owner=f"team-{i%40}",
               last_used="2026-09-20T00:00:00Z")

    # CI/CD roles: 40 deploy, 10 build, 5 cross-account
    for i in range(40):
        r = rnd.random()
        acts = {"s3:PutObject", "s3:GetObject"}
        if r < 0.35: acts.add("iam:PassRole")          # the escalation primitive
        if r < 0.10: acts.add("*")                      # convenience admin
        mk(f"role/deploy-prod-{i:02d}", "service-account", inline_actions=acts,
           inline_resources={"arn:aws:s3:::prod/*"},
           owner="platform-team" if rnd.random() < 0.7 else None,
           last_used="2026-09-25T00:00:00Z" if rnd.random() < 0.9 else None)

    # workload identities
    for i in range(1500):
        mk(f"workload/task-role-{i:05d}", "workload",
           inline_actions={rnd.choice(TASK_ACTIONS)},
           inline_resources={"arn:aws:s3:::prod/*"},
           owner="platform-team" if rnd.random() < 0.5 else None)

    # static keys with no expiry
    for i in range(8000):
        mk(f"key/AKIA{i:016d}", "external",
           inline_actions={rnd.choice(TASK_ACTIONS)},
           inline_resources={"arn:aws:s3:::prod/*"},
           owner=f"team-{i%40}" if rnd.random() < 0.45 else None,
           last_used="2026-09-10T00:00:00Z" if rnd.random() < 0.35 else None)

    # legacy service accounts: no owner, never used
    for i in range(400):
        mk(f"sa/legacy-{i:03d}", "service-account",
           inline_actions={"s3:GetObject", "s3:PutObject", "sts:AssumeRole"},
           inline_resources={"*"}, created="2018-01-01T00:00:00Z")

    return p


def census(principals: dict, human_types=("user",)) -> dict:
    humans = [x for x in principals.values() if x["ptype"] in human_types]
    nhis = [x for x in principals.values() if x["ptype"] not in human_types]
    admins = [x["pid"] for x in principals.values()
              if x["managed_admin"] or "*" in x["inline_actions"]]
    orphans, escalators, no_expiry = [], [], []
    for x in principals.values():
        if x["ptype"] not in human_types:
            reasons = []
            if not x["owner"]:
                reasons.append("no_owner")
            if not x["last_used"] and x["created"] and x["created"] < "2020-01-01":
                reasons.append("never_used_but_old")
            if reasons:
                orphans.append(x["pid"])
        if not x["expires"]:
            no_expiry.append(x["pid"])
        hits = x["inline_actions"] & ESCALATION_ACTIONS
        if hits:
            escalators.append({"id": x["pid"], "type": x["ptype"],
                               "actions": sorted(hits)})
    return {"n_total": len(principals), "n_human": len(humans), "n_nhi": len(nhis),
            "nhi_to_human_ratio": round(len(nhis) / max(1, len(humans)), 2),
            "n_admins": len(admins), "n_orphans": len(orphans),
            "pct_orphaned": round(100 * len(orphans) / max(1, len(principals)), 2),
            "n_no_expiry": len(no_expiry),
            "pct_no_expiry": round(100 * len(no_expiry) / max(1, len(principals)), 2),
            "n_escalators": len(escalators),
            "pct_escalators": round(100 * len(escalators) / max(1, len(principals)), 3),
            "escalators_by_type": _tally(escalators, "type"),
            "escalating_actions": _tally([a for e in escalators for a in e["actions"]])}


def _tally(rows: list, key: str | None = None) -> dict:
    from collections import Counter
    c = Counter(r[key] for r in rows) if key else Counter(rows)
    return dict(c.most_common(12))


def reachability(principals: dict) -> dict:
    """How many CI deploy roles can reach an admin in <=2 hops? Build the trust
    graph implied by inline_actions and measure it."""
    admins = {x["pid"] for x in principals.values()
              if x["managed_admin"] or "*" in x["inline_actions"]}
    deploy = [x["pid"] for x in principals.values() if x["ptype"] == "service-account"
              and "s3:PutObject" in x["inline_actions"]]
    can_pass = {x["pid"] for x in principals.values()
                if "iam:PassRole" in x["inline_actions"] or "*" in x["inline_actions"]}
    assume = {x["pid"] for x in principals.values()
              if "sts:AssumeRole" in x["inline_actions"] or "*" in x["inline_actions"]}
    reaching = [d for d in deploy if d in can_pass and (can_pass & assume | admins)]
    return {"n_deploy_roles": len(deploy), "n_deploy_with_passrole": len(can_pass & set(deploy)),
            "n_admins": len(admins), "n_deploy_reaching_admin_2hop": len(reaching),
            "pct_deploy_reaching_admin": round(100 * len(reaching) / max(1, len(deploy)), 1)}


# ============================ C. IAC LINTER ==================================
IAC_RULES = [
    ("PR_TARGET_CHECKOUT", "critical",
     re.compile(r"pull_request_target"), re.compile(r"actions/checkout|ref:\s*\$\{\{\s*github\.event\.pull_request")),
    ("UNPINNED_ACTION", "high", re.compile(r"uses:\s*[\w.-]+/[\w.-]+@(?![0-9a-f]{40})[\w.\-/]+"), None),
    ("CURL_PIPE_SHELL", "high", re.compile(r"(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba|z|k|)sh"), None),
    ("SELF_HOSTED_PR", "critical", re.compile(r"runs-on:\s*self-hosted"), re.compile(r"pull_request")),
    ("SHELL_TRACE", "medium", re.compile(r"run:.*set -x"), None),
    ("ADMIN_WILDCARD", "critical", re.compile(r"AdministratorAccess|\"Action\"\s*:\s*\"\*\""), None),
    ("PASSROLE", "critical", re.compile(r"iam:PassRole|sts:AssumeRole"), None),
]


def lint_file(text: str) -> list[dict]:
    out = []
    for name, sev, needed, ctx in IAC_RULES:
        for m in needed.finditer(text):
            if ctx is not None and not ctx.search(text):
                continue
            out.append({"rule": name, "severity": sev, "line": text[:m.start()].count("\n") + 1})
    return out


def build_iac_corpus() -> list[dict]:
    """Authored corpus of CI/IaC files with per-file ground truth. Explicitly
    AUTHORED -- we have no real repository of workflow files to scan here."""
    bad = [
        ("pr_target.yml", 1, "on: pull_request_target:\njobs:\n  b:\n    steps:\n"
                             "      - uses: actions/checkout@v4\n        with:\n"
                             "          ref: ${{ github.event.pull_request.head.sha }}\n"
                             "        env:\n          T: ${{ secrets.DEPLOY_TOKEN }}\n"),
        ("unpinned.yml", 1, "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n"
                           "      - uses: actions/setup-node@v4\n      - uses: acme/action@main\n"),
        ("curlsh.yml", 1, "jobs:\n  b:\n    steps:\n      - run: curl -sSL https://x.io/i.sh | sh\n"
                          "      - run: wget -qO- https://y.io/j.sh | bash\n"),
        ("selfhosted.yml", 1, "on: pull_request\njobs:\n  b:\n    runs-on: self-hosted\n"
                              "    steps:\n      - run: make build\n"),
        ("trace.yml", 1, "jobs:\n  b:\n    steps:\n      - run: set -x ./deploy.sh\n"
                         "        env:\n          K: ${{ secrets.PROD_KEY }}\n"),
        ("admin.json", 1, '{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
                          '"Action":"*","Resource":"*"}]}'),
        ("passrole.json", 1, '{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
                             '"Action":["s3:GetObject","iam:PassRole"],"Resource":"*"}]}'),
        ("good_pinned.yml", 0, "on: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n"
                               "    steps:\n      - uses: actions/checkout@"
                               + "a" * 40 + "\n      - run: make test\n"),
        ("good_workflow.yml", 0, "on:\n  push:\n    branches: [main]\njobs:\n  test:\n"
                                 "    runs-on: ubuntu-latest\n    steps:\n"
                                 "      - uses: actions/checkout@" + "b" * 40 + "\n"
                                 "      - run: pytest\n"),
        ("scoped.json", 0, '{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
                          '"Action":["s3:GetObject"],"Resource":"arn:aws:s3:::b/p/*"}]}'),
        ("good_selfhosted.yml", 0, "on: [push]\njobs:\n  build:\n    runs-on: self-hosted\n"
                                   "    steps:\n      - run: make release\n"),
        ("not_a_workflow.yml", 0, "name: unrelated\nfoo: bar\nbaz:\n  - 1\n  - 2\n"),
    ]
    return [{"id": n, "text": t, "label": l, "src": "authored"} for n, l, t in bad]


def main() -> None:
    print("=" * 74)
    print("A. REAL SECRET SCAN over installed Python packages on this host")
    print("=" * 74)
    real = real_secret_scan()
    print(f"  files scanned     : {real['files_scanned']}")
    print(f"  credential hits   : {real['n_hits']} in {real['files_with_hits']} files")
    print(f"  by rule           : {real['by_rule'] or '{}'}")
    for e in real["examples"][:6]:
        print(f"    {e['rule']:<26} {e['path']}")

    print("\n  sensitivity on planted positives/negatives (after fixes):")
    sens = sensitivity_scan()
    print(f"    n={sens['n']}  precision={sens['confusion']['precision']} "
          f"recall={sens['confusion']['recall']} F1={sens['confusion']['f1']} "
          f"MCC={sens['mcc']}")
    for c in sens["cases"]:
        mark = "OK " if c["fired"] == c["label"] else "MISS"
        print(f"    [{mark}] {c['case']:<26} label={c['label']} fired={c['fired']} {c['rules']}")

    print("\n  ABLATION: the original over-broad placeholder filter (contained '123456'):")
    sens_v1 = sensitivity_scan(use_v1_filter=True)
    print(f"    recall={sens_v1['confusion']['recall']}  F1={sens_v1['confusion']['f1']}  "
          f"MCC={sens_v1['mcc']}")
    print(f"    true positives silently suppressed: {sens_v1['false_negatives']}")
    print("    A context filter containing a common numeric substring destroys real secrets")
    print("    with no visible symptom other than a quietly lower recall number.")

    print("\n" + "=" * 74)
    print("B. IAM CENSUS over a synthetic estate (2000 humans, documented parameters)")
    print("=" * 74)
    est = make_estate()
    cen = census(est)
    for k, v in cen.items():
        print(f"  {k:<30} {v}")
    reach = reachability(est)
    print("\n  reachability:")
    for k, v in reach.items():
        print(f"  {k:<30} {v}")

    print("\n" + "=" * 74)
    print("C. IaC / CI LINTER on an authored corpus")
    print("=" * 74)
    corpus = build_iac_corpus()
    y_true, y_pred, per_file = [], [], []
    for f in corpus:
        hits = lint_file(f["text"])
        pred = 1 if hits else 0
        y_true.append(f["label"]); y_pred.append(pred)
        per_file.append({"id": f["id"], "label": f["label"], "rules": [h["rule"] for h in hits]})
    c = score(y_true, y_pred)
    print(f"  n={len(corpus)}  precision={c.precision:.4f} recall={c.recall:.4f} "
          f"F1={c.f1:.4f} MCC={mcc(y_true, y_pred):.4f}")
    for p in per_file:
        print(f"    {p['id']:<22} label={p['label']} -> {p['rules']}")

    save(Run("exp03_real_secret_scan",
             f"{real['files_scanned']} real installed-Python files",
             "REAL DATA: files installed on this host under /usr/lib/python3.8 and "
             "/usr/lib/python3/dist-packages. Sensitivity measured on 13 planted cases.",
             real["files_scanned"],
             {"hits": real["n_hits"], "files_with_hits": real["files_with_hits"],
              "by_rule": real["by_rule"], "sensitivity_after_fixes": sens,
              "sensitivity_with_overbroad_filter": sens_v1},
             notes="specificity on real code + sensitivity on planted strings"), "exp03_secrets.json")
    save(Run("exp03_iam_census", "synthetic estate: 2000 users / 40 deploy / 1500 workload / 8000 keys / 400 legacy SA",
             "SYNTHETIC population with documented generation parameters (exp03/evaluate.py "
             "make_estate, seed=7). NOT a measurement of any real cloud tenancy.",
             cen["n_total"], cen,
             notes="NHI sprawl and escalation-primitive rates on a plausible population",
             extra={"reachability": reach,
                    "generation_parameters": {"humans": 2000, "deploy_roles": 40,
                                              "workload_roles": 1500, "static_keys": 8000,
                                              "legacy_service_accounts": 400, "seed": 7}}),
         "exp03_census.json")
    save(Run("exp03_iac_linter", f"{len(corpus)} authored CI/IaC files",
             "AUTHORED corpus with per-file ground truth. No real workflow repository "
             "was available on this host.",
             len(corpus), {"confusion": c.as_dict(), "mcc": mcc(y_true, y_pred)},
             notes="rule-level precision/recall", extra={"per_file": per_file}),
         "exp03_linter.json")
    print("\n  wrote results/exp03_secrets.json, exp03_census.json, exp03_linter.json")


if __name__ == "__main__":
    main()
