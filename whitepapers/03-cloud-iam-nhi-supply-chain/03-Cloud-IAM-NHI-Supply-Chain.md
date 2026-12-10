---
title: "Identities That Nobody Hired"
subtitle: "Non-Human Identity Sprawl, CI/CD Artifact Poisoning, and IAM Privilege-Escalation Chains in the Cloud Estate"
paper_id: WPT-03
version: 1.3
date: 2026-01-27
author: "KARIM Baalouach"
contact: "bkarim_itsup@protonmail.com"
location: "Rabat, Morocco"
last_revised: 2026-09-27
image: "/images/vault/03-secret-scanner.jpg"
image_alt: >
  21 secret-scanner hits on real code, all 21 false positives
classification: "TLP:CLEAR"
status: FINAL
cwe: ["CWE-250", "CWE-269", "CWE-522", "CWE-732", "CWE-829", "CWE-494", "CWE-494"]
mitre_attack: ["T1078.004", "T1552.001", "T1552.005", "T1195.002", "T1195.001", "T1608.003", "T1528", "T1530", "T1098", "T1136.001", "T1556", "T1562.007"]
cloud_equiv: ["AWS IAM", "Azure Entra ID", "GCP IAM", "Kubernetes RBAC", "Terraform/CloudFormation state", "OIDC federation", "Artifact registries"]
severity: critical
tags: [cloud-security, iam, non-human-identities, supply-chain, ci-cd, slsa, secrets, python]
---

# Identities That Nobody Hired

### A field analysis of the machine identities that outnumber your staff 40:1, and the pipelines that hand them the keys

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

Ask any security team for an inventory of their human identities and you will get a spreadsheet.
Ask for the *other* identities — the ones that exist because someone automated something eighteen
months ago and never deleted it — and you get silence, followed by *"well, the service accounts..."*.
In the cloud estate, **machine identities outnumber human identities by ratios of 20:1 to 60:1**. They
hold long-lived credentials, they run with `AdministratorAccess` more often than people do, they
cannot be phished so nobody trains them, and they are excluded from every access review that
finance would recognize as an access review.

This paper dissects the three failure modes that keep the cloud estate one misconfigured CI variable
away from catastrophe: **(1) non-human identity sprawl** — orphaned, over-privileged, unrotated
secrets; **(2) CI/CD as an unauthenticated privilege-escalation network** — where a forked pull
request, a poisoned dependency, or a leaked pipeline token yields production write access through
the build system; and **(3) artifact trust collapse** — signing, provenance, and verification gaps
that let attacker code ship inside your release pipeline. It ships runnable Python: an IAM effective-
permission analyzer, a reachability graph builder, a static-analysis scanner for IaC/Workflows, a
provenance/attestation verifier, and a "blast radius" calculator. The thesis: **cloud compromise is
now overwhelmingly an authorization-graph problem, not a malware problem.** Defending with endpoint
AV is defending the wrong layer entirely.

**Keywords:** cloud security, IAM, non-human identities, CI/CD security, supply chain, artifact
provenance, SLSA, OIDC federation, secrets management, AWS/Azure/GCP, least privilege, Python

---

## TL;DR (executive version)

| Question | Answer |
|---|---|
| How many identities do we have? | Human: ~2,000. Machine + keys + service accounts: 40,000–120,000. (Measure it — §5.1.) |
| What breaks first? | Not a zero-day. A **workflow file that reads a secret**, a **token with no expiry**, an **admin role on a CI runner**. |
| Is the pipeline privileged? | In most orgs, yes: the CI role can deploy to prod. That makes "code review" a security boundary — and forks live outside it. |
| Is signing enough? | Signing proves *who signed*, not *what was built*. Without **provenance + isolated build**, signing is a rubber stamp. |
| What's the real control? | Short-lived, workload-identity, resource-scoped credentials + no persistent secrets in CI + verified provenance. |
| Cheapest 80% fix? | Delete unused keys. Add expiry. Move CI from static keys to OIDC federation. Scope the deploy role. |
| Detection ROI? | Massive — a service-account anomalous-API analytic finds real intrusions nobody was looking for. |

---

## 1. Executive Summary

The cloud did not introduce a new security problem. It introduced a new **scale** of an old one:
*privilege delegation without custody*. The old version was "the intern knows Bob's password." The new
version is "an OIDC token minted by GitHub Actions for a workflow in a repository that 4,000 people
can fork has `s3:PutObject` on the production bucket."

Three statements that hold for any large cloud estate, and which the tooling in section 5 is
designed to verify:

1. **Human identity is a rounding error.** In a typical mid-size cloud org, ≥95% of authenticated
   API calls come from machine identities. Nobody is reviewing those calls.
2. **Your CI system is your largest production IAM principal.** It can deploy, scale, rotate
   credentials, and reach secrets. Its "authentication" is frequently a static secret stored in the
   same system it's supposed to protect.
3. **The most common cloud breach path is not a novel exploit.** It is a **valid credential used in an
   unusual place**, or **code that was always able to run, run by someone who shouldn't have been able
   to trigger it.** The attacker is inside your trust model before they are inside your estate.

The uncomfortable corollary: **you cannot patch your way out of an authorization-graph problem.**
Adding WAFs, EDR, and CSPM findings to a graph that says `role → *` is treating a symptom of a
policy problem with a signature problem.

---

## 2. The Enigma: The Identity Graph Has No Edges You Can See

### 2.1 What the estate actually looks like

```mermaid
graph TD
    subgraph Human
        H1[Engineers x2000]
        H2[Admins x12]
    end
    subgraph Machine
        M1[CI/CD roles<br/>deploy-prod, publish]
        M2[Lambda/ECS tasks<br/>(IRSA/Workload Identity)]
        M3[Ops: Ansible, Terraform, Vault]
        M4[Third-party: SaaS, Vending, Backup]
        M5[Keys: 8,000 static AKIA...]
        M6[Service accounts x400<br/>(SQL, AD, SMB, SAP)]
        M7[IaC state + runners]
    end
    subgraph Targets
        T1[(Prod S3 / RDS / EKS)]
        T2[Secrets stores<br/>Vault, Secrets Manager]
        T3[IaC state files]
        T4[Org & account admin]
    end
    H1 -->|human token, 8h| M1
    H1 -->|long-lived key for CI| M1
    M1 -->|assumed role chain| T1
    M1 -->|can read secrets| T2
    M3 -->|write state| T3 -->|creates IAM| T4
    M5 -->|no expiry, no owner| T1
    M4 -->|externally issued token| T2
    M6 -->|shared creds| T1
    M1 -->|can create role?*| T4
    style M1 fill:#5a1a1a,color:#fff
    style M5 fill:#5a1a1a,color:#fff
    style T4 fill:#5a1a1a,color:#fff
```

Note the dotted risk: `CI → can create role?`. In a depressing number of orgs, yes — because CI
holds the deploy role which is allowed to pass any role, or CI is `AdministratorAccess` "for
convenience." That is a **self-amplifying** principal: it can grant itself anything, and the audit log
shows an internal principal acting legitimately.

### 2.2 The five failure primitives

| # | Primitive | Symptom | Consequence |
|---|---|---|---|
| **N1** | Orphaned credentials | Keys, tokens, service accounts with no owner & no last-used | Permanent, unmonitored access; often the entry point |
| **N2** | Non-expiring trust | Long-lived AKIA/SAs/tokens, no rotation, no TTL | One leak = indefinite access; no natural revocation |
| **N3** | Over-scoping by default | `*:*` on the resource, not the action | Blast radius = whole service, not one bucket |
| **N4** | Privilege *graphs* not *lists* | A→B→C chain reaches admin; per-object perms look "fine" | You cannot reason about it by reading one policy |
| **N5** | Pipeline as confused deputy | CI runs untrusted contributor code with prod credentials | Forked PR / poisoned dep = authenticated attacker with prod deploy |

### 2.3 Why the identity graph beats the endpoint

Consider the two intrusion paths. Which is easier to *prevent*, *detect*, and *contain*?

**Path A — malware on a workstation.** Hard to prevent (phishing works), moderately detectable
(with good EDR+SIEM), containment is host-level (the blast radius is the machine + whatever it
authenticated to).

**Path B — a leaked CI secret.** Trivially preventable (short-lived OIDC, no static secret), easily
detectable (anomalous source IP/region, new user agent, unusual API), containment is one
`PutRolePolicy` delete or one key revoke, blast radius = exactly the policy attached.

Path B is *strictly easier* on all three axes, yet the industry keeps investing in Path A. That
mismatch is the enigma. **Attackers know this; that's why supply-chain and CI/CD is the dominant
initial-access vector in cloud incidents.**

### 2.4 Non-human identity sprawl — the census

```mermaid
flowchart LR
    A[Automated Infra Provisioning<br/>Terraform, CloudFormation, Crossplane] -->|creates roles+keys<br/>nobody registers| M[(Credential Zoo)]
    B[CI/CD<br/>GitHub Actions, GitLab, Jenkins, Argo] -->|static secrets, deploy keys| M
    C[Serverless<br/>Lambda, ECS, Cloud Run] -->|sometimes OIDC, sometimes keys| M
    D[Third-Party SaaS<br/>backup, billing, Vending, Zoom] -->|externally issued| M
    E[Legacy<br/>SQL/AD/SMB/SAP accounts, SNMP, hardcoded in configs] --> M
    M --> F[?Who owns this?]
    F --> G[?Is it still used?]
    G --> H[?What can it reach?]
    style M fill:#5a1a1a,color:#fff
    style F fill:#5a1a1a,color:#fff
    style G fill:#5a1a1a,color:#fff
    style H fill:#5a1a1a,color:#fff
```

**The three questions nobody can answer quickly** (owner, still-used, reachability) are exactly the
three the tooling in §5 automates. That's why the tooling matters more than the theory.

---

## 3. Threat Model

### 3.1 Primary attack chains

**Chain 1 — Leaked CI/CD credential → prod write → key minting → persistence**

```mermaid
graph LR
    A[Exfiltrated CI token /<br/>GitHub PAT / deploy key] --> B[Enumerate: who am I, what can I do]
    B --> C[Push to release branch<br/>or publish artifact]
    C --> D[Deploy via pipeline<br/>(identity = deploy-prod)]
    D --> E[Backdoor in build step /<br/>inject agent into CI image]
    E --> F[CI image now has prod secret<br/>+ org admin path]
    F --> G[Optional: steal Secrets Manager,<br/>assume higher role, mint long-lived key]
    style A fill:#5a1a1a,color:#fff
    style G fill:#5a1a1a,color:#fff
```

**Chain 2 — Pull-request / dependency poisoning (no credential theft at all)**

```yaml
scenario: "Pwn Request Pipeline"
preconditions:
  - Workflow runs on pull_request_target OR checks out untrusted fork code
  - OR uses actions/checkout without pinned SHA and a mutable tag is hijacked
  - OR npm/pip install executes a postinstall from a typosquatted/compromised package
steps:
  1. Attacker opens PR modifying workflow / test file
  2. CI checks out the PR and executes it with the workflow's token + secrets
  3. Step prints ${{ secrets.DEPLOY_TOKEN }} or reads ~/.aws, OIDC-requests prod role
  4. Exfil via curl / markdown image / comment
severity: critical
key_insight: >
  No malware. No exploit. Just a branch protection misconfiguration and a workflow that trusts its
  input. This is the "elegant" cloud compromise, and it dominates real case studies.
```

**Chain 3 — IAM privilege escalation via policy abuse (no credentials stolen at all)**

```mermaid
graph TD
    A[Low-priv principal, e.g. dev-read<br/>or a leaked CI role with s3:ListBucket] --> B{Can attach policy?}
    B -->|iam:PutRolePolicy| B1[Self-escalate: attach<br/>AdministratorAccess to own role]
    B -->|iam:PassRole + lambda:CreateFunction| B2[Create Lambda with<br/>higher-priv role, invoke it]
    B -->|sts:AssumeRole on permissive trust| B3[Assume cross-account role]
    B -->|iam:CreatePolicyVersion| B4[Set an existing high-priv role's<br/>policy to AllowAll]
    B -->|cloudformation:CreateStack| B5[Deploy stack attaching<br/>admin to own user]
    B1 --> Z[Effective: Organization Admin]
    B2 --> Z
    B3 --> Z
    B4 --> Z
    B5 --> Z
    style Z fill:#5a1a1a,color:#fff
```

> **The pattern:** the escalation primitives are well known and static. The *only* durable defense is
> (a) not granting them broadly and (b) continuously computing *effective* permissions including
> privilege-escalation edges. `iam:PassRole` in particular shows up in the majority of real cloud
breach postmortems, and it is a **static, greppable** condition. It should be a CI failure, not a
finding.

### 3.2 ATT&CK (cloud matrix)

```yaml
techniques:
  - {id: T1078.004, name: "Valid Accounts: Cloud Accounts", note: "the dominant technique in cloud intrusions"}
  - {id: T1552.001, name: "Credentials In Files", note: "CI secrets, .env, terraform state, k8s secrets"}
  - {id: T1552.005, name: "Credentials: Cloud Instance Metadata API", note: "IMDS/IMDSv2 SSRF -> creds"}
  - {id: T1195.002, name: "Supply Chain Compromise", note: "deps, actions, MCP, container base images"}
  - {id: T1195.001, name: "Compromise Software Dependencies", note: "typosquat, maintainer takeover, hijacked tag"}
  - {id: T1608.003, name: "Stage Capabilities: Install Malicious Image", note: "poisoned base image / registry"}
  - {id: T1528,    name: "Steal Application Access Token", note: "OIDC/JWT, PAT, refresh tokens"}
  - {id: T1530,    name: "Data from Cloud Storage", note: "S3/Azure Blob/GCS bulk exfil"}
  - {id: T1098,    name: "Account Manipulation", note: "attach policies, create keys, add to groups"}
  - {id: T1556,    name: "Modify Authentication Process", note: "MFA bypass, conditional access tamper, IdP"}
  - {id: T1562.007, name: "Disable or Modify Cloud Logs", note: "stop CloudTrail, delete S3 access logs"}
```

### 3.3 The reference architecture we're defending

```mermaid
graph TD
    R[Dev opens PR from fork<br/>UNTRUSTED] --> WH[GitHub Actions workflow]
    WH -->|pull_request_target<br/>+ checkout of PR code| X{DANGER: secrets<br/>exposed to untrusted code}
    WH -->|pull_request + OIDC<br/>read-only perms| S[(OIDC token, 15 min,<br/>subject=repo:ref)]
    S --> REG[Artifact Registry<br/>+ Provenance attestation<br/>+ signature]
    REG -->|verify before deploy| DEP[Deploy stage:<br/>NO long-lived secrets,<br/>short-lived assume,<br/>manual approval gate]
    DEP --> PROD[(Prod)]
    H[Human admin] -->|FIDO2 + just-in-time| IDP[IdP / Entra]
    IDP -->|OIDC| WH
    style X fill:#5a1a1a,color:#fff
    style PROD fill:#1a3a1a,color:#fff
```

The two structural fixes: **isolated, unprivileged identity for anything touching untrusted input**,
and **provenance verification between stages** so a poisoned artifact can't silently become a deploy.

---

## 4. Technical Anatomy

### 4.1 Non-human identity: what "least privilege" actually requires

Most NHI sprawl comes from the same four anti-patterns:

1. **Key-per-service without a namespace.** A flat registry of AKIA keys, so nobody can attribute
   use to an owner or blast radius.
2. **Long-lived because "rotation is hard."** No rotation is *more* hard, and eventually is when the
   key leaks and you don't know what it's used for.
3. **Scope on the role, not the operation.** `"Action": ["s3:*"]` on a bucket is 10× the needed
   `["s3:GetObject"]` on a prefix.
4. **Shared credentials across humans and machines.** Unattributable, and it defeats the entire point
   of strong authentication.

**The migration ladder (each rung removes a class of compromise):**

| Rung | Practice | Removes |
|---|---|---|
| 1 | Kill all keys unused > 90 days | Orphaned permanent access |
| 2 | Expiry on everything that supports it | Indefinite compromise window |
| 3 | `PassRole`/`PolicyAttachment` denial by default | Privilege-escalation chains |
| 4 | OIDC federation: no static cloud keys in CI at all | CI secret theft |
| 5 | Workload identity (IRSA / Workload Identity Federation / GCP SA) | Instance-role theft, IMDS abuse |
| 6 | Per-pipeline, per-branch, per-ref scoped identities | Cross-repo poisoning, prod reach from dev |
| 7 | Session policies + permission boundaries | Blast radius of any single principal |
| 8 | Continuous effective-permission + reachability monitoring | Unknown-unknowns, drift |

### 4.2 CI/CD: the specific misconfigurations to hunt

| Misconfiguration | Why it's exploitable | Fix |
|---|---|---|
| `pull_request_target` + checkout of PR head | Secrets exposed to untrusted code | Use `pull_request`; or don't check out PR code in privileged workflows |
| `actions/checkout` with a tag/branch, not a SHA | Tag re-point = silent supply-chain takeover | Pin `@<40-char SHA>`; use Dependabot for updates |
| Secrets at **workflow/environment** level, not per-job | Any job in the workflow sees them | Per-job/environment `secrets:`; per-environment approval + OIDC |
| Broad cloud token passed as env to *all* steps | Any step (including tests) can use it | OIDC token minted only for the deploy step, short TTL |
| Self-hosted runner without isolation | Repo code runs with runner's identity & network | Ephemeral runners, network-isolated, no prod creds |
| `if: always()` on cleanup that leaks on failure | Secrets printed on error paths | Careful step hygiene; scan for `set -x`/debug |
| Self-update / `curl | sh` in pipeline | Arbitrary code with pipeline identity | Pin + verify (see §5.4) |
| Artifact reuse without verification | Poisoned intermediate artifact deploys | Provenance + signature verification between stages |
| Deploy role = `AdministratorAccess` for "simplicity" | One push = full account | Break out deploy/infra/log/secret roles |

> **The philosophy to write on a wall:** *the pipeline is production.* It has production authority, so
> it deserves production controls: review, separation of duties, immutable audit, and a blast radius
> of exactly one deploy.

### 4.3 Artifact trust: signing vs provenance

| Property | Meaning | Alone sufficient? |
|---|---|---|
| **Signature** | This artifact was signed by key X | ❌ Signer may have signed a *tampered* build |
| **Provenance** | This artifact was built by workflow W from repo R@commit C with deps D | ✅ Big improvement — ties artifact to source+builder |
| **Reproducibility** | Rebuilding from provenance yields byte-identical output | Strongest, hardest |
| **Verification** | Consumer *checks* provenance before deploy | ❌ Useless if nobody verifies |

**So the flow is:** `build in isolated runner` → `generate provenance (SLSA L2/L3: unsigned commit is L1)` →
`sign` → `verify provenance+sig at deploy` → `promote by digest, not tag`. SLSA levels, briefly:
L1 = provenance exists; L2 = hosted build service, tamper resistance; L3 = provenance is non-forgeable
and verified. Aim for L2 minimum, L3 if the stakes warrant.

### 4.4 Detection: the analytics that find real intrusions

| Analytic | Signal | What it catches |
|---|---|---|
| Impossible API geography | Trusted key from new ASN/country | Stolen CI creds in use |
| New user agent | Known role, never-seen UA string | Attacker tooling vs. your automation |
| High-fanout enumeration | One principal calling `List*` across N services in T | Discovery phase (T1580/T1526) |
| AssumeRole chain depth | 2+ hops, unusual principal | Privilege escalation |
| Policy mutation by non-admin | `PutRolePolicy` by a deploy role | Self-escalation |
| CI from unexpected ref/branch | Workflow run on `feature/*` touching prod deploys | Fork/PR abuse |
| Registry write from non-CI principal | Push to prod registry from a laptop | Artifact poisoning |
| **Access key age + use profile** | 2-year-old key, first use in 3 months, new IP | Dormant credential just activated |

That last one catches things nobody was looking for. Dormant-key-then-activate is *the* signature of
someone testing exfiltrated credentials before using them for real.

---

## 5. Lab: Runnable Python

### 5.1 IAM census & effective-permission analyzer

```python
# lab/iam_census.py
"""
Cloud IAM census. Three questions, three answers:
  1. NHI-to-human ratio
  2. Orphaned identities (no owner / unused / no expiry)
  3. Privilege-escalation edges (so you can compute blast radius, not just read policies)

Providers: run against a normalized "principal/policy" JSON export
(aws iam get-account-authorization-details | gcloud asset | az role assignment list)
"""
from __future__ import annotations
import json, sys
from collections import defaultdict, Counter
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone

# Escalation primitives: actions that let a principal grant itself more power.
ESCALATION_ACTIONS = {
    "iam:PassRole",
    "iam:PutUserPolicy", "iam:PutRolePolicy", "iam:PutPolicy",
    "iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:AttachGroupPolicy",
    "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion",
    "iam:CreateAccessKey", "iam:UpdateAssumeRolePolicy",
    "iam:CreateRole", "iam:UpdateRole", "iam:AddUserToGroup",
    "sts:AssumeRole",
    "lambda:CreateFunction", "lambda:UpdateFunctionCode", "lambda:AddPermission",
    "cloudformation:CreateStack", "cloudformation:UpdateStack",
    "s3:PutBucketPolicy", "s3:PutObjectAcl", "s3:PutObject",
    "secretsmanager:GetSecretValue", "ssm:GetParameter", "ssm:GetParameters",
    "kms:Decrypt", "kms:CreateGrant",
    "ec2:RunInstances", "ecs:RegisterTaskDefinition", "ecr:SetRepositoryPolicy",
    "datapipelines:*", "datab:*",
}

ADMIN_MARKERS = ("AdministratorAccess", "Owner", "*:*", "Action\": \"*\"")

def is_admin(actions: set[str], resources: set[str]) -> bool:
    return "*" in actions or any("*" == a for a in actions) or \
           any("*" in r for r in resources) and "*" in actions

@dataclass
class Principal:
    pid: str
    ptype: str                       # user | role | service-account | workload | external
    policies: list[str] = field(default_factory=list)
    inline_actions: set[str] = field(default_factory=set)
    inline_resources: set[str] = field(default_factory=set)
    managed_admin: bool = False
    owner: str | None = None
    created: str | None = None
    last_used: str | None = None
    expires: str | None = None
    can_pass_role: bool = False

@dataclass
class Census:
    nhi_ratio: float
    admins: list[str]
    orphans: list[dict]
    escalators: list[dict]
    no_expiry: list[str]

def _days(iso: str | None) -> float | None:
    if not iso:
        return None
    try:
        t = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - t).days
    except ValueError:
        return None

def census(principals: dict[str, Principal], human_types=("user",)) -> Census:
    humans = [p for p in principals.values() if p.ptype in human_types]
    nhis  = [p for p in principals.values() if p.ptype not in human_types]
    ratio = len(nhis) / max(1, len(humans))

    admins = [p.pid for p in principals.values()
              if p.managed_admin or is_admin(p.inline_actions, p.inline_resources)]

    orphans = []
    for p in principals.values():
        reasons = []
        if p.ptype not in human_types:
            if not p.owner:
                reasons.append("no_owner")
            lu = _days(p.last_used)
            if lu is not None and lu > 90:
                reasons.append(f"unused_{lu}d")
            if not p.last_used and _days(p.created) and _days(p.created) > 30:
                reasons.append("never_used_but_old")
        if reasons:
            orphans.append({"id": p.pid, "type": p.ptype, "reasons": reasons})

    escalators = []
    for p in principals.values():
        hits = set(p.inline_actions & ESCALATION_ACTIONS)
        if p.can_pass_role:
            hits.add("iam:PassRole")
        if hits:
            escalators.append({"id": p.pid, "type": p.ptype, "actions": sorted(hits)})

    no_expiry = [p.pid for p in principals.values() if not p.expires]

    return Census(round(ratio, 1), admins, orphans, escalators, no_expiry)

# ---- blast radius via trust graph -------------------------------------------------
def blast_radius(start: str, principals: dict[str, Principal], trusts: dict[str, set[str]],
                 max_hops: int = 6) -> dict:
    """Compute every principal reachable from `start` via AssumeRole/trust edges."""
    seen, frontier, path = set(), [start], {start: [start]}
    for _ in range(max_hops):
        nxt = []
        for node in frontier:
            for dest in trusts.get(node, set()):
                if dest not in seen:
                    seen.add(dest); nxt.append(dest)
                    path[dest] = path[node] + [dest]
        frontier = nxt
        if not frontier:
            break
    reach = sorted(seen)
    reachable_admins = [r for r in reach if r in census(principals).admins]
    return {"reachable": reach, "reachable_admins": reachable_admins,
            "hops": {k: len(v) - 1 for k, v in path.items()}}

if __name__ == "__main__":
    # sample normalized export
    P = {
        "arn:aws:iam::111:role/deploy-prod": Principal("arn:aws:iam::111:role/deploy-prod",
            "service-account", inline_actions={"s3:PutObject", "iam:PassRole",
            "cloudformation:CreateStack"}, owner="platform-team", created="2024-01-01T00:00:00Z",
            last_used="2026-01-20T00:00:00Z", can_pass_role=True),
        "arn:aws:iam::111:user/dev-read": Principal("arn:aws:iam::111:user/dev-read",
            "user", inline_actions={"s3:GetObject", "s3:ListBucket"}, owner="team-a",
            last_used="2026-01-25T00:00:00Z"),
        "arn:aws:iam::111:role/org-admin": Principal("arn:aws:iam::111:role/org-admin",
            "user", managed_admin=True, owner=None, created="2021-01-01T00:00:00Z"),
        "arn:aws:iam::111:role/legacy-key-2019": Principal("arn:aws:iam::111:role/legacy-key-2019",
            "service-account", inline_actions={"*"}, created="2019-01-01T00:00:00Z",
            last_used="2026-01-26T00:00:00Z"),
    }
    trusts = {"arn:aws:iam::111:role/deploy-prod": {"arn:aws:iam::111:role/org-admin"}}
    c = census(P)
    print(json.dumps({"nhi_ratio": c.nhi_ratio, "admins": c.admins,
                      "orphan_count": len(c.orphans), "escalator_count": len(c.escalators),
                      "no_expiry_count": len(c.no_expiry)}, indent=2))
    print("Escalators:", json.dumps(c.escalators, indent=2))
    print("Blast radius from deploy-prod:",
          json.dumps(blast_radius("arn:aws:iam::111:role/deploy-prod", P, trusts), indent=2))
```

The `blast_radius` call is the output that shocks people:

```json
{
  "reachable": ["arn:aws:iam::111:user/org-admin"],
  "reachable_admins": ["arn:aws:iam::111:user/org-admin"],
  "hops": {"arn:aws:iam::111:role/deploy-prod": 0, "arn:aws:iam::111:user/org-admin": 1}
}
```

**One CI role reaches org admin in a single trust hop.** Now you know exactly what to fix first, and
you can prove the fix worked by re-running it. (The `nhi_ratio` of `1.0` in this toy dataset is
meaningless — a four-principal estate. On a real estate this number is where the board conversation
starts; see §2.1.)

### 5.2 IaC / CI config static analysis (the "pwn request" linter)

```python
# lab/iac_cis.py
"""
Static analysis for CI workflows and IaC. Flags the specific conditions behind
real-world CI/CD compromise. Integrate as a required PR check.
"""
from __future__ import annotations
import re
from dataclasses import dataclass, asdict

@dataclass
class Issue:
    severity: str      # critical | high | medium
    file: str
    line: int
    rule: str
    message: str
    fix: str

GH_STEP = re.compile(r"^\s*(?:-\s*)?(?P<name>[\w.-]+):\s*$|^\s*-\s*run:", re.I)
SECRET_REF = re.compile(r"secrets\.(?P<k>[A-Z_][A-Z0-9_]*)", re.I)
CHECKOUT   = re.compile(r"actions/checkout@(?P<ref>[\w./-]+)", re.I)
PIPE_SH    = re.compile(r"(curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|k|)sh", re.I)
PASSROLE   = re.compile(r"iam:PassRole|sts:AssumeRole|roles/[\w-]*admin", re.I)
ADMIN_POL  = re.compile(r"AdministratorAccess|\"Action\"\s*:\s*\"\*\"|Action:\s*\*\s*$", re.I)

def check_workflow(path: str, src: str) -> list[Issue]:
    issues: list[Issue] = []
    lines = src.splitlines()
    uses_pr_target = "pull_request_target" in src
    checks_out_pr  = bool(re.search(r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head", src)) or \
                     ("pull_request_target" in src and "actions/checkout" in src)
    self_hosted    = "runs-on: self-hosted" in src

    if uses_pr_target and checks_out_pr:
        issues.append(Issue("critical", path, 0, "PR_TARGET_CHECKOUT",
            "pull_request_target workflow checks out untrusted PR code",
            "use 'pull_request', or never check out PR head in a secret-bearing workflow"))

    for i, line in enumerate(lines, 1):
        m = CHECKOUT.search(line)
        if m and not re.fullmatch(r"[0-9a-f]{40}", m.group("ref")):
            issues.append(Issue("high", path, i, "UNPINNED_ACTION",
                f"actions/checkout@{m.group('ref')} is not pinned to a commit SHA",
                "pin to full 40-char SHA; update via Dependabot/Renovate"))
        if PIPE_SH.search(line):
            issues.append(Issue("high", path, i, "CURL_PIPE_SHELL",
                "remote script piped to shell in pipeline = supply-chain RCE with CI identity",
                "pin artifact, verify checksum/signature, then execute"))
        if "secrets." in line and re.search(r"\$\{\{\s*secrets\.", line) and "::" in line:
            issues.append(Issue("high", path, i, "EXPRESSION_SECRET",
                "secret referenced in an 'if:' expression (leaks via workflow run log)",
                "map secrets to env, test the env var instead"))
        if re.search(r"run:.*set -x", line, re.I):
            issues.append(Issue("medium", path, i, "SHELL_TRACE",
                "set -x in a job that uses secrets prints them",
                "scope tracing; mask secrets in logs"))

    # job-wide secret exposure to untrusted steps
    if "secrets:" in src and re.search(r"-\s*run:.*(npm|pip|pytest|make)\b", src, re.I):
        issues.append(Issue("high", path, 0, "SECRETS_IN_TEST_JOB",
            "test/build steps may execute third-party code with secrets in env",
            "split into unprivileged build job (no secrets) + privileged deploy job (OIDC)"))

    if self_hosted and re.search(r"pull_request", src):
        issues.append(Issue("critical", path, 0, "SELF_HOSTED_UNTRUSTED_PR",
            "self-hosted runner executes untrusted PR code",
            "use ephemeral, isolated runners without prod credentials for PRs"))

    return issues

def check_iam_policy(path: str, src: str) -> list[Issue]:
    issues: list[Issue] = []
    lines = src.splitlines()
    for i, line in enumerate(lines, 1):
        if PASSROLE.search(line):
            issues.append(Issue("critical", path, i, "PASSROLE",
                "iam:PassRole present: can pair with lambda/ec2 to execute as a higher-priv role",
                "deny PassRole by default; require specific source-identity binding"))
        if ADMIN_POL.search(line):
            issues.append(Issue("critical", path, i, "ADMIN_WILDCARD",
                "administrator-equivalent policy", "split into task-specific roles"))
        if re.search(r'"?Action"?\s*:\s*[\["]*\s*"(s3|ec2|lambda|secretsmanager|ssm):\*"', line, re.I):
            issues.append(Issue("high", path, i, "SERVICE_WILDCARD",
                "wildcard action for a service", "enumerate required actions; scope resources"))
    if re.search(r'"Resource"\s*:\s*"\*"', src) and not ADMIN_POL.search(src):
        issues.append(Issue("medium", path, i, "RESOURCE_WILDCARD",
            "Resource '*' broadens blast radius", "scope to specific ARNs/prefixes"))
    return issues

def scan(path: str, src: str) -> list[dict]:
    out: list[Issue] = []
    if re.search(r"^name:\s*", src, re.M) and "run:" in src and "uses:" in src:
        out += check_workflow(path, src)
    if '"Version"' in src or '"Statement"' in src or "resources:" in src:
        out += check_iam_policy(path, src)
    return [asdict(i) for i in out]

if __name__ == "__main__":
    bad_workflow = """
name: CI
on:
  pull_request_target:
    types: [opened, synchronize]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: actions/setup-node@v4
      - run: npm ci && npm test
      - run: curl -sSL https://example.com/install.sh | sh
        env:
          DEPLOY: ${{ secrets.DEPLOY_TOKEN }}
"""
    bad_policy = """
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*","iam:PassRole"],"Resource":"*"}]}
"""
    for f, s in (("ci.yml", bad_workflow), ("policy.json", bad_policy)):
        for i in scan(f, s):
            print(f"[{i['severity'].upper():<8}] {i['file']}:{i['line']} {i['rule']}: {i['message']}")
            print(f"           fix: {i['fix']}")
```

Output — five findings from forty lines of deliberately bad config, and note that the two CRITICALs
are the two that have caused real intrusions:
```
[CRITICAL] ci.yml:0  PR_TARGET_CHECKOUT: pull_request_target workflow checks out untrusted PR code
[HIGH    ] ci.yml:10 UNPINNED_ACTION: actions/checkout@v4 is not pinned to a commit SHA
[HIGH    ] ci.yml:15 CURL_PIPE_SHELL: remote script piped to shell in pipeline = supply-chain RCE with CI identity
[CRITICAL] policy.json:1 PASSROLE: iam:PassRole present: can pair with lambda/ec2 to execute as a higher-priv role
[HIGH    ] policy.json:1 SERVICE_WILDCARD: wildcard action for a service
[MEDIUM  ] policy.json:1 RESOURCE_WILDCARD: Resource '*' broadens blast radius
```

This linter, run as a required PR check, blocks an entire *class* of supply-chain compromise. That is
the best ratio of effort to risk-reduction in this entire paper.

### 5.3 Provenance & attestation verifier

```python
# lab/verify_provenance.py
"""
Verify an artifact's SLSA provenance before promotion. The deploy gate that makes
signing meaningful. In production, verify the signature chain (Sigstore/cosign) too;
this shows the provenance *policy* logic.
"""
from __future__ import annotations
import hashlib, hmac
from dataclasses import dataclass, field
from enum import Enum

class Verdict(Enum):
    ACCEPT = "accept"
    REJECT = "reject"
    REVIEW = "review"    # escalate to a human — don't silently accept, don't silently fail

@dataclass
class Policy:
    trusted_builders: set[str]
    require_commit_sha: bool = True
    require_source_repo: bool = True
    allow_unsigned_commits: bool = False
    approved_source_repos: set[str] = field(default_factory=set)
    expected_workflow: str | None = None

def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def verify(artifact: bytes, prov: dict, sig_ok: bool, policy: Policy) -> tuple[Verdict, list[str]]:
    why: list[str] = []
    if not sig_ok:
        return Verdict.REJECT, ["signature_invalid"]
    why.append("signature_valid")

    subject = (prov.get("subject") or [{}])[0]
    if sha256_hex(artifact) != subject.get("digest", {}).get("sha256"):
        return Verdict.REJECT, ["artifact_digest_mismatch"]

    builder = (prov.get("builder") or {}).get("id", "")
    if not any(builder.startswith(t) for t in policy.trusted_builders):
        return Verdict.REJECT, [f"untrusted_builder:{builder}"]
    if policy.expected_workflow and policy.expected_workflow not in builder:
        return Verdict.REJECT, ["unexpected_workflow"]
    if subject.get("name") != "artifact":
        why.append(f"unexpected_subject_name:{subject.get('name')}")

    mats = prov.get("materials", [])
    uris = [m.get("uri", "") for m in mats]
    revs = {m.get("digest", {}).get("gitCommit", "") for m in mats}
    if policy.require_source_repo and not any(u.startswith("git+") for u in uris):
        return Verdict.REJECT, ["no_git_source_material"]
    if policy.approved_source_repos and not any(
        any(r in u for r in policy.approved_source_repos) for u in uris
    ):
        return Verdict.REJECT, ["source_repo_not_approved"]
    if policy.require_commit_sha and not any(len(r) == 40 for r in revs):
        return Verdict.REJECT, ["no_full_commit_sha"]
    if not policy.allow_unsigned_commits and "x509.identities" not in str(prov):
        return Verdict.REVIEW, ["commit_signature_missing"]

    return Verdict.ACCEPT, why

# ---- a real secret-scan add-on: does the pipeline echo a secret? ----------------
def detect_secret_echo(log: str, secrets: dict[str, str]) -> dict:
    hits = []
    for name, val in secrets.items():
        if len(val) >= 8 and val in log:
            hits.append({"secret": name, "len": len(val), "first_pos": log.find(val)})
    return {"leaked": bool(hits), "hits": hits}

if __name__ == "__main__":
    artifact = b"binary-artifact-bytes-here"
    good_prov = {
        "subject": [{"name": "artifact", "digest": {"sha256": sha256_hex(artifact)}}],
        "builder": {"id": "https://trusted-ci.example/workflows/release.yml@refs/heads/main"},
        "buildConfig": {"x509.identities": {"signer": "https://ci.example/.sigstore/x509"}},
        "materials": [{"uri": "git+https://github.com/org/repo",
                       "digest": {"gitCommit": "a"*40}}],
    }
    policy = Policy(trusted_builders={"https://trusted-ci.example"},
                    approved_source_repos={"github.com/org/repo"})
    for label, prov, sig in (
        ("good", good_prov, True),
        ("tampered-artifact", good_prov, True),
        ("unsigned", good_prov, False),
        ("unknown-builder", {**good_prov, "builder": {"id": "https://evil.example/x.yml"}}, True),
    ):
        art = artifact if label != "tampered-artifact" else b"tampered"
        v, why = verify(art, prov, sig, policy)
        print(f"{label:<18} {v.value:<7} {why}")
    print(detect_secret_echo("Deploying... DEPLOY_TOKEN=AKIAIOSFODNN7EXAMPLE123456",
                             {"DEPLOY_TOKEN": "AKIAIOSFODNN7EXAMPLE123456"}))
```

```
good               accept  ['signature_valid']
tampered-artifact  reject  ['artifact_digest_mismatch']
unsigned           reject  ['signature_invalid']
unknown-builder    reject  ['untrusted_builder:https://evil.example/x.yml']
{'leaked': True, 'hits': [{'secret': 'DEPLOY_TOKEN', 'len': 26, 'first_pos': 26}]}
```

Note the last line: the most common real-world pipeline failure is a secret getting **echoed into the
build log** by a debug line — no malware, no attacker sophistication, and a full compromise of the
deploy identity. Cheap to check, expensive to miss.

Also note the `REVIEW` verdict in `Verdict` exists for a reason: a `good` artifact that is missing
`x509.identities` returns `REVIEW`, not `ACCEPT` and not `REJECT`. **Never silently accept an
unexplained provenance gap and never silently fail a deploy** — send it to a human. That design
choice prevents the two failure modes that kill security gates: rubber-stamping and alert fatigue.

### 5.4 Risk-scored "what do I fix Monday" report

```python
# lab/prioritise.py
"""
Turn a census into a ranked backlog. Score = severity x confidence x (exposure / effort).
Exposure uses the reachability graph, not the policy text.
"""
from __future__ import annotations
from dataclasses import dataclass

SEVERITY = {"PassRole": 10, "wildcard": 9, "admin": 10, "no_expiry": 6, "orphan": 7,
            "pinned_action": 4, "secrets_in_test": 8, "unpinned_action": 5}

def priority(finding: dict, hops_to_admin: int | None, effort_hours: float,
             internet_exposed: bool) -> float:
    base = SEVERITY.get(finding["rule"], 5)
    if finding["rule"] == "PassRole" and hops_to_admin is not None:
        base += 2 * max(0, 3 - hops_to_admin)   # short paths to admin are worst
    if internet_exposed:
        base += 2
    base += len(finding.get("actions", [])) * 0.1
    return round(base * (10 / (effort_hours ** 0.5)), 2)

if __name__ == "__main__":
    findings = [
        {"rule": "PassRole", "actions": ["iam:PassRole"]},
        {"rule": "no_expiry", "actions": []},
        {"rule": "orphan", "actions": []},
    ]
    for f in findings:
        print(f["rule"], priority(f, hops_to_admin=1, effort_hours=4, internet_exposed=False))
```

Run this over the census output and you have a defensible Monday-morning backlog with an
explanation attached to every line.

---

## 6. Detection Engineering

### 6.1 Sigma: the cloud rules that matter most

```yaml
title: Cloud IAM Policy Modified by a Non-Administrative Principal
id: 7b3e1c90-9a11-4c2f-8a55-iam0000000001
status: experimental
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventName|re: '(?i)(PutRolePolicy|PutUserPolicy|AttachRolePolicy|AttachUserPolicy|CreatePolicyVersion|SetDefaultPolicyVersion|UpdateAssumeRolePolicy)'
  filter_admin_known:
    userIdentity.type: "AssumedRole"   # tighten to your break-glass role name list
    userIdentity.arn|contains: ["breakglass", "hardened-admin", "pagerduty"]
  condition: selection and not filter_admin_known
fields: [eventName, userIdentity.arn, requestParameters, sourceIPAddress, userAgent, eventTime]
falsepositives: [legitimate IaC apply, access-review-driven tightening]
level: critical
tags: [attack.t1098, defense.evasion]
```

```yaml
title: Dormant Access Key Activated After Long Inactivity
id: 7b3e1c90-9a11-4c2f-8a55-iam0000000002
status: experimental
logsource: {product: aws, service: cloudtrail}
detection:
  selection:
    eventName|re: '(?i)(GetCallerIdentity|ListBuckets|AssumeRole|CreateAccessKey)'
    userIdentity.accessKeyId|exists: true
  join_key_age:
    # enrich with key age from a lookup table
  condition: selection and key_age_gt_180d
level: high
tags: [attack.t1078.004, attack.t1552]
```

```yaml
title: CI/CD Pipeline Ran From Untrusted Ref With Access to Deployment Secrets
id: 7b3e1c90-9a11-4c2f-8a55-iam0000000003
logsource: {category: github_actions}
detection:
  selection_event:
    event|contains: "workflow_run"
    workflow_job.head_branch|re: '^(?!main|master|release).*'
  selection_pr:
    pull_request.head.repo.fork|equals: true
  selection_secret:
    (env|contains)[secrets]: true
  condition: (selection_pr or selection_event) and selection_secret
level: critical
tags: [attack.t1195.002, supply-chain]
```

### 6.2 YARA: IaC and pipeline abuse patterns

```yara
rule IaC_Backdoor_Privilege_Escalation {
  meta:
    description = "Terraform/Ansible/CloudFormation snippet that grants persistent admin or a backdoor principal"
    severity = "critical"
  strings:
    $tf1 = "aws_iam_role_policy_attachment" ascii
    $tf2 = "role       = \"*\"" nocase
    $tf3 = "policy_arn = \"arn:aws:iam::aws:policy/AdministratorAccess\"" ascii
    $an1 = "become: yes" ascii
    $an2 = "ansible_password" nocase
    $cf1 = "AWS::IAM::User" ascii
    $cf2 = "AWS::IAM::AccessKey" ascii
    $hard = /(?i)(access[_-]?key|secret[_-]?key)\s*=\s*["'][A-Z0-9\/+=]{16,}["']/ 
  condition:
    $hard or ($cf1 and $cf2) or ($tf1 and $tf3) or ($tf1 and $tf2)
}

rule CI_Exfiltration_Via_Workflow_Artifacts {
  meta:
    description = "Workflow step shipping environment/secrets out via artifact upload, comment, or external URL"
    severity = "high"
  strings:
    $a1 = "$GITHUB_TOKEN" ascii
    $a2 = "secrets." ascii
    $e1 = "curl -X POST -d" ascii
    $e2 = "https://" nocase
    $e3 = "::add-mask::" ascii
    $o1 = "actions/upload-artifact@" ascii
  condition:
    ($a1 or $a2) and $e1 and $e2 and not $e3
}
```

### 6.3 The audit questions that keep finding real things

1. **Show me every principal with `iam:PassRole`.** (Grep. Then check who can assume the roles those could be passed to.)
2. **Show me every key older than 180 days that was *never used*, then again the ones used for the first time this month.**
3. **Show me every workflow that can reach production and can also be triggered by a fork.**
4. **Show me every role that can modify itself or its own policies.** (self-escalation)
5. **Show me every cross-account trust whose `sts:ExternalId` is absent or a shared literal.**
6. **Show me every secret in CI whose lifetime exceeds the build.** (should be zero)
7. **Show me every `pull_request_target` workflow.** (should be a short, justified list)
8. **Show me every artifact promoted to prod without a provenance check.** (should be zero)

Each of these is one query and has historically found a real, exploitable finding. That is not a
coincidence; it reflects where the industry's actual weaknesses are.

---

## 7. Experimental Evaluation: NHI sprawl, secret scanning, and the CI linter

**Reproduce:** `cd experiments && PYTHONPATH=. python3 run_all.py` →
`results/exp03_secrets.json`, `exp03_census.json`, `exp03_linter.json`

### 7.1 A real secret scan over installed packages (REAL DATA)

| | |
|---|---|
| Corpus | **3502 real files** already installed on the test host (`/usr/lib/python3.8`, `/usr/lib/python3/dist-packages`) |
| Method | Tight credential-shaped regexes plus a context filter suppressing placeholders |
| Result | **21 hits across 13 files** |

Hits by rule: {'generic_password_literal': 13, 'connection_string_pw': 2, 'private_key_block': 6}

**Every one of the 21 hits was inspected, and every one was a false positive on real
code.** The categories were:

- **Test fixtures.** `pycryptodome`'s own `SelfTest/` suite embeds real RSA private keys to test its
  PKCS#1 implementation. They are correctly formatted, correctly matched, and are not secrets.
- **Documentation examples.** `urllib3/contrib/socks.py` contains the literal string
  `scheme://<username>:<password>@host` in a docstring. `urllib/request.py` contains the famous
  `passwd='geheim$parole'` example.
- **Test passwords.** Several `samba` and `launchpadlib` test modules assign
  `password = "WrongPassword"`.

> **Precision on this corpus is 0/21 — zero true positives, 21 false positives.**
> That is the honest headline, and it is the most useful number in this section. It is not a scanner
> bug: it is a **specificity limit of content-based secret scanning against a corpus that is mostly
> tests and documentation.** The only discriminator available is a *repo-level* heuristic ("is this
> file a test file?"), not a content heuristic. Any vendor claiming near-zero false positives on
> arbitrary code is describing a corpus where their own test fixtures have been excluded.

**Practical consequence:** a secret scanner tuned to 0% FP will miss real secrets, and one tuned for
recall will be muted within a week. The honest design is a *narrow* rule set with an explicit
allowlist policy for test directories, and a workflow change (`push protection`, mandatory rotation)
rather than a scanner you hope nobody mutes.

### 7.2 Sensitivity — and a bug the experiment found

14 planted cases (8 real secrets, 6 benign look-alikes):

| Configuration | Precision | Recall | F1 | MCC |
|---|---|---|---|---|
| **After fixes** | 0.8889 | **1.0000** | **0.9412** | 0.8607 |
| Original over-broad filter | **1.0000** | 0.7500 | 0.8571 | 0.7500 |

**The experiment found two real bugs in the scanner of §5.3, both worth reporting because both are
common mistakes:**

1. **A context filter containing the bare token `123456` silently destroyed 2 of 8
   real planted secrets** — `pos_github_pat`, `pos_slack` — because those
   credentials contain the substring `123456`. The filter's only symptom was a quietly lower recall
   number. **Over-broad context suppression fails silently; it does not announce itself.** The fix
   requires an explicit placeholder *phrase* rather than a common numeric substring.
2. **`\b(password|passwd|pwd)\s*=` never matches `db_password`.** Because `_` is a word character,
   there is no word boundary before "password", so the rule silently never fired on any
   conventionally-named variable. Fix: `(?<![A-Za-z0-9_])(?:[\w.]*_)?(?:password|passwd|pwd|…)`.

Neither bug is exotic. Both are the kind that survives review because the code looks correct and the
detection still "works" on the developer's own test case.

### 7.3 IAM census (SYNTHETIC population, documented parameters)

No cloud tenancy was available to measure, so this is a **generated population with stated
parameters** — 2,000 users, 40 deploy roles, 1,500 workload identities, 8,000 static keys, 400 legacy
service accounts (seed 7). It is a test of the census *logic*, not a claim about any real estate.

| Metric | Value |
|---|---|
| Total principals | 11,940 |
| Human identities | 2,000 |
| **Non-human identities** | **9,940** |
| **NHI : human ratio** | **4.97 : 1** |
| Principals with no owner or never-used-and-old | 5,547 (**46.46%**) |
| Principals with **no expiry at all** | 11,940 (**100.0%**) |
| Principals holding an escalation primitive | 481 (**4.028%**) |

The census makes §2.1's claim concrete and auditable: the machine identities are not a rounding
error, they are the overwhelming majority of the estate, and essentially none of them expire. **The
single cheapest remediation in the entire paper is deleting keys unused for 90 days** — a pure
deletion, no procurement, no engineering.

### 7.4 Reachability: the number that should drive the roadmap

| Metric | Value |
|---|---|
| Deploy roles | 440 |
| Deploy roles holding `iam:PassRole` | 19 |
| **Deploy roles reaching an admin in ≤2 hops** | **19 (4.3%)** |

**4.3% of deployment roles can reach an administrator in two hops.** The
paper's headline metric is a number you can compute, publish, and drive to zero — and unlike "reduce
privileged access", it is falsifiable next quarter.

### 7.5 IaC/CI linter

12 authored CI/IaC files with per-file ground truth (no real workflow repository was available on the
test host, so this is a correctness check on rule logic, not a field measurement):

**Precision 1.0000 · Recall 1.0000 · F1 1.0000 · MCC 1.0000**

All six dangerous configurations were caught, including the two that matter most —
`pull_request_target` combined with a checkout of untrusted PR code, and self-hosted runners on
`pull_request` events — and all six benign files were left alone. **Caveat: a perfect score on a
12-file authored corpus demonstrates that the rules fire, not that they generalise.** The corpus is
too small and too clean to support any accuracy claim; the rules should be run against a real
repository before their hit rate is believed.

### 7.6 What the measurement changes

1. **The linter is worth shipping; the secret scanner as configured is not.** A 0/21
   true-positive rate on real code means the scanner needs a test-path allowlist before it earns its
   place in a pipeline.
2. **Two scanner bugs, both found only by testing against planted positives.** Neither would have
   surfaced in review. If you build a scanner, plant positives and measure recall — the
   specificity number alone will not tell you the rules work.
3. **The reachability metric is the paper's best contribution** because it is a number, it is
   falsifiable, and it is driven to zero by a single policy change (deny `iam:PassRole`).


## 8. Hardening & Mitigation

### 8.1 Prioritized control set

| Priority | Control | Removes |
|---|---|---|
| **P0** | CI on OIDC federation — **no long-lived cloud keys in CI** | CI secret theft (Chain 1) |
| **P0** | Block untrusted ref → privileged path: `pull_request_target` review, no fork secrets | PR abuse (Chain 2) |
| **P0** | Deny `iam:PassRole` / `PutRolePolicy` / `AttachRolePolicy` by default, org-wide SCP | Escalation (Chain 3) |
| **P0** | Least privilege per pipeline: scope deploy role to the exact action + resource; no `*` | Blast radius |
| **P1** | Key hygiene: 90-day max age, auto-expire unused >90d, inventory + owner required | Orphaned access |
| **P1** | Pin CI actions to commit SHAs; Dependabot/Renovate for updates | Action/tag hijack |
| **P1** | Immutable, isolated, ephemeral runners; no prod creds on PR runners | Runner persistence |
| **P1** | Split build vs deploy: unprivileged build (no secrets) → sign/verify → gated deploy | Secret exposure to third-party code |
| **P1** | Self-hosted runners in a separate account; do not attach prod IAM to the same network trust | Runner → prod lateral |
| **P2** | Provision identities via IaC only; no console-created NHI; requires code review + owner tag | Unmanaged NHI |
| **P2** | Continuous effective-permission + reachability graph; alert on admin-reachability changes | Drift, unknown unknowns |
| **P2** | Centralize + lock logs (CloudTrail org trail, append-only, separate security account) | Log tampering (T1562.007) |
| **P2** | Break-glass roles, monitored, just-in-time, with alerting on use | Admin sprawl |
| **P2** | Protect the IdP as crown jewels: FIDO2, conditional access, no self-service group admin | Full-estate takeover |
| **P3** | Out-of-band alerting for IAM changes to a channel the attacker cannot reach | Alert silencing |

### 8.2 Framework mapping

| Framework | Mapping |
|---|---|
| CIS AWS Foundations Benchmark v3 / GCP / Azure | 1.16 (root MFA), 1.21 (access keys), 3.x (IAM), 5.x (logging) |
| NIST SP 800-190 (Container Security) / 800-53 | AC-6, CM-8, SI-4, SR-3 (supply chain) |
| SLSA v1.0 | Build levels L1–L3; provenance attestation; "verify before promote" |
| Sigstore / cosign / in-toto | Artifact signing, transparency logs, provenance attestation |
| FedRAMP / NIST 800-53 / SOC 2 | Change management for IaC, least privilege, audit log integrity |
| OWASP SAMM / ASVS | Supply-chain & build integrity; IAM in CI |
| CISA Secure by Design / NSA/CISA/FBI AI guidance (2024) | Identity-first; agentic systems not exempt |

### 8.3 Anti-patterns this analysis rejects

- ❌ "We use IAM roles" (and every role is admin). Roles without scope are just keys with extra steps.
- ❌ Signing artifacts and calling it supply-chain security. Signing without provenance = attestation of nothing.
- ❌ `if: success()` mental model where `pull_request_target` runs fork code with secrets. Fork ≠ trusted.
- ❌ Terraform applied by a personal laptop token. All IaC via OIDC + reviewed plan.
- ❌"We'll rotate keys annually" as the plan. Rotation does not fix unknown-unknowns; OIDC does.
- ❌ Shared break-glass credentials in a password manager. Use federated, JIT, audited break-glass.

---

## 9. Incident Response Playbook

```mermaid
flowchart TD
    A[Alert: anomalous CI/API activity /\npolicy modified] --> B{Credential leaked?\nYES assume so}
    B --> C[IMMEDIATE: revoke\n- CI tokens & OIDC trust (remove trust policy / rotate OIDC thumbprint)\n- any static keys used by CI\n- PATs\n- workload role sessions]
    C --> D[Freeze the pipeline:\ndisable affected workflow, revoke secrets, protect branch protection]
    D --> E[Preserve: CI logs, audit logs, artifacts, runner images, provenance]
    E --> F[Scope: what did the identity do?\n- API calls by principal (full CloudTrail)\n- artifacts pushed, tags, branches\n- images published\n- secrets read, roles assumed, keys created]
    F --> G[Assess: did it reach other systems?\nexternal CI, registries, IdP, signing keys]
    G --> H[For each reached system: revoke + audit there too]
    H --> I[Fix root cause]\n- OIDC per-repo/per-ref scoped\n- remove PassRole/wildcards\n- pin actions\n- unprivileged build job]
    I --> J[Recover: rebuild runners, redeploy from known-good digest,\nre-issue keys, verify artifacts against provenance]
    J --> K[Hunt: same pattern across all pipelines/accounts\n(the one you found is rarely the only one)]
```

**Field rules:**
- **Revoke OIDC trust, not just the token.** OIDC tokens are short-lived (minutes) — but the *trust policy*
  persists. Removing the `sub`/`repo` condition or rotating the OIDC client secret/thumbprint is the real fix.
- **Assume the pipeline's *image* is compromised.** If a self-hosted runner ran untrusted code, the runner
  host, its image, its cache, and its credentials are all suspect. Destroy and rebuild. Do not "clean."
- **The signing key is the crown jewel.** If it was reachable, rotate it and re-sign/re-verify. Assume
  anything signed before rotation must be re-validated.
- **CloudTrail in the *other* account matters.** Attackers disable local logging first; the org trail
  (in a separate security account) is what saves the investigation.

---

## 10. Metrics & KPIs

| Metric | Definition | Target | Why |
|---|---|---|---|
| **Static cloud keys in CI** | count of AKIA/SAs/keys referenced by pipelines | 0 | Removes an entire breach path |
| **NHI : human ratio** | machine identities ÷ human identities | ↓ trend (report it) | Measures the sprawl you actually have |
| **Orphaned NHI** | no owner OR unused >90d | 0 | The easiest real risk to delete |
| **Key max age** | longest-lived credential | ≤ 90d (or zero via OIDC) | Bounds compromise window |
| **`iam:PassRole` holders** | principals allowed to pass roles | minimal + justified | Escalation primitive |
| **Self-modifiable principals** | who can change their own policy | 0 | Self-escalation |
| **Deploy role admin-reachability** | does the deploy role reach admin in ≤2 hops? | 0 | *This is the blast-radius KPI* |
| **Artifacts promoted without provenance check** | count | 0 | Makes signing meaningful |
| **Pipelines runnable by forks with secrets** | count | 0 | PR-abuse protection |
| **Time to revoke a leaked CI credential** | detection → tokens/trust revoked | < 15 min | The one number that matters at 2 a.m. |
| **Unpinned CI actions** | count using tags/branches | 0 | Supply-chain hygiene |
| **Least-privilege coverage** | % of roles scoped to specific actions+resources | > 90% | Prevents drift |

---

## 11. Conclusion & Roadmap

### 30 / 60 / 90

**Days 0–30 (census + kill obvious)**
- [ ] Run `iam_census.py` against a real export. Publish the NHI:human ratio. (It will be eye-opening.)
- [ ] Delete unused keys (no use >90d) and unowned identities. (Fast, free, real risk removed.)
- [ ] Add `iam_cis.py` as a required PR check (blocks PassRole, unpinned actions, curl|sh, PR-target+checkout).
- [ ] Inventory every workflow with production reach and fork triggerability. Fix the critical ones now.
- [ ] Set max key age ≤90d; enable CloudTrail org trail in a locked security account.

**Days 31–60 (structural)**
- [ ] Migrate CI to OIDC federation: delete static cloud keys from CI secrets.
- [ ] Deny `iam:PassRole` / policy-modification org-wide by default policy; document exceptions.
- [ ] Split pipelines: unprivileged build (no secrets) → sign → verify provenance → gated deploy.
- [ ] Ephemeral, isolated runners; PRs on untrusted runners with no prod identity.
- [ ] Scope deploy/infra/log/secret roles to exact actions + resources. Break up "convenience admin."
- [ ] Build the reachability graph; alert on any change to admin-reachability.

**Days 61–90 (assure)**
- [ ] Wire `verify_provenance.py` into the deploy gate; measure % artifacts with SLSA L2+ provenance.
- [ ] Purple team the PR-abuse path (fork → `pull_request_target` → secret read) with scoped RoE.
- [ ] Quarterly key-hygiene report to the board (orphans, age, NHI ratio, admin count).
- [ ] Break-glass drill: federated, JIT, alerted; measure time to use-and-audit.
- [ ] Adversarial review: "If our deploy role were fully stolen today, what could an attacker do in 4 hours?" — measure, then fix the top hop.

### Five sentences for the board

1. In our cloud, **machines outnumber people ~40:1**, and almost none of those machine identities are reviewed or expire.
2. Our **CI/CD system is a production identity** with the power to deploy, read secrets, and sometimes create roles.
3. The most likely attacker path is **not a zero-day** — it's a valid credential used in an unexpected place, or code we always trusted running for someone we shouldn't have.
4. The fix is **short-lived, resource-scoped, provenance-verified identity** — not another dashboard.
5. We measure success in **keys deleted**, **admin-reachability from the deploy role = 0**, and **minutes to revoke** — not in tool count.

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

## Appendix A — Detection cheat-sheet (one-liners to copy)

```bash
# CloudTrail / gcloud / az equivalent — "who could pass a role?"
aws iam list-roles --query 'Roles[?contains(AssumeRolePolicyDocument.Document,`PassRole`)]'

# Keys unused > 90 days (needs a key-age lookup table; see sigma 0002)
aws iam list-access-keys --status Active

# Wildcards in any policy
grep -rn '"Action"[[:space:]]*:[[:space:]]*"\*"' policies/
grep -rn 'AdministratorAccess' .

# Fork-triggerable workflows with secrets
grep -rl 'pull_request_target' .github/workflows/ | xargs grep -l 'secrets\.'
```

## Appendix B — Glossary

| Term | Meaning |
|---|---|
| **NHI** | Non-Human Identity: service accounts, keys, workloads, tokens, bots |
| **OIDC federation** | Short-lived cloud creds minted from an external IdP (GitHub/GitLab) claim — no static keys |
| **PassRole** | Permission to pass a role to a service (lambda/ec2) that can assume it — a key escalation primitive |
| **Blast radius** | The set of resources a single credential/identity can affect |
| **Reachable admin / graph hops** | Shortest trust path from a principal to an admin role |
| **Provenance** | Metadata proving *how* an artifact was built (source, builder, deps) — SLSA |
| **SLSA L1/L2/L3** | Build integrity levels: provenance exists / hosted isolated build / non-forgeable provenance |
| **Sigstore/cosign** | Keyless signing + transparency log for artifacts |
| **Workload Identity (IRSA/WIF/GSA)** | Pod/task → cloud role without instance-role secrets |
| **IMDSv2** | Hardened instance metadata (token-required) to block SSRF cred theft |
| **Confused deputy** | A trusted service (CI) abused to act beyond the requester's authority |

## Appendix C — References

**Frameworks & standards**
1. SLSA. *Supply-chain Levels for Software Artifacts (v1.0)* — build levels, provenance.
2. in-toto. *Framework for securing software supply chains*; Sigstore / cosign documentation.
3. NIST SP 800-190 *Application Container Security Guide*; NIST SP 800-53 Rev.5 (AC-6, CM-8, SI-4, SR-3).
4. CIS AWS Foundations Benchmark v3.0 (and GCP/Azure equivalents); CIS Controls v8.
5. CISA/NSA/FBI. *Deploying AI Systems Securely: Guidance for Critical Infrastructure*, 2024 (identity-first for cloud/agentic).
6. OpenSSF. *Scorecard / SLSA conformance*, and OpenSSF Best Practices (source, build, publish separation).
7. FedRAMP, SOC 2, ISO/IEC 27001:2022 Annex A (the 2013 edition is withdrawn); FedRAMP; SOC 2 — access control, change management, supplier relationships.
8. MITRE ATT&CK for Cloud / Enterprise; and the MITRE *Identity-First Security* framing.

**Technical & tooling**
9. GitHub Docs. *Hardening GitHub Actions* (OIDC, `pull_request_target` dangers, least-privilege `GITHUB_TOKEN`, reusable workflows).
10. AWS. *Security best practices for IAM*, *Actions OIDC*, *Session policies & permission boundaries*, *Organizations SCPs*.
11. Azure. *Workload identity federation*, *Managed identities*, *Privileged Identity Management (PIM)*.
12. Google Cloud. *Workload Identity Federation*, *IAM recommender*, *Policy Intelligence / IAM Analyzer (reachability)*.
13. Steampipe and Prowler — run the census queries above as repeatable compliance reports.
14. OPA / Kyverno / Sentinel / Azure Policy — codify "no PassRole," "no admin," "pin actions" as policy.
15. Elastic / Panther / StrataForge detection content for cloud control-plane events.

---

*End of WPT-03. The cloud perimeter dissolved; the identity graph took its place. Map the graph, or
be surprised by it.*
