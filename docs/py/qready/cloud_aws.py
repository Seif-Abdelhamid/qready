"""Read-only AWS discovery through the AWS CLI: what is deployed, not what a Terraform file says.

    qready scan --aws [--aws-region us-east-1] [--aws-profile qready-readonly]

Only these AWS CLI calls are ever made (an allowlist; anything else raises), all read-only "describe/list" APIs:

    elbv2 describe-load-balancers / describe-listeners     TLS listeners and their security policy
    kms list-keys / describe-key                           key specs (RSA, ECC, ML-DSA, symmetric)
    acm list-certificates (all key types) / describe-certificate
    cloudfront list-distributions                          viewer minimum TLS version

Minimum IAM permissions: elasticloadbalancing:DescribeLoadBalancers, elasticloadbalancing:DescribeListeners,
kms:ListKeys, kms:DescribeKey, acm:ListCertificates, acm:DescribeCertificate, cloudfront:ListDistributions
(``deploy/aws-readonly-role.tf`` creates exactly that role). No call reads key material, certificate private keys or
secrets, and nothing is modified. Credentials come from the AWS CLI's own chain (profile, SSO, environment, or a
role assumed by GitHub OIDC); qready never stores or prints them.

``acm list-certificates`` returns only RSA_2048 certificates unless key types are requested explicitly, so every
key type is requested. Classification reuses the rules of :mod:`qready.iac`, so a deployed listener and the same
listener in Terraform get the same finding.
"""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404 - fixed argument lists from an allowlist, no shell
from collections.abc import Callable

from .algorithms import classify_group, classify_symmetric
from .codescan import Usage
from .findings import Finding
from .iac import _ACM_ALG, _AWS_LEGACY, _KMS_SPEC, LEGACY_TLS, IacResult, _key

ALLOWED = {
    ("elbv2", "describe-load-balancers"),
    ("elbv2", "describe-listeners"),
    ("kms", "list-keys"),
    ("kms", "describe-key"),
    ("acm", "list-certificates"),
    ("acm", "describe-certificate"),
    ("cloudfront", "list-distributions"),
}
PQ_POLICY = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
ACM_KEY_TYPES = "RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1,EC_secp521r1"
MAX_KEYS = 500

Runner = Callable[[list[str]], dict]


class AwsError(RuntimeError):
    """The AWS CLI failed (missing, not signed in, or access denied)."""


def cli_runner(region: str = "", profile: str = "", aws: str = "aws", timeout: int = 120) -> Runner:
    """Run one allowlisted AWS CLI call and return its JSON."""
    exe = shutil.which(aws)
    if not exe:
        raise AwsError("the AWS CLI (aws) is not installed")

    def run(args: list[str]) -> dict:
        if tuple(args[:2]) not in ALLOWED:
            raise AwsError(f"refusing AWS call outside the read-only allowlist: {' '.join(args[:2])}")
        cmd = [exe, *args, "--output", "json", "--no-cli-pager"]
        if region:
            cmd += ["--region", region]
        if profile:
            cmd += ["--profile", profile]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)  # nosec B603
        if res.returncode != 0:
            raise AwsError(f"aws {' '.join(args[:2])} failed: {res.stderr.strip()[:300]}")
        return json.loads(res.stdout or "{}")

    return run


def _use(res: IacResult, where: str, algo, api: str, note: str, conf: str = "confirmed") -> None:
    res.usages.append(Usage(where, 0, "aws", api, algo, note, conf))


def scan_aws(run: Runner, region_label: str = "") -> IacResult:
    """Inventory one account/region through ``run`` (an allowlisted AWS CLI runner)."""
    res = IacResult()
    prefix = f"aws:{region_label}/" if region_label else "aws:"

    def call(args: list[str]) -> dict | None:
        try:
            return run(args)
        except AwsError as exc:  # access denied on one service must not hide the others
            res.unresolved.append({"resource": prefix + args[0], "attribute": args[1], "location": prefix + args[0],
                                   "value": str(exc)[:200]})  # fmt: skip
            return None

    # load balancer listeners
    lbs = call(["elbv2", "describe-load-balancers"]) or {}
    for lb in lbs.get("LoadBalancers", []):
        listeners = call(["elbv2", "describe-listeners", "--load-balancer-arn", lb["LoadBalancerArn"]]) or {}
        for ls in listeners.get("Listeners", []):
            if ls.get("Protocol") not in ("HTTPS", "TLS"):
                continue
            where = f"{prefix}elbv2/{lb.get('LoadBalancerName', '?')}:{ls.get('Port')}"
            policy = ls.get("SslPolicy", "")
            if "PQ" in policy.split("-"):
                _use(res, where, classify_group("X25519MLKEM768"), f"ssl_policy {policy}", "deployed listener", "inferred")
                res.findings.append(
                    Finding(
                        "P3",
                        "aws",
                        where,
                        "listener",
                        f"deployed {policy}: hybrid ML-KEM key exchange offered; clients must support it",
                    )
                )
            else:
                res.findings.append(
                    Finding(
                        "P1",
                        "aws",
                        where,
                        "listener",
                        f"deployed {policy or 'no policy'}: no post-quantum key exchange; consider {PQ_POLICY}",
                    )
                )
            if policy and _AWS_LEGACY.search(policy):
                res.findings.append(
                    Finding("P0", "aws", where, "listener", f"deployed {policy} allows TLS 1.0/1.1; {LEGACY_TLS}")
                )
    # KMS keys
    keys = (call(["kms", "list-keys"]) or {}).get("Keys", [])
    for k in keys[:MAX_KEYS]:
        meta = (call(["kms", "describe-key", "--key-id", k["KeyId"]]) or {}).get("KeyMetadata", {})
        spec = meta.get("KeySpec") or meta.get("CustomerMasterKeySpec") or ""
        if not spec or meta.get("KeyState") == "PendingDeletion":
            continue
        where = f"{prefix}kms/{k['KeyId']}"
        note = f"KMS {meta.get('KeyManager', '?')} key, {meta.get('KeyUsage', '?')}"
        if spec in _KMS_SPEC:
            _use(res, where, _key(*_KMS_SPEC[spec]), f"KeySpec {spec}", note)
        elif spec == "SYMMETRIC_DEFAULT":
            _use(res, where, classify_symmetric("aes"), f"KeySpec {spec}", note)
    if len(keys) > MAX_KEYS:
        res.unresolved.append({"resource": prefix + "kms", "attribute": "keys", "location": prefix + "kms",
                               "value": f"{len(keys)} keys; only the first {MAX_KEYS} were described"})  # fmt: skip
    # ACM certificates (all key types: the API's default is RSA_2048 only)
    certs = call(["acm", "list-certificates", "--includes", f"keyTypes={ACM_KEY_TYPES}"]) or {}
    for c in certs.get("CertificateSummaryList", []):
        d = (call(["acm", "describe-certificate", "--certificate-arn", c["CertificateArn"]]) or {}).get("Certificate", {})
        alg = d.get("KeyAlgorithm", "").replace("-", "_")  # describe-certificate says RSA-2048, EC-prime256v1
        where = f"{prefix}acm/{d.get('DomainName', c.get('DomainName', '?'))}"
        if alg in _ACM_ALG:
            in_use = "in use" if d.get("InUseBy") else "not attached"
            _use(
                res,
                where,
                _key(*_ACM_ALG[alg]),
                f"KeyAlgorithm {alg}",
                f"ACM certificate, {in_use}, expires {d.get('NotAfter', '?')}",
            )
    # CloudFront
    dists = ((call(["cloudfront", "list-distributions"]) or {}).get("DistributionList") or {}).get("Items", [])
    for dist in dists:
        mpv = (dist.get("ViewerCertificate") or {}).get("MinimumProtocolVersion", "")
        if mpv in ("SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016"):
            msg = f"deployed MinimumProtocolVersion {mpv} allows TLS older than 1.2; {LEGACY_TLS}"
            res.findings.append(Finding("P0", "aws", f"{prefix}cloudfront/{dist.get('Id')}", "distribution", msg))
    return res


def aws_findings(res: IacResult) -> list[Finding]:
    """Configuration findings plus one key-algorithm finding per deployed key or certificate (source ``aws``)."""
    from dataclasses import replace

    from .findings import code_findings

    keys = [u for u in res.usages if not u.api.startswith("ssl_policy")]
    return res.findings + [replace(f, source="aws", location=f.location.removesuffix(":0")) for f in code_findings(keys)]
