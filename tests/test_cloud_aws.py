"""Read-only AWS inventory: allowlist, classification of deployed resources, partial access, CLI wiring."""

import json

import pytest

from qready import cli
from qready.cloud_aws import ALLOWED, AwsError, aws_findings, cli_runner, scan_aws
from qready.graph import Graph, add_cloud

LB = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/shop/1"
CERT = "arn:aws:acm:us-east-1:111122223333:certificate/abc"
FAKE = {
    ("elbv2", "describe-load-balancers"): {"LoadBalancers": [{"LoadBalancerArn": LB, "LoadBalancerName": "shop"}]},
    ("elbv2", "describe-listeners"): {"Listeners": [
        {"Protocol": "HTTPS", "Port": 443, "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-2021-06"},
        {"Protocol": "HTTPS", "Port": 8443, "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"},
        {"Protocol": "HTTPS", "Port": 9443, "SslPolicy": "ELBSecurityPolicy-TLS-1-0-2015-04"},
        {"Protocol": "HTTP", "Port": 80},
    ]},
    ("kms", "list-keys"): {"Keys": [{"KeyId": "k-rsa"}, {"KeyId": "k-mldsa"}, {"KeyId": "k-aes"}, {"KeyId": "k-gone"}]},
    ("acm", "list-certificates"): {"CertificateSummaryList": [{"CertificateArn": CERT, "DomainName": "shop.example"}]},
    ("acm", "describe-certificate"): {"Certificate": {"DomainName": "shop.example", "KeyAlgorithm": "EC-prime256v1",
                                                      "InUseBy": [LB], "NotAfter": "2027-03-01"}},
    ("cloudfront", "list-distributions"): {"DistributionList": {"Items": [
        {"Id": "E1", "ViewerCertificate": {"MinimumProtocolVersion": "TLSv1_2016"}},
        {"Id": "E2", "ViewerCertificate": {"MinimumProtocolVersion": "TLSv1.2_2021"}},
    ]}},
}  # fmt: skip
KEYS = {
    "k-rsa": {"KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY", "KeyManager": "CUSTOMER", "KeyState": "Enabled"},
    "k-mldsa": {"KeySpec": "ML_DSA_65", "KeyUsage": "SIGN_VERIFY", "KeyManager": "CUSTOMER", "KeyState": "Enabled"},
    "k-aes": {"KeySpec": "SYMMETRIC_DEFAULT", "KeyUsage": "ENCRYPT_DECRYPT", "KeyManager": "AWS", "KeyState": "Enabled"},
    "k-gone": {"KeySpec": "RSA_4096", "KeyState": "PendingDeletion"},
}


def fake(calls, deny=()):
    """A runner that records calls, enforces the allowlist and can deny services."""

    def run(args):
        calls.append(args)
        assert tuple(args[:2]) in ALLOWED
        if args[0] in deny:
            raise AwsError(f"aws {args[0]} {args[1]} failed: AccessDenied")
        if args[:2] == ["kms", "describe-key"]:
            return {"KeyMetadata": KEYS[args[3]]}
        return FAKE[tuple(args[:2])]

    return run


def test_deployed_resources_are_classified():
    """Listeners by policy, keys by spec, certificates by key algorithm, CloudFront minimum versions."""
    calls = []
    res = scan_aws(fake(calls), "us-east-1")
    by = {}
    for f in aws_findings(res):
        by.setdefault(f.location, []).append(f)
    assert [f.priority for f in by["aws:us-east-1/elbv2/shop:443"]] == ["P1"]
    assert [f.priority for f in by["aws:us-east-1/elbv2/shop:8443"]] == ["P3"]
    assert sorted(f.priority for f in by["aws:us-east-1/elbv2/shop:9443"]) == ["P0", "P1"]
    assert not any(":80" in loc for loc in by)
    algs = {u.path: u.algo.name for u in res.usages}
    assert algs["aws:us-east-1/kms/k-rsa"].startswith("RSA") and algs["aws:us-east-1/kms/k-mldsa"] == "ML-DSA-65"
    assert "aws:us-east-1/kms/k-gone" not in algs and "aws:us-east-1/acm/shop.example" in algs
    assert any(f.priority == "P0" for f in by["aws:us-east-1/cloudfront/E1"]) and "aws:us-east-1/cloudfront/E2" not in by
    # every algorithm finding sits on the resource itself, and ACM is asked for every key type
    assert all(not loc.endswith(":0") for loc in by)
    assert "EC_prime256v1" in next(a for a in calls if a[:2] == ["acm", "list-certificates"])[-1]


def test_access_denied_on_one_service_keeps_the_others():
    """A role without KMS access still inventories listeners and certificates, and says what it could not read."""
    res = scan_aws(fake([], deny={"kms"}))
    assert not any("kms/" in u.path for u in res.usages) and any("acm/shop" in u.path for u in res.usages)
    assert [x["resource"] for x in res.unresolved] == ["aws:kms"]


def test_runner_refuses_anything_outside_the_allowlist(tmp_path):
    """Even a direct call to the runner cannot write, delete or read secrets."""
    exe = tmp_path / "aws"
    exe.write_text("#!/bin/sh\necho '{}'\n")
    exe.chmod(0o755)
    run = cli_runner(aws=str(exe))
    assert run(["kms", "list-keys"]) == {}
    for bad in (["kms", "schedule-key-deletion"], ["secretsmanager", "get-secret-value"], ["acm", "export-certificate"]):
        with pytest.raises(AwsError, match="allowlist"):
            run(bad)
    assert all(verb.startswith(("describe", "list")) for _, verb in ALLOWED)


def test_graph_links_resources_to_algorithms():
    """Cloud resources become nodes that use algorithms, and findings attach to them."""
    from qready.graph import add_findings, impact

    res = scan_aws(fake([]), "us-east-1")
    g = Graph()
    add_cloud(g, res.usages)
    add_findings(g, aws_findings(res))
    users = impact(g, "alg:ML-DSA-65") if "alg:ML-DSA-65" in g.nodes else None
    assert "cloud:aws:us-east-1/kms/k-mldsa" in g.nodes
    assert users is None or "cloud:aws:us-east-1/kms/k-mldsa" in users["affected"]
    assert not [u for u in g.unresolved if "aws:" in u["reason"]]


def test_cli_scan_aws(monkeypatch, tmp_path, capsys):
    """scan --aws feeds findings, the CBOM and the history scope; a missing CLI is a clean error."""
    import qready.cloud_aws as ca

    monkeypatch.setattr(ca, "cli_runner", lambda region="", profile="": fake([]))
    out = tmp_path / "f.json"
    assert cli.main(["scan", "--aws", "--aws-region", "us-east-1", "--json", str(out), "--cbom", str(tmp_path / "c.json"),
                     "--report", str(tmp_path / "r.md")]) == 0  # fmt: skip
    doc = json.loads(out.read_text())
    assert doc["scope"]["AWS resources"] >= 5 and any(f["source"] == "aws" for f in doc["findings"])
    monkeypatch.undo()
    assert cli.main(["scan", "--aws", "--report", str(tmp_path / "r.md")]) in (0, 2)


def test_iam_role_grants_exactly_the_allowlisted_calls():
    """deploy/aws-readonly-role.tf and the runner's allowlist cannot drift apart."""
    import re
    from pathlib import Path

    tf = (Path(__file__).parents[1] / "deploy" / "aws-readonly-role.tf").read_text()
    granted = set(re.findall(r'"((?:elasticloadbalancing|kms|acm|cloudfront):\w+)"', tf))
    service = {"elbv2": "elasticloadbalancing"}
    expected = {f"{service.get(s, s)}:{''.join(w.title() for w in v.split('-'))}" for s, v in ALLOWED}
    assert granted == expected
