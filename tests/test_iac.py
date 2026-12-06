"""Offline IaC and server-config discovery: configured TLS policies, key types, legacy TLS, unresolved values."""

import json
from pathlib import Path

from qready import cli
from qready.iac import iac_findings, scan_iac, terraform_blocks

FIX = Path(__file__).parent / "fixtures" / "iac"


def by_loc(findings):
    """{location: [(priority, message), ...]}."""
    out = {}
    for f in findings:
        out.setdefault(f.location, []).append((f.priority, f.message))
    return out


def test_terraform_blocks_handle_nesting_strings_and_comments():
    """Attributes of nested blocks get a dotted name; braces inside strings and comments are ignored."""
    tf = 'resource "x" "y" {\n  # } not a brace\n  a = "{b}"\n  inner {\n    c = 1\n  }\n  d = var.z\n}\n'
    (b,) = terraform_blocks(tf)
    assert b.attrs["a"] == ('"{b}"', 3) and b.attrs["inner.c"] == ("1", 5) and b.attrs["d"][0] == "var.z"


def test_aws_listener_policies():
    """Non-PQ policies are P1, PQ policies P3 (configured, not negotiated), legacy TLS versions P0; HTTP is skipped."""
    f = by_loc(scan_iac(FIX).findings)
    legacy = f["main.tf:7"]
    assert ("P0", True) in [(p, "TLS 1.0/1.1" in m) for p, m in legacy] and any(p == "P1" for p, _ in legacy)
    pq = f["main.tf:19"]
    assert pq == [(pq[0][0], pq[0][1])] and pq[0][0] == "P3" and "configured" in pq[0][1]
    assert not any(loc.startswith("main.tf:2") and loc != "main.tf:2" for loc in f if "http" in loc)


def test_key_types_across_clouds():
    """AWS KMS, ACM, Azure Key Vault and Google Cloud KMS key settings are classified; ML-DSA is quantum-safe."""
    algos = {(u.path, u.line): u.algo.name for u in scan_iac(FIX).usages if u.path == "main.tf"}
    assert algos[("main.tf", 44)] == "RSA-3072"
    assert algos[("main.tf", 50)] == "ML-DSA-65"
    assert algos[("main.tf", 52)] == "AES"  # aws_kms_key without a spec is SYMMETRIC_DEFAULT
    assert algos[("main.tf", 66)] == "ECDSA-P-256"
    assert algos[("main.tf", 81)] == "RSA-2048"
    assert algos[("main.tf", 100)] == "ECDSA-P-256" and algos[("main.tf", 109)] == "ML-DSA-65"
    prios = {f.location: f.priority for f in iac_findings(scan_iac(FIX)) if f.location in ("main.tf:44", "main.tf:50")}
    assert prios["main.tf:44"] == "P2" and prios.get("main.tf:50", "P3") == "P3"


def test_values_from_variables_are_unresolved_not_guessed():
    """A key spec set through a variable produces no algorithm, only an unresolved entry."""
    res = scan_iac(FIX)
    assert any(u["value"] == "var.signing_key_spec" for u in res.unresolved)
    assert not any(u.line == 60 for u in res.usages if u.path == "main.tf")


def test_server_configs_and_kubernetes():
    """Nginx and Envoy explicit lists without hybrid -> P1; HAProxy hybrid -> P3; legacy versions -> P0; TLS Secret
    parsed.
    """
    res = scan_iac(FIX)
    f = by_loc(res.findings)
    assert f["nginx.conf:3"][0][0] == "P0" and f["nginx.conf:4"][0][0] == "P1"
    assert f["haproxy.cfg:2"][0][0] == "P0" and f["haproxy.cfg:4"][0][0] == "P3"
    assert any(p == "P1" and "envoy" in m for p, m in f["k8s.yaml:30"])
    secret = next(u for u in res.usages if u.api.startswith("Secret tls.crt"))
    assert secret.confidence == "confirmed" and "shop.lab" in secret.api  # decoded and parsed with OpenSSL
    assert next(u for u in res.usages if "cert-manager" in u.api).confidence == "pattern"


def test_symlinks_and_big_files_are_skipped(tmp_path):
    """No symlink following; oversized files ignored."""
    (tmp_path / "real.tf").write_text('resource "aws_kms_key" "k" {\n  customer_master_key_spec = "RSA_2048"\n}\n')
    (tmp_path / "link.tf").symlink_to(tmp_path / "real.tf")
    (tmp_path / "big.tf").write_text("#" * 2_100_000)
    assert [u.path for u in scan_iac(tmp_path).usages] == ["real.tf"]


def test_scan_cli_cbom_and_graph(tmp_path):
    """--iac feeds the report, CBOM and graph; config findings attach to their file node."""
    out = tmp_path
    rc = cli.main(["scan", "--iac", str(FIX), "--cbom", str(out / "c.json"), "--json", str(out / "f.json"),
                   "--graph", str(out / "g.json"), "--report", str(out / "r.md")])  # fmt: skip
    assert rc == 0
    findings = json.loads((out / "f.json").read_text())
    assert findings["scope"]["IaC/config files"] == 4 and all(f["source"] == "iac" for f in findings["findings"])
    names = {c["name"] for c in json.loads((out / "c.json").read_text())["components"]}
    assert {"ML-DSA-65", "RSA-3072", "X25519MLKEM768"} <= names
    g = json.loads((out / "g.json").read_text())
    assert [u["relation"] for u in g["unresolved"]] == ["customer_master_key_spec"]
    assert any(e["type"] == "affects" and e["target"] == "file:nginx.conf" for e in g["edges"])
