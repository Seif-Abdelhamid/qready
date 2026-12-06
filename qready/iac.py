"""Offline infrastructure-as-code and server-configuration discovery (read-only; nothing is deployed or called).

What is *configured* in files, which is not the same as what a running system *negotiates*: a load balancer policy
that offers ML-KEM still needs clients that support it, and an Envoy curve list only works with a TLS library that
recognises the names. Findings say "configured" for that reason; the TLS probe is what proves negotiation.

Sources (checked 2026-12-06):

- AWS ELB security policies: "security policies with PQ in their names offer hybrid post-quantum key exchange";
  recommended ``ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`` (docs.aws.amazon.com/elasticloadbalancing/latest/
  application/describe-ssl-policies.html; What's New 2025-11-21).
- AWS KMS key specs incl. ``ML_DSA_44|65|87`` (docs.aws.amazon.com/kms/latest/developerguide/mldsa.html).
- Google Cloud KMS: post-quantum signing algorithms start with ``PQ_SIGN_`` (cloud.google.com/kms/docs/algorithms).
- TLS 1.0 and 1.1 deprecated by RFC 8996; hybrid groups such as X25519MLKEM768 defined in RFC 10024.

Not covered on purpose: the community ingress-nginx ``ssl-ecdh-curve`` key (no source confirms it), and any value
that comes from a variable or another resource (reported as unresolved, never guessed).
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from pathlib import Path

from .algorithms import classify_group, classify_public_key, classify_symmetric
from .codescan import Usage
from .findings import Finding

MAX_BYTES = 2_000_000
SKIP_DIRS = {".git", ".terraform", "node_modules", ".venv", "vendor"}
LEGACY_TLS = "TLS 1.0/1.1 are deprecated (RFC 8996)"
# AWS ELB policies whose minimum version is below TLS 1.2 (policy table in the ELB security-policy documentation)
_AWS_LEGACY = re.compile(r"TLS-1-[01]-|TLS13-1-[01]-|-2015-0[45]$|ELBSecurityPolicy-2016-08$|FS-2018-06$|FS-1-1-")


@dataclass
class IacResult:
    """Algorithm uses (for the CBOM and graph), configuration findings, and values that could not be resolved."""

    usages: list[Usage] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    unresolved: list[dict] = field(default_factory=list)


# ------------------------------------------------------------------------------------------------ Terraform
@dataclass
class Block:
    """One ``resource "type" "name" { ... }`` block: flat attributes (incl. one level of nesting) with lines."""

    rtype: str
    name: str
    line: int
    attrs: dict[str, tuple[str, int]]


_STR = re.compile(r'"(?:\\.|[^"\\])*"')


def _blank_strings_and_comments(text: str) -> str:
    """Same length; strings kept (they hold values) but braces inside them hidden; comments blanked."""
    out = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == '"':
            m = _STR.match(text, i)
            j = m.end() if m else len(text)
            out.append(text[i:j].replace("{", " ").replace("}", " "))
            i = j
        elif c == "#" or text.startswith("//", i):
            j = text.find("\n", i)
            j = len(text) if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = len(text) if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", text[i:j]))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def terraform_blocks(text: str) -> list[Block]:
    """Resource blocks with their attributes (``key = value``, nested as ``outer.key``)."""
    clean = _blank_strings_and_comments(text)
    blocks = []
    for m in re.finditer(r'^\s*resource\s+"([\w-]+)"\s+"([\w-]+)"\s*\{', clean, re.M):
        start = m.end()
        depth, i = 1, start
        while i < len(clean) and depth:
            depth += {"{": 1, "}": -1}.get(clean[i], 0)
            i += 1
        body_start_line = clean.count("\n", 0, start) + 1
        attrs: dict[str, tuple[str, int]] = {}
        stack: list[str] = []
        orig_lines = text[start : i - 1].split("\n")  # same offsets as the cleaned text
        for k, line in enumerate(clean[start : i - 1].split("\n")):
            ln = body_start_line + k
            s = line.strip()
            nb = re.match(r"^([\w-]+)\s*(?:=\s*)?\{\s*$", s)
            if nb:
                stack.append(nb.group(1))
                continue
            if s == "}":
                stack.pop() if stack else None
                continue
            kv = re.match(r"^(\s*)([\w-]+)\s*=\s*(.+?)\s*$", line)
            if kv:
                value = orig_lines[k][kv.start(3) : kv.end(3)]  # read from the original: braces inside strings kept
                attrs[".".join([*stack, kv.group(2)])] = (value, ln)
        blocks.append(Block(m.group(1), m.group(2), clean.count("\n", 0, m.start()) + 1, attrs))
    return blocks


def _literal(value: str) -> str | None:
    """The string or number a Terraform value holds, or None if it is an expression (var., local., a reference)."""
    v = value.strip().rstrip(",")
    if v.startswith('"') and v.endswith('"') and "${" not in v:
        return v[1:-1]
    if re.fullmatch(r"-?\d+", v) or v in ("true", "false"):
        return v
    return None


_KMS_SPEC = {
    "RSA_2048": ("rsa", 2048), "RSA_3072": ("rsa", 3072), "RSA_4096": ("rsa", 4096),
    "ECC_NIST_P256": ("ec", "P-256"), "ECC_NIST_P384": ("ec", "P-384"), "ECC_NIST_P521": ("ec", "P-521"),
    "ECC_SECG_P256K1": ("ec", "secp256k1"), "SM2": ("ec", "SM2"),
    "ML_DSA_44": ("ML-DSA-44", None), "ML_DSA_65": ("ML-DSA-65", None), "ML_DSA_87": ("ML-DSA-87", None),
}  # fmt: skip
_ACM_ALG = {
    "RSA_1024": ("rsa", 1024), "RSA_2048": ("rsa", 2048), "RSA_3072": ("rsa", 3072), "RSA_4096": ("rsa", 4096),
    "EC_prime256v1": ("ec", "P-256"), "EC_secp384r1": ("ec", "P-384"), "EC_secp521r1": ("ec", "P-521"),
}  # fmt: skip


def _key(kind: str, param) -> object:
    if kind == "rsa":
        return classify_public_key("rsa", param)
    if kind == "ec":
        return classify_public_key("ec", None, param)
    return classify_public_key(kind)


def _gcp_algorithm(name: str):
    n = name.upper()
    if n.startswith("PQ_SIGN_ML_DSA_"):
        return classify_public_key("ML-DSA-" + n.split("_")[4])
    if n.startswith("PQ_SIGN_SLH_DSA"):
        return classify_public_key("SLH-DSA")
    m = re.match(r"RSA_(?:SIGN|DECRYPT)_\w*?_(\d{4})", n)
    if m:
        return classify_public_key("rsa", int(m.group(1)))
    m = re.match(r"EC_SIGN_(P256|P384|SECP256K1)", n)
    if m:
        return classify_public_key("ec", None, {"P256": "P-256", "P384": "P-384"}.get(m.group(1), "secp256k1"))
    if n.startswith("EC_SIGN_ED25519"):
        return classify_public_key("ed25519")
    if n.startswith(("GOOGLE_SYMMETRIC", "AES_", "HMAC_")):
        return classify_symmetric("aes")
    return None


def scan_terraform(path: Path, rel: str, res: IacResult) -> None:
    """Load balancer TLS policies, KMS/Key Vault/ACM key types, CloudFront and Azure minimum TLS versions."""
    for b in terraform_blocks(path.read_text(errors="replace")):
        where = f"{rel}:{b.line}"
        rid = f"{b.rtype}.{b.name}"
        a = b.attrs

        def val(key: str, a=a, b=b, rid=rid) -> tuple[str | None, int]:
            raw, ln = a.get(key, (None, b.line))
            if raw is not None and _literal(raw) is None:
                res.unresolved.append({"resource": rid, "attribute": key, "location": f"{rel}:{ln}", "value": raw})
            return (_literal(raw) if raw is not None else None), ln

        def use(algo, ln: int, api: str, conf: str = "confirmed", rid=rid) -> None:
            res.usages.append(Usage(rel, ln, "terraform", api, algo, f"{rid}", conf))

        if b.rtype in ("aws_lb_listener", "aws_alb_listener"):
            proto, _ = val("protocol")
            if proto not in ("HTTPS", "TLS"):
                continue
            policy, ln = val("ssl_policy")
            if policy is None and "ssl_policy" not in a:
                res.findings.append(
                    Finding(
                        "P1",
                        "iac",
                        where,
                        rid,
                        "TLS listener without ssl_policy: the AWS default policy applies, which has no PQ in its name",
                        confidence="inferred",
                    )
                )
            elif policy:
                if "PQ" in policy.split("-"):
                    use(classify_group("X25519MLKEM768"), ln, f"ssl_policy = {policy}", "inferred")
                    res.findings.append(
                        Finding(
                            "P3",
                            "iac",
                            f"{rel}:{ln}",
                            rid,
                            f"configured {policy}: hybrid ML-KEM key exchange offered (AWS: PQ policies); "
                            "clients must support it",
                        )
                    )
                else:
                    res.findings.append(
                        Finding(
                            "P1",
                            "iac",
                            f"{rel}:{ln}",
                            rid,
                            f"configured {policy}: no post-quantum key exchange (no PQ policy); recorded traffic is "
                            "exposed to harvest-now-decrypt-later; consider ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
                        )
                    )
                if _AWS_LEGACY.search(policy):
                    res.findings.append(
                        Finding("P0", "iac", f"{rel}:{ln}", rid, f"configured {policy} allows TLS 1.0/1.1; {LEGACY_TLS}")
                    )
        elif b.rtype == "aws_kms_key":
            spec, ln = val("customer_master_key_spec") if "customer_master_key_spec" in a else val("key_spec")
            spec = spec or ("SYMMETRIC_DEFAULT" if "customer_master_key_spec" not in a and "key_spec" not in a else None)
            if spec in _KMS_SPEC:
                use(_key(*_KMS_SPEC[spec]), ln, f"key_spec = {spec}")
            elif spec and (spec.startswith("SYMMETRIC") or spec.startswith("HMAC")):
                use(classify_symmetric("aes"), ln, f"key_spec = {spec}", "confirmed")
        elif b.rtype == "aws_acm_certificate":
            alg, ln = val("key_algorithm")
            if alg in _ACM_ALG:
                use(_key(*_ACM_ALG[alg]), ln, f"key_algorithm = {alg}")
            elif "key_algorithm" not in a and "private_key" not in a and "domain_name" in a:
                use(classify_public_key("rsa", 2048), b.line, "key_algorithm not set (ACM default RSA_2048)", "inferred")
        elif b.rtype == "aws_cloudfront_distribution":
            mpv, ln = val("viewer_certificate.minimum_protocol_version")
            if mpv and re.match(r"(SSLv3|TLSv1(_2016)?|TLSv1\.1_2016)$", mpv):
                res.findings.append(
                    Finding(
                        "P0",
                        "iac",
                        f"{rel}:{ln}",
                        rid,
                        f"minimum_protocol_version = {mpv} allows TLS older than 1.2; {LEGACY_TLS}",
                    )
                )
        elif b.rtype == "azurerm_key_vault_key":
            kt, ln = val("key_type")
            size, _ = val("key_size")
            curve, _ = val("curve")
            if kt and kt.startswith("RSA"):
                use(classify_public_key("rsa", int(size) if size and size.isdigit() else None), ln, f"key_type = {kt}")
            elif kt and kt.startswith("EC"):
                use(classify_public_key("ec", None, curve or "unknown"), ln, f"key_type = {kt}")
            elif kt and kt.startswith("oct"):
                use(classify_symmetric("aes"), ln, f"key_type = {kt}")
        elif b.rtype in (
            "azurerm_storage_account",
            "azurerm_linux_web_app",
            "azurerm_windows_web_app",
            "azurerm_app_service",
        ):
            for key in ("min_tls_version", "site_config.minimum_tls_version"):
                v, ln = val(key)
                if v and re.match(r"(TLS1_[01]|1\.[01])$", v):
                    res.findings.append(Finding("P0", "iac", f"{rel}:{ln}", rid, f"{key} = {v}; {LEGACY_TLS}"))
        elif b.rtype == "google_kms_crypto_key":
            alg, ln = val("version_template.algorithm")
            algo = _gcp_algorithm(alg) if alg else None
            if algo:
                use(algo, ln, f"algorithm = {alg}")
        elif b.rtype == "google_compute_ssl_policy":
            v, ln = val("min_tls_version")
            if v in ("TLS_1_0", "TLS_1_1"):
                res.findings.append(Finding("P0", "iac", f"{rel}:{ln}", rid, f"min_tls_version = {v}; {LEGACY_TLS}"))


# ----------------------------------------------------------------------------------- server configuration
def _groups_finding(rel: str, ln: int, where: str, groups: list[str], product: str, res: IacResult) -> None:
    hybrid = [g for g in groups if classify_group(g).status in ("hybrid", "quantum-safe")]
    for g in groups:
        res.usages.append(Usage(rel, ln, product, f"groups: {g}", classify_group(g), where, "confirmed"))
    if hybrid:
        res.findings.append(
            Finding(
                "P3",
                "iac",
                f"{rel}:{ln}",
                where,
                f"configures {', '.join(hybrid)} ({product}); whether it is negotiated depends on the TLS library "
                "build and the client",
            )
        )
    else:
        res.findings.append(
            Finding(
                "P1",
                "iac",
                f"{rel}:{ln}",
                where,
                f"explicit group list {':'.join(groups)} has no ML-KEM hybrid ({product}); an explicit list "
                "replaces the library default, so post-quantum key exchange is off",
            )
        )


def scan_server_config(path: Path, rel: str, res: IacResult) -> None:
    """Nginx, HAProxy and Envoy TLS settings."""
    text = path.read_text(errors="replace")
    lines = text.splitlines()
    name = path.name.lower()
    for i, raw in enumerate(lines, 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"ssl_ecdh_curve\s+([^;]+);", line)
        if m:
            _groups_finding(rel, i, "nginx ssl_ecdh_curve", m.group(1).split(":"), "nginx", res)
        m = re.match(r"ssl_protocols\s+([^;]+);", line)
        if m and re.search(r"\b(SSLv3|TLSv1|TLSv1\.1)\b", m.group(1)):
            res.findings.append(
                Finding("P0", "iac", f"{rel}:{i}", "nginx ssl_protocols", f"ssl_protocols {m.group(1)}; {LEGACY_TLS}")
            )
        if "haproxy" in name or line.startswith(("bind ", "ssl-default-bind")):
            m = re.search(r"\b(?:curves|ssl-default-bind-curves)\s+(\S+)", line)
            if m:
                _groups_finding(rel, i, "haproxy curves", m.group(1).split(":"), "haproxy", res)
            m = re.search(r"\bssl-min-ver\s+(SSLv3|TLSv1\.0|TLSv1\.1)\b", line)
            if m:
                res.findings.append(
                    Finding("P0", "iac", f"{rel}:{i}", "haproxy ssl-min-ver", f"ssl-min-ver {m.group(1)}; {LEGACY_TLS}")
                )


def scan_yaml(path: Path, rel: str, res: IacResult, openssl: str = "openssl") -> None:
    """Kubernetes TLS Secrets (certificates decoded and parsed), cert-manager key settings, Envoy TLS parameters.

    Line-based on purpose (no YAML dependency): findings from this function are ``pattern`` confidence unless a
    certificate was parsed from the Secret.
    """
    text = path.read_text(errors="replace")
    offset = 0
    for doc in re.split(r"(?m)^---\s*$", text):
        base = text.count("\n", 0, offset)
        offset += len(doc) + 4
        if re.search(r"(?m)^kind:\s*Secret\b", doc) and re.search(r"(?m)^type:\s*kubernetes\.io/tls\b", doc):
            m = re.search(r"(?m)^\s+tls\.crt:\s*([A-Za-z0-9+/=]+)\s*$", doc)
            if m:
                from .certs import parse_pem, split_pem

                ln = base + doc[: m.start()].count("\n") + 1
                try:
                    pems = split_pem(base64.b64decode(m.group(1)).decode())
                except (ValueError, UnicodeDecodeError):
                    pems = []
                for pem in pems[:5]:
                    try:
                        c = parse_pem(pem, openssl)
                    except Exception:
                        res.unresolved.append(
                            {"resource": rel, "attribute": "tls.crt", "location": f"{rel}:{ln}", "value": "unparseable"}
                        )
                        continue
                    res.usages.append(
                        Usage(
                            rel,
                            ln,
                            "kubernetes",
                            f"Secret tls.crt: {c.subject}",
                            c.key,
                            "kubernetes.io/tls Secret",
                            "confirmed",
                        )
                    )
        if re.search(r"(?m)^kind:\s*Certificate\b", doc) and "cert-manager.io" in doc:
            m = re.search(r"(?m)^\s+algorithm:\s*(RSA|ECDSA|Ed25519)\b", doc)
            size = re.search(r"(?m)^\s+size:\s*(\d+)", doc)
            if m:
                ln = base + doc[: m.start()].count("\n") + 1
                alg = m.group(1)
                algo = (
                    classify_public_key("rsa", int(size.group(1)) if size else 2048)
                    if alg == "RSA"
                    else classify_public_key(
                        "ec", None, {"256": "P-256", "384": "P-384"}.get(size.group(1) if size else "256", "P-256")
                    )
                    if alg == "ECDSA"
                    else classify_public_key("ed25519")
                )
                res.usages.append(
                    Usage(
                        rel,
                        ln,
                        "kubernetes",
                        f"cert-manager privateKey.algorithm: {alg}",
                        algo,
                        "cert-manager Certificate",
                        "pattern",
                    )
                )
        for m in re.finditer(r"(?ms)^(\s*)ecdh_curves:\s*\n((?:\1\s*-\s*\S+\s*\n)+)", doc + "\n"):
            ln = base + doc[: m.start()].count("\n") + 1
            groups = re.findall(r"-\s*\"?([\w-]+)\"?", m.group(2))
            _groups_finding(rel, ln, "envoy tls_params.ecdh_curves", groups, "envoy", res)
        for m in re.finditer(r"(?m)tls_minimum_protocol_version:\s*(TLSv1_0|TLSv1_1)\b", doc):
            ln = base + doc[: m.start()].count("\n") + 1
            res.findings.append(
                Finding("P0", "iac", f"{rel}:{ln}", "envoy tls_minimum_protocol_version", f"{m.group(1)}; {LEGACY_TLS}")
            )


def scan_iac(root: str | Path, openssl: str = "openssl") -> IacResult:
    """Walk a directory (or one file) and collect configured cryptography."""
    root = Path(root)
    res = IacResult()
    files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
    for p in files:
        if p.is_symlink() or any(part in SKIP_DIRS for part in p.parts) or p.stat().st_size > MAX_BYTES:
            continue
        rel = p.name if root.is_file() else str(p.relative_to(root))
        suffix, name = p.suffix.lower(), p.name.lower()
        if suffix == ".tf":
            scan_terraform(p, rel, res)
        elif suffix in (".yaml", ".yml"):
            scan_yaml(p, rel, res, openssl)
        elif suffix in (".conf", ".cfg") or name in ("nginx.conf", "haproxy.cfg"):
            scan_server_config(p, rel, res)
    return res


def iac_findings(res: IacResult) -> list[Finding]:
    """Configuration findings plus key-algorithm findings for configured keys (one per key, not per group name)."""
    from dataclasses import replace

    from .findings import code_findings

    keys = [u for u in res.usages if not u.api.startswith(("groups:", "ssl_policy"))]
    return res.findings + [replace(f, source="iac") for f in code_findings(keys)]
