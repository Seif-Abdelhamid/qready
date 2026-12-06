"""Cryptographic libraries in dependency manifests, and whether their versions can do post-quantum cryptography.

Reads requirements*.txt, pyproject.toml, poetry.lock, package.json, package-lock.json, go.mod, pom.xml and
build.gradle(.kts). Only libraries in the catalogue below are reported. A version is used only when the manifest
pins it (``==``, a lock file, go.mod, Maven or Gradle); a range such as ``>=45`` is reported as unknown, never
guessed.

Post-quantum thresholds (each checked against the project's own release notes, 2026-12-06):

- pyca/cryptography: ML-KEM and ML-DSA with the OpenSSL >= 3.5 backend from 49.0.0; 47-48 only in AWS-LC or
  BoringSSL builds ("conditional").
- Bouncy Castle (Java): ML-KEM, ML-DSA and SLH-DSA from 1.79.
- Go: ``crypto/mlkem`` from Go 1.24 (the ``go`` directive in go.mod).
- Node.js: WebCrypto ML-KEM and ML-DSA from 24.7.0 (needs OpenSSL >= 3.5).
- Java: ML-KEM and ML-DSA in the JDK from 24 (JEP 496/497).
- liboqs bindings, Cloudflare CIRCL, @noble/post-quantum and similar are post-quantum libraries in their own right.
"""

from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "dist", "build", "__pycache__", ".tox", "target"}


@dataclass(frozen=True)
class Dependency:
    """One cryptographic library (or runtime) found in a manifest."""

    ecosystem: str  # pypi | npm | golang | maven | runtime
    name: str
    version: str  # resolved/pinned version, or the raw range for runtimes, or "" if unknown
    path: str
    role: str  # crypto | jose | ssh | tls | pq | runtime
    pq: str  # yes | conditional | no | unknown | pq-library | n/a
    note: str = ""
    relation: str = "direct"  # direct | transitive (pulled in by another package) | locked (lockfile, directness unknown)


def _v(text: str) -> tuple[int, ...] | None:
    m = re.search(r"(\d+(?:\.\d+)*)", text or "")
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def _threshold(minimum: tuple[int, ...], what: str):
    def rule(version: str) -> tuple[str, str]:
        v = _v(version)
        if v is None:
            return "unknown", f"version not pinned; {what}"
        return ("yes", what) if v >= minimum else ("no", f"upgrade: {what}")

    return rule


def _pyca(version: str) -> tuple[str, str]:
    v = _v(version)
    what = "cryptography >= 49 has ML-KEM/ML-DSA with OpenSSL >= 3.5 (47-48 only in AWS-LC/BoringSSL builds)"
    if v is None:
        return "unknown", f"version not pinned; {what}"
    if v >= (49,):
        return "yes", what
    if v >= (47,):
        return "conditional", what
    return "no", f"upgrade: {what}"


PQ_LIB = ("pq-library", "post-quantum library (ML-KEM/ML-DSA or similar)")
BC = _threshold((1, 79), "Bouncy Castle >= 1.79 has ML-KEM, ML-DSA and SLH-DSA")

# (ecosystem, name or prefix) -> (role, rule or fixed (pq, note))
CATALOGUE: dict[tuple[str, str], tuple[str, object]] = {
    ("pypi", "cryptography"): ("crypto", _pyca),
    ("pypi", "pycryptodome"): ("crypto", ("no", "no ML-KEM/ML-DSA")),
    ("pypi", "pycryptodomex"): ("crypto", ("no", "no ML-KEM/ML-DSA")),
    ("pypi", "pyopenssl"): ("tls", ("n/a", "wraps pyca/cryptography and OpenSSL; depends on those versions")),
    ("pypi", "paramiko"): ("ssh", ("n/a", "uses pyca/cryptography")),
    ("pypi", "asyncssh"): ("ssh", ("n/a", "uses pyca/cryptography")),
    ("pypi", "pyjwt"): ("jose", ("n/a", "uses pyca/cryptography")),
    ("pypi", "jwcrypto"): ("jose", ("n/a", "uses pyca/cryptography")),
    ("pypi", "python-jose"): ("jose", ("n/a", "JOSE; check its backend")),
    ("pypi", "joserfc"): ("jose", ("n/a", "uses pyca/cryptography")),
    ("pypi", "authlib"): ("jose", ("n/a", "uses pyca/cryptography")),
    ("pypi", "oqs"): ("pq", PQ_LIB),
    ("pypi", "liboqs-python"): ("pq", PQ_LIB),
    ("pypi", "pqcrypto"): ("pq", PQ_LIB),
    ("npm", "node-forge"): ("crypto", ("no", "pure-JS RSA/ECC; no ML-KEM/ML-DSA")),
    ("npm", "jsonwebtoken"): ("jose", ("n/a", "uses Node crypto")),
    ("npm", "jose"): ("jose", ("n/a", "uses WebCrypto / Node crypto")),
    ("npm", "jws"): ("jose", ("n/a", "uses Node crypto")),
    ("npm", "ssh2"): ("ssh", ("n/a", "uses Node crypto")),
    ("npm", "crypto-js"): ("crypto", ("no", "symmetric/hash only, unmaintained")),
    ("npm", "elliptic"): ("crypto", ("no", "pure-JS elliptic curves")),
    ("npm", "@noble/post-quantum"): ("pq", PQ_LIB),
    ("npm", "@noble/curves"): ("crypto", ("no", "elliptic curves")),
    ("npm", "openpgp"): ("crypto", ("n/a", "OpenPGP; check its PQC (draft) support")),
    ("golang", "golang.org/x/crypto"): (
        "crypto",
        ("n/a", "SSH, curve25519 and more; ML-KEM is in the standard library"),
    ),
    ("golang", "github.com/cloudflare/circl"): ("pq", PQ_LIB),
    ("golang", "filippo.io/mlkem768"): ("pq", PQ_LIB),
    ("golang", "github.com/open-quantum-safe/liboqs-go"): ("pq", PQ_LIB),
    ("golang", "github.com/golang-jwt/jwt"): ("jose", ("n/a", "uses Go crypto")),
    ("golang", "github.com/go-jose/go-jose"): ("jose", ("n/a", "uses Go crypto")),
    ("maven", "org.bouncycastle:"): ("crypto", BC),
    ("maven", "com.nimbusds:nimbus-jose-jwt"): ("jose", ("n/a", "JOSE; uses JCA / Bouncy Castle")),
    ("maven", "io.jsonwebtoken:"): ("jose", ("n/a", "uses JCA")),
    ("maven", "com.auth0:java-jwt"): ("jose", ("n/a", "uses JCA")),
    ("maven", "com.github.mwiede:jsch"): ("ssh", ("n/a", "ML-KEM key exchange with Java 24+ or Bouncy Castle")),
    ("maven", "org.apache.sshd:"): ("ssh", ("n/a", "uses JCA / Bouncy Castle")),
}


def _lookup(ecosystem: str, name: str):
    key = name.lower() if ecosystem in ("pypi", "npm") else name
    if ecosystem == "pypi":
        key = re.sub(r"[-_.]+", "-", key)
    for (eco, n), entry in CATALOGUE.items():
        if eco != ecosystem:
            continue
        if key == n or (n.endswith(":") and key.startswith(n)) or (eco == "golang" and key.split("/v")[0] == n):
            return entry
    return None


def _dep(ecosystem: str, name: str, version: str, path: str, relation: str = "direct") -> Dependency | None:
    entry = _lookup(ecosystem, name)
    if entry is None:
        return None
    role, rule = entry
    pq, note = rule(version) if callable(rule) else rule
    return Dependency(ecosystem, name, version, path, role, pq, note, relation)


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _declared_python(lock: Path) -> set[str] | None:
    """Direct dependencies named in the pyproject.toml next to a Python lockfile (None if there is none)."""
    pp = lock.with_name("pyproject.toml")
    if not pp.is_file():
        return None
    data = tomllib.loads(pp.read_text())
    names = {re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", s).group(0) for s in data.get("project", {}).get("dependencies", [])}
    for group in data.get("project", {}).get("optional-dependencies", {}).values():
        names |= {re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", s).group(0) for s in group}
    names |= set(data.get("tool", {}).get("poetry", {}).get("dependencies", {}))
    for grp in data.get("tool", {}).get("poetry", {}).get("group", {}).values():
        names |= set(grp.get("dependencies", {}))
    return {_norm(n) for n in names}


def _requirements(p: Path, rel: str) -> list[Dependency]:
    out = []
    for raw in p.read_text(errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(==|===)?\s*([^;\s,]*)", line)
        if not m:
            continue
        version = m.group(4) if m.group(3) else ""
        d = _dep("pypi", m.group(1), version, rel)
        if d:
            out.append(d)
    return out


def _pyproject(p: Path, rel: str) -> list[Dependency]:
    data = tomllib.loads(p.read_text())
    specs = list(data.get("project", {}).get("dependencies", []))
    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    out = []
    for spec in specs:
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(==)?\s*([^;\s,]*)", spec)
        if m and (d := _dep("pypi", m.group(1), m.group(3) if m.group(2) else "", rel)):
            out.append(d)
    for name, spec in poetry.items():
        version = spec if isinstance(spec, str) and re.fullmatch(r"\d[\w.]*", spec) else ""
        if d := _dep("pypi", name, version, rel):
            out.append(d)
    return out


def _poetry_lock(p: Path, rel: str) -> list[Dependency]:
    """poetry.lock and uv.lock: every resolved package; direct if the neighbouring pyproject.toml names it."""
    data = tomllib.loads(p.read_text())
    declared = _declared_python(p)
    out = []
    for pkg in data.get("package", []):
        name = pkg.get("name", "")
        relation = "locked" if declared is None else ("direct" if _norm(name) in declared else "transitive")
        if d := _dep("pypi", name, pkg.get("version", ""), rel, relation):
            out.append(d)
    return out


def _pipfile_lock(p: Path, rel: str) -> list[Dependency]:
    data = json.loads(p.read_text())
    out = []
    for section in ("default", "develop"):
        for name, meta in data.get(section, {}).items():
            version = str(meta.get("version", "")).lstrip("=") if isinstance(meta, dict) else ""
            if d := _dep("pypi", name, version, rel, "locked"):
                out.append(d)
    return out


def _package_json(p: Path, rel: str) -> list[Dependency]:
    data = json.loads(p.read_text())
    out = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in data.get(section, {}).items():
            version = spec if re.fullmatch(r"\d+\.\d+\.\d+", str(spec)) else ""
            if d := _dep("npm", name, version, rel):
                out.append(d)
    engine = data.get("engines", {}).get("node")
    if engine:
        exact = re.fullmatch(r"\d+(\.\d+){0,2}", engine.strip())
        rule = _threshold((24, 7), "Node.js >= 24.7.0 has WebCrypto ML-KEM/ML-DSA (with OpenSSL >= 3.5)")
        pq, note = rule(engine) if exact else ("unknown", "engines is a range; WebCrypto ML-KEM/ML-DSA needs Node.js >= 24.7.0")
        out.append(Dependency("runtime", "node", engine, rel, "runtime", pq, note))
    return out


def _package_lock(p: Path, rel: str) -> list[Dependency]:
    data = json.loads(p.read_text())
    out = []
    packages = data.get("packages", {})
    root = packages.get("", {})
    direct = {n for sec in ("dependencies", "devDependencies", "optionalDependencies") for n in root.get(sec, {})}
    for key, meta in packages.items():
        if not key.startswith("node_modules/"):
            continue
        name = key.split("node_modules/")[-1]
        relation = "direct" if key.count("node_modules/") == 1 and name in direct else "transitive"
        if not root:
            relation = "locked"
        if d := _dep("npm", name, meta.get("version", ""), rel, relation):
            out.append(d)
    return out


def _go_mod(p: Path, rel: str) -> list[Dependency]:
    out = []
    text = p.read_text(errors="replace")
    go = re.search(r"^go\s+(\d+\.\d+(?:\.\d+)?)", text, re.M)
    if go:
        pq, note = _threshold((1, 24), "Go >= 1.24 has crypto/mlkem (ML-KEM)")(go.group(1))
        out.append(Dependency("runtime", "go", go.group(1), rel, "runtime", pq, note))
    for m in re.finditer(r"^\s*(?:require\s+)?([\w.\-/]+\.[\w.\-/]+)\s+(v[\w.\-+]+)([^\n]*)", text, re.M):
        relation = "transitive" if "// indirect" in m.group(3) else "direct"
        if d := _dep("golang", m.group(1), m.group(2), rel, relation):
            out.append(d)
    return out


def _pom(p: Path, rel: str) -> list[Dependency]:
    # narrow regexes instead of an XML parser: a scanned repository may be hostile, and this removes the XML
    # attack surface (entity expansion and the like) entirely
    text = re.sub(r"<!--.*?-->", "", p.read_text(errors="replace"), flags=re.S)
    block = re.search(r"<properties>(.*?)</properties>", text, re.S)
    props = dict(re.findall(r"<([\w.\-]+)>\s*([^<]*?)\s*</\1>", block.group(1))) if block else {}

    def tag(body: str, name: str) -> str:
        m = re.search(rf"<{name}>\s*([^<]*?)\s*</{name}>", body)
        return m.group(1) if m else ""

    out = []
    for body in re.findall(r"<dependency>(.*?)</dependency>", text, re.S):
        g, a, v = tag(body, "groupId"), tag(body, "artifactId"), tag(body, "version")
        v = props.get(v[2:-1], "") if v.startswith("${") else v
        if d := _dep("maven", f"{g}:{a}", v, rel):
            out.append(d)
    java = props.get("maven.compiler.release") or props.get("java.version") or props.get("maven.compiler.target")
    if java:
        pq, note = _threshold((24,), "Java >= 24 has ML-KEM and ML-DSA in the JDK (JEP 496/497)")(java)
        out.append(Dependency("runtime", "java", java, rel, "runtime", pq, note))
    return out


def _gradle(p: Path, rel: str) -> list[Dependency]:
    out = []
    for m in re.finditer(r"""['"]([\w.\-]+):([\w.\-]+):([\w.\-]+)['"]""", p.read_text(errors="replace")):
        if d := _dep("maven", f"{m.group(1)}:{m.group(2)}", m.group(3), rel):
            out.append(d)
    return out


PARSERS = {
    "pyproject.toml": _pyproject,
    "poetry.lock": _poetry_lock,
    "uv.lock": _poetry_lock,
    "Pipfile.lock": _pipfile_lock,
    "package.json": _package_json,
    "package-lock.json": _package_lock,
    "go.mod": _go_mod,
    "pom.xml": _pom,
    "build.gradle": _gradle,
    "build.gradle.kts": _gradle,
}


def scan_deps(root: str | Path) -> list[Dependency]:
    """Every catalogued crypto library (and runtime) in the manifests under ``root``."""
    root = Path(root)
    out: list[Dependency] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(filenames):
            p = Path(dirpath) / name
            parser = PARSERS.get(name) or (_requirements if re.fullmatch(r"requirements.*\.txt", name) else None)
            if parser is None or p.is_symlink() or p.stat().st_size > 5_000_000:
                continue
            rel = str(p.relative_to(root))
            try:
                out.extend(parser(p, rel))
            except (ValueError, tomllib.TOMLDecodeError, json.JSONDecodeError):
                continue  # a malformed manifest is skipped, not fatal
    return out
