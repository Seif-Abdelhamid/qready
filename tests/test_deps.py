"""qready.deps: cryptographic libraries from dependency manifests and whether they can do post-quantum."""

from pathlib import Path

from qready import cli
from qready.cbom import CbomBuilder
from qready.deps import scan_deps
from qready.findings import dep_findings

F = Path(__file__).parent / "fixtures" / "deps"


def by_name(deps):
    return {(d.ecosystem, d.name): d for d in deps}


def test_python_manifests():
    d = by_name(scan_deps(F / "py"))
    crypto = d[("pypi", "cryptography")]
    assert crypto.version == "46.0.1" and crypto.pq == "no" and "49" in crypto.note
    assert d[("pypi", "oqs")].pq == "pq-library"
    assert d[("pypi", "paramiko")].role == "ssh"
    assert ("pypi", "requests") not in d  # not a crypto library
    ranged = next(x for x in scan_deps(F / "py") if x.name == "cryptography" and x.path.endswith("pyproject.toml"))
    assert ranged.version == "" and ranged.pq == "unknown"  # ">=45" is not a resolved version: not guessed


def test_node_lockfile_resolves_versions_and_engines():
    d = by_name(scan_deps(F / "node"))
    assert d[("npm", "@noble/post-quantum")].pq == "pq-library"
    assert d[("npm", "node-forge")].role == "crypto"
    node = d[("runtime", "node")]
    assert node.version == ">=22" and node.pq == "unknown"  # engines range: WebCrypto ML-KEM/ML-DSA needs 24.7.0


def test_go_mod():
    d = by_name(scan_deps(F / "go"))
    assert d[("golang", "github.com/cloudflare/circl")].pq == "pq-library"
    go = d[("runtime", "go")]
    assert go.version == "1.23" and go.pq == "no" and "1.24" in go.note
    assert d[("golang", "golang.org/x/crypto")].version == "v0.36.0"


def test_java_maven_and_gradle():
    d = {(x.name, x.path.split("/")[-1]): x for x in scan_deps(F / "java")}
    bc = d[("org.bouncycastle:bcprov-jdk18on", "pom.xml")]
    assert bc.version == "1.78.1" and bc.pq == "no" and "1.79" in bc.note
    assert d[("org.bouncycastle:bcpkix-jdk18on", "build.gradle")].pq == "yes"
    jdk = d[("java", "pom.xml")]
    assert jdk.version == "21" and jdk.pq == "no" and "24" in jdk.note


def test_dep_findings_and_cbom_libraries():
    deps = scan_deps(F)
    fs = dep_findings(deps)
    assert all(f.priority == "P3" and f.source == "deps" for f in fs)
    assert any("cryptography 46.0.1" in f.message and "upgrade" in f.message for f in fs)
    b = CbomBuilder()
    for dep in deps:
        b.library(dep)
    libs = [c for c in b.document()["components"] if c["type"] == "library"]
    purls = {c["purl"] for c in libs}
    assert "pkg:pypi/cryptography@46.0.1" in purls and "pkg:golang/github.com/cloudflare/circl@v1.6.1" in purls
    assert "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1" in purls


def test_cli_deps_flag(tmp_path):
    out = tmp_path / "r.md"
    assert cli.main(["scan", "--deps", str(F), "--report", str(out), "--cbom", str(tmp_path / "c.json")]) == 0
    text = out.read_text()
    assert "dependency manifests" in text and "deps" in text


def test_cbom_with_libraries_is_schema_valid():
    from tests.test_findings_cbom_cli import validator

    b = CbomBuilder()
    for dep in scan_deps(F):
        b.library(dep)
    errors = list(validator().iter_errors(b.document()))
    assert not errors, errors[0].message


def test_direct_and_transitive_dependencies(tmp_path):
    """Lockfiles say whether a crypto library is a direct dependency or pulled in by another package."""
    import json

    from qready.deps import scan_deps

    node = tmp_path / "node"
    node.mkdir()
    (node / "package-lock.json").write_text(json.dumps({"packages": {
        "": {"dependencies": {"jose": "^5.9.6"}},
        "node_modules/jose": {"version": "5.9.6"},
        "node_modules/node-forge": {"version": "1.3.1"},
        "node_modules/jose/node_modules/node-forge": {"version": "0.10.0"},
    }}))  # fmt: skip
    py = tmp_path / "py"
    py.mkdir()
    (py / "pyproject.toml").write_text('[project]\nname = "svc"\ndependencies = ["pyjwt>=2"]\n')
    (py / "uv.lock").write_text(
        'version = 1\n[[package]]\nname = "pyjwt"\nversion = "2.10.1"\n[[package]]\nname = "cryptography"\nversion = "43.0.3"\n'
    )
    go = tmp_path / "go"
    go.mkdir()
    (go / "go.mod").write_text("module x\n\ngo 1.24\n\nrequire (\n\tgolang.org/x/crypto v0.36.0 // indirect\n)\n")
    rel = {(d.path.split("/")[0], d.name, d.version): d.relation for d in scan_deps(tmp_path)}
    assert rel[("node", "jose", "5.9.6")] == "direct"
    assert rel[("node", "node-forge", "1.3.1")] == "transitive" and rel[("node", "node-forge", "0.10.0")] == "transitive"
    assert rel[("py", "pyjwt", "2.10.1")] == "direct" and rel[("py", "cryptography", "43.0.3")] == "transitive"
    assert rel[("go", "golang.org/x/crypto", "v0.36.0")] == "transitive"


def test_transitive_shows_in_findings_and_cbom(tmp_path):
    """The relation reaches the finding message and the CBOM component properties."""
    from qready.cbom import CbomBuilder
    from qready.deps import scan_deps
    from qready.findings import dep_findings

    (tmp_path / "go.mod").write_text("module x\n\ngo 1.24\n\nrequire github.com/cloudflare/circl v1.6.1 // indirect\n")
    deps = [d for d in scan_deps(tmp_path) if d.ecosystem == "golang"]
    assert any("(transitive)" in f.message for f in dep_findings(deps))
    b = CbomBuilder()
    for d in deps:
        b.library(d)
    props = {p["name"]: p["value"] for c in b.document()["components"] for p in c.get("properties", [])}
    assert props["qready:relation"] == "transitive"
