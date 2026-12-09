"""Cryptographic dependency graph: what uses each cryptographic asset, what it depends on, and what a change affects.

Built only from facts the scanners establish; an edge that cannot be shown is not drawn, and the gap is recorded
instead (``unresolved``). Every edge carries:

- ``method``: how it was found (``ast``, ``ast-import``, ``pattern``, ``import-alias``, ``manifest``, ``ski-aki``,
  ``tls-handshake``, ``x509``, ``pkcs11``, ``finding``);
- ``confidence``: ``confirmed`` (read directly: manifest entry, certificate field, handshake, AST call),
  ``inferred`` (derived: an import alias matched to a manifest package, an enclosing function found by pattern);
- ``evidence``: the file and line, field or handshake it rests on.

Node identifiers are stable across edits: they come from content (path, enclosing function, normalised call text,
occurrence index; certificate fingerprints; package coordinates), not from line numbers.

Node types: repository, file, function, operation, algorithm, library, manifest, certificate, endpoint, hsm-key,
task (a finding to migrate). Edge types read "source <type> target":

    repository contains file          file contains function          function performs operation
    function calls function           operation uses algorithm        operation provided-by library
    file imports library              manifest declares library       file contains certificate
    certificate has-key algorithm     certificate issued-by certificate
    endpoint presents certificate     endpoint negotiates algorithm   hsm-key is algorithm
    task affects <any>
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path

# which edges point from a dependant to what it depends on (traversed forwards for "depends on", backwards for
# "affected by")
DEPENDS = {"contains", "performs", "calls", "uses", "provided-by", "imports", "declares", "has-key", "issued-by",
           "presents", "negotiates", "is"}  # fmt: skip


@dataclass
class Node:
    """One graph node."""

    id: str
    type: str
    label: str
    props: dict = field(default_factory=dict)


@dataclass
class Edge:
    """One evidence-backed relationship."""

    source: str
    target: str
    type: str
    method: str
    confidence: str
    evidence: str


@dataclass
class Graph:
    """Typed nodes, evidence-backed edges, and the relationships that could not be resolved."""

    nodes: dict[str, Node] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    unresolved: list[dict] = field(default_factory=list)

    _edge_keys: set[tuple[str, str, str]] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        self._edge_keys = {(e.source, e.target, e.type) for e in self.edges}

    def node(self, id_: str, type_: str, label: str, **props) -> str:
        """Add (or enrich) a node and return its id."""
        if id_ in self.nodes:
            self.nodes[id_].props.update({k: v for k, v in props.items() if v not in (None, "")})
        else:
            self.nodes[id_] = Node(id_, type_, label, {k: v for k, v in props.items() if v not in (None, "")})
        return id_

    def edge(self, source: str, target: str, type_: str, method: str, confidence: str, evidence: str) -> None:
        """Add an edge once (same source, target and type)."""
        key = (source, target, type_)
        if key in self._edge_keys:
            return
        self.edges.append(Edge(source, target, type_, method, confidence, evidence))
        self._edge_keys.add(key)

    def to_dict(self) -> dict:
        """JSON-ready, with counts for quick reading."""
        types: dict[str, int] = {}
        for n in self.nodes.values():
            types[n.type] = types.get(n.type, 0) + 1
        return {
            "format": "qready-graph",
            "version": 1,
            "counts": {"nodes": len(self.nodes), "edges": len(self.edges), "by_type": types},
            "nodes": [asdict(n) for n in self.nodes.values()],
            "edges": [asdict(e) for e in self.edges],
            "unresolved": self.unresolved,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Graph:
        """Load a graph written by :meth:`to_dict`."""
        g = cls(edges=[Edge(**e) for e in data["edges"]])
        for n in data["nodes"]:
            g.nodes[n["id"]] = Node(**n)
        g.unresolved = data.get("unresolved", [])
        return g


def _sid(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:16]


def alg_id(name: str) -> str:
    """Stable id of an algorithm node."""
    return f"alg:{name}"


# --------------------------------------------------------------------------------------------------- source code
_GO_FUNC = re.compile(r"^func\s+(?:\([^)]*\)\s*)?(\w+)\s*\(")
_JAVA_METHOD = re.compile(
    r"^\s*(?:@\w+\s+)*(?:(?:public|private|protected|static|final|synchronized|abstract)\s+)+[\w<>\[\],.? ]+\s+(\w+)\s*\("
)
_JS_FUNC = re.compile(
    r"^\s*(?:export\s+)?(?:async\s+)?function\s*\*?\s*(\w+)\s*\(|^\s*(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:function|\([^)]*\)\s*=>|\w+\s*=>)"
)

# import names -> (ecosystem, package) for libraries the dependency scanner reports; stdlib modules map to the runtime
_PY_PACKAGES = {
    "cryptography": ("pypi", "cryptography"), "Crypto": ("pypi", "pycryptodome"), "Cryptodome": ("pypi", "pycryptodomex"),
    "nacl": ("pypi", "pynacl"), "jwt": ("pypi", "pyjwt"), "jose": ("pypi", "python-jose"), "oqs": ("pypi", "liboqs-python"),
    "OpenSSL": ("pypi", "pyopenssl"), "paramiko": ("pypi", "paramiko"), "jwcrypto": ("pypi", "jwcrypto"),
    "hashlib": ("runtime", "python"), "hmac": ("runtime", "python"), "ssl": ("runtime", "python"),
    "secrets": ("runtime", "python"),
}  # fmt: skip


def _python_structure(text: str) -> tuple[list[tuple[str, int, int]], dict[str, list[str]], dict[str, str]]:
    """Functions as (qualname, first line, last line), same-file call names per function, and import aliases."""
    tree = ast.parse(text)
    funcs: list[tuple[str, int, int]] = []
    calls: dict[str, list[str]] = {}
    aliases: dict[str, str] = {}

    def visit(node: ast.AST, prefix: str) -> None:
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                q = f"{prefix}{ch.name}"
                if not isinstance(ch, ast.ClassDef):
                    funcs.append((q, ch.lineno, ch.end_lineno or ch.lineno))
                    names = []
                    for sub in ast.walk(ch):
                        if isinstance(sub, ast.Call):
                            f = sub.func
                            if isinstance(f, ast.Name):
                                names.append(f.id)
                            elif isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id == "self":
                                names.append(f.attr)
                    calls[q] = names
                visit(ch, q + ".")

    visit(tree, "")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                aliases[a.asname or a.name.split(".")[0]] = a.name
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"
    return funcs, calls, aliases


def _pattern_functions(text: str, language: str) -> list[tuple[str, int, int]]:
    rx = {"go": _GO_FUNC, "java": _JAVA_METHOD, "js": _JS_FUNC}.get(language)
    if not rx:
        return []
    starts = []
    for i, line in enumerate(text.splitlines(), 1):
        m = rx.match(line)
        if m:
            starts.append((next(g for g in m.groups() if g), i))
    total = text.count("\n") + 1
    return [(name, line, (starts[k + 1][1] - 1) if k + 1 < len(starts) else total) for k, (name, line) in enumerate(starts)]


def _enclosing(funcs: list[tuple[str, int, int]], line: int) -> str | None:
    inside = [f for f in funcs if f[1] <= line <= f[2]]
    return min(inside, key=lambda f: f[2] - f[1])[0] if inside else None


def add_code(g: Graph, root: str | Path, usages: list) -> None:
    """Repository, files, functions, operations and algorithms from a code scan, with call and import edges."""
    root = Path(root)
    repo = g.node(f"repo:{root.name}", "repository", root.name, path=str(root))
    by_file: dict[str, list] = {}
    for u in usages:
        by_file.setdefault(u.path, []).append(u)
    py_index: dict[str, tuple] = {}  # module dotted name -> (file id, functions)
    for path in by_file:
        if path.endswith(".py"):
            py_index[path[:-3].replace("/", ".")] = (path, None)
    for path, us in sorted(by_file.items()):
        fid = g.node(f"file:{path}", "file", path, language=us[0].language)
        g.edge(repo, fid, "contains", "filesystem", "confirmed", str(root / path))
        text = (root / path).read_text(errors="replace") if (root / path).is_file() else ""
        lang = us[0].language
        aliases: dict[str, str] = {}
        calls: dict[str, list[str]] = {}
        if lang == "python":
            try:
                funcs, calls, aliases = _python_structure(text)
                fmethod, fconf = "ast", "confirmed"
            except SyntaxError:
                funcs, fmethod, fconf = [], "ast", "confirmed"
        else:
            funcs, fmethod, fconf = _pattern_functions(text, lang), "pattern", "inferred"
        g.nodes[fid].props["imports"] = sorted(set(aliases.values()))
        for q, start, _end in funcs:
            g.node(f"fn:{path}::{q}", "function", f"{q} ({path})", file=path, line=start)
            g.edge(fid, f"fn:{path}::{q}", "contains", fmethod, fconf, f"{path}:{start}")
        for q, names in calls.items():
            local = {f[0].split(".")[-1]: f[0] for f in funcs}
            for name in names:
                if name in local and local[name] != q:
                    g.edge(
                        f"fn:{path}::{q}",
                        f"fn:{path}::{local[name]}",
                        "calls",
                        "ast",
                        "confirmed",
                        f"{path}: {q} -> {name}()",
                    )
                elif name in aliases:  # from pkg.mod import fn, resolved to a scanned file in this repository
                    mod, _, fn = aliases[name].rpartition(".")
                    target_file = next((p for m, (p, _) in py_index.items() if m == mod or m.endswith("." + mod)), None)
                    if target_file:
                        g.edge(f"fn:{path}::{q}", f"fn:{target_file}::{fn}", "calls", "ast-import", "confirmed",
                               f"{path}: from {mod} import {fn}")  # fmt: skip
        seen: dict[str, int] = {}
        for u in us:
            fn = _enclosing(funcs, u.line)
            owner = f"fn:{path}::{fn}" if fn else fid
            norm = re.sub(r"\s+", "", u.api)
            key = f"{path}|{fn or '<module>'}|{norm}"
            seen[key] = seen.get(key, 0) + 1
            oid = f"op:{_sid(key, str(seen[key]))}"
            g.node(oid, "operation", f"{u.algo.name} in {fn or path}", file=path, line=u.line, api=u.api,
                   confidence=u.confidence, note=u.note, language=lang)  # fmt: skip
            g.edge(
                owner,
                oid,
                "performs",
                fmethod if fn else "filesystem",
                fconf if fn else "confirmed",
                f"{path}:{u.line}",
            )
            a = g.node(alg_id(u.algo.name), "algorithm", u.algo.name, status=u.algo.status, primitive=u.algo.primitive)
            g.edge(
                oid,
                a,
                "uses",
                # how the call site was found (method) vs how certain the edge is (confirmed | inferred)
                ("ast" if lang == "python" else "pattern") if u.confidence != "inferred" else "literal",
                "confirmed" if u.confidence == "confirmed" else "inferred",
                f"{path}:{u.line} {u.api}",
            )
            g.nodes[oid].props["_aliases"] = aliases  # resolved against libraries in link_libraries


def add_cloud(g: Graph, usages: list) -> None:
    """Deployed cloud resources (from a read-only API inventory) and the algorithms they are configured with."""
    for u in usages:
        rid = g.node(f"cloud:{u.path}", "cloud-resource", u.path, api=u.api, note=u.note)
        a = g.node(alg_id(u.algo.name), "algorithm", u.algo.name, status=u.algo.status, primitive=u.algo.primitive)
        g.edge(rid, a, "uses", "cloud-api", "confirmed" if u.confidence == "confirmed" else "inferred", f"{u.path} {u.api}")


# ---------------------------------------------------------------------------------------------- dependencies
def lib_id(ecosystem: str, name: str) -> str:
    """Stable id of a library or runtime node."""
    return f"lib:{ecosystem}:{name.lower()}"


def add_deps(g: Graph, deps: list) -> None:
    """Manifests and the cryptographic libraries they declare."""
    for d in deps:
        m = g.node(f"manifest:{d.path}", "manifest", d.path)
        lib = g.node(
            lib_id(d.ecosystem, d.name),
            "library",
            d.name,
            ecosystem=d.ecosystem,
            version=d.version,
            pq=d.pq,
            role=d.role,
            relation=getattr(d, "relation", "direct"),
        )
        how = "" if getattr(d, "relation", "direct") == "direct" else f" ({d.relation})"
        g.edge(m, lib, "declares", "manifest", "confirmed", f"{d.path}: {d.name} {d.version or '(not pinned)'}{how}")


def link_libraries(g: Graph) -> None:
    """Connect operations to the library that provides them, through the file's imports; record what stays unknown."""
    libs = {n.id for n in g.nodes.values() if n.type == "library"}
    for op in [n for n in g.nodes.values() if n.type == "operation"]:
        aliases = op.props.pop("_aliases", {})
        api, path, lang = op.props.get("api", ""), op.props.get("file", ""), op.props.get("language", "")
        if lang not in ("python", "go", "java", "js"):
            continue  # configuration (Terraform, Kubernetes, nginx, ...): a provider setting, not a library call
        target = None
        if lang == "python":
            for alias, full in aliases.items():
                if re.search(rf"(^|[^\w.]){re.escape(alias)}\b", api):
                    pkg = _PY_PACKAGES.get(full.split(".")[0])
                    if pkg:
                        target = (lib_id(*pkg), f"{path}: import {full} as {alias}")
                        break
        if target and target[0] in libs:
            g.edge(op.id, target[0], "provided-by", "import-alias", "inferred", target[1])
            g.edge(f"file:{path}", target[0], "imports", "import-alias", "inferred", target[1])
        else:
            if target and target[0].startswith("lib:runtime:"):
                why = f"standard library of the {target[0].split(':', 2)[2]} runtime; no scanned manifest pins its version"
            elif target:
                why = f"imports {target[0].split(':', 2)[2]} but no scanned manifest declares it"
            else:
                why = "no import of a known cryptographic library matched this call"
            g.unresolved.append({"node": op.id, "relation": "provided-by", "reason": why})


# ------------------------------------------------------------------------------------------------ certificates
def cert_id(cert) -> str:
    """Stable id of a certificate (its SHA-256 fingerprint)."""
    return f"cert:{cert.sha256.replace(':', '').lower()[:16]}"


def add_certificate(g: Graph, cert, where: str) -> str:
    """A certificate node, its key algorithm, and the file it was found in."""
    cid = g.node(cert_id(cert), "certificate", cert.subject, issuer=cert.issuer, is_ca=cert.is_ca,
                 not_after=cert.not_after.isoformat(), ski=cert.extras.get("ski", ""),
                 aki=cert.extras.get("aki", ""))  # fmt: skip
    if where and not where.startswith("tls:"):
        f = g.node(f"file:{where.split('#')[0]}", "file", where.split("#")[0])
        g.edge(f, cid, "contains", "x509", "confirmed", where)
    a = g.node(alg_id(cert.key.name), "algorithm", cert.key.name, status=cert.key.status, primitive=cert.key.primitive)
    g.edge(cid, a, "has-key", "x509", "confirmed", f"{cert.subject}: subject public key")
    return cid


def link_issuers(g: Graph) -> None:
    """Certificate issued-by certificate, from Authority Key Identifier = Subject Key Identifier."""
    certs = [n for n in g.nodes.values() if n.type == "certificate"]
    by_ski = {n.props["ski"]: n.id for n in certs if n.props.get("ski")}
    for c in certs:
        aki = c.props.get("aki")
        if not aki or c.props.get("ski") == aki:
            continue  # no AKI, or self-signed
        if aki in by_ski:
            g.edge(
                c.id,
                by_ski[aki],
                "issued-by",
                "ski-aki",
                "confirmed",
                f"AKI {aki} = SKI of {g.nodes[by_ski[aki]].label}",
            )
        else:
            g.unresolved.append({"node": c.id, "relation": "issued-by", "reason": f"issuer with SKI {aki} was not scanned"})


def add_endpoint(g: Graph, ep) -> None:
    """A TLS endpoint, the chain it presents and the key exchange it negotiates."""
    eid = g.node(f"tls:{ep.target}", "endpoint", ep.target)
    for i, cert in enumerate(ep.chain):
        cid = add_certificate(g, cert, "")
        g.edge(eid, cid, "presents", "tls-handshake", "confirmed", f"{ep.target} chain position {i}")
    for name, hs in ep.handshakes.items():
        if hs.ok and hs.group and name in ("default", "pqc"):
            a = g.node(alg_id(hs.group), "algorithm", hs.group)
            g.edge(
                eid,
                a,
                "negotiates",
                "tls-handshake",
                "confirmed",
                f"{ep.target} {name} handshake: {hs.protocol} {hs.group}",
            )


def add_hsm_keys(g: Graph, token: str, keys: list) -> None:
    """Keys held in a PKCS#11 token (metadata only)."""
    for k in keys:
        kid = g.node(f"hsm:{token}/{k.label or k.key_id}", "hsm-key", k.label or k.key_id, token=token,
                     sensitive=k.sensitive, extractable=k.extractable)  # fmt: skip
        a = g.node(alg_id(k.algo.name), "algorithm", k.algo.name, status=k.algo.status, primitive=k.algo.primitive)
        g.edge(kid, a, "is", "pkcs11", "confirmed", f"token {token}: {k.label}")


# ----------------------------------------------------------------------------------------------- findings
def add_findings(g: Graph, findings: list) -> None:
    """One task node per finding, attached to the node it is about when that node can be identified."""
    for f in findings:
        tid = g.node(f"task:{_sid(f.source, f.location, f.asset, f.message)}", "task", f"{f.priority} {f.asset}",
                     priority=f.priority, message=f.message, location=f.location, source=f.source)  # fmt: skip
        target = None
        if f.source in ("code", "iac"):
            path, _, line = f.location.rpartition(":")
            target = next((n.id for n in g.nodes.values() if n.type == "operation" and n.props.get("file") == path
                           and str(n.props.get("line")) == line), None)  # fmt: skip
            if target is None and f.source == "iac" and f"file:{path}" in g.nodes:
                target = f"file:{path}"  # a configuration setting (TLS policy, minimum version) of that file
        elif f.source == "tls":
            subj = f.asset.removeprefix("cert ")
            cands = [e.target for e in g.edges if e.source == f"tls:{f.location}" and e.type == "presents"]
            target = next((c for c in cands if g.nodes[c].label == subj), None) or f"tls:{f.location}"
        elif f.source == "file":
            subj = f.asset.removeprefix("cert ")
            target = next((n.id for n in g.nodes.values() if n.type == "certificate" and n.label == subj), None)
        elif f.source == "aws":
            target = f"cloud:{f.location}"
            if target not in g.nodes:
                target = g.node(target, "cloud-resource", f.location)
        elif f.source == "deps":
            target = next((n.id for n in g.nodes.values() if n.type == "library" and n.label.lower() in f.asset.lower()), None)
        if target and target in g.nodes:
            g.edge(tid, target, "affects", "finding", "confirmed", f.location)
        else:
            g.unresolved.append({"node": tid, "relation": "affects", "reason": f"no graph node for {f.location}"})


# ----------------------------------------------------------------------------------------------- queries
def _walk(g: Graph, start: str, forward: bool) -> dict[str, dict]:
    """Breadth-first over dependency edges; per reached node, the path's weakest confidence and its first edge."""
    out_e: dict[str, list[Edge]] = {}
    for e in g.edges:
        if e.type in DEPENDS:
            out_e.setdefault(e.source if forward else e.target, []).append(e)
    reached: dict[str, dict] = {}
    q = deque([(start, "confirmed", 0)])
    while q:
        cur, conf, depth = q.popleft()
        for e in out_e.get(cur, []):
            nxt = e.target if forward else e.source
            c = "inferred" if "inferred" in (conf, e.confidence) else "confirmed"
            if nxt != start and nxt not in reached:
                reached[nxt] = {"depth": depth + 1, "confidence": c, "via": e.type, "evidence": e.evidence}
                q.append((nxt, c, depth + 1))
    return reached


def resolve(g: Graph, query: str) -> list[str]:
    """Node ids matching an exact id, or else a case-insensitive substring of the id or label."""
    if query in g.nodes:
        return [query]
    q = query.lower()
    return [n.id for n in g.nodes.values() if q in n.id.lower() or q in n.label.lower()]


def impact(g: Graph, node_id: str) -> dict:
    """Where an asset is used, what it depends on, what a change would affect, and what blocks the migration."""
    uses = _walk(g, node_id, forward=True)
    affected = _walk(g, node_id, forward=False)
    blockers = [
        {"node": i, "label": g.nodes[i].label, "why": f"library pq support: {g.nodes[i].props.get('pq')}"}
        for i in [*uses, node_id]
        if i in g.nodes and g.nodes[i].type == "library" and g.nodes[i].props.get("pq") in ("no", "unknown", "conditional")
    ]
    tasks = [e.source for e in g.edges if e.type == "affects" and (e.target == node_id or e.target in affected)]
    gaps = [u for u in g.unresolved if u["node"] == node_id or u["node"] in affected or u["node"] in uses]
    return {"node": node_id, "depends_on": uses, "affected": affected, "blockers": blockers,
            "tasks": sorted(set(tasks)), "unresolved": gaps}  # fmt: skip


def migration_order(g: Graph) -> list[dict]:
    """Tasks in an order that respects dependencies: library upgrades first, issuing CAs before the certificates they
    sign, then code, then endpoints. Ties broken by priority.
    """
    rank = {"library": 0, "certificate": 1, "hsm-key": 2, "operation": 3, "cloud-resource": 4, "endpoint": 4}
    out = []
    for e in g.edges:
        if e.type != "affects":
            continue
        t, target = g.nodes[e.source], g.nodes.get(e.target)
        if not target:
            continue
        chain_depth = 0
        if target.type == "certificate":  # issuers first: the more issuers above a certificate, the later it goes
            chain_depth = len([x for x in _walk(g, target.id, True).values() if x["via"] == "issued-by"])
        blockers = impact(g, target.id)["blockers"] if target.type == "operation" else []
        out.append({"task": t.id, "priority": t.props["priority"], "label": t.label, "target": target.id,
                    "target_type": target.type, "blocked_by": [b["node"] for b in blockers],
                    "_key": (rank.get(target.type, 5), chain_depth, t.props["priority"])})  # fmt: skip
    out.sort(key=lambda r: r.pop("_key"))
    return out


def save(g: Graph, path: str | Path) -> None:
    """Write the graph as JSON."""
    Path(path).write_text(json.dumps(g.to_dict(), indent=1, default=str) + "\n")


def load(path: str | Path) -> Graph:
    """Read a graph written by :func:`save`."""
    return Graph.from_dict(json.loads(Path(path).read_text()))
