"""Cryptographic dependency graph: evidence-backed edges, stable ids, impact and ordering."""

import json
import shutil
from pathlib import Path

from qready import cli
from qready.codescan import scan
from qready.deps import scan_deps
from qready.graph import Graph, add_code, add_deps, impact, link_libraries, load, migration_order, resolve

FIX = Path(__file__).parent / "fixtures"
APP = FIX / "graphapp"


def build(root: Path) -> Graph:
    """Code + manifests of one tree, libraries linked."""
    g = Graph()
    add_code(g, root, scan(root))
    add_deps(g, scan_deps(root))
    link_libraries(g)
    return g


def edges(g, type_):
    """(source, target, method, confidence) of every edge of one type."""
    return {(e.source, e.target, e.method, e.confidence) for e in g.edges if e.type == type_}


def test_call_edges_within_and_across_files():
    g = build(APP)
    calls = edges(g, "calls")
    assert ("fn:auth.py::issue", "fn:auth.py::sign_token", "ast", "confirmed") in calls
    assert ("fn:payments.py::charge", "fn:auth.py::issue", "ast-import", "confirmed") in calls


def test_library_link_is_inferred_and_runtime_gap_is_recorded_not_guessed():
    g = build(APP)
    provided = edges(g, "provided-by")
    assert provided and all(t == "lib:pypi:cryptography" and c == "inferred" for _, t, _, c in provided)
    md5 = next(n for n in g.nodes.values() if n.type == "operation" and "md5" in n.props["api"])
    gap = next(u for u in g.unresolved if u["node"] == md5.id)
    assert "standard library" in gap["reason"]
    assert not any(e.source == md5.id and e.type == "provided-by" for e in g.edges)


def test_every_edge_has_method_confidence_and_evidence():
    g = build(APP)
    assert g.edges and all(e.method and e.confidence in ("confirmed", "inferred") and e.evidence for e in g.edges)


def test_operation_ids_survive_line_shifts(tmp_path):
    shutil.copytree(APP, tmp_path / "app")
    before = {n.label: n.id for n in build(tmp_path / "app").nodes.values() if n.type == "operation"}
    p = tmp_path / "app" / "auth.py"
    p.write_text("# moved down by a header comment\n\n\n" + p.read_text())
    after = {n.label: n.id for n in build(tmp_path / "app").nodes.values() if n.type == "operation"}
    assert before == after


def test_impact_reaches_callers_in_other_files_and_names_blockers():
    g = build(APP)
    op = next(n.id for n in g.nodes.values() if n.type == "operation" and n.label == "RSA in sign_token")
    res = impact(g, op)
    assert {"fn:auth.py::issue", "fn:payments.py::charge"} <= set(res["affected"])
    assert res["affected"]["fn:payments.py::charge"]["depth"] == 3
    assert [b["node"] for b in res["blockers"]] == ["lib:pypi:cryptography"]  # cryptography 41 has no ML-KEM/ML-DSA


def test_resolve_by_id_or_label():
    g = build(APP)
    assert resolve(g, "fn:auth.py::issue") == ["fn:auth.py::issue"]
    assert "fn:payments.py::charge" in resolve(g, "charge")


def test_scan_writes_graph_and_impact_orders_issuers_first(tmp_path, capsys):
    out = tmp_path / "g.json"
    argv = ["scan", "--code", str(APP), "--deps", str(APP), "--certs", str(FIX / "p256-chain.pem")]
    assert cli.main([*argv, "--graph", str(out), "--report", str(tmp_path / "r.md")]) in (0, 1)
    g = load(out)
    assert json.loads(out.read_text())["format"] == "qready-graph"
    issued = edges(g, "issued-by")
    assert len(issued) == 1 and all(m == "ski-aki" for _, _, m, _ in issued)
    order = [r["target"] for r in migration_order(g)]
    leaf, ca = next(iter(issued))[:2]
    assert order.index(ca) < order.index(leaf)  # the issuing CA migrates before the certificates it signs
    assert order[0].startswith("lib:")  # library upgrades come first
    assert cli.main(["impact", str(out), "RSA in sign_token"]) == 0
    assert "charge (payments.py)" in capsys.readouterr().out


def test_round_trip(tmp_path):
    g = build(APP)
    p = tmp_path / "g.json"
    p.write_text(json.dumps(g.to_dict(), default=str))
    g2 = load(p)
    assert g2.to_dict()["counts"] == g.to_dict()["counts"] and len(g2.edges) == len(g.edges)


def test_pattern_hits_are_inferred_edges():
    """Go/Java/JS hits found by line patterns become inferred edges with method 'pattern'."""
    g = Graph()
    root = FIX / "code"
    add_code(g, root, scan(root))
    assert {e.confidence for e in g.edges} <= {"confirmed", "inferred"}
    go = [e for e in g.edges if e.type == "uses" and e.evidence.startswith("tls.go")]
    assert go and all(e.method == "pattern" and e.confidence == "inferred" for e in go)


def test_edge_index_survives_round_trip():
    g = Graph()
    g.edge("a", "b", "calls", "ast", "confirmed", "first")
    g.edge("a", "b", "calls", "ast", "confirmed", "duplicate")
    loaded = Graph.from_dict(g.to_dict())
    loaded.edge("a", "b", "calls", "ast", "confirmed", "duplicate")
    loaded.edge("a", "b", "uses", "ast", "confirmed", "different type")
    assert len(loaded.edges) == 2
    assert loaded.edges[0].evidence == "first"


def test_large_graph_deduplicates_edges():
    g = Graph()
    for i in range(10000):
        g.edge("root", str(i), "contains", "ast", "confirmed", "fixture")
    for i in range(10000):
        g.edge("root", str(i), "contains", "ast", "confirmed", "duplicate")
    assert len(g.edges) == 10000
