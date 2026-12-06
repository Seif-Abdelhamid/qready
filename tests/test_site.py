"""The website's browser demo must run exactly the tested package (scripts/build_site.py copies it)."""

import hashlib
import json
import posixpath
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_site_copy_matches_package():
    pkg = sorted(p.name for p in (ROOT / "qready").glob("*.py"))
    manifest = json.loads((ROOT / "docs/py/manifest.json").read_text())
    assert sorted(manifest) == pkg
    for name, digest in manifest.items():
        # each module URL carries its content hash, so a browser never mixes cached old and new modules
        assert digest == hashlib.sha256((ROOT / "qready" / name).read_bytes()).hexdigest()[:16]
    for name in pkg:
        assert (ROOT / "docs/py/qready" / name).read_text() == (ROOT / "qready" / name).read_text(), (
            f"docs/py/qready/{name} is stale: run python scripts/build_site.py"
        )


def test_site_data_present_and_consistent():
    survey = json.loads((ROOT / "docs/data/survey.json").read_text())
    reach = [s for s in survey["sites"] if s["reachable"]]
    assert len(survey["sites"]) == 100 and survey["tranco_list_id"] == "Y82ZG"
    assert sum(s["pqc_supported"] for s in reach) == 48 and len(reach) == 76
    ct = json.loads((ROOT / "docs/data/ct.json").read_text())
    assert ct["entries"] == 4000 and dict(ct["key_status"]) == {"quantum-vulnerable": 4000}
    html = (ROOT / "docs/index.html").read_text()
    for figure in (">48<", ">76<", "75%", ">133<", ">18<"):
        assert figure in html, f"static figure {figure} missing from index.html"


def test_nojekyll_so_pages_serves_init_py():
    # without it GitHub Pages (Jekyll) 404s py/qready/__init__.py and the browser demo cannot import
    assert (ROOT / "docs" / ".nojekyll").exists()


def test_pages_reference_current_asset_versions():
    pages = {
        "index.html": ("assets/app.js", "assets/style.css", "assets/globe.js"),
        "dashboard/index.html": ("dashboard/app.js", "dashboard/app.css", "dashboard/graph.js", "dashboard/history.js"),
    }
    for page, assets in pages.items():
        html = (ROOT / "docs" / page).read_text()
        for asset in assets:
            ref = posixpath.relpath(asset, posixpath.dirname(page) or ".")
            digest = hashlib.sha256((ROOT / "docs" / asset).read_bytes()).hexdigest()[:16]
            assert f'"{ref}?v={digest}"' in html, f"{page}: {asset} version is stale: run python scripts/build_site.py"


def test_dashboard_is_a_standalone_app():
    # its own shell and styles, not a page of the marketing site; the old URL forwards to it
    html = (ROOT / "docs/dashboard/index.html").read_text()
    assert (
        "assets/style.css" not in html
        and 'class="shell"' in html
        and "../data/lab-findings.json" in (ROOT / "docs/dashboard/app.js").read_text()
    )
    assert 'url=dashboard/"' in (ROOT / "docs/dashboard.html").read_text()


def test_dashboard_dataset_is_the_committed_lab_scan():
    # the lab regenerates reports/ (new serial numbers and timestamps) whenever it runs, so the dashboard copy is
    # checked for completeness and consistency, not byte equality
    findings = json.loads((ROOT / "docs/data/lab-findings.json").read_text())["findings"]
    assert {f["priority"] for f in findings} == {"P0", "P1", "P2", "P3"}
    cbom = json.loads((ROOT / "docs/data/lab-cbom.json").read_text())
    assert cbom["bomFormat"] == "CycloneDX" and cbom["specVersion"] == "1.6"
    assert cbom["dependencies"] and any(c["type"] == "library" for c in cbom["components"])


def test_dashboard_graph_dataset_and_view():
    """The dashboard ships the lab graph and loads it through graph.js, which escapes file values."""
    g = json.loads((ROOT / "docs/data/lab-graph.json").read_text())
    assert g["format"] == "qready-graph" and g["counts"]["nodes"] == len(g["nodes"])
    assert {e["confidence"] for e in g["edges"]} <= {"confirmed", "inferred"}
    js = (ROOT / "docs/dashboard/graph.js").read_text()
    assert "esc(" in js and "innerHTML" in js and "fetch(" not in js  # renders only what app.js hands it
    assert "../data/lab-graph.json" in (ROOT / "docs/dashboard/app.js").read_text()


def test_standards_watch_reports_changes_without_touching_rules():
    """A missing phrase is 'changed' (exit 1 in CI); an outage is only 'unreachable'."""
    import importlib.util
    import urllib.error

    spec = importlib.util.spec_from_file_location("sw", ROOT / "scripts" / "standards_watch.py")
    sw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sw)
    entry = {"fact": "f", "url": "https://x.test/", "used_in": "u", "phrases": ["ML_DSA_65", "PQ"]}
    assert sw.check(entry, get=lambda u: "keys ML_DSA_65 and PQ policies")["status"] == "ok"
    changed = sw.check(entry, get=lambda u: "keys ML_DSA_65 only")
    assert changed["status"] == "changed" and "PQ" in changed["detail"]

    def down(u):
        raise urllib.error.URLError("503")

    assert sw.check(entry, get=down)["status"] == "unreachable"
    assert all(e["url"].startswith("https://") and e["phrases"] for e in sw.WATCH)


def test_dashboard_history_is_labelled_demo_data():
    """The default history is the end-to-end demo's real export, shown with a demonstration label."""
    h = json.loads((ROOT / "docs/data/demo-history.json").read_text())
    assert h["format"] == "qready-history" and len(h["timeline"]) == 2
    assert h["findings"][0]["status"] == "resolved" and "/" not in h["timeline"][0]["scope"].split(":", 1)[1]
    assert "Demonstration data" in (ROOT / "docs/dashboard/app.js").read_text()
