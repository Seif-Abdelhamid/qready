"""The website's browser demo must run exactly the tested package (scripts/build_site.py copies it)."""

import hashlib
import json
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


def test_index_references_current_asset_versions():
    html = (ROOT / "docs/index.html").read_text()
    for asset in ("assets/app.js", "assets/style.css", "assets/globe.js"):
        digest = hashlib.sha256((ROOT / "docs" / asset).read_bytes()).hexdigest()[:16]
        assert f"{asset}?v={digest}" in html, f"{asset} version is stale: run python scripts/build_site.py"
