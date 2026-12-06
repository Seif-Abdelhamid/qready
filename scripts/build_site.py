"""Assemble the static website in docs/ (served by GitHub Pages).

- copies the real qready package into docs/py/qready/ so the browser demo runs the tested code
  (tests/test_site.py fails if the copy drifts from qready/)
- copies demo samples (lab certificates, planted-code fixtures) into docs/samples/
- copies measured results (bench outputs) into docs/data/

    python scripts/build_site.py [--survey s.json] [--ct ct.json] [--oss oss.json]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import posixpath
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
PAGES = {
    "index.html": ("assets/app.js", "assets/style.css", "assets/globe.js"),
    "dashboard/index.html": ("dashboard/app.js", "dashboard/app.css", "dashboard/graph.js", "dashboard/history.js"),
}
LAB = {
    "lab-findings.json": "reports/lab-findings.json",
    "lab-cbom.json": "reports/lab-cbom.json",
    "lab-graph.json": "reports/lab-graph.json",
}
SAMPLES = {
    "cert-classic.pem": "tests/fixtures/classic.chain.pem",
    "cert-pqc.pem": "tests/fixtures/pqc.lab.pem",
    "cert-legacy.pem": "tests/fixtures/legacy-1024.pem",
    "cert-p256-chain.pem": "tests/fixtures/p256-chain.pem",
    "code-python.py": "tests/fixtures/code/payments.py",
    "code-go.go": "tests/fixtures/code/tls.go",
    "code-java.java": "tests/fixtures/code/Signer.java",
    "code-js.ts": "tests/fixtures/code/webcrypto.ts",
}


def _stamp_assets() -> None:
    """Point each page at assets/<file>?v=<content hash> so a cached page never pairs with a newer script."""
    for page, assets in PAGES.items():
        index = DOCS / page
        html = index.read_text()
        for asset in assets:
            ref = asset_ref(page, asset)
            digest = hashlib.sha256((DOCS / asset).read_bytes()).hexdigest()[:16]
            html = re.sub(r'(["/])' + re.escape(ref) + r'(\?v=[0-9a-f]*)?"', rf'\g<1>{ref}?v={digest}"', html)
        index.write_text(html)


def asset_ref(page: str, asset: str) -> str:
    """How ``page`` refers to ``asset``: a path relative to the page's own folder."""
    return posixpath.relpath(asset, posixpath.dirname(page) or ".")


def build(data: dict[str, Path | None]) -> None:
    py = DOCS / "py" / "qready"
    if py.exists():
        shutil.rmtree(py)
    py.mkdir(parents=True)
    files = sorted(p.name for p in (ROOT / "qready").glob("*.py"))
    for name in files:
        shutil.copy2(ROOT / "qready" / name, py / name)
    # {module: content hash}; the page fetches the manifest uncached and each module as name?v=hash, so a
    # browser holding cached old modules after a deploy can never mix them with new ones
    manifest = {name: hashlib.sha256((ROOT / "qready" / name).read_bytes()).hexdigest()[:16] for name in files}
    (DOCS / "py" / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    # GitHub Pages runs Jekyll by default, which drops files starting with "_" (e.g. __init__.py)
    (DOCS / ".nojekyll").write_text("")
    _stamp_assets()
    (DOCS / "samples").mkdir(exist_ok=True)
    for dst, src in SAMPLES.items():
        shutil.copy2(ROOT / src, DOCS / "samples" / dst)
    (DOCS / "data").mkdir(exist_ok=True)
    for dst, src in LAB.items():  # the dashboard's default dataset: the committed lab scan (lab/demo.sh)
        if (ROOT / src).exists():
            shutil.copy2(ROOT / src, DOCS / "data" / dst)
    for name, src in data.items():
        if src:
            shutil.copy2(src, DOCS / "data" / f"{name}.json")


def main() -> None:
    ap = argparse.ArgumentParser()
    for name in ("survey", "ct", "oss"):
        ap.add_argument(f"--{name}", type=Path)
    args = ap.parse_args()
    build({"survey": args.survey, "ct": args.ct, "oss": args.oss})


if __name__ == "__main__":
    main()
