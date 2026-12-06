"""Assemble the static website in docs/ (served by GitHub Pages).

- copies the real qready package into docs/py/qready/ so the browser demo runs the tested code
  (tests/test_site.py fails if the copy drifts from qready/)
- copies demo samples (lab certificates, planted-code fixtures) into docs/samples/
- copies measured results (bench outputs) into docs/data/

    python scripts/build_site.py [--survey s.json] [--ct ct.json] [--oss oss.json]
"""

from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
SAMPLES = {
    "cert-classic.pem": "tests/fixtures/classic.chain.pem",
    "cert-pqc.pem": "tests/fixtures/pqc.lab.pem",
    "cert-legacy.pem": "tests/fixtures/legacy-1024.pem",
    "code-python.py": "tests/fixtures/code/payments.py",
    "code-go.go": "tests/fixtures/code/tls.go",
    "code-java.java": "tests/fixtures/code/Signer.java",
    "code-js.ts": "tests/fixtures/code/webcrypto.ts",
}


def build(data: dict[str, Path | None]) -> None:
    py = DOCS / "py" / "qready"
    if py.exists():
        shutil.rmtree(py)
    py.mkdir(parents=True)
    files = sorted(p.name for p in (ROOT / "qready").glob("*.py"))
    for name in files:
        shutil.copy2(ROOT / "qready" / name, py / name)
    (DOCS / "py" / "manifest.json").write_text(json.dumps(files, indent=1) + "\n")
    # GitHub Pages runs Jekyll by default, which drops files starting with "_" (e.g. __init__.py)
    (DOCS / ".nojekyll").write_text("")
    (DOCS / "samples").mkdir(exist_ok=True)
    for dst, src in SAMPLES.items():
        shutil.copy2(ROOT / src, DOCS / "samples" / dst)
    (DOCS / "data").mkdir(exist_ok=True)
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
