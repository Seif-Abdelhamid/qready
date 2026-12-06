"""End-to-end lab test: real OpenSSL >= 3.5 handshakes, real certificates, real SoftHSM2 token.

Runs only with QREADY_LAB=1 (CI lab job, or locally after installing OpenSSL >= 3.5, softhsm2 and
OpenSC). Asserts the classification of every lab target, not just that the scan ran.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
pytestmark = [
    pytest.mark.lab,
    pytest.mark.skipif(os.environ.get("QREADY_LAB") != "1", reason="set QREADY_LAB=1 to run the lab"),
]


@pytest.fixture(scope="module")
def lab():
    env = {**os.environ, "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ.get('PATH', '')}"}
    subprocess.run(["bash", "lab/demo.sh"], cwd=ROOT, check=True, env=env)
    return (
        json.loads((ROOT / "reports/lab-cbom.json").read_text()),
        (ROOT / "reports/lab-report.md").read_text(),
    )


def test_each_endpoint_classified(lab):
    cbom, _ = lab
    pqc = {
        c["name"]: next(p["value"] for p in c["properties"] if p["name"] == "qready:pqc-key-exchange")
        for c in cbom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "protocol"
    }
    assert pqc == {
        "TLS 127.0.0.1:44301": "false",
        "TLS 127.0.0.1:44302": "true",
        "TLS 127.0.0.1:44303": "true",
        "TLS 127.0.0.1:44304": "true",
        "TLS 127.0.0.1:44305": "false",
    }


def test_report_contents(lab):
    _, md = lab
    assert "fell back to DH-2048" in md
    assert "expires in" in md and "expiring.lab" in md
    assert "past the 2035 disallow date" in md
    assert "qready-lab/lab-signing-v1" in md and "ML-DSA keys" in md
    assert "ML-DSA-65 key (quantum-safe)" in md


def test_cbom_schema_valid(lab):
    from tests.test_findings_cbom_cli import validator

    cbom, _ = lab
    assert list(validator().iter_errors(cbom)) == []
