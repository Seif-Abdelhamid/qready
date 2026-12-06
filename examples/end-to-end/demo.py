"""End-to-end migration of one finding, every step reproducible and recorded as evidence.

    python examples/end-to-end/demo.py [--out DIR] [--no-sandbox]

On a copy of ``examples/ai-fix-demo`` (a webhook signer using HMAC-SHA1):

1. discover: ``qready scan --graph --record`` finds SHA-1 used as an HMAC hash;
2. understand: the dependency graph says what the operation belongs to and what calls it;
3. standards: the finding's transition text (NIST IR 8547 for SHA-1);
4. alternative: HMAC-SHA256, same construction and API (Python ``hmac``), no new dependency;
5. compatibility: signatures change length (40 -> 64 hex characters), so every verifier must move together; here
   signer and verifier live in the same module, which the graph shows;
6. patch: the one-line diff Claude proposed in PR #1 (replayed from ``PATCH`` below, so the demo runs offline);
7. regression tests: ``examples/ai-fix-demo/test_webhook.py`` (round trip, tampered body/signature, wrong key);
8. validation: ``qready.validate`` stages, with the tests run in a network-less container (``--no-sandbox`` skips
   the test stage when Docker is not available, and the evidence says so);
9. before/after inventory: algorithms in the CBOM before and after applying the patch to the copy;
10. lifecycle: the history marks the finding ``migration-validated``; a rescan after the change marks it resolved;
11. evidence: ``evidence.json`` and ``evidence.md`` in the output directory.

Nothing outside the output directory is modified, and nothing is merged or deployed.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from contextlib import closing
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))

from qready import cli, history  # noqa: E402
from qready.ai import apply_unified_diff  # noqa: E402
from qready.codescan import scan  # noqa: E402
from qready.findings import code_findings  # noqa: E402
from qready.graph import impact, load  # noqa: E402
from qready.validate import DockerRunner, validate_patch  # noqa: E402

# the patch from PR #1 (opened by the qready-bot GitHub App after Claude proposed it), unchanged
PATCH = """\
--- a/webhook.py
+++ b/webhook.py
@@ -10,7 +10,7 @@

 def sign(secret: bytes, body: bytes) -> str:
     \"\"\"Hex HMAC of the request body.\"\"\"
-    return hmac.new(secret, body, hashlib.sha1).hexdigest()
+    return hmac.new(secret, body, hashlib.sha256).hexdigest()


 def verify(secret: bytes, body: bytes, signature: str) -> bool:
"""
TESTS = "python -m unittest discover -s . -v"


def algorithms(cbom: Path) -> list[str]:
    """Algorithm names in a CBOM, sorted."""
    comps = json.loads(cbom.read_text())["components"]
    return sorted(c["name"] for c in comps if c.get("cryptoProperties", {}).get("assetType") == "algorithm")


def scan_to(code: Path, out: Path, tag: str, db: Path) -> dict:
    """Run qready scan with every output and return the findings document."""
    outputs = {"--cbom": "cbom", "--json": "findings", "--graph": "graph"}
    args = ["scan", "--code", str(code), "--record", str(db), "--report", str(out / f"report-{tag}.md")]
    for flag, name in outputs.items():
        args += [flag, str(out / f"{name}-{tag}.json")]
    cli.main(args)
    return json.loads((out / f"findings-{tag}.json").read_text())


def main() -> int:
    """Run every step and write the evidence bundle."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=Path(tempfile.mkdtemp(prefix="qready-e2e-")))
    ap.add_argument("--no-sandbox", action="store_true", help="skip the container test stage")
    args = ap.parse_args()
    out = args.out
    out.mkdir(parents=True, exist_ok=True)
    work = out / "service"
    if work.exists():
        shutil.rmtree(work)
    shutil.copytree(ROOT / "examples" / "ai-fix-demo", work, ignore=shutil.ignore_patterns("validate_demo.py", "__pycache__"))
    db = out / "history.sqlite"
    if db.exists():
        db.unlink()
    ev: dict = {"service": "examples/ai-fix-demo (copied)", "steps": {}}

    # 1-3 discover, understand, standards
    before = scan_to(work, out, "before", db)
    finding = next(f for f in before["findings"] if f["asset"] == "SHA-1")
    g = load(out / "graph-before.json")
    op = next(n.id for n in g.nodes.values() if n.type == "operation" and n.props.get("file") == "webhook.py")
    imp = impact(g, op)
    callers = sorted(g.nodes[i].label for i, r in imp["affected"].items() if g.nodes[i].type == "function")
    ev["steps"]["discover"] = {"finding": finding, "operation": op}
    ev["steps"]["understand"] = {"affected_functions": callers, "unresolved": imp["unresolved"]}
    ev["steps"]["standards"] = finding.get("transition") or finding["message"]

    # 4-5 alternative and compatibility (stated, and checked by the tests below)
    ev["steps"]["alternative"] = "HMAC-SHA256 via the same hmac.new call; no new dependency"
    ev["steps"]["compatibility"] = (
        "tag length changes from 40 to 64 hex characters; every verifier must change together. "
        f"Verifier and signer share this module ({', '.join(callers)}), so one change covers both."
    )

    # 6-8 patch, tests, validation
    original = (work / "webhook.py").read_text()
    patched = apply_unified_diff(original, PATCH)
    target = next(f for f in code_findings(scan(work / "webhook.py")) if f.asset == "SHA-1")
    v = validate_patch(work, "webhook.py", original, patched, target, {"webhook.py"},
                       "" if args.no_sandbox else TESTS, None if args.no_sandbox else DockerRunner(), timeout=300)  # fmt: skip
    ev["steps"]["patch"] = PATCH
    ev["steps"]["validation"] = v.to_dict()
    if v.status not in ("tests-passed", "static-checks-passed"):
        print(f"validation failed: {v.status}\n{v.summary()}")
        return 1
    with closing(history.connect(db)) as conn:
        fid = next(r["id"] for r in history.inventory(conn) if r["asset"] == "SHA-1")
        history.set_status(conn, fid, "migration-validated", f"validator status {v.status}; PR #1")

    # 9-10 apply to the copy, rescan, compare, lifecycle
    (work / "webhook.py").write_text(patched)
    after = scan_to(work, out, "after", db)
    with closing(history.connect(db)) as conn:
        state = next(r for r in history.inventory(conn) if r["id"] == fid)
        changes = history.changes(conn)
    ev["steps"]["inventory"] = {
        "before": algorithms(out / "cbom-before.json"),
        "after": algorithms(out / "cbom-after.json"),
        "findings_before": len(before["findings"]),
        "findings_after": len(after["findings"]),
    }
    ev["steps"]["lifecycle"] = {"finding_id": fid, "status_after_rescan": state["status"], "changes": changes}
    ev["result"] = {
        "validation_status": v.status,
        "finding_resolved": state["status"] == "resolved",
        "not_claimed": ["interoperability with external verifiers", "performance", "merge or deployment"],
    }

    (out / "evidence.json").write_text(json.dumps(ev, indent=2, default=str))
    md = [
        "# qready end-to-end migration evidence", "",
        f"- Finding: {finding['priority']} {finding['asset']} at `{finding['location']}`: {finding['message']}",
        f"- Standard: {ev['steps']['standards']}",
        f"- Affected functions (graph): {', '.join(callers)}",
        f"- Alternative: {ev['steps']['alternative']}",
        f"- Compatibility: {ev['steps']['compatibility']}",
        f"- Validation: **{v.status}**", "", v.summary(), "",
        f"- Algorithms before: {', '.join(ev['steps']['inventory']['before']) or 'none'}",
        f"- Algorithms after: {', '.join(ev['steps']['inventory']['after']) or 'none reported'} (SHA-256 is not "
        "inventoried: strong symmetric primitives are out of scope; the security-ops stage shows the MAC is still there)",
        f"- Lifecycle: migration-validated, then **{state['status']}** after the rescan",
        "- Not claimed: interoperability with external verifiers, performance; nothing merged or deployed.",
    ]  # fmt: skip
    (out / "evidence.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))
    print(f"\nEvidence: {out / 'evidence.json'}")
    return 0 if ev["result"]["finding_resolved"] else 1


if __name__ == "__main__":
    sys.exit(main())
