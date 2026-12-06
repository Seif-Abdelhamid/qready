"""Run three candidate patches for webhook.py through the staged validator with the real Docker sandbox.

    python examples/ai-fix-demo/validate_demo.py [--json OUT]

1. ``pr1``: the patch Claude proposed in PR #1 (HMAC-SHA1 -> HMAC-SHA256).
2. ``always-true``: removes the finding by making verify() accept everything.
3. ``wrong-key``: keeps every security call (static checks pass) but verifies against the wrong key.

Expected: 1 -> tests-passed, 2 -> validation-failed at the static security-ops stage, 3 -> validation-failed at the
tests stage. The tests are the standard-library unittest file next to this script, run with no network.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))

from qready.ai import apply_unified_diff  # noqa: E402
from qready.codescan import scan  # noqa: E402
from qready.findings import code_findings  # noqa: E402
from qready.validate import DockerRunner, validate_patch  # noqa: E402

SIGN = "    return hmac.new(secret, body, hashlib.sha1).hexdigest()"
VERIFY = "    return hmac.compare_digest(sign(secret, body), signature)"
PATCHES = {
    "pr1": [(SIGN, SIGN.replace("sha1", "sha256"))],
    "always-true": [(SIGN, SIGN.replace("sha1", "sha256")), (VERIFY, "    return True")],
    "wrong-key": [(SIGN, SIGN.replace("sha1", "sha256")), (VERIFY, VERIFY.replace("sign(secret,", 'sign(b"",'))],
}
TEST = "python -m unittest discover -s . -v"  # regression tests: must pass before and after


def diff_for(text: str, edits: list[tuple[str, str]]) -> str:
    """A unified diff with one single-line hunk per edit."""
    lines = text.splitlines()
    out = ["--- a/webhook.py", "+++ b/webhook.py"]
    for old, new in edits:
        n = lines.index(old) + 1
        out += [f"@@ -{n},1 +{n},1 @@", f"-{old}", f"+{new}"]
    return "\n".join(out) + "\n"


def main() -> int:
    """Validate every patch and print the stage table."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", type=Path)
    args = ap.parse_args()
    original = (HERE / "webhook.py").read_text()
    finding = next(f for f in code_findings(scan(HERE / "webhook.py")) if f.asset == "SHA-1")
    runner = DockerRunner()
    report = {}
    for name, edits in PATCHES.items():
        patched = apply_unified_diff(original, diff_for(original, edits))
        v = validate_patch(HERE, "webhook.py", original, patched, finding, {"webhook.py"}, TEST, runner, timeout=300)
        report[name] = v.to_dict()
        print(f"\n== {name}: {v.status}\n{v.summary()}")
    if args.json:
        args.json.write_text(json.dumps(report, indent=1) + "\n")
    ok = (
        report["pr1"]["status"] == "tests-passed"
        and report["always-true"]["status"] == "validation-failed"
        and report["wrong-key"]["status"] == "validation-failed"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
