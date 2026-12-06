"""qready command line.

    qready scan [--tls host:port ...] [--targets file] [--code DIR ...] [--certs DIR ...]
                [--pkcs11-module LIB --token LABEL] [--cbom out.json] [--report out.md]
                [--fail-on P0|P1|P2]

Only scan TLS endpoints you own or are authorized to test. Targets are taken literally: there is no
range expansion, and at most 256 TLS targets per run.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .ai import ACCEPTED, provider_from_env, suggest
from .cbom import CbomBuilder
from .certs import scan_dir
from .codescan import scan
from .deps import scan_deps
from .diff import diff_findings, regressions
from .diff import render as render_diff
from .findings import ORDER, code_findings, dep_findings, endpoint_findings, file_findings, hsm_findings, sort_findings
from .hsm import list_token
from .migrate import plan_nginx
from .migrate import render as render_plan
from .policy import PolicyError, apply_policy, load_policy
from .report import render
from .tlsprobe import ClientError, TargetError, check_openssl, parse_target, probe
from .validate import DockerRunner

MAX_TARGETS = 256


def _targets(args: argparse.Namespace) -> list[str]:
    targets = list(args.tls or [])
    if args.targets:
        for line in Path(args.targets).read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                targets.append(line)
    for t in targets:
        parse_target(t)
    if len(targets) > MAX_TARGETS:
        raise TargetError(f"{len(targets)} targets; qready probes at most {MAX_TARGETS} per run")
    return targets


def _suggest(args: argparse.Namespace) -> int:
    runner = DockerRunner(image=args.image, setup=args.setup_cmd or "") if args.test_cmd else None
    try:
        result = suggest(args.code, args.location, provider_from_env(), args.test_cmd or "", runner)
    except (LookupError, ValueError, OSError) as exc:
        print(f"qready: suggest: {exc}", file=sys.stderr)
        return 2
    if result.status == "prompt-only":
        print("No ANTHROPIC_API_KEY set: this is the redacted request qready would send (usable with any model).\n")
        print(result.system, "\n\n", result.prompt, sep="")
    else:
        print(f"{result.status}: {result.reason}\n")
        for st in result.validation.get("stages", []):
            print(f"  {st['name']:<16} {st['result']:<12} {st['detail']}")
        if result.patch:
            print("\n" + result.patch)
        if result.status in ACCEPTED:
            print("\nA human must still review this change; qready never merges or deploys it.")
    if args.out and result.status in ACCEPTED:
        Path(args.out).write_text(result.patch + "\n")
    if args.json:
        Path(args.json).write_text(json.dumps(result.to_dict(), indent=2))
    return 0 if result.status in (*ACCEPTED, "prompt-only") else 1


def _diff(args: argparse.Namespace) -> int:
    try:
        old, new = (json.loads(Path(p).read_text())["findings"] for p in (args.old, args.new))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"qready: diff: cannot read scan output ({exc})", file=sys.stderr)
        return 2
    d = diff_findings(old, new)
    print(render_diff(d))
    if args.json:
        Path(args.json).write_text(json.dumps(d.to_dict(), indent=2))
    if args.fail_on_new and regressions(d, args.fail_on_new):
        return 1
    return 0


def _migrate(args: argparse.Namespace) -> int:
    path = Path(args.nginx)
    try:
        text = path.read_text()
    except OSError as exc:
        print(f"qready: {exc}", file=sys.stderr)
        return 2
    plan = plan_nginx(text, path.name)
    print(render_plan(plan))
    if args.plan:
        Path(args.plan).write_text(json.dumps(plan.to_dict(), indent=2))
    if args.write and plan.changed:
        path.with_name(path.name + ".bak").write_text(text)
        path.write_text(plan.new_text)
        print(f"Wrote {path} (backup: {path.name}.bak). Now: nginx -t && nginx -s reload, then validate.")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Entry point; returns the process exit code."""
    ap = argparse.ArgumentParser(prog="qready", description="Quantum-readiness crypto inventory -> CycloneDX CBOM")
    ap.add_argument("--version", action="version", version=f"qready {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="inventory TLS endpoints, source code, certificate files and an HSM token")
    s.add_argument("--tls", action="append", metavar="HOST:PORT", help="TLS endpoint you own (repeatable)")
    s.add_argument("--targets", metavar="FILE", help="file with one host:port per line")
    s.add_argument("--code", action="append", metavar="DIR", help="source tree to scan (repeatable)")
    s.add_argument("--certs", action="append", metavar="DIR", help="directory of PEM certificates (repeatable)")
    s.add_argument("--deps", action="append", metavar="DIR", help="dependency manifests to inventory (repeatable)")
    s.add_argument("--pkcs11-module", metavar="LIB", help="PKCS#11 module, e.g. libsofthsm2.so")
    s.add_argument("--token", metavar="LABEL", help="token label (PIN from $QREADY_PKCS11_PIN)")
    s.add_argument("--openssl", default="openssl", help="OpenSSL >= 3.5 binary (ML-KEM/ML-DSA support)")
    s.add_argument("--cbom", metavar="FILE", help="write the CycloneDX 1.6 CBOM here")
    s.add_argument("--report", metavar="FILE", help="write the Markdown migration report here")
    s.add_argument("--fail-on", choices=["P0", "P1", "P2"], help="exit 1 if any finding at or above this priority")
    s.add_argument("--policy", metavar="FILE", help="qready.toml: disallowed algorithms, minimum RSA size, expiring exceptions")
    s.add_argument("--json", metavar="FILE", help="also write the findings as JSON (for other tools)")
    m = sub.add_parser("migrate", help="propose a reviewable migration (diff + validation + rollback)")
    msub = m.add_subparsers(dest="recipe", required=True)
    tg = msub.add_parser("tls-groups", help="nginx: offer hybrid X25519MLKEM768 first and enable TLS 1.3")
    tg.add_argument("--nginx", metavar="FILE", required=True, help="nginx configuration file")
    tg.add_argument("--write", action="store_true", help="apply the change (keeps FILE.bak); default is a dry run")
    tg.add_argument("--plan", metavar="FILE", help="also write the plan as JSON (evidence for review)")
    df = sub.add_parser("diff", help="compare two scan --json outputs: new / resolved / changed findings")
    df.add_argument("old", help="earlier qready scan --json output")
    df.add_argument("new", help="later qready scan --json output")
    df.add_argument("--fail-on-new", choices=["P0", "P1", "P2"], help="exit 1 if a new (or worsened) finding is at or above")
    df.add_argument("--json", metavar="FILE", help="write the lifecycle buckets as JSON")
    sg = sub.add_parser("suggest", help="AI-proposed fix for one code finding, validated by qready (needs ANTHROPIC_API_KEY)")
    sg.add_argument("--code", metavar="DIR", required=True, help="source tree")
    sg.add_argument("--location", metavar="PATH:LINE", required=True, help="finding location relative to --code")
    sg.add_argument("--out", metavar="FILE", help="write the validated patch here (your files are never modified)")
    sg.add_argument(
        "--test-cmd",
        metavar="CMD",
        help="project test command, run on the original and patched copy in a network-less Docker container",
    )
    sg.add_argument("--setup-cmd", metavar="CMD", help="dependency installation run before the tests (has network)")
    sg.add_argument("--image", default="python:3.12-slim", help="container image for --test-cmd (default %(default)s)")
    sg.add_argument("--json", metavar="FILE", help="write the outcome (status, reason, patch, prompt) as JSON")
    args = ap.parse_args(argv)
    if args.cmd == "suggest":
        return _suggest(args)
    if args.cmd == "diff":
        return _diff(args)
    if args.cmd == "migrate":
        return _migrate(args)

    try:
        targets = _targets(args)
    except (TargetError, OSError) as exc:
        print(f"qready: {exc}", file=sys.stderr)
        return 2
    if targets:
        try:
            check_openssl(args.openssl)
        except ClientError as exc:
            print(f"qready: {exc}", file=sys.stderr)
            return 2
    policy = None
    if args.policy:
        try:
            policy = load_policy(args.policy)
        except PolicyError as exc:
            print(f"qready: policy: {exc}", file=sys.stderr)
            return 2
    if bool(args.pkcs11_module) != bool(args.token):
        print("qready: --pkcs11-module and --token go together", file=sys.stderr)
        return 2

    cbom = CbomBuilder()
    findings = []
    scope = {"TLS endpoints": 0, "source call sites": 0, "certificate files": 0, "HSM keys": 0, "dependency manifests": 0}
    for t in targets:
        ep = probe(t, openssl=args.openssl)
        cbom.endpoint(ep)
        findings += endpoint_findings(ep)
        scope["TLS endpoints"] += 1
    for d in args.code or []:
        usages = scan(d)
        for u in usages:
            cbom.usage(u)
        findings += code_findings(usages)
        scope["source call sites"] += len(usages)
    for d in args.certs or []:
        certs = scan_dir(d, openssl=args.openssl)
        for where, c in certs:
            cbom.certificate(c, where)
        findings += file_findings(certs)
        scope["certificate files"] += len(certs)
    for d in args.deps or []:
        deps = scan_deps(d)
        for dep in deps:
            cbom.library(dep)
        findings += dep_findings(deps)
        scope["dependency manifests"] += len({dep.path for dep in deps})
    if args.pkcs11_module:
        keys = list_token(args.pkcs11_module, args.token)
        for k in keys:
            cbom.token_key(k, args.token)
        findings += hsm_findings(keys, args.token)
        scope["HSM keys"] += len(keys)

    if policy is not None:
        findings = apply_policy(findings, policy)
    findings = sort_findings(findings)
    report = render(findings, scope)
    if args.cbom:
        Path(args.cbom).write_text(json.dumps(cbom.document(), indent=2))
    if args.report:
        Path(args.report).write_text(report)
    if args.json:
        doc = {"scope": scope, "findings": [f.__dict__ for f in findings]}
        Path(args.json).write_text(json.dumps(doc, indent=2))
    if not args.report:
        print(report)
    if args.fail_on and any(ORDER[f.priority] <= ORDER[args.fail_on] for f in findings if not f.exception):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
