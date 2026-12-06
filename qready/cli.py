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
from contextlib import closing
from pathlib import Path

from . import __version__, history
from .ai import ACCEPTED, provider_from_env, suggest
from .cbom import CbomBuilder
from .certs import scan_dir
from .codescan import scan
from .deps import scan_deps
from .diff import diff_findings, regressions
from .diff import render as render_diff
from .findings import ORDER, code_findings, dep_findings, endpoint_findings, file_findings, hsm_findings, sort_findings
from .graph import (
    Graph,
    add_certificate,
    add_cloud,
    add_code,
    add_deps,
    add_endpoint,
    add_findings,
    add_hsm_keys,
    impact,
    link_issuers,
    link_libraries,
    load,
    migration_order,
    resolve,
)
from .graph import save as save_graph
from .hsm import list_token
from .iac import iac_findings, scan_iac
from .migrate import plan_haproxy, plan_nginx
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
        result = suggest(
            args.code, args.location, provider_from_env(), args.test_cmd or "", runner, notify=lambda m: print(m, file=sys.stderr)
        )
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


def _impact(args: argparse.Namespace) -> int:
    try:
        g = load(args.graph)
    except (OSError, ValueError, KeyError) as exc:
        print(f"qready: impact: cannot read graph ({exc})", file=sys.stderr)
        return 2
    if not args.query:
        order = migration_order(g)
        print("Migration order (dependencies first):")
        for i, row in enumerate(order, 1):
            blocked = f"  blocked by {', '.join(row['blocked_by'])}" if row["blocked_by"] else ""
            print(f"{i:>3}. {row['label']} -> {row['target']}{blocked}")
        if args.json:
            Path(args.json).write_text(json.dumps(order, indent=2))
        return 0
    ids = resolve(g, args.query)
    if not ids:
        print(f"qready: impact: no node matches {args.query!r}", file=sys.stderr)
        return 2
    if len(ids) > 1 and args.query not in g.nodes:
        print(f"{len(ids)} nodes match {args.query!r}; use an id:")
        for i in ids[:40]:
            print(f"  {i}  {g.nodes[i].type}: {g.nodes[i].label}")
        return 2
    res = impact(g, ids[0])
    n = g.nodes[ids[0]]
    print(f"{n.type}: {n.label}  [{n.id}]")
    for title, key in (("Depends on", "depends_on"), ("Affected by a change (dependants)", "affected")):
        print(f"\n{title}: {len(res[key])}")
        for nid, info in sorted(res[key].items(), key=lambda kv: kv[1]["depth"]):
            node, pad = g.nodes[nid], "  " * (info["depth"] - 1)
            print(f"  {pad}{node.type}: {node.label}  ({info['via']}, {info['confidence']}; {info['evidence']})")
    if res["blockers"]:
        print("\nMigration blockers:")
        for b in res["blockers"]:
            print(f"  {b['label']}: {b['why']}")
    if res["unresolved"]:
        print("\nUnresolved (not guessed):")
        for u in res["unresolved"]:
            print(f"  {u['relation']} of {u['node']}: {u['reason']}")
    if args.json:
        Path(args.json).write_text(json.dumps(res, indent=2))
    return 0


def _history(args: argparse.Namespace) -> int:
    if not Path(args.db).is_file():
        print(f"qready: history: {args.db} not found (create it with qready scan --record)", file=sys.stderr)
        return 2
    with closing(history.connect(args.db)) as db:
        if args.set:
            if not args.status:
                print("qready: history: --set needs --status", file=sys.stderr)
                return 2
            try:
                history.set_status(db, args.set, args.status, args.note)
            except (LookupError, ValueError) as exc:
                print(f"qready: history: {exc}", file=sys.stderr)
                return 2
            print(f"{args.set}: {args.status}")
            return 0
        if args.changes:
            rows = history.changes(db)
            for r in rows:
                manual = f" [{r['manual']}]" if r["manual"] else ""
                print(f"{r['event']:<13} {r['priority']} {r['asset']}  {r['location']}  ({r['id']}){manual}")
            if not rows:
                print("no changes in the latest scan")
        else:
            for r in history.timeline(db):
                counts = " ".join(f"{p}:{r['open'].get(p, 0)}" for p in ("P0", "P1", "P2", "P3"))
                ev = ", ".join(f"{k} {v}" for k, v in sorted(r["events"].items())) or "no changes"
                print(f"scan {r['scan']:>3}  {r['at']}  [{r['scope']}]  {counts}  ({ev})")
        if args.json:
            Path(args.json).write_text(json.dumps(history.export(db), indent=2))
    return 0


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
    path = Path(args.nginx or args.haproxy)
    try:
        text = path.read_text()
    except OSError as exc:
        print(f"qready: {exc}", file=sys.stderr)
        return 2
    plan = plan_nginx(text, path.name) if args.nginx else plan_haproxy(text, path.name)
    print(render_plan(plan))
    if args.plan:
        Path(args.plan).write_text(json.dumps(plan.to_dict(), indent=2))
    if args.write and plan.changed:
        path.with_name(path.name + ".bak").write_text(text)
        path.write_text(plan.new_text)
        check = "nginx -t && nginx -s reload" if args.nginx else "haproxy -c -f FILE, then reload"
        print(f"Wrote {path} (backup: {path.name}.bak). Now: {check}, then validate.")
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
    s.add_argument(
        "--iac",
        action="append",
        metavar="DIR",
        help="Terraform, Kubernetes/cert-manager, nginx, HAProxy and Envoy files: configured TLS and keys (repeatable)",
    )
    s.add_argument(
        "--aws",
        action="store_true",
        help="read-only AWS inventory via the AWS CLI: ELB listeners, KMS keys, ACM certificates, CloudFront",
    )
    s.add_argument("--aws-region", action="append", metavar="REGION", help="region to inventory (repeatable)")
    s.add_argument("--aws-profile", metavar="NAME", help="AWS CLI profile (default: the CLI's credential chain)")
    s.add_argument("--pkcs11-module", metavar="LIB", help="PKCS#11 module, e.g. libsofthsm2.so")
    s.add_argument("--token", metavar="LABEL", help="token label (PIN from $QREADY_PKCS11_PIN)")
    s.add_argument("--openssl", default="openssl", help="OpenSSL >= 3.5 binary (ML-KEM/ML-DSA support)")
    s.add_argument("--cbom", metavar="FILE", help="write the CycloneDX 1.6 CBOM here")
    s.add_argument("--report", metavar="FILE", help="write the Markdown migration report here")
    s.add_argument("--fail-on", choices=["P0", "P1", "P2"], help="exit 1 if any finding at or above this priority")
    s.add_argument("--policy", metavar="FILE", help="qready.toml: disallowed algorithms, minimum RSA size, expiring exceptions")
    s.add_argument("--json", metavar="FILE", help="also write the findings as JSON (for other tools)")
    s.add_argument("--graph", metavar="FILE", help="also write the cryptographic dependency graph as JSON")
    s.add_argument("--record", metavar="DB", help="record this scan in a local SQLite history (finding lifecycle)")
    hi = sub.add_parser("history", help="finding lifecycle across recorded scans (new, resolved, reintroduced, ...)")
    hi.add_argument("db", help="SQLite file written by qready scan --record")
    hi.add_argument("--changes", action="store_true", help="only what changed in the latest scan (for notifications)")
    hi.add_argument("--set", metavar="ID", help="set a manual state on one finding")
    hi.add_argument("--status", choices=["investigating", "scheduled", "migration-proposed", "migration-validated"])
    hi.add_argument("--note", default="", help="note stored with --set")
    hi.add_argument("--json", metavar="FILE", help="write timeline and inventory as JSON (the dashboard reads it)")
    im = sub.add_parser("impact", help="query a --graph file: what an asset depends on and what changing it affects")
    im.add_argument("graph", help="graph JSON written by qready scan --graph")
    im.add_argument("query", nargs="?", help="node id, or text in an id or label (omit to list the migration order)")
    im.add_argument("--json", metavar="FILE", help="write the answer as JSON")
    m = sub.add_parser("migrate", help="propose a reviewable migration (diff + validation + rollback)")
    msub = m.add_subparsers(dest="recipe", required=True)
    tg = msub.add_parser("tls-groups", help="nginx or HAProxy: offer hybrid X25519MLKEM768 first and enable TLS 1.3")
    target = tg.add_mutually_exclusive_group(required=True)
    target.add_argument("--nginx", metavar="FILE", help="nginx configuration file")
    target.add_argument("--haproxy", metavar="FILE", help="HAProxy configuration file")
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
    if args.cmd == "impact":
        return _impact(args)
    if args.cmd == "history":
        return _history(args)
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
    graph = Graph()
    findings = []
    scope = {
        "TLS endpoints": 0,
        "source call sites": 0,
        "certificate files": 0,
        "HSM keys": 0,
        "dependency manifests": 0,
    }
    for t in targets:
        ep = probe(t, openssl=args.openssl)
        cbom.endpoint(ep)
        add_endpoint(graph, ep)
        findings += endpoint_findings(ep)
        scope["TLS endpoints"] += 1
    for d in args.code or []:
        usages = scan(d)
        for u in usages:
            cbom.usage(u)
        add_code(graph, d, usages)
        findings += code_findings(usages)
        scope["source call sites"] += len(usages)
    for d in args.certs or []:
        certs = scan_dir(d, openssl=args.openssl)
        for where, c in certs:
            cbom.certificate(c, where)
            add_certificate(graph, c, where)
        findings += file_findings(certs)
        scope["certificate files"] += len(certs)
    for d in args.deps or []:
        deps = scan_deps(d)
        for dep in deps:
            cbom.library(dep)
        add_deps(graph, deps)
        findings += dep_findings(deps)
        scope["dependency manifests"] += len({dep.path for dep in deps})
    for d in args.iac or []:
        res = scan_iac(d, openssl=args.openssl)
        for u in res.usages:
            cbom.usage(u)
        add_code(graph, d, res.usages)
        findings += iac_findings(res)
        for x in res.unresolved:
            reason = f"{x['resource']}: value {x['value']} is not a literal"
            graph.unresolved.append(
                {"node": f"file:{x['location'].rsplit(':', 1)[0]}", "relation": x["attribute"], "reason": reason}
            )
        scope["IaC/config files"] = scope.get("IaC/config files", 0) + len(
            {u.path for u in res.usages} | {f.location.rsplit(":", 1)[0] for f in res.findings}
        )
    for region in (args.aws_region or [""]) if args.aws else []:
        from .cloud_aws import AwsError, aws_findings, cli_runner, scan_aws

        try:
            runner = cli_runner(region=region, profile=args.aws_profile or "")
        except AwsError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        res = scan_aws(runner, region_label=region)
        for u in res.usages:
            cbom.usage(u)
        add_cloud(graph, res.usages)
        findings += aws_findings(res)
        for x in res.unresolved:
            print(f"warning: {x['resource']} {x['attribute']}: {x['value']}", file=sys.stderr)
            graph.unresolved.append({"node": x["location"], "relation": x["attribute"], "reason": x["value"]})
        scope["AWS resources"] = scope.get("AWS resources", 0) + len(
            {u.path for u in res.usages} | {f.location for f in res.findings}
        )
    if args.pkcs11_module:
        keys = list_token(args.pkcs11_module, args.token)
        for k in keys:
            cbom.token_key(k, args.token)
        add_hsm_keys(graph, args.token, keys)
        findings += hsm_findings(keys, args.token)
        scope["HSM keys"] += len(keys)

    if policy is not None:
        findings = apply_policy(findings, policy)
    findings = sort_findings(findings)
    report = render(findings, scope)
    if args.graph:
        link_libraries(graph)
        link_issuers(graph)
        add_findings(graph, findings)
        save_graph(graph, args.graph)
    if args.cbom:
        Path(args.cbom).write_text(json.dumps(cbom.document(), indent=2))
    if args.report:
        Path(args.report).write_text(report)
    if args.json:
        doc = {"scope": scope, "findings": [f.__dict__ for f in findings]}
        Path(args.json).write_text(json.dumps(doc, indent=2))
    if args.record:
        with closing(history.connect(args.record)) as db:
            scanned = [f"tls:{t}" for t in targets] + [
                f"{kind}:{history.target_label(d)}"
                for kind, ds in (("code", args.code), ("certs", args.certs), ("deps", args.deps), ("iac", args.iac))
                for d in ds or []
            ]
            scanned += [f"pkcs11:{args.token}"] if args.pkcs11_module else []
            scanned += (
                [f"aws:{args.aws_profile or 'default'}/{r or 'default'}" for r in (args.aws_region or [""])] if args.aws else []
            )
            ev = history.record(db, [f.__dict__ for f in findings], scope, targets=scanned)  # fmt: skip
        print(f"recorded scan {ev['scan']} ({ev['label']}): {ev['new']} new, {ev['resolved']} resolved, "
              f"{ev['reintroduced']} reintroduced, {ev['worsened']} worsened", file=sys.stderr)  # fmt: skip
    if not args.report:
        print(report)
    if args.fail_on and any(ORDER[f.priority] <= ORDER[args.fail_on] for f in findings if not f.exception):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
