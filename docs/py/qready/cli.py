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
from .cbom import CbomBuilder
from .certs import scan_dir
from .codescan import scan
from .findings import ORDER, code_findings, endpoint_findings, file_findings, hsm_findings, sort_findings
from .hsm import list_token
from .report import render
from .tlsprobe import ClientError, TargetError, check_openssl, parse_target, probe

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
    s.add_argument("--pkcs11-module", metavar="LIB", help="PKCS#11 module, e.g. libsofthsm2.so")
    s.add_argument("--token", metavar="LABEL", help="token label (PIN from $QREADY_PKCS11_PIN)")
    s.add_argument("--openssl", default="openssl", help="OpenSSL >= 3.5 binary (ML-KEM/ML-DSA support)")
    s.add_argument("--cbom", metavar="FILE", help="write the CycloneDX 1.6 CBOM here")
    s.add_argument("--report", metavar="FILE", help="write the Markdown migration report here")
    s.add_argument("--fail-on", choices=["P0", "P1", "P2"], help="exit 1 if any finding at or above this priority")
    args = ap.parse_args(argv)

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
    if bool(args.pkcs11_module) != bool(args.token):
        print("qready: --pkcs11-module and --token go together", file=sys.stderr)
        return 2

    cbom = CbomBuilder()
    findings = []
    scope = {"TLS endpoints": 0, "source call sites": 0, "certificate files": 0, "HSM keys": 0}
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
    if args.pkcs11_module:
        keys = list_token(args.pkcs11_module, args.token)
        for k in keys:
            cbom.token_key(k, args.token)
        findings += hsm_findings(keys, args.token)
        scope["HSM keys"] += len(keys)

    findings = sort_findings(findings)
    report = render(findings, scope)
    if args.cbom:
        Path(args.cbom).write_text(json.dumps(cbom.document(), indent=2))
    if args.report:
        Path(args.report).write_text(report)
    if not args.report:
        print(report)
    if args.fail_on and any(ORDER[f.priority] <= ORDER[args.fail_on] for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
