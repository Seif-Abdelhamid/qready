# qready

**Website and live demo: https://seif-abdelhamid.github.io/qready/.** The demo runs the real package in your
browser, so you can check your own browser's key exchange or analyze a certificate or code with no install.

**A quantum-readiness crypto inventory.** qready finds where quantum-vulnerable cryptography lives
in TLS endpoints you own, in source code, in certificate files and in PKCS#11 HSM tokens. It writes
one CycloneDX 1.6 **CBOM** (cryptographic bill of materials) and a migration plan ordered the way
NIST's transition guidance implies: key exchange first, then signatures and long-lived keys.

```
qready scan --tls payments.internal:443 --code ./src --certs /etc/pki --pkcs11-module libsofthsm2.so \
            --token signing --cbom cbom.json --report migration.md --fail-on P1
```

## The problem

NIST IR 8547 (final, October 2026, [doi:10.6028/NIST.IR.8547](https://doi.org/10.6028/NIST.IR.8547))
sets the timeline. Every quantum-vulnerable RSA, ECDSA, EdDSA, DH and ECDH scheme, at any key size, is
_deprecated after 2030_ and _disallowed after 2035_ (the 2024 draft had deprecated only the 112-bit
sizes in 2030). A nearer date: Chrome intends to stop trusting ECDSA P-256 CA keys on
**March 15, 2027** ([Chrome Security, Dec 3, 2026](https://blog.google/security/keeping-https-connections-safe-in-chrome/)),
so certificates that chain to a P-256 CA need re-issuing before then. qready flags P-256 CA keys, and also
leaves whose issuing CA (matched by key identifier, never guessed) is in the same scan. Replacements are ML-KEM (FIPS 203) for key establishment and ML-DSA
(FIPS 204) / SLH-DSA (FIPS 205) for signatures.

Migration starts with an inventory, and that inventory is scattered:

- **Key exchange on the wire.** Traffic recorded today can be decrypted once a quantum computer
  exists ("harvest now, decrypt later"), so knowing which endpoints already negotiate a hybrid
  ML-KEM group matters first.
- **Certificates and CAs.** Long-lived roots signed with RSA can outlive the 2035 cutoff.
- **Keys in HSMs.** Signing keys in hardware are the slowest to replace (firmware, ceremonies).
- **Code.** Every `rsa.generate_private_key`, `ecdsa.Sign` and `KeyPairGenerator.getInstance("EC")`
  is a place that has to change.

Intended users are security engineers and PKI / platform teams who must produce a cryptographic
inventory (a CBOM) and a prioritized plan, and AppSec teams who want a CI gate that stops new
SHA-1, RSA-1024 or non-hybrid TLS from shipping.

## Existing tools and the gap

Checked on 2026-12-05 against each project's repository:

| Tool                                                                                                                | What it does                                                                                        | What it does not do                                       |
| ------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- | --------------------------------------------------------- |
| [testssl.sh](https://github.com/testssl/testssl.sh)                                                                 | Deep TLS endpoint testing, including ML-KEM hybrid groups (per its CHANGELOG); CSV/JSON/HTML output | No CBOM, no source/HSM inventory, no migration priorities |
| [sslyze](https://github.com/nabla-c0d3/sslyze)                                                                      | TLS scanning library with JSON output                                                               | No CBOM output (no `cbom`/`cyclonedx` in the repository)  |
| [CBOMkit](https://github.com/cbomkit/cbomkit) + [sonar-cryptography](https://github.com/cbomkit/sonar-cryptography) | CBOMs from source code (Java, Python, Go) via SonarQube rules                                       | Does not probe live TLS key exchange or read HSM tokens   |
| [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia)                                                           | Finds certificates, keys and secrets in container images and directories, emits a CBOM              | Same: no live TLS or HSM                                  |

qready's angle is **one CBOM across all four places**, with each asset classified against IR 8547
dates and NIST security categories, and findings ordered into a plan. It is deliberately small:
for deep TLS analysis use testssl.sh, and for build-aware Java analysis use sonar-cryptography.

**Measured side by side (2026-12-06, details in [bench/RESULTS.md](bench/RESULTS.md)).** On 16 labelled Python,
Java and Go projects, CBOMkit v2.3.0 was precise (100%) but found 118 of 496 call sites where the algorithm is
visible, against qready's 452, and it crashed on a 17th project; it also found 42 real sites qready misses (now
backlog B14) and inventories strong symmetric crypto, which qready does not. The ground truth started from qready's
own labels and qready was tuned on these projects, so this is a like-for-like snapshot, not an accuracy claim. On
the TLS lab, sslscan 2.1.5 did not see X25519MLKEM768 on any of the three post-quantum servers and could not
connect to the ML-DSA one; it does list every TLS 1.2 cipher suite. qready now checks the two that matter for this
migration (static-RSA key transport and finite-field DHE, B15) and, with rules v8, finds 20 of those 42 sites.

## What it checks

| Source            | How                                                                                                                                                                  | Findings                                                                                                                                                                                                              |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| TLS endpoints     | `openssl s_client` (OpenSSL >= 3.5) three times per target: hybrid ML-KEM groups only, classical groups only, and the default list; then two TLS 1.2 checks: static-RSA suites only, finite-field DHE suites only | ML-KEM support; servers that _prefer_ classical; servers that answer an ML-KEM-only client by falling back to finite-field DHE (TLS 1.2); static-RSA key transport (no forward secrecy); DHE group size; certificate chain |
| Certificate files | `openssl x509` (parses ML-DSA certificates too)                                                                                                                      | quantum-vulnerable leaf vs CA keys, CA certificates valid past 2035, SHA-1/MD5 signatures, keys below 112 bits, expired or expiring within 30 days; one finding per certificate even when it appears in several files |
| Source code       | Python: syntax-tree analysis (`ast`: imports, aliases, multi-line calls, module constants; `cryptography`, `hashlib`, PyCryptodome, liboqs). Pattern rules for Go (`crypto/*`, `crypto/mlkem`), Java (JCA) and JavaScript/TypeScript (Node `crypto`, WebCrypto) | key generation, sign/verify, key agreement, padding, MD5/SHA-1/DES/RC4, and PQC uses (ML-KEM, ML-DSA, `tls.X25519MLKEM768`)                                                                                           |
| IaC and server config | `--iac DIR`, offline and read-only: Terraform (AWS ELB listeners, KMS, ACM, CloudFront; Azure Key Vault, storage/web apps; Google Cloud KMS and SSL policies), Kubernetes TLS Secrets (certificates decoded and parsed) and cert-manager, nginx, HAProxy, Envoy | what is *configured*: post-quantum TLS policies and group lists (an explicit list without a hybrid group turns PQ off), TLS 1.0/1.1, key types in KMS/HSM services; values from variables are reported as unresolved |
| PKCS#11 tokens    | `pkcs11-tool --list-objects` (metadata only; private key material is never requested)                                                                                | key type and size, sensitive/extractable flags                                                                                                                                                                        |

**Priorities:**

- **P0, fix now:** broken today or on a fixed near-term date (MD5/SHA-1, <112-bit keys, expired or expiring certificates, extractable HSM keys, P-256 CA keys Chrome distrusts from 2027-03-15).
- **P1, key exchange:** quantum-vulnerable key establishment (harvest-now-decrypt-later).
- **P2, signatures and long-lived keys:** certificates, CAs, HSM signing keys.
- **P3, tracked:** already quantum-safe or symmetric.

`--fail-on P0|P1|P2` turns the scan into a CI gate.

## Migrate: turn on hybrid post-quantum key exchange (nginx, HAProxy)

```bash
qready migrate tls-groups --nginx /etc/nginx/sites-enabled/shop.conf            # dry run: diff + why + rollback
qready migrate tls-groups --nginx /etc/nginx/sites-enabled/shop.conf --write    # applies it, keeps shop.conf.bak
```

The recipe puts `X25519MLKEM768` first in every `ssl_ecdh_curve` list that lacks an ML-KEM group, keeping the
classical groups so older clients still connect. It adds `TLSv1.3` to `ssl_protocols` where it is missing,
because the hybrid groups exist only in TLS 1.3. `auto` or no directive (OpenSSL defaults) and `include` files
are reported, not rewritten. Every change is one directive on one line, shown as a unified diff with its
rationale, prerequisites (nginx built against OpenSSL 3.5 or newer), validation steps and rollback; `--plan
plan.json` saves that as evidence.

Validated in the lab (`tests/test_lab_migrate.py`): before, a classical server negotiates no ML-KEM; after the
proposed change it negotiates X25519MLKEM768, and a classical-only client still connects. This is checked with
OpenSSL directly, and on a real nginx in the Debian 13 CI job. Nothing is applied to a production system by
qready; review and reload are yours.

**HAProxy** (`qready migrate tls-groups --haproxy haproxy.cfg`): `ssl-default-bind-curves` and per-bind `curves`
lists gain `X25519MLKEM768` first, `ssl-max-ver` below TLS 1.3 is raised and `no-tlsv13` removed; `force-tlsv12` is
reported, not rewritten. Validated in the lab with a real HAProxy on Debian (OpenSSL 3.5): classical only before,
X25519MLKEM768 negotiated after the change and a restart, and a classical-only client still connects
(`tests/test_lab_migrate.py::test_recipe_on_real_haproxy`, run in CI).

## Dependencies: which crypto libraries, and can they do post-quantum?

`qready scan --deps .` reads `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `package.json`,
`package-lock.json`, `go.mod`, `pom.xml` and `build.gradle(.kts)`. It lists the cryptographic libraries and
runtimes it knows, adds them to the CBOM as CycloneDX `library` components with a purl, and says what each pinned
version can do: for example pyca/cryptography 49 or newer (ML-KEM/ML-DSA with OpenSSL 3.5 or newer), Bouncy Castle
1.79 or newer, Go 1.24 or newer (`crypto/mlkem`), Node.js 24.7.0 or newer (WebCrypto ML-KEM/ML-DSA), Java 24 or
newer (JEP 496/497), plus dedicated post-quantum libraries (liboqs bindings, CIRCL, `@noble/post-quantum`). A
version range like `>=45` is reported as not pinned, never guessed. `pom.xml` is read with narrow patterns, not
an XML parser, so a hostile repository cannot use XML tricks against the scanner.

## AI-suggested fixes, judged by qready

```bash
export ANTHROPIC_API_KEY=...        # optional; without it qready prints the redacted request instead
qready suggest --code src --location app/hash.py:42 --out fix.diff \
  --test-cmd "python -m pytest -q" --setup-cmd "python -m pip install --no-index --find-links /w/wheels --target /tmp/qready-deps -r requirements.txt"   # optional sandboxed tests
```

Optional setup runs offline as uid 65534, just like tests. Supply dependencies in a local wheel directory; online installation is not supported during validation. For the wheel example, include `/tmp/qready-deps` in the test command's `PYTHONPATH`.

The model proposes, and deterministic checks decide. Only about 12 lines around the one finding are sent, after
PEM blocks, private keys, cloud keys, `password=`/`token=` values and long base64 strings are redacted. The code is
marked as untrusted data, so instructions inside it are ignored. The reply must be a unified diff for that one file.

**A finding that disappears is not a fix.** Every patch goes through staged validation (`qready/validate.py`) on an
isolated copy, and the status never claims more than the stages that ran:

| Stage | Fails when |
|---|---|
| scope, apply, syntax | the diff touches another file, does not apply, or does not parse |
| finding-removed, no-new-findings | the finding is still there, or a new P0/P1 appears |
| security-ops | a hash, MAC, signature verification, constant-time comparison, encryption, key generation or secure-randomness call is removed, or certificate validation is turned off |
| no-obfuscation | the patch adds `getattr`/`eval`/reflection that could hide an operation (needs manual review) |
| tests | with `--test-cmd`, the project's tests pass on the original but fail on the patch; they run in Docker with no network, as `nobody`, with resource limits and no host credentials |

Statuses: `validation-failed`, `manual-review-required`, `static-checks-passed`, `tests-inconclusive`,
`tests-passed`. Even `tests-passed` needs a human review: interoperability with external peers and performance are
not tested. `examples/ai-fix-demo/validate_demo.py` runs three patches through the real sandbox: the PR #1 fix
passes, "verify always returns True" fails the static stage, and "verify with the wrong key" passes every static
stage and is caught by the tests. Default model `claude-opus-5-5` (`QREADY_AI_MODEL` to change it). To keep code on
the machine, `QREADY_AI_PROVIDER=ollama` uses a local Ollama server (the URL must be localhost; anything else is
refused). Before each request qready prints which provider, host and model will receive the redacted excerpt, and
the `--json` output records the provider, model, a SHA-256 of the request and the token usage. A reply that was
declined or cut off (`stop_reason` `refusal` / `max_tokens`) is rejected, never parsed as a patch. Threat model:
[design/THREAT_MODEL.md](design/THREAT_MODEL.md).

**As a pull request.** The workflow `.github/workflows/qready-fix.yml` runs the same check in GitHub Actions and,
when the patch is validated, opens a pull request as a GitHub App (Actions tab, *qready fix*, *Run workflow*, give
`PATH:LINE`). It only starts by hand, never merges, and the PR says that qready checked the finding, not the
project's tests. No Claude API key is stored: the job exchanges GitHub's short-lived OIDC token for a Claude token
that lasts minutes ([Workload Identity Federation](https://platform.claude.com/docs/en/manage-claude/wif-providers/github-actions)).
Setup: in the Claude Console, *Workload identity*, *Connect workload*, *GitHub Actions*, with a rule matching
`repo:OWNER/REPO:ref:refs/heads/main` and the claim `workflow` = `qready fix`; then add the repository variables
`ANTHROPIC_FEDERATION_RULE_ID`, `ANTHROPIC_ORGANIZATION_ID`, `ANTHROPIC_SERVICE_ACCOUNT_ID` (and
`ANTHROPIC_WORKSPACE_ID` if the rule covers several workspaces). For the pull request, create a GitHub App with
*Contents* and *Pull requests* read & write, install it on the repository, and add the variable `QREADY_APP_CLIENT_ID` (the App's Client ID) and
the secret `QREADY_APP_PRIVATE_KEY`. Locally, `qready suggest` uses `ANTHROPIC_API_KEY` or the same federation
variables.

## End to end: one finding, discovered to resolved

`python examples/end-to-end/demo.py` runs the whole workflow on the demo webhook service and writes
`evidence.json` / `evidence.md`: discover (scan with graph and history), understand (which functions the operation
affects), standard (NIST IR 8547 for SHA-1), alternative and compatibility (HMAC-SHA256; the tag grows from 40 to 64
hex characters, signer and verifier share one module), the patch Claude proposed in PR #1 (replayed offline), staged
validation with the project's regression tests in a network-less container (`tests-passed`), before/after
inventory, and the lifecycle (`migration-validated`, then `resolved` after the rescan). CI runs it on every push.
Not claimed: interoperability with external verifiers, performance; nothing is merged or deployed.

## Dependency graph and migration impact

`qready scan ... --graph graph.json` also writes a cryptographic dependency graph: repositories, files, functions,
crypto operations, algorithms, libraries and the manifests that declare them, certificates and their issuers, TLS
endpoints, HSM keys, and one task per finding. Every edge records how it was found (`ast`, `ast-import`, `pattern`,
`import-alias`, `manifest`, `ski-aki`, `tls-handshake`, `x509`, `pkcs11`), a confidence (`confirmed` when read
directly, `inferred` when derived) and its evidence. Relationships that cannot be shown are listed under
`unresolved`, never guessed. Node ids come from content (path, enclosing function, call text; certificate
fingerprints; package coordinates), so they survive edits that only move lines.

```bash
qready impact graph.json "RSA in sign_token"   # what it depends on, who is affected, what blocks the change
qready impact graph.json                        # all tasks in dependency order (libraries, issuing CAs, leaves, code)
```

On the fixture in `tests/fixtures/graphapp`, changing the RSA signature in `auth.sign_token` reaches
`auth.issue` and then `payments.charge` (a call across files through `from auth import issue`), and names
`cryptography 41` as a blocker because it has no ML-DSA. Limits today: call edges are Python only (same file and
`from module import name` within the repository); Go, Java and JavaScript get function boundaries by pattern and no
call edges; library links are inferred from import names; services and cloud resources are not modelled yet.

## Guard pull requests: fail only on new problems

`qready diff old.json new.json` compares two `qready scan --json` outputs and sorts every finding into **new**,
**resolved**, **priority changed** or unchanged. Numbers inside messages ("expires in 29 days") do not change a
finding's identity. `--fail-on-new P1` exits 1 only when the change introduces (or worsens) a finding at P1 or
above, so existing debt does not block every pull request:

```yaml
# .github/workflows/qready-pr.yml
on: pull_request
permissions:
  contents: read
jobs:
  crypto-regressions:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install git+https://github.com/Seif-Abdelhamid/qready
      - run: |
          git worktree add ../base "${{ github.event.pull_request.base.sha }}"
          qready scan --code ../base --deps ../base --json base.json --report /dev/null
          qready scan --code .       --deps .       --json head.json --report /dev/null
          qready diff base.json head.json --fail-on-new P1 >> "$GITHUB_STEP_SUMMARY"
```

## History and continuous monitoring

`qready scan ... --record qready-history.sqlite` stores each scan in a local SQLite file (standard library, no
server). Each finding keeps an identity across scans that ignores line numbers and day counts, so moving code or a
certificate counting down does not create a "new" finding; identical findings in one file are numbered in line order.

```bash
qready history qready-history.sqlite             # per scan: open P0-P3, new / resolved / reintroduced / worsened
qready history qready-history.sqlite --changes   # only what changed in the latest scan (feed this to alerts)
qready history qready-history.sqlite --set <id> --status scheduled --note "rotate with the Q1 CA"
qready history qready-history.sqlite --json history.json
```

Lifecycle: `new`, `open`, `resolved`, `reintroduced`, `accepted` (policy exception), plus manual `investigating`,
`scheduled`, `migration-proposed`, `migration-validated`. A finding is only resolved by a scan of the same targets,
so a code-only scan never "resolves" TLS findings. For scheduled scans in CI, keep the SQLite file as a cache or
artifact between runs and post `--changes` to your channel of choice.

## Deployed AWS resources (read-only)

`qready scan --aws --aws-region us-east-1 [--aws-profile NAME]` inventories what is actually deployed, through the
AWS CLI and its own credential chain (qready never stores or prints credentials):

| Resource | What is reported |
| --- | --- |
| ALB/NLB TLS listeners | security policy: hybrid ML-KEM (`-PQ-` policies) or not; TLS 1.0/1.1 policies as P0 |
| KMS keys | key spec: RSA/ECC (quantum-vulnerable), ML-DSA, symmetric |
| ACM certificates | key algorithm (every key type requested, not only the RSA-2048 default), in use or not |
| CloudFront | viewer minimum TLS version below 1.2 as P0 |

Only seven describe/list calls can be made; anything else is refused before the CLI runs. A service the role cannot
read is reported as not inventoried rather than failing the scan. `deploy/aws-readonly-role.tf` creates a role with
exactly those seven permissions (optionally assumable from GitHub Actions through OIDC, with no stored keys); a test
keeps the role and the allowlist identical. Resources appear in the CBOM, the dependency graph (`cloud-resource`
nodes) and the history. This reports configuration, not negotiation: probe the endpoint with `--tls` for that.
First real-account run: every call succeeded; that account held only two AWS-managed KMS keys, so listener and
certificate handling is so far verified by tests against recorded API responses.

## Standards watch

`python scripts/standards_watch.py` re-fetches the primary sources behind the dated facts qready encodes (NIST IR
8547, RFC 10024, the AWS ELB and KMS and Google Cloud KMS post-quantum documentation) and checks that the encoded
names and dates still appear. A scheduled workflow runs it weekly; a change fails the job so a person reviews the
rule. It never edits rules or policies itself.

## Policy as code

`--policy qready.toml` applies an organization's rules deterministically on top of qready's defaults
(see `examples/qready.toml`):

- `disallowed = ["3DES", "SHA-1"]`: always P0 for this organization.
- `min_rsa_bits = 3072`: RSA keys with a known smaller size become P0. An unknown size is never guessed.
- `[[exception]]` with `asset`, `location` (globs), `reason`, `owner` and `expires`, all required. An excepted
  finding stays in the report under "Accepted exceptions" but does not trip `--fail-on`. After its expiry date the
  exception stops applying and raises its own P0, so accepted risk cannot silently become permanent.

`--json findings.json` writes the same findings, including `confidence` and `exception`, for other tools.

## Dashboard

[seif-abdelhamid.github.io/qready/dashboard/](https://seif-abdelhamid.github.io/qready/dashboard/) reads a
`qready scan --json` output and its CBOM in your browser (nothing is uploaded) and shows priorities, a filterable
findings table, algorithms, certificate chains and crypto libraries. It opens on the lab scan.

## GitHub Action

Add qready to any repository's CI. It writes the CBOM and the migration report as a build artifact, puts the
report in the job summary, and can fail the build at a priority you choose:

```yaml
# .github/workflows/crypto-inventory.yml
on: [push, pull_request]
permissions:
  contents: read
jobs:
  qready:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - uses: Seif-Abdelhamid/qready@main   # pin to a commit SHA in production
        with:
          code: src            # space-separated directories
          certs: deploy/certs  # optional
          deps: .              # optional: dependency manifests
          fail-on: P0          # P0, P1, P2, or empty to only report
```

TLS probing is not exposed in the Action: hosted runners ship OpenSSL 3.0, which cannot offer ML-KEM groups, and
qready refuses to guess. Run `qready scan --tls` from a machine with OpenSSL 3.5 or newer.

## Roadmap

Current assessment, verified sources, audit findings and the prioritized backlog: [design/ASSESSMENT.md](design/ASSESSMENT.md).

## Architecture

```
qready/algorithms.py  catalogue: SP 800-57 strength, NIST category, IR 8547 transition (sources in the docstring)
qready/tlsprobe.py    three s_client handshakes per target -> Endpoint
qready/certs.py       openssl x509 -text -> Certificate (classical and ML-DSA)
qready/codescan.py    per-language regex rules -> Usage (file:line, algorithm)
qready/hsm.py         pkcs11-tool listing -> TokenKey
qready/findings.py    rules -> prioritized Finding list
qready/cbom.py        CycloneDX 1.6 CBOM (algorithm / certificate / protocol / related-crypto-material)
qready/report.py      Markdown migration report
qready/cli.py         qready scan ...
```

The CBOM puts each algorithm in once, with `nistQuantumSecurityLevel` and `classicalSecurityLevel`.
Certificates, TLS endpoints and HSM keys reference algorithms by `bom-ref`, and code call sites are
`evidence.occurrences`. Tests validate every generated CBOM against the official
`bom-1.6.schema.json`.

## Setup and usage

Needs Python >= 3.12 and, for TLS and certificate checks, **OpenSSL >= 3.5** (ML-KEM/ML-DSA). On
macOS: `brew install openssl@3 softhsm opensc`. On Debian 13: `apt install openssl softhsm2 opensc`.

```
pip install -e .
qready scan --code ./src --report crypto.md                      # source only, no OpenSSL needed
qready scan --tls api.internal:443 --tls 10.0.4.12:8443 --cbom cbom.json
qready scan --targets hosts.txt --certs /etc/ssl/certs --fail-on P1
QREADY_PKCS11_PIN=... qready scan --pkcs11-module /usr/lib/softhsm/libsofthsm2.so --token signing
```

**Only scan endpoints you own or are authorized to test.** Targets are taken literally (`host:port`).
There is no CIDR or range expansion, and a run probes at most 256 targets.

## Reproducible demo (local lab)

`lab/demo.sh` builds everything on localhost and scans it:

- `lab/pki.sh`: a classical hierarchy (RSA-3072 root, RSA-2048 intermediate, ECDSA P-256 leaves)
  and a post-quantum one (ML-DSA-87 root, ML-DSA-65 intermediate and leaf). Also a legacy
  RSA-1024/SHA-1 certificate, a leaf that expires in 5 days, and a leaf revoked through a CRL.
  The script verifies both chains and checks that the revoked leaf fails `-crl_check`.
- `lab/hsm.sh`: a SoftHSM2 token with non-extractable ECDSA P-256 and RSA-3072 keys. It signs
  through PKCS#11, verifies the signature with only the exported public key, rotates the signing
  key (v1 to v2), and checks that the token refuses to export a private key.
- `lab/servers.py`: five `openssl s_server` endpoints.

| Port  | Server    | Key exchange        | Certificate        | qready result                                                                          |
| ----- | --------- | ------------------- | ------------------ | -------------------------------------------------------------------------------------- |
| 44301 | classic   | X25519 / P-256 only | ECDSA P-256        | P1: no ML-KEM (harvest-now-decrypt-later)                                              |
| 44302 | pqc       | X25519MLKEM768      | ML-DSA-65          | P3 only: quantum-safe end to end                                                       |
| 44303 | hybridkex | X25519MLKEM768      | ECDSA P-256        | key exchange safe; P2 for the classical certificate chain                              |
| 44304 | expiring  | X25519MLKEM768      | ECDSA, 5 days left | P0: expiring certificate                                                               |
| 44305 | tls12     | TLS 1.2, P-256      | RSA-2048           | P1: falls back to DH-2048 when a client offers only ML-KEM; hybrid groups need TLS 1.3 |

```
OPENSSL=/opt/homebrew/bin/openssl lab/demo.sh   # writes reports/lab-cbom.json and reports/lab-report.md
QREADY_LAB=1 pytest -m lab                      # asserts each server's classification and CBOM schema validity
```

The lab run produces 46 findings (9 P0, 5 P1, 22 P2, 10 P3) and a 50-component CBOM that validates
against the CycloneDX 1.6 schema. **These are synthetic lab results**: they show the checks behave
as designed, not how common these states are in real deployments. CI runs the same lab in a
Debian 13 container (OpenSSL 3.5) on every push.

## Real-world findings (measured 2026-12-06)

Three measurements, all reproducible with the scripts in `bench/` (raw results in `bench/results/`):

| What | Result |
|---|---|
| **Top-100 websites** ([Tranco list Y82ZG](https://tranco-list.eu/list/Y82ZG), 2026-12-05), `bench/web_survey.py` | 76 answered on the domain or `www.`. **48 of 76 (63%) negotiate hybrid X25519MLKEM768** with a modern client; 28 do not. **0 of 76 use a post-quantum certificate**: leaf keys are RSA-2048 (40), ECDSA P-256 (34), P-384 (1), RSA-4096 (1). 9 of 76 still answer with TLS 1.2. |
| **Certificate Transparency**, newest 4,000 entries of Cloudflare's Nimbus2026 log, `bench/ct_sample.py` | **4,000 of 4,000 quantum-vulnerable**: RSA-2048 3,011 (75%), ECDSA P-384 526, P-256 382, RSA-4096 74, RSA-3072 7. 98% are valid for 47 days or less. |
| **18 open-source security libraries** (JWT/JOSE, SSH, ACME, PKI; Python, Go, Java, JS), `bench/oss_survey.py` | 133 crypto call sites outside tests, 87 quantum-vulnerable, 46 MD5/SHA-1/RC4/3DES, **0 post-quantum**. |

**How to read them.** Key exchange on the web is well under way, mostly where large CDNs and browsers
already ship ML-KEM hybrids. Signatures have not started anywhere we looked. That is the split
qready's P1/P2 priorities describe.

Limits:
- The website survey is one vantage point (New Jersey), at one time, using OpenSSL 4.1's three ML-KEM
  hybrids. CDNs can answer differently elsewhere.
- 24 of the 100 Tranco entries are CDN or DNS infrastructure that served no HTTPS on the domain or its `www`.
- In the code survey a call site is an inventory entry, not a vulnerability. Most SHA-1 hits are
  certificate key IDs (allowed by RFC 5280) or a deliberately bundled legacy TLS stack (cfssl's scanner).
- Projects with few or zero hits (jjwt, java-jwt, node-jsonwebtoken, Caddy) choose algorithms
  through variables or wrapper libraries, which pattern matching cannot see.

**Authorization.** The website survey was a one-time, read-only run: three ClientHellos per site, the
same ones a modern browser sends, sequential with a pause, no vulnerability testing. It was approved
by the project owner and recorded before it ran. The CT and code surveys read public data only.

## Measured results: source scanner on real code

The scanner is measured on **held-out** open-source projects: picked and pinned by SHA-256 *before* the rules
under test were written, then scanned once with the rules frozen. Every hit outside test code is labeled by
reading the code, and a broader per-language audit grep finds what was missed. The labels are committed in
`bench/labels/`, and `python bench/evaluate.py --set held-out-N` recomputes every number from them (it fails
if the labels go stale). Each round's misses became the next rules version, so each round needs fresh
projects.

| Round (rules) | Unseen projects | Hits | Precision (strict) | Recall | Recall incl. indirect |
|---|---|---|---|---|---|
| held-out-2 (v4) | 10: asyncssh, py_webauthn, josepy, go-jose, nebula, age, sshj, ssh2, web-push, SimpleWebAuthn | 79 | 97.5% (93.7%) | 69.4%* | 56.2%* |
| held-out-3 (v5) | 8: sigstore-python, python-fido2, smallstep/cli, go-webauthn, JSch, openid-client, nodemailer, node-jws | 147 | 100% (91.8%) | 86.5% | 79.9% |
| **held-out-4 (v6)** | 6: yubikey-manager, joserfc, tink-go, sigstore-go, smbj, oauth4webapi | 174 | **97.7%** (93.7%) | **85.9%** | **82.9%** |
| **held-out-5 (v8)**† | 4: trustme, certmagic, java-jwt, node-jsonwebtoken | 18 | **83.3%** (83.3%) | **100%** (15/15) | **50.0%** |

† Labels built from an independent vocabulary grep read *before* qready ran (earlier rounds started from qready's
hits). Small sample: 95% intervals are 61-94% for precision, 80-100% for recall and 33-67% with indirect sites. The
three false positives are one JavaScript literal rule firing on key-type checks; the misses are algorithm choices
written as data (JWT names, enum defaults). Details in [bench/RESULTS.md](bench/RESULTS.md).

\* Corrected. The first held-out-2 audit grep did not search for ML-DSA or EdDSA key loaders, so 22 misses
were found only later. The earlier published 86.5% overstated that round.

What the rounds found and fixed:

- **v5:** Go `rsa.EncryptPKCS1v15`, `ed25519.NewKeyFromSeed`, `ecdsa.GenerateKey` with a variable curve; **age's
  post-quantum `hpke.MLKEM768X25519`**; Node X25519 and Diffie-Hellman; algorithm names in string literals
  (`"SHA1withRSA"`, cipher tables). Indirect recall went from 56% to 80%.
- **v6:** **ML-DSA** in Go (`crypto/mldsa`), Python (pyca `mldsa`) and Java (BouncyCastle), ML-KEM constructors,
  SSH hybrid names (`mlkem768x25519-sha256`), Java `DESede` reported as DES, `ECDH`/`XDH`/`EdDSA` reported as a
  guessed curve, Node `createSign('RSA-SHA256')`.
- **Still open (held-out-4):** Tink's own `ecdsa`/`ed25519`/`mldsa` packages and **X-Wing** (25 of 30 misses come
  from that one library), MD4 (not in the catalogue), pyca `algorithms.TripleDES`, a Go pattern matching inside
  an error-message string, and EC keys generated for ECDH reported as ECDSA (the same API call).

Read this as an honest measurement on 24 projects, not a ranking: each round shows a long tail of crypto APIs.

## Limitations

- The source scanner finds call sites, not full data flow. Python is parsed (imports, aliases,
  multi-line calls, module-level constants); Go, Java and JavaScript still use line patterns, marked
  `pattern` confidence. Key sizes and curves passed in as parameters are reported as unknown, and generic
  methods (`key.sign()`, `key.exchange()`) are not matched without type information. An EC key
  generated for ECDH is still reported as ECDSA (same API call); the `ec.ECDH()` exchange itself is
  reported as ECDH with an unknown curve.
- TLS checks need OpenSSL >= 3.5 (to offer ML-KEM groups). qready checks this and refuses to probe
  with an older OpenSSL or LibreSSL (exit 2) rather than misreport servers as classical.
- Only the ML-KEM hybrids OpenSSL ships are probed (X25519MLKEM768, SecP256r1MLKEM768,
  SecP384r1MLKEM1024). Other draft or vendor groups are not tested.
- The PKCS#11 reader trusts the token's reported attributes and reads only metadata. It does not
  check firmware PQC support; the finding tells you to check.
- Dates come from NIST IR 8547 (final, Oct 2026) and the Chrome P-256 CA announcement (Dec 3, 2026);
  Chrome's date is a stated intent and may move. The catalogue and findings cite each source.

## Extending it

- **New code patterns:** Python rules are keyed by fully qualified name in `RULES` in
  `qready/pyscan.py`; other languages take `(regex, builder)` in `RULES` in `qready/codescan.py`. Add a
  planted example to `tests/fixtures/code`. The fixture test asserts every expected `file:line`.
- **New algorithms or groups:** extend `qready/algorithms.py` with a source comment.
- **Policy:** findings are plain data (`qready.findings.Finding`), so a team can post-process the
  CBOM or the findings to apply its own deadlines.

## Development

```
pip install -r requirements-dev.txt && pip install -e .
ruff check . && ruff format --check . && pytest -m "not lab" --cov=qready
bandit -c pyproject.toml -r qready lab bench && pip-audit -r requirements-dev.txt
```

## License

MIT
