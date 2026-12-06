# qready: Phase 0 assessment (2026-12-06)

What qready is today, what was verified, what was wrong, what changed in this pass, and what comes next.
It is written against the repository at this commit, and every claim about the code points at a file.

## 1. Baseline, reproduced

| Check                             | Result (2026-12-06, macOS, Python 3.14, OpenSSL 4.1.0)                                                                                                                                                                     |
| --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Unit + lab tests before this pass | 92 passed (89 unit, 3 lab with `QREADY_LAB=1`)                                                                                                                                                                             |
| Unit + lab tests after this pass  | 106 passed (103 unit, 3 lab)                                                                                                                                                                                               |
| Coverage                          | 97% (`--cov=qready`)                                                                                                                                                                                                       |
| ruff, bandit, pip-audit           | clean                                                                                                                                                                                                                      |
| CI (GitHub Actions)               | green on `main` (unit on 3.12/3.13, bandit + pip-audit, lab job on `debian:trixie`)                                                                                                                                        |
| Source benchmark (`bench/run.py`) | reproduces the published rules-v3 hit lists exactly: tuning set 29 call sites (paramiko 20, PyJWT 4, mkcert 5), former held-out set 26 (jwcrypto 18, golang-jwt 8). Wall time 1.2 s, peak RSS 35 MB for all five projects. |

The 100% / 62% held-out numbers in `bench/RESULTS.md` come from a manual labeling of those hit lists and
cannot be re-derived mechanically. The hit lists they came from are reproduced exactly. The 26/29 (v3) run is
not a held-out result, and RESULTS.md already says so.

## 2. Industry and standards facts, verified at the source

| Claim                                          | Status                                                                                                                                                                                                                                                                                                            | Primary source                                                              |
| ---------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| NIST IR 8547 final published Oct 2026          | **Confirmed.** Approved by the NIST ERB 2026-10-21, dated October 2026                                                                                                                                                                                                                                            | doi:10.6028/NIST.IR.8547 (PDF read; csrc.nist.gov returned 503)             |
| IR 8547 final changed the transition table     | **Confirmed.** Every quantum-vulnerable signature (ECDSA/RSA ≥112-bit, EdDSA ≥128-bit) and key-establishment scheme (FF/EC DH and MQV, RSA, ≥112-bit) is "Deprecated after 2030, Disallowed after 2035". The 2024 draft had deprecated only the 112-bit sizes in 2030.                                            | IR 8547 Tables 2, 4                                                         |
| SHA-1                                          | Deprecated for all remaining uses; disallowed in FIPS-validated modules after 2030                                                                                                                                                                                                                                | IR 8547 Table 8, note 4                                                     |
| ML-KEM-768 default; HQC                        | NIST recommends ML-KEM-768 as the default; HQC selected, approved after publication                                                                                                                                                                                                                               | IR 8547 §4.1.2                                                              |
| ML-DSA-44 category                             | 2, reduced to 1 with an approved RBG below 192 bits                                                                                                                                                                                                                                                               | IR 8547 Table 3, note 2                                                     |
| Dec 2, 2026 government statement               | **Confirmed.** Issued by ONCD, NSA and CISA. AI companies disclosed "discoveries that impact the security of some cryptography currently in use"; current assessment: "do not present an immediate and widespread threat". It contains no deadlines, does not name RSA or ECC, and places no vendor requirements. | cisa.gov joint statement                                                    |
| Industry joint statement                       | **Nine** signatories: Amazon, Anthropic, Apple, Cloudflare, Google, **Meta**, Microsoft, OpenAI, Oracle (several articles say eight)                                                                                                                                                                              | anthropic.com/news/joint-statement-post-quantum-cryptography                |
| Anthropic + OpenAI statement (Dec 5)           | Researchers at both companies separately found weaknesses "in some of the cryptography that protects the internet"; NIST PQC standards unaffected; both moving own migration to H1 2027                                                                                                                           | anthropic.com/news/joint-statement-cryptography                             |
| Cloudflare 2029 → 2027, "Project Quantum Leap" | **Confirmed.** Dec 3, 2026. Internal CA PQ by end of 2026; MTC issuance ready Q1 2027; PQ JWT/TLS/SSH Q2 2027; "mandate that critical vendors use post-quantum cryptography"; 73% of human connections already PQ                                                                                                 | blog.cloudflare.com/project-quantum-leap                                    |
| Chrome distrusts P-256 CA keys                 | **Confirmed.** "As of March 15, 2027, Chrome intends to stop trusting Certification Authority (CA) keys using ECDSA P-256". Chains to such a CA get a full-page interstitial. Server (leaf) keys are only "strongly encouraged" to migrate. P-256 key exchange is not mentioned.                                  | blog.google/security/keeping-https-connections-safe-in-chrome (Dec 3, 2026) |
| "RSA/ECC are broken"                           | **Not established.** No primary source says so. A Schneier report that P-256 "had been broken" is unconfirmed, and he says he does not know the details. qready must not claim it.                                                                                                                                | n/a                                                                         |
| Mozilla / Apple / Microsoft P-256 response     | Not found in primary sources (Mozilla dev-security-policy has threads, unread)                                                                                                                                                                                                                                    | follow up                                                                   |

## 3. Repository audit

Module by module. Readiness: **solid** = tested against real inputs, **works** = tested on fixtures only,
**limited** = known structural gap.

| Module                       | Readiness       | Evidence and issues                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ---------------------------- | --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `qready/algorithms.py`       | solid after fix | Catalogue of public-key, group and symmetric classifications. **Was wrong:** it used the IR 8547 _draft_ transition (≥128-bit keys "disallowed after 2035" only). Fixed to the final text.                                                                                                                                                                                                                                                                                                |
| `qready/tlsprobe.py`         | solid after fix | Three `s_client` handshakes; checks the _negotiated_ group, which catches TLS 1.2 DHE fallback. **Was wrong:** with a client that cannot offer ML-KEM (macOS `/usr/bin/openssl` is LibreSSL 3.3.6, which prints `Failed to set groups`), every server was reported as having no PQ key exchange, a false P1. Fixed: `check_openssl()` requires OpenSSL ≥ 3.5, and `probe()` raises `ClientError` on client-side group errors. Remaining: no SNI-less or ALPN variants; one vantage point. |
| `qready/certs.py`            | works           | Parses `openssl x509 -text`. Remaining: no chain building or path validation, no CRL/OCSP, no AKI/SKI linking (needed for "which CA issued this leaf" when the CA is not in the file).                                                                                                                                                                                                                                                                                                    |
| `qready/codescan.py`         | limited         | Line-based regex. **Was wrong:** Node `createCipheriv('rc4')` and `des-ede3`, PyCryptodome `DES3`, Go `NewTripleDESCipher` were all labeled DES. Fixed. Added same-line context (`usedforsecurity=False`). Structural gaps (measured in bench): multi-line calls lose key sizes; aliases (`import ... as`) are missed; generic `.sign()`/`.exchange()` are missed without types; strings and docstrings can match.                                                                        |
| `qready/findings.py`         | solid after fix | P0–P3 plan. Added: Chrome P-256 CA distrust as P0 with a countdown; leaf P-256 note; declared non-security SHA-1/MD5 drops to P3 with the IR 8547 note. Remaining: no confidence (confirmed vs inferred) field; HSM "extractable" is P0 regardless of wrapping policy.                                                                                                                                                                                                                    |
| `qready/hsm.py`              | works           | Metadata only, never key material. **Was a security issue:** the token PIN was passed as `--pin <PIN>` on the command line, readable by local users via `ps`. Fixed: `--pin env:QREADY_PKCS11_PIN`, verified against a real SoftHSM2 token (correct PIN lists keys; wrong PIN gives `CKR_PIN_INCORRECT`).                                                                                                                                                                                 |
| `qready/cbom.py`             | solid           | CycloneDX 1.6, schema-validated in tests. Remaining: no `dependencies` graph, no `confidence` on occurrences.                                                                                                                                                                                                                                                                                                                                                                             |
| `qready/report.py`, `cli.py` | works           | Markdown report, `--fail-on` gate, explicit targets, ≤256 per run. CLI now exits 2 with a clear message on unusable OpenSSL.                                                                                                                                                                                                                                                                                                                                                              |
| `qready/webdemo.py`, `docs/` | works           | Pyodide demo runs the real package; `tests/test_site.py` fails if the copy drifts. Site facts corrected (nine signatories, issuers, IR 8547 final, Chrome deadline).                                                                                                                                                                                                                                                                                                                      |
| `bench/`                     | works           | Pinned, hash-verified tarballs. Too small (5 projects, 2 languages benchmarked). Java and JS are covered only by fixtures.                                                                                                                                                                                                                                                                                                                                                                |
| CI                           | solid           | Lab job builds a real ML-DSA PKI, SoftHSM2 and TLS servers on Debian 13.                                                                                                                                                                                                                                                                                                                                                                                                                  |

Security posture of the scanner: no shell invocation, validated literal targets, symlinks skipped, size caps,
`tarfile` `filter="data"`, and fixed-host downloads with SHA-256 pins. The PIN on argv was the one real
exposure, and it is fixed.

## 4. Competitive landscape (public documentation; no hands-on runs yet)

| Tool                                                            | What it covers (per its docs)                                                                                                                                                                                        | Gap qready can fill                                                                                  |
| --------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| CBOMkit (sonar-cryptography, cbomkit-lib/action, cbomkit-theia) | AST-based source detection via SonarQube rules for Java (JCA) and Python (pyca), with a Go rule repo listed; theia scans container images and directories (certificates, Java security config); CycloneDX 1.6 output | No live TLS probing, no HSM inventory, no migration plan with NIST dates; needs SonarQube for source |
| testssl.sh / sslyze / sslscan                                   | Deep TLS configuration testing; sslscan 2.2.0 lists X25519MLKEM768; testssl handles PQ handshakes if its OpenSSL does                                                                                                | No CBOM, no code/HSM inventory, no prioritized migration plan                                        |
| IBM Quantum Safe Explorer / Remediator                          | Static analysis of source and object code → CBOM; VS Code extension; Remediator for proxy and hybrid patterns                                                                                                        | Commercial; not open source                                                                          |
| SandboxAQ AQtive Guard                                          | Network, application and filesystem analyzers; inventory dashboard; managed service                                                                                                                                  | Commercial                                                                                           |
| Keyfactor (InfoSec Global AgileSec)                             | Enterprise crypto discovery and inventory                                                                                                                                                                            | Commercial; details not verified                                                                     |

These capability statements come from vendor and secondary pages. A hands-on comparison on the same corpus is
backlog item B7. qready's defensible niche is **one open-source CLI that probes live TLS, certificates, code
and HSM tokens, writes one schema-valid CBOM, and orders the work by dated, sourced deadlines** (IR 8547, the
Chrome P-256 CA date). The next differentiator should be the **migration step** (section 7), which none of
the open tools above do.

## 5. Decisions taken in this pass

- Keep the zero-infrastructure CLI as the core. No database, queue or service was added, because nothing yet
  needs one.
- Encode only primary-source facts in rules; every dated rule cites its source in `findings.py` and
  `algorithms.py`.
- Website design stays in its current visual language (black and teal, wide display type, live data
  panels), per the owner's direction. The navy palette in the expansion brief is not used.

## 6. Prioritized backlog

Priority: **now** = next work session, **next** = Phase 1, **later** = needs owner decision or a bigger
build.

| #   | Item                                                                                                                        | Pri   | Acceptance criteria                                                                                                                                       |
| --- | --------------------------------------------------------------------------------------------------------------------------- | ----- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| B1  | Python AST scanner (stdlib `ast`): aliases, multi-line calls, constant key sizes, strings ignored                           | **done** | Same or better precision on bench; recovers key sizes lost to multi-line calls in paramiko/jwcrypto; 0 matches inside strings/docstrings in a new fixture |
| B2  | `confidence` on usages, findings and CBOM (`confirmed` / `inferred`, with reason)                                           | **done** | Every finding carries it; regex-only algorithm guesses (e.g. `padding.PSS` → RSA) are `inferred`                                                          |
| B3  | Larger benchmark: ≥15 pinned projects, Java and JS included, separate dev and held-out sets, labels committed as JSON       | **done** | `bench/labels/*.json` plus a script that computes precision and recall from them mechanically (no hand math)                                              |
| B4  | Chain awareness: AKI/SKI linking; flag leaf certs whose issuer is a P-256 CA when the CA is only identified by AKI          | **done** | Lab fixture with a P-256 intermediate; finding on the leaf                                                                                                |
| B5  | Dependency manifests (requirements, pyproject, package-lock, go.mod, Maven/Gradle) → crypto libraries + PQ-capable versions | **done** | Fixture manifests; CBOM `components` of type library with `dependencies`                                                                                  |
| B6  | Policy file (`qready.toml`): approved/deprecated algorithms, dates, exceptions with expiry                                  | **done** | Policy changes the plan deterministically; exception without expiry rejected                                                                              |
| B7  | Hands-on comparison vs CBOMkit (sonar-cryptography) and sslscan on the B3 corpus                                            | **done** | Table of measured differences, reproducible script                                                                                                        |
| B8  | First migration recipe: TLS config (nginx/OpenSSL) to offer `X25519MLKEM768` first, validated in the lab before and after   | **done** | Patch generated for a lab nginx config; lab test shows PQ negotiated after and classical clients still connect                                            |
| B9  | GitHub Action (composite) running `qready scan --fail-on` and uploading the CBOM                                            | **done** | Example workflow in README; used in qready's own CI                                                                                                       |
| B10 | Static dashboard on GitHub Pages fed by scan JSON; scheduled scans in Actions; Claude-assisted patch proposals behind a provider interface | **done (a-c)** | Dashboard renders only real scan output; AI patches always pass deterministic checks and lab validation before a PR; no secrets in prompts (tested) |
| B11 | Algorithm-name string literals as evidence (`"SHA1withRSA"`, `"MD5"`, `ARC4`/`TripleDES` tables), with `inferred` confidence | **done** | Recovers the 26 "indirect" items in held-out-2 without new false positives on the dev set; measured on a fresh held-out-3 |
| B12 | Go/JS API gaps from held-out-2: `rsa.EncryptPKCS1v15`, `DecryptPKCS1v15SessionKey`, `ed25519.NewKeyFromSeed`, `ecdsa.GenerateKey` with a variable curve, `hpke.MLKEM768X25519`/`MLKEM768P256` (PQ), Node `generateKeyPair('x25519')`, `createDiffieHellman(Group)` | **done** | All 12 held-out-2 misses found; held-out-2 then re-labelled as dev; held-out-3 pinned first |
| B13 | Rules v7 from held-out-4: X-Wing, Tink's own `ecdsa`/`ed25519`/`mldsa` packages, MD4 in the catalogue, pyca `algorithms.TripleDES`/`ARC4`, skip string contents in Go/JS patterns, no duplicate ML-DSA report, `elliptic.GenerateKey` | **done (dev)** | Precision fixes verified on dev sets; recall claims only from a fresh held-out-5 |

## 7. Smallest meaningful end-to-end migration demo

Scope it to **B8 + B9**, which is achievable without any hosted infrastructure:

1. A fixture repository has an nginx TLS config and a Python service.
2. `qready scan` (in a GitHub Action) finds: P1 classical-only key exchange on the lab endpoint, a P0 P-256 CA
   in the chain, and a P2 RSA signing key in code.
3. `qready migrate tls-groups` produces a reviewable diff to the nginx config (`ssl_ecdh_curve
X25519MLKEM768:X25519:prime256v1`).
4. The lab job runs before and after: the PQ handshake now negotiates X25519MLKEM768, a classical-only client
   still connects, and the CBOM shows the change.
5. The Action opens a PR **only on the fixture repo**, with the evidence attached. No auto-merge.

This proves discover → explain → change → validate → evidence on one narrow, well-understood migration.
Signature, JWT and CA migrations stay advisory until compatibility analysis exists.

## 8. Owner decisions (2026-12-06)

- **Hosting: GitHub only.** No paid servers or databases. GitHub Pages serves the website and the dashboard as
  a static app. GitHub Actions does scanning, scheduled monitoring and lab validation. Scan history goes in
  versioned JSON/CBOM artifacts (in-repo `history/` or Action artifacts), not PostgreSQL. A GitHub App comes
  only if Actions cannot do the job. This replaces the FastAPI/PostgreSQL/Redis architecture in the brief,
  which the current needs do not justify.
- **AI provider: Anthropic Claude**, latest most capable model (Claude Opus 5.5, `claude-opus-5-5`), behind a
  small provider-independent interface so it can be swapped. The AI only proposes patches, tests and
  explanations. Deterministic policy checks and lab validation decide, and nothing merges without human
  review. Only the minimal snippet around a finding is sent: never secrets, keys, PINs or whole repositories.
  The API key lives in GitHub Actions secrets and is never committed.
- **Public claims** stay with what primary sources say (no "RSA is broken").

## 8b. Second expansion brief (2026-12-06): status and plan

Verified first: public `main` = 90a275a (same as project-lab), CI green on all five jobs, 173 unit tests + 5 lab
tests passing, no changes from elsewhere. Status of each priority in the brief, judged by code and tests, not docs:

| Brief priority | Status | What exists / what is missing |
|---|---|---|
| 1 Dependency graph | partial | CBOM `dependencies` hold cert -> issuer (SKI/AKI) links and library components; no typed graph, no code -> library -> service edges, no impact query, no stable asset IDs beyond bom-refs |
| 2 Migration validation | **in progress (this pass)** | was: finding gone + no new P0/P1. Now: 8-stage validator with security-operation invariants, obfuscation check and sandboxed tests (`qready/validate.py`); interoperability and performance stages not built |
| 3 Static analysis | partial | Python AST (imports, aliases, constants, per-call dedup); Go/Java/JS are line patterns; no type resolution, no cross-file, no wrappers; confidence = confirmed/pattern/inferred (no AST- vs type-resolved split) |
| 4 Dependency intelligence | partial | 8 manifest types, direct deps, sourced PQ-capability thresholds; no lockfile/transitive resolution, no runtime/OS provider detection, no available-vs-configured-vs-used distinction |
| 5 Cloud/IaC discovery | missing | nginx config only (migration recipe); no Terraform/Kubernetes/Helm/HAProxy/Envoy analysis, no cloud APIs |
| 6 Persistent platform | missing | local-first CLI + static dashboard; no server, storage, auth |
| 7 Continuous monitoring | partial | `qready diff` (new/resolved/changed with line-independent fingerprints), PR gate Action; no scheduler, no lifecycle states beyond exceptions |
| 8 Migration recipes | partial | nginx hybrid ML-KEM recipe with rollback, lab-validated; nothing else |
| 9 AI remediation | partial | redaction, untrusted-code framing, single-file scope, OIDC federation, no stored keys; now staged validation; no structured output schema, no token/cost limits, no local-model provider |
| 10 Benchmarking | partial | 4 held-out rounds with committed labels; labels start from qready's own output and audit greps (bias stated); no independent labels, no performance/memory numbers |
| 11-13 Research, website, dashboard | partial | web/CT/OSS studies, site, standalone dashboard; no graph view, no migration center |
| 15 Self security audit | partial | earlier fixes (PIN via env, no shell, path checks, OpenSSL preflight); no written threat model until this pass |
| 16 Standards monitoring | manual | sourced facts in code with citations; no scheduled check |

Order chosen: (A) correctness of what already ships (the validator, then a threat model), (B) the dependency
graph foundation, then deeper Go/Java analysis, then IaC discovery. A persistent server (priority 6) waits until
the graph and lifecycle model exist, because without them it would only store what the CLI already prints.

New backlog with acceptance criteria (B16-B23):

| ID | Item | Acceptance criteria |
|---|---|---|
| B16 | Staged patch validator | **done (this pass)**: the 7 adversarial fixtures in `tests/test_validate.py` are rejected (deleted hash, `getattr` hiding, `==` instead of `compare_digest`, moved to another module, other file, syntax error, disabled cert validation); a real Docker run shows tests with no network, uid 65534, no host credentials; statuses never exceed the stages that ran |
| B17 | Threat model for qready | **done (this pass)**: `design/THREAT_MODEL.md` lists assets, trust boundaries, each entry point with its control and test, and residual risks |
| B18 | Crypto dependency graph v1 | typed nodes (file, function, operation, algorithm, library, certificate, CA, endpoint, key, config) and edges with `evidence`, `confidence`, `method`; stable IDs from content, not line numbers; `qready graph --impact <id>` lists dependants and dependencies; built only from facts the scanners already prove; golden test on the lab scan |
| B19 | Graph view in the dashboard | renders the B18 JSON, filters by confidence, shows evidence per edge; no invented edges |
| B20 | Go and Java syntax-tree analysis | replace line patterns with a parser (Go: `go/ast` via a helper binary or tree-sitter; Java: tree-sitter) for imports, aliases and multi-line calls; no regression on held-out-2/3/4 dev labels; recall claim only on held-out-5 |
| B21 | IaC discovery (offline) **done (v1)** | Terraform (`aws_lb_listener` ssl_policy, `aws_kms_key` spec, `azurerm_key_vault_key` type/size), Kubernetes/Helm TLS secrets and ingress annotations, HAProxy/Envoy TLS config; each rule cites the provider doc; fixtures + tests |
| B22 | Validator: interoperability stage | for TLS recipes and signature changes, a lab test that an old client/peer still works (the nginx recipe already does this; generalize) |
| B23 | Independent labels **done (held-out-5)** | a held-out-5 labelled by a reviewer who has not seen qready output, from a grep-free protocol; report agreement |

## 8c. Status after the second brief (end of 2026-12-06)

| Brief priority | Status | Evidence |
|---|---|---|
| 1 Dependency graph | **v1 done** | `qready/graph.py`, `scan --graph`, `qready impact`, dashboard view; tests + lab test. Missing: call edges outside Python, service/cloud nodes, CycloneDX export of the graph |
| 2 Validation engine | **done for code patches** | 8 stages, sandboxed tests, adversarial tests, CI demo. Missing: interoperability stage for code patches, performance stage |
| 3 Static analysis | partial | Python AST; statement-level Go/Java/JS; v8/v9 rules. Missing: a real parser for Go/Java/JS, cross-file analysis outside Python |
| 4 Dependency intelligence | partial | direct/transitive from lockfiles, sourced PQ thresholds. Missing: OS providers, native libs in images, upgrade paths |
| 5 Cloud/IaC | **offline v1 + AWS read-only v1** | `scan --iac` (Terraform AWS/Azure/GCP, Kubernetes, cert-manager, nginx, HAProxy, Envoy); `scan --aws` (ELB listeners, KMS, ACM, CloudFront) through a seven-call allowlist and `deploy/aws-readonly-role.tf`. First real-account run 2026-12-06 (owner's account, us-east-1): all seven calls succeeded; 2 AWS-managed symmetric KMS keys inventoried, no load balancers, certificates or distributions, so no findings. Missing: Azure/GCP APIs, API Gateway, CloudFront certificate details, Helm, CloudFormation, Bicep |
| 6 Persistent platform | **deferred, by decision** | local SQLite history covers inventory over time for one user; a multi-user server (auth, RBAC, tenancy) would store only what the CLI already produces and adds attack surface; revisit when a second user exists |
| 7 Continuous monitoring | **v1 done** | `--record`, `qready history`, lifecycle states, change feed, dashboard view. Scheduling left to cron/CI |
| 8 Migration recipes | partial | nginx and HAProxy, both lab-validated on real servers. Missing: Envoy, Java/Go/Node runtime config, certificate and key-rotation plans |
| 9 AI remediation | **hardened** | stop-reason handling, metadata, cap, disclosure, local provider, staged validation |
| 10 Benchmarking | improved | held-out-5 with labels independent of qready output, intervals reported. Missing: a second labeller, performance/memory numbers, larger sets |
| 12 Competitive | **done (B7)** | CBOMkit and sslscan hands-on. Missing: CBOMkit-theia, testssl.sh, SSLyze runs |
| 14 Dashboard/site | improved | standalone app with graph and history views; both held-out rounds on the site |
| 15 Self audit | **threat model written**, fixes landed | `design/THREAT_MODEL.md`; issues found and fixed this pass: validator blind spots, pre-existing findings counted as new, absolute paths in history exports, diff identity tied to line numbers |
| 16 Standards monitoring | **v1 done** | weekly `standards.yml`, five sources, never edits rules |
| 18 End-to-end demo | **done** | `examples/end-to-end/demo.py`, in CI |

## 9. Progress log

- **2026-12-06, B1 done.** `qready/pyscan.py`: Python call sites from the syntax tree. Compared with regex v3
  on paramiko, PyJWT and jwcrypto: 0 call sites lost, 11 real ones gained, 2 key sizes recovered, 3 ECDH
  exchanges no longer guessed as P-256 (`bench/RESULTS.md`, rules v4).
- **2026-12-06, B2 done.** Every usage and finding carries `confirmed` / `pattern` / `inferred`. It shows in
  the Markdown report column, the CBOM occurrence context and the web demo.
- **2026-12-06, site reliability.** Demo modules and assets are fetched by content hash
  (`py/manifest.json` = `{module: sha256[:16]}`, `assets/*?v=`), so a browser with cached files from an
  earlier deploy cannot mix old and new code. Found when the local preview loaded a stale `codescan.py`.
- **2026-12-06, B3 done.** Held-out-2: 10 unseen projects, rules frozen first, every hit labelled, audit grep
  for misses, labels committed (`bench/labels/`), `bench/evaluate.py` recomputes them. Precision 97.5% (strict
  93.7%), recall 86.5%, recall including indirect 67.0%, 97 generic calls reported. Findings became B11 and B12.
- **2026-12-06, B11 + B12 done (rules v5), then v6.** Held-out-3 (v5): precision 100%, recall 86.5%, incl.
  indirect 79.9%. Held-out-4 (v6): precision 97.7%, recall 85.9%, incl. indirect 82.9%. Held-out-2's v4 recall
  was corrected from 86.5% to 69.4% after a broader audit. B13 lists the next gaps.
- **2026-12-06, B13 done as rules v7** (development numbers only, see `bench/RESULTS.md`). The next accuracy
  claim needs a fresh held-out-5.
- **2026-12-06, B9 done.** Composite GitHub Action (`action.yml`): inputs passed as environment variables (no
  shell injection), CBOM and report artifacts, job summary, `fail-on` gate. qready's own CI runs it both ways
  (inventory, and a gate that must trip on the planted P0 fixtures). The catalogue also maps NIST PQ OIDs, so an
  OpenSSL older than 3.5 still classifies ML-DSA, SLH-DSA and ML-KEM keys.
- **2026-12-06, B6 done.** `qready/policy.py`: `qready.toml` with disallowed algorithms, a minimum RSA size, and
  exceptions that require reason, owner and expiry (expired exceptions raise a P0). `--json` output.
- **2026-12-06, B4 done.** Subject/Authority Key Identifiers parsed (CLI and demo). A leaf whose issuing CA in
  the same scan has a P-256 key gets its own P0 (an unknown issuer is never guessed). The CBOM records
  certificate → issuer `dependencies`. The demo has a "Chain to a P-256 CA" sample.
- **2026-12-06, B8 done (first end-to-end migration).** `qready migrate tls-groups --nginx`: a deterministic,
  one-directive-per-line diff with rationale, prerequisites, validation and rollback; `--write` keeps a `.bak`;
  `--plan` saves JSON evidence. Lab: before/after handshakes with OpenSSL (local) and a real nginx reload (CI
  Debian 13 job). Not yet automated: opening a pull request on a target repository (needs the GitHub App, B10).
- **2026-12-06, B5 done.** `qready/deps.py`: crypto libraries and runtimes from eight manifest types, PQ-capable
  version thresholds checked against each project's release notes (Go `crypto/mldsa`'s first release was unclear,
  so it is not encoded), CycloneDX `library` components with purls, `--deps` and an Action input.
- **2026-12-06, B10a done: finding lifecycle and PR guard.** `qready diff` (new / resolved / priority changed /
  unchanged, numbers ignored in identity) with `--fail-on-new` as a regression gate; README shows the PR workflow.
- **2026-12-06, B10b done: dashboard** (`docs/dashboard.html`, GitHub Pages). Loads any `qready scan --json` +
  CBOM in the browser (never uploaded); defaults to the committed lab scan. KPIs, filterable findings, algorithms,
  certificate chains from CBOM `dependencies`, crypto libraries. All values escaped.
- **2026-12-06, B10c done: AI-suggested fixes.** `qready/ai.py` + `qready suggest`: minimal redacted context,
  code marked untrusted, single-file unified diff only, validated by applying to a temp copy and re-scanning
  (finding gone, no new P0/P1). Anthropic Messages API (`claude-opus-5-5`) only with `ANTHROPIC_API_KEY`; tests use
  a fake provider (no paid calls were made). Still open: a GitHub App that opens PRs, scheduled scanning in a
  target repository's own workflow (documented in the README), held-out-5 for rules v7.
- **2026-12-06, B10d: pull requests through a GitHub App.** `.github/workflows/qready-fix.yml` (manual dispatch,
  inputs validated, GITHUB_TOKEN read-only): `qready suggest` -> apply the validated patch -> commit and open a PR
  with a short-lived installation token from `actions/create-github-app-token@v3.4.0`. The owner created the App
  (ID 6088235); the private key and the Claude API key are repo secrets the owner adds. The apply step was tested
  offline with a fake provider; the end-to-end run needs the secrets and is not verified yet.
- **2026-12-06, B10d: no stored Claude key.** `qready suggest` also authenticates through Workload Identity
  Federation (`ANTHROPIC_FEDERATION_RULE_ID` + `ANTHROPIC_ORGANIZATION_ID` + OIDC JWT, exchanged at
  `/v1/oauth/token` per the Claude docs, then `Authorization: Bearer`); `ANTHROPIC_API_KEY` still wins when set,
  as in the SDKs. The fix workflow requests GitHub's OIDC token (`id-token: write`, audience
  `https://api.anthropic.com`) instead of reading an API key secret. Unit-tested with a fake transport; the live
  exchange needs the owner's Console setup.
- **2026-12-06, rules v7.1 (dev only).** Found while testing the fix workflow: `hmac.new(key, msg, hashlib.sha1)`,
  `digestmod=hashlib.md5` and `sha1`/`md5` passed as values in algorithm tables were not reported (only calls and
  `hashes.SHA1` references counted). They are now, and a hash passed to `hmac.new`/`hmac.digest`/`hmac.HMAC` is rated
  P2, not P0, because HMAC does not rely on collision resistance (still deprecated by IR 8547). A string literal is
  now suppressed only when a direct hit on the same line names the same algorithm, so `('des-cbc', ..., md5)` keeps
  its DES. Effect on the labelled sets: 15 new true positives in asyncssh (held-out-2, a dev set since v5), no new
  false positives, held-out-3/4 unchanged. Published held-out numbers are not changed by this; a v7.x claim needs
  held-out-5.
- **2026-12-06, live check of the fix workflow.** First dispatch on the planted MD5 in
  `tests/fixtures/code/payments.py:7`: the GitHub OIDC token was exchanged (Console: Authenticated, service account
  `qready-fix`), Claude answered, and correctly declined (NO_SAFE_CHANGE: the checksum may be compared with stored
  values). `examples/ai-fix-demo/webhook.py` is a case where the change is safe (sign and verify in one module).
- **2026-12-06, end-to-end PR verified.** Dispatching *qready fix* on `examples/ai-fix-demo/webhook.py:13`: GitHub
  OIDC token exchanged for a Claude token (no stored key), Claude proposed HMAC-SHA256, qready validated it (finding
  gone, no new P0/P1), and the `qready-bot` GitHub App opened PR #1 with a one-line diff. The App token step now
  uses `client-id` (the `app-id` input is deprecated).
- **2026-12-06, B7 done: hands-on comparison** (bench/RESULTS.md, `bench/compare_cbomkit.py`,
  `bench/tls_vs_sslscan.sh`). CBOMkit v2.3.0 on 16 of 17 labelled projects (crashed on smbj): 100% precision,
  118 of 496 visible-algorithm sites vs qready 452, plus 42 sites qready misses; caveats (label origin, tuned
  sets, source-only Java) are stated with the table. sslscan 2.1.5 misses X25519MLKEM768 on every hybrid server and
  cannot connect to the ML-DSA server; it enumerates TLS 1.2 suites qready ignores.
- **New backlog.** B14: the 42 CBOMkit-only sites (pyca `*Numbers` key construction, Java `KeyFactory` with constants
  and "EC", BouncyCastle `Ed25519Signer`/`Ed448Signer`, Blowfish, `HmacSHA1`); measure on held-out-5. B15: flag
  static-RSA key transport and finite-field DHE suites on TLS 1.2 servers.
- **2026-12-06, B14 mostly done (rules v8, dev only).** 20 of the 42 CBOMkit-only sites are now found (pyca
  `*Numbers` key construction, Java `KeyFactory` with algorithm literals, BouncyCastle EdDSA signers, Blowfish,
  `HmacSHA1`); padding-inferred RSA is not double-reported. Remaining: constants (`KeyAlgorithm.RSA`) and data-flow
  cases. Dev scores in bench/RESULTS.md; recall claims wait for held-out-5.
- **2026-12-06, B15 done.** The TLS probe adds two TLS 1.2 handshakes after the three group probes: `-cipher
  kRSA:@SECLEVEL=0` and `-cipher kDHE:@SECLEVEL=0`. Static-RSA key transport accepted is P1 (no forward secrecy;
  removed in TLS 1.3, RFC 8446); DHE below 2048 bits is P0, otherwise P3 (tracked with the key-exchange finding).
  Verified in the Debian lab: only the TLS 1.2 server (44305) gains the two findings; the TLS 1.3 servers refuse
  both handshakes. A refused legacy handshake never makes a host count as reachable.
- **2026-12-06, B16 done: staged patch validator.** `qready/validate.py` replaces "finding gone + no new P0/P1"
  with 8 stages and evidence (file hashes, security-operation profile before/after, test exits). Found and fixed
  while testing: the old "no new P0/P1" check counted findings the file already had on other lines as new.
  Real-sandbox demo (`examples/ai-fix-demo/validate_demo.py`, `bench/results/validation_demo_2026-12-06.json`): the
  PR #1 patch reaches `tests-passed`; "verify returns True" fails at `security-ops`; "verify with the wrong key"
  passes every static stage and fails at `tests`. Known limit: a patch that keeps the calls but weakens them (e.g.
  comparing truncated tags) passes unless a test checks it.
- **2026-12-06, B18 v1 done: cryptographic dependency graph** (`qready/graph.py`, `scan --graph`, `qready impact`).
  Typed nodes, edges with method/confidence/evidence, content-derived ids (tested: unchanged after inserting lines),
  Python call edges within a file and across files via `from x import y`, operation -> library through import aliases
  (inferred), SKI/AKI issuer chains, endpoint -> presented chain and negotiated group, HSM keys, tasks attached to
  their nodes, unresolved relationships listed. Impact = reverse traversal with the weakest confidence on the path;
  blockers = linked libraries without PQ support; migration order = library upgrades, issuing CAs before what they
  sign, then code and endpoints. Found while testing: the order first put leaves before their CA (sign error), fixed
  and covered by a test. Lab: 170 nodes, 188 edges, 18 unresolved, all 5 endpoints link to their chains (lab test).
  Not done: call edges outside Python, services/cloud resources, CycloneDX export of the graph, dashboard view (B19).
- **2026-12-06, B19 done: graph view in the dashboard** (`docs/dashboard/graph.js`). Pick any asset: direct
  dependants and dependencies drawn (dashed = inferred), full lists with method, confidence and evidence per edge,
  a "confirmed links only" filter, blockers, unresolved relationships, and the migration order for all findings.
  Opens on the lab graph; a `--graph` file can be dropped in like the other files. Checked in a browser: no console
  errors, clicking a node re-centres the view (classical-int CA: 20 dependants, issuer chain to the root).
- **2026-12-06, B21 v1 done: offline IaC and server-config discovery** (`qready/iac.py`, `scan --iac`). Terraform
  (aws_lb_listener ssl_policy incl. the AWS PQ policies, aws_kms_key incl. ML_DSA_44/65/87, aws_acm_certificate,
  aws_cloudfront_distribution, azurerm_key_vault_key, azurerm storage/web-app minimum TLS, google_kms_crypto_key incl.
  PQ_SIGN_*, google_compute_ssl_policy), Kubernetes TLS Secrets (certificate decoded and parsed by OpenSSL),
  cert-manager private keys, nginx, HAProxy and Envoy TLS settings. Facts verified against AWS, Google Cloud and IETF
  sources (listed in the module docstring); the community ingress-nginx `ssl-ecdh-curve` key was not confirmed, so
  there is no rule for it. Findings say "configured", not "negotiated". Variable-sourced values are unresolved. A
  self-written HCL block reader (no dependency); bug found by its test: values were read from the brace-blanked copy,
  fixed by reading spans from the original. Not done: Helm templates, CloudFormation, Bicep, Docker images, cloud APIs.
- **2026-12-06, Priority 7 v1: finding history and lifecycle** (`qready/history.py`, `scan --record`, `qready
  history`). SQLite, standard library only. Identity fixed at the same time in `qready diff`: the old fingerprint kept
  line numbers in the location, so moved code looked new; now line-free with an occurrence index for identical
  findings. Found by tests: the scan scope was derived from result counts, so a scan that found nothing looked like a
  different scope and nothing was ever marked resolved; scope is now the list of scanned targets. Not done: a
  scheduler (left to cron/CI), notifications (the `--changes` output is the feed), multi-user storage.
- **2026-12-06, Priority 9 hardening.** Found while reading the provider: with current Claude models thinking is
  always on and counts toward `max_tokens`, so the old limit of 2000 could truncate a patch, and `stop_reason` was
  never checked. Now `max_tokens` 16000, `refusal`/`max_tokens` raise and the suggestion is rejected. Added request
  metadata (provider, host, model, request SHA-256, prompt size, token usage; no extra code stored), a 20,000-char
  request cap, a stderr disclosure before any request, and a local Ollama provider restricted to localhost.
- **2026-12-06, Priority 8: HAProxy recipe** (`plan_haproxy`, `migrate tls-groups --haproxy`). Same contract as the
  nginx recipe (diff, rationale, prerequisites, validation, rollback; dry run unless `--write`, `.bak` kept),
  idempotent. Lab-validated with a real HAProxy on Debian trixie: 7/7 lab tests pass with no skips. Plans now carry
  their own recipe name, prerequisites, validation and rollback.
- **2026-12-06, B20 step 1: statement-level matching for Go, Java and JavaScript.** Lines are joined while
  parentheses are open (max 12), with strings and `//` comments handled, so calls split across lines match once and
  keep their arguments (`rsa.GenerateKey(rand.Reader,\n 1024)` -> RSA-1024). A match is reported on its first line and
  covers every line it spans (found by a test: the second line's literal was reported again). Dev sets unchanged
  (held-out-2/3/4 scores identical, no label changes). Still not a syntax tree: no types, aliases or call edges for
  these languages; a parser (tree-sitter or go/ast) remains open.
- **2026-12-06, B23 held-out-5 done.** Pinned before scanning (a63c1d5), labels from a vocabulary grep read before
  qready ran, so the truth no longer starts from qready's output. Rules v8 + statement matching: precision 83.3%
  (15/18; 95% CI 60.8-94.2), recall 100% on visible sites (15/15; CI 79.6-100), 50% including indirect (15/30).
  Weakness found: the JS `"rsa-pss"` literal fires on key-type checks (3 FP). Still one labeller (me); a second,
  independent labeller and agreement statistics remain open.
- **2026-12-06, Section 18 demonstration done** (`examples/end-to-end/demo.py`, CI validator job). Every step on a
  copy of the demo service, with an evidence bundle. Found while building it: `apply_unified_diff` rejected patches
  whose blank context lines had lost their single leading space (editors and models strip it); fixed and tested.
- **2026-12-06, Priority 4 step: direct vs transitive dependencies.** `Dependency.relation` (direct | transitive |
  locked) from package-lock.json (root dependencies vs nested/hoisted packages), poetry.lock and uv.lock (against the
  neighbouring pyproject.toml), Pipfile.lock (locked), go.mod `// indirect`. Shown in findings ("(transitive)"), the
  CBOM (`qready:relation`) and graph library nodes. "Available" (library version supports PQ) stays distinct from
  "used" (graph provided-by edges from real call sites) and "negotiated" (TLS probe). Not done: OS crypto providers,
  native libraries in container images, upgrade-path computation.
- **2026-12-06, Priority 16: standards watch** (`scripts/standards_watch.py`, weekly `standards.yml`). Five sources
  behind encoded facts (NIST IR 8547 final, RFC 10024, AWS ELB PQ policies, AWS KMS ML-DSA, Google Cloud KMS PQ
  algorithms), each with phrases that must still appear; a missing phrase fails the job for human review, an outage
  only warns, nothing edits rules. First run: all five ok. Chrome's P-256 CA announcement is not watched yet (the
  blog URL recorded in this file is a summary, not a fetchable path); add it when the exact URL is confirmed.
- **2026-12-06, dashboard history view** (`docs/dashboard/history.js`): open findings per recorded scan by priority,
  lifecycle table with manual states and notes. Default data is the real export of the end-to-end demo, labelled as
  demonstration data. Found while exporting it: scan scopes stored absolute local paths (a privacy leak in any shared
  export); now `name#hash` of the path, stable across runs.
- **2026-12-06, owner decision: no second labeller.** Benchmark labels stay single-labeller; the protocol
  (pre-registered sets, labels from an independent vocabulary grep, intervals reported) is the mitigation, and the
  limitation stays stated in bench/RESULTS.md.
- **2026-12-06, read-only AWS inventory** (`qready/cloud_aws.py`, `scan --aws`). Allowlist of seven describe/list
  calls enforced before the CLI runs; per-service AccessDenied becomes an "not inventoried" note; ACM listed with
  every key type (the API defaults to RSA-2048 only); findings carry source `aws` and attach to `cloud-resource`
  graph nodes. IAM role in Terraform (validated with `terraform validate`), with a test that its actions equal the
  allowlist. Not yet run against a real account: that needs the owner to create the role.
- **2026-12-06, first real AWS run.** Owner's account, us-east-1, short-lived `aws login` session: every allowlisted
  call succeeded with no AccessDenied; inventory = 2 AWS-managed SYMMETRIC_DEFAULT KMS keys (AES, no finding); the
  account has no ELB listeners, ACM certificates or CloudFront distributions, so the listener/certificate paths are
  still exercised only by tests. The IAM role was not created: the account root cannot assume roles, so it only helps
  once there is an IAM user or GitHub OIDC.
