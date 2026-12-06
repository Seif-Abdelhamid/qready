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
so certificates that chain to a P-256 CA need re-issuing before then. Replacements are ML-KEM (FIPS 203) for key establishment and ML-DSA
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

## What it checks

| Source            | How                                                                                                                                                                  | Findings                                                                                                                                                                                                              |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| TLS endpoints     | `openssl s_client` (OpenSSL >= 3.5) three times per target: hybrid ML-KEM groups only, classical groups only, and the default list                                   | ML-KEM support; servers that _prefer_ classical; servers that answer an ML-KEM-only client by falling back to finite-field DHE (TLS 1.2); certificate chain                                                           |
| Certificate files | `openssl x509` (parses ML-DSA certificates too)                                                                                                                      | quantum-vulnerable leaf vs CA keys, CA certificates valid past 2035, SHA-1/MD5 signatures, keys below 112 bits, expired or expiring within 30 days; one finding per certificate even when it appears in several files |
| Source code       | Python: syntax-tree analysis (`ast`: imports, aliases, multi-line calls, module constants; `cryptography`, `hashlib`, PyCryptodome, liboqs). Pattern rules for Go (`crypto/*`, `crypto/mlkem`), Java (JCA) and JavaScript/TypeScript (Node `crypto`, WebCrypto) | key generation, sign/verify, key agreement, padding, MD5/SHA-1/DES/RC4, and PQC uses (ML-KEM, ML-DSA, `tls.X25519MLKEM768`)                                                                                           |
| PKCS#11 tokens    | `pkcs11-tool --list-objects` (metadata only; private key material is never requested)                                                                                | key type and size, sensitive/extractable flags                                                                                                                                                                        |

**Priorities:**

- **P0, fix now:** broken today or on a fixed near-term date (MD5/SHA-1, <112-bit keys, expired or expiring certificates, extractable HSM keys, P-256 CA keys Chrome distrusts from 2027-03-15).
- **P1, key exchange:** quantum-vulnerable key establishment (harvest-now-decrypt-later).
- **P2, signatures and long-lived keys:** certificates, CAs, HSM signing keys.
- **P3, tracked:** already quantum-safe or symmetric.

`--fail-on P0|P1|P2` turns the scan into a CI gate.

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

**Held-out set (Dec 2026): 10 projects qready had never scanned**, in Python, Go, Java and JS/TS (asyncssh,
py_webauthn, josepy, go-jose, nebula, age, sshj, ssh2, web-push, SimpleWebAuthn), pinned by SHA-256. The
rules were frozen before any of them was looked at. Every hit outside test code was labeled by reading the
code, and a broader per-language audit grep found what was missed. The labels are committed in
`bench/labels/`, and `python bench/evaluate.py` recomputes everything from them, failing if they go stale.

| | Precision | Recall | Recall incl. "indirect" |
|---|---|---|---|
| **All (79 hits)** | **97.5%** (strict 93.7%) | **86.5%** (77 of 89) | 67.0% |
| Python (28 hits) | 100% | 100% | 75.7% |
| Go (41) | 95.1% | 81.2% | 81.2% |
| JS/TS (7) | 100% | 70.0% | 70.0% |
| Java (3) | 100% | 100% | 15.0% |

- **Strict** precision also counts the 3 hits whose algorithm was mislabeled (an ECDH key reported as ECDSA, a
  DH size guessed as 2048, a VAPID signing key reported as ECDH). The 2 false positives are curve type checks
  in age.
- **Misses (12)** are APIs the rules lack: Go `rsa.EncryptPKCS1v15`, `DecryptPKCS1v15SessionKey`,
  `ed25519.NewKeyFromSeed`, `ecdsa.GenerateKey` with a variable curve, **age's post-quantum
  `hpke.MLKEM768X25519` / `MLKEM768P256`** (so qready under-counted quantum-safe use there), and Node
  `generateKeyPairSync('x25519')`, `createDiffieHellman(Group)`.
- **Indirect (26)**: weak or quantum-vulnerable algorithms named only as string literals passed to wrappers
  (sshj's `"SHA1withRSA"`, asyncssh's `ARC4`/`TripleDES` tables). This is why Java recall drops to 15%.
- **97 generic calls** (`key.sign(...)` on objects whose algorithm is not visible at the call site) are out of
  reach for a call-site scanner and are reported, not hidden.

79 hits across 10 projects is still a small sample: read it as an honest measurement, not a ranking. The
earlier five-project benchmark is kept in `bench/RESULTS.md`.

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
