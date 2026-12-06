# Source scanner benchmark

What was measured: how well `qready.codescan` finds cryptographic call sites (key generation,
signing/verification, key agreement, padding/hash choices) in real open-source code.

## Dataset

Five pinned GitHub release tarballs (`bench/releases.json`, SHA-256 verified by `bench/run.py`):

| Project         | Tag    | Language | Set      |
| --------------- | ------ | -------- | -------- |
| paramiko (SSH)  | 3.5.1  | Python   | tuning   |
| PyJWT           | 2.10.1 | Python   | tuning   |
| mkcert          | v1.4.4 | Go       | tuning   |
| jwcrypto (JOSE) | v1.5.6 | Python   | held-out |
| golang-jwt      | v5.2.1 | Go       | held-out |

## Method

1. Version 1 of the rules was run on the tuning set. Every hit was read in context and labeled a
   true positive (a real cryptographic operation or algorithm choice) or a false positive. Misses
   were found by grepping each tree for the `cryptography`, `hashlib`, Go `crypto/*` APIs the
   scanner targets (key generation, sign/verify, key agreement, padding, hashes).
2. The rules were fixed for the tuning-set misses (EC keys with a curve passed as a variable, DSA
   key generation, `ec.ECDSA`, RSA padding objects, `hashes.SHA1`/`MD5`, DH parameters) and then
   **frozen**.
3. The frozen rules were run once on the held-out set, reviewed the same way.
4. The held-out misses were then fixed too (Go sign/verify, `ec.ECDH`). The re-run after that fix is
   reported separately below and is **not** a held-out result any more.

A "call site" is one matched API use on one line; recall counts call sites the manual grep found,
which is itself an approximation (it only looks for the APIs listed above).

## Results

| Run                   | Set                                  | Hits   | True positives | Missed (manual grep)                                                                                                       | Precision | Recall          |
| --------------------- | ------------------------------------ | ------ | -------------- | -------------------------------------------------------------------------------------------------------------------------- | --------- | --------------- |
| rules v1              | tuning                               | 9      | 9              | 20 (found after tuning: ECDSA/DSA keys, RSA padding, SHA-1 in paramiko and PyJWT)                                          | 100%      | 31% (9/29)      |
| rules v2 (frozen)     | tuning (after tuning)                | 29     | 29             | not re-counted                                                                                                             | 100%      | -               |
| **rules v2 (frozen)** | **held-out**                         | **18** | **18**         | **11** (golang-jwt: 7 sign/verify; jwcrypto: ECDH, X25519/X448 exchange, EdDSA sign/verify)                                | **100%**  | **62% (18/29)** |
| rules v3              | former held-out (no longer held out) | 26     | 26             | 3 (jwcrypto X25519/X448 exchange and EdDSA sign/verify through generic `.exchange()`/`.sign()` on objects of unknown type) | 100%      | 90% (26/29)     |

One true positive is mislabeled by primitive: paramiko `kex_ecdh_nist.py:59` generates an EC key
for ECDH key exchange, and qready reports it as an ECDSA key because `ec.generate_private_key` is
the same call for both. It is still correctly flagged as quantum-vulnerable.

## Limits

- Five projects, three of them used for tuning; the held-out precision rests on 18 hits.
- Pattern matching sees call sites, not data flow: key sizes and curves passed through variables
  are reported as unknown, and generic method calls (`key.sign(...)`, `key.exchange(...)`) are not
  matched because they cannot be told apart from non-crypto methods without type information.
- Java and JavaScript rules are exercised only by the fixtures in `tests/fixtures/code`, not by a
  real-project benchmark.
- These numbers say nothing about the TLS, certificate or PKCS#11 parts; those are tested against
  the local lab (`lab/demo.sh`), which is synthetic by design.

## Reproduction (2026-12-06)

`bench/run.py` re-run from the pinned, hash-verified tarballs reproduces the rules-v3 hit lists exactly:
tuning set 29 call sites (paramiko 20, PyJWT 4, mkcert 5), former held-out set 26 (jwcrypto 18,
golang-jwt 8). All five projects scan in 1.2 s with 35 MB peak memory (macOS, Python 3.14). The
precision/recall figures above rest on the manual labels; committing machine-readable labels so they can
be recomputed is backlog item B3 in `design/ASSESSMENT.md`.

## Rules v4: Python syntax-tree scanner (2026-12-06)

`qready/pyscan.py` replaces the Python regex rules with `ast` analysis (import and alias resolution,
multi-line calls, module constants, no matches inside strings). Regex v3 compared with v4 on the Python
projects, every changed line reviewed by hand:

| Project  | v3 regex | v4 syntax tree | Lost | New (all real call sites) | Corrected |
| -------- | -------- | -------------- | ---- | ------------------------- | --------- |
| paramiko | 20 | 29 | 0 | 9: `sha1(...)`/`md5(...)` imported as `from hashlib import sha1, md5` (8), `ec.derive_private_key` (1) | `ec.ECDH()` no longer guessed as P-256 (2); RSA-2048 key size read from a multi-line call (1) |
| PyJWT    | 4  | 6  | 0 | 2: `ECDSA(...)` imported directly from `...asymmetric.ec` | — |
| jwcrypto | 17 | 17 | 0 | 0 | `ec.ECDH()` no longer guessed as P-256 (1); RSA-1024 from a positional argument (1) |

All five projects have now been looked at while developing rules, so **none of them is held out any more**.
A fresh held-out set with committed labels is backlog item B3; until then these numbers describe the
development set only. Each Python usage now carries a confidence (`confirmed` / `pattern` / `inferred`).
In this run: paramiko 26 confirmed + 3 inferred, PyJWT 2 + 4, jwcrypto 9 + 9 (the inferred ones are RSA
deduced from padding objects).

## Held-out set 2 (2026-12-06): 10 unseen projects, committed labels

Rules v4 (frozen at project-lab commit c6b1ff7) on 10 projects never scanned before, pinned in
`releases.json` (`set: held-out-2`). Labels are in `bench/labels/*.json`, and `bench/evaluate.py` recomputes
the table and fails if labels and scanner output disagree. Full numbers and categories are in the README,
and `bench/results/heldout2_rules-v4.json` is the machine-readable output.

Totals: 79 hits, 74 tp, 3 tp-mislabeled, 2 fp; audit: 12 miss, 26 indirect, 5 wrapper, 97 generic.
Precision 97.5% (strict 93.7%), recall 86.5%, recall incl. indirect 67.0%.

Protocol going forward: fixing the misses found here (backlog B11, B12) turns held-out-2 into a development
set. The next independent number needs a fresh held-out-3, chosen and pinned before rules change.

## Held-out rounds 3 and 4, and a correction to round 2 (2026-12-06)

- **held-out-3, rules v5** (frozen at project-lab 57ccadd, set pinned at b0a6526): 147 hits, precision 100% (strict
  91.8%), recall 86.5%, incl. indirect 79.9%. `bench/results/heldout3_rules-v5.json`.
- **held-out-4, rules v6** (frozen at 12d2d52, set pinned at 959548a): 174 hits, precision 97.7% (strict 93.7%),
  recall 85.9%, incl. indirect 82.9%. `bench/results/heldout4_rules-v6.json`.
- **Correction, held-out-2 (v4):** the round-2 audit grep did not search for ML-DSA or EdDSA/XDH key loaders.
  Reviewing v6 output found 22 call sites v4 had missed (go-jose 16, py_webauthn 4, asyncssh 2). Corrected recall
  is 69.4% (incl. indirect 56.2%), not the 86.5% first published. `bench/results/heldout2_rules-v4_corrected.json`.
  The audit greps for rounds 3 and 4 include PQ names.
- Labelling conventions kept across rounds: curve or parameter *checks* (`!= ecdh.X25519()`) are false positives;
  key parsing, type switches and curve-constant returns are out of scope for recall; a duplicate report of one
  call site is a false positive.

## Rules v7 (development numbers only)

v7 fixes the held-out-4 gaps: X-Wing, Tink's `ecdsa`/`ed25519`/`mldsa` packages, MD4 in the catalogue, pyca
`algorithms.TripleDES`/`ARC4`, Go patterns no longer match inside string literals, and no duplicate ML-DSA report.
On the three earlier rounds, now development sets, v7 scores: held-out-2 P 97.5% / R 100%, held-out-3 P 100% /
R 99.5%, held-out-4 P 99.0% / R 99.0%. **These are tuned numbers, not claims.** The published accuracy stays at
v6 on held-out-4 until a fresh held-out-5 is pinned and scanned.

## Hands-on comparison: CBOMkit and sslscan (2026-12-06, backlog B7)

### Source code: qready vs IBM CBOMkit (sonar-cryptography)

**Setup.** The official image `ghcr.io/cbomkit/cbomkit-action:v2.3.0` (sonar-cryptography 1.7.0 line) on the 17
labelled Python, Java and Go projects from held-out sets 2 to 4, source only (`CBOMKIT_JAVA_REQUIRE_BUILD=false`;
qready does not build either). Command per project:

    docker run --rm --platform linux/amd64 -v "$SRC":/ws:ro -v "$OUT":/out -e GITHUB_WORKSPACE=/ws \
      -e GITHUB_OUTPUT=/out/gh_output -e CBOMKIT_OUTPUT_DIR=/out -e CBOMKIT_GENERATE_MODULE_CBOMS=false \
      -e CBOMKIT_JAVA_REQUIRE_BUILD=false ghcr.io/cbomkit/cbomkit-action:v2.3.0

`bench/compare_cbomkit.py` scores both tools against the same ground truth: qready's committed labels plus every
CBOMkit-only site, each reviewed by hand in `bench/reviews/cbomkit-review.json` (the script refuses to run while a
CBOMkit site is unreviewed). Scope is what qready inventories: public-key, broken or deprecated, and post-quantum
algorithms; CBOMkit's 122 strong-symmetric sites (AES, SHA-2, HMAC-SHA-2, ...) are counted but left out.
Output: `bench/results/cbomkit_compare_2026-12-06.json`.

| | qready (rules v7.1) | CBOMkit v2.3.0 |
|---|---|---|
| Projects completed | 17 of 17 | 16 of 17 (smbj: `StackOverflowError`, also with `-Xss512m` and a 1 GB stack ulimit) |
| In-scope sites reported (16 projects) | 457 | 121 |
| Precision | 98.9% (5 fp) | 100% (1 site with the wrong algorithm: an ML-KEM key reported as Ed25519/X25519) |
| Found, of 496 sites whose algorithm is visible at the call site | 452 (91.1%) | 118 (23.8%) |
| Found, of 163 sites whose algorithm is not visible (`key.sign(...)`, wrappers) | 0 (out of reach by design) | 3 |
| Found by both / only one | 79 both; 373 only qready | 42 only CBOMkit |

**Where CBOMkit is ahead.** It inventories strong symmetric crypto too, follows some values through code (3
`generic` calls resolved; `getKeyFactory(KeyAlgorithm.RSA)` constants resolved), and found 42 real sites qready
misses: pyca `RSAPublicNumbers`/`RSAPrivateNumbers`/`DSAPublicNumbers` key construction (Python), Java
`KeyFactory.getInstance("EC")` and keys built through constants, BouncyCastle `Ed25519Signer`/`Ed448Signer`,
Blowfish and `Mac.getInstance("HmacSHA1")`. These are backlog B14.

**Where qready is ahead.** About four times the coverage of visible algorithm choices, Go coverage (CBOMkit found
42 of 182 Go sites, qready 173), weak hashes and legacy ciphers in Python tables, and no crashes.

**Why these numbers favour qready, and how much to trust them.** (1) The ground truth began from qready's labels
and audit greps, written in qready's API vocabulary; CBOMkit-only finds were added, but a site neither tool nor the
greps found is not counted. (2) qready's rules were tuned on these projects (they are development sets now); its
independent number remains the held-out-4 result above. (3) CBOMkit's README says Java results improve when the
project is built first; this run is source only, as is qready's. Treat the table as a like-for-like snapshot of
the two tools on the same code, not as an accuracy claim for either.

### TLS: qready vs sslscan 2.1.5

**Setup.** `bench/tls_vs_sslscan.sh` in `debian:trixie` (OpenSSL 3.5.10, sslscan 2.1.5 from Debian): start the
five lab servers, run `sslscan --show-certificate` on each, then one `qready scan`. Raw output:
`bench/results/tls_vs_sslscan_2026-12-06/`.

| Lab server | Truth | sslscan 2.1.5 | qready |
|---|---|---|---|
| 44301 classic | X25519 / P-256 only, ECDSA P-256 leaf, RSA chain | groups x25519 + P-256, all suites; leaf key type shown as `NULL` | P1 no ML-KEM; P2 ECDSA-P-256 leaf (Chrome) |
| 44302 pqc | X25519MLKEM768, ML-DSA-65 chain | **every protocol "disabled"**, no suites or groups; reads the ML-DSA-65 certificate | P3 X25519MLKEM768; P3 ML-DSA-65 key |
| 44303 hybridkex | X25519MLKEM768 + X25519 | **lists only x25519** | P3 X25519MLKEM768; P2 P-256 leaf |
| 44304 expiring | as 44303, expires in 5 days | lists only x25519; shows the dates | P0 expires in 4 days; P3 X25519MLKEM768 |
| 44305 tls12 | TLS 1.2 only, P-256, RSA-2048 | every suite incl. DHE-2048 and static-RSA key transport (`AES256-SHA`, ...) | P1 no ML-KEM; P2 RSA-2048 |

sslscan does not see post-quantum key exchange at all, which is the question a migration starts with. It is the
better tool for a full cipher-suite inventory. At the time of this run qready did not flag static-RSA key transport
or finite-field DHE on TLS 1.2 servers; it does since B15 (same day), using two extra TLS 1.2 handshakes.

## Rules v8 (development numbers only, 2026-12-06)

v8 adds what the CBOMkit comparison exposed (backlog B14): pyca `RSAPublicNumbers`/`RSAPrivateNumbers`/
`DSAPublicNumbers`/`DSAPrivateNumbers` key construction, Java `KeyFactory.getInstance("EC"|"Ed25519"|...)`,
BouncyCastle `new Ed25519Signer()`/`new Ed448Signer()`, `Cipher.getInstance("Blowfish/...")` (64-bit block,
Sweet32) and `Mac.getInstance("HmacSHA1"|"HmacMD5")` (rated P2 like Python HMAC). An RSA use inferred from a padding
object is no longer reported a second time when the same call expression already reports the key
(`RSAPublicNumbers(...).public_key().verify(..., padding.PKCS1v15(), ...)`). Rules v7.1 (same day) added hash
constructors passed as values (`hmac.new(k, m, hashlib.sha1)`, algorithm tables) and HMAC-aware priority.

Development scores after relabelling with the reviewed CBOMkit sites: held-out-2 P 97.7% / R 100%, held-out-3
P 100% / R 99.5%, held-out-4 P 99.0% / R 99.0% (`bench/results/heldout{2,3,4}_rules-v8_dev.json`). With v8 the
comparison script reports 99 sites found by both tools and 22 found only by CBOMkit (sites reached through
constants such as `getKeyFactory(KeyAlgorithm.RSA)`, plus data-flow cases). The table above is the v7.1 snapshot.
None of this is an accuracy claim: the published number stays at v6 on held-out-4 until held-out-5.

## Held-out round 5 (2026-12-06): rules v8 + statement matching, labels independent of qready output

**Protocol.** Rules frozen at project-lab `782df5c`. Four projects new to qready (one per language) were chosen and
pinned by SHA-256 in `a63c1d5` before qready ran on them: trustme v1.3.0, certmagic v0.25.6, java-jwt 4.6.2,
node-jsonwebtoken v9.0.3. Unlike earlier rounds, the ground truth did **not** start from qready's hits: every line
of a broad crypto-vocabulary grep written for this round (`bench/heldout5_vocab.sh`, 129 lines in 15 files) was
read and labelled first (visible algorithm choice / indirect / generic / out); qready was run afterwards and its
hits matched to those labels. Labels: `bench/labels/{trustme,certmagic,java-jwt,node-jsonwebtoken}.json`; output:
`bench/results/heldout5_rules-v8.json`. Same labelling conventions as before (type checks, imports, enum/const
definitions and comments are out of scope; enum defaults and algorithm tables are indirect).

| | Result | 95% interval (Wilson) |
|---|---|---|
| Precision | 15/18 = **83.3%** (strict 83.3%) | 60.8% to 94.2% |
| Recall, algorithm visible at the call site | 15/15 = **100%** | 79.6% to 100% |
| Recall including indirect | 15/30 = **50.0%** | 33.2% to 66.8% |
| Generic calls (out of reach by design) | 6 | |

By language: Go 7/7 hits correct, all visible sites found; Python 2/2; Java 6/6 correct (all `"SHA256withRSA"`-style
literals, i.e. indirect sites); JavaScript 0/3: the three false positives are the `"rsa-pss"` literal rule firing on
key-type checks (`['rsa', 'rsa-pss'].includes(key.asymmetricKeyType)`, a validation table, a `case` label).
Indirect misses: JWT algorithm names (`RS256`, `ES256`, `PS256` tables in node-jsonwebtoken), `"RSASSA-PSS"` passed
to java-jwt's own wrapper, and enum/constant defaults (`KeyType.ECDSA`, `KeyType: P256`).

**How to read it.** The sample is small (30 in-scope sites, 4 projects), so the intervals are wide; the precision
estimate overlaps held-out-4's (97.7%, interval 94.2% to 99.1% with its 174 hits) only at its top end, and the
difference comes from one rule on one project. Recall on visible sites stays at 100% here, but 15 sites is too few to
claim more than "above 80%". The independent labelling makes indirect recall (50%) the most informative number: the
scanner sees direct API calls well and misses algorithm choices expressed as data. These are the published v8
numbers; held-out-4 (v6) stays as its own row and is not replaced. Fixing the `"rsa-pss"` false positives or adding
JWT names turns held-out-5 into a development set; the next claim needs held-out-6.

## Rules v9 (development numbers only)

From held-out-5: `"RSASSA-PSS"` is a Java algorithm literal (java-jwt), and a JavaScript literal on a line that reads
`asymmetricKeyType`/`asymmetricKeyDetails` is a key-type check, not an algorithm choice (node-jsonwebtoken verify.js).
A broader filter (skipping `case 'x':` and object keys too) was tried and rejected: it removed real algorithm dispatch
in oauth4webapi and ssh2 that earlier rounds labelled correct. JOSE names (RS256, ES256, PS256) were also tried and
rejected for now: earlier rounds treated JWT algorithm tables as out of scope, so counting them would silently change
those rounds' ground truth; this is a known gap, to be decided with a re-labelling of all rounds under one rule.
v9 on held-out-5, now a development set: precision 90.0%, recall 100%, incl. indirect 60.0%
(`bench/results/heldout5_rules-v9_dev.json`); held-out-2/3/4 unchanged. The published held-out-5 numbers stay those
of v8 above.
