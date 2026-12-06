# qready crypto inventory

Generated 2026-12-06 11:04 UTC. Scope: 5 TLS endpoints, 19 source call sites, 23 certificate files, 3 HSM keys, 7 dependency manifests. Transition dates from NIST IR 8547 (final, Oct 2026); categories from FIPS 203/204/205.

Confidence: _confirmed_ = observed directly or resolved through an import; _pattern_ = name match without import resolution; _inferred_ = algorithm deduced from context.

| Priority | Findings |
|---|---|
| P0: fix now (broken or failing today) | 9 |
| P1: key exchange (harvest-now-decrypt-later exposure) | 5 |
| P2: signatures and long-lived keys | 22 |
| P3: quantum-safe or tracked | 23 |

## P0: fix now (broken or failing today)

| Source | Location | Asset | Finding | Confidence | NIST transition |
|---|---|---|---|---|---|
| code | `Signer.java:8` | SHA-1 | SHA-1 in use (MessageDigest.getInstance("SHA-1") | pattern | collisions; disallowed for signatures (SP 800-131A); deprecated for all uses, out of FIPS modules after 2030 (IR 8547) |
| code | `payments.py:7` | MD5 | MD5 in use (return hashlib.md5(blob).hexdigest()  # planted: MD5) | confirmed | broken (collisions); replace now |
| code | `tls.go:14` | RSA-1024 | RSA-1024 below 112-bit strength (rsa.GenerateKey(rand.Reader, 1024) | pattern | already disallowed (below 112-bit strength) |
| code | `tls.go:16` | SHA-1 | SHA-1 in use (sha1.Sum() | pattern | collisions; disallowed for signatures (SP 800-131A); deprecated for all uses, out of FIPS modules after 2030 (IR 8547) |
| code | `webcrypto.ts:5` | SHA-1 | SHA-1 in use (createHash("sha1") | pattern | collisions; disallowed for signatures (SP 800-131A); deprecated for all uses, out of FIPS modules after 2030 (IR 8547) |
| file | `expiring.lab.chain.pem (+1 more: expiring.lab.pem)` | cert CN=expiring.lab,O=qready lab | expires in 4 days (2026-12-11); renew | confirmed |  |
| file | `legacy-1024.pem` | cert CN=legacy-1024,O=qready lab | RSA-1024 key below 112-bit strength | confirmed | already disallowed (below 112-bit strength) |
| file | `legacy-1024.pem` | cert CN=legacy-1024,O=qready lab | signed with sha1WithRSAEncryption | confirmed | SHA-1/MD5 signatures disallowed (SP 800-131A) |
| tls | `127.0.0.1:44304` | cert CN=expiring.lab,O=qready lab | expires in 4 days (2026-12-11); renew | confirmed |  |

## P1: key exchange (harvest-now-decrypt-later exposure)

| Source | Location | Asset | Finding | Confidence | NIST transition |
|---|---|---|---|---|---|
| code | `Signer.java:10` | X25519 | quantum-vulnerable key agreement (KeyAgreement.getInstance("X25519") | pattern | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| code | `payments.py:15` | X25519 | quantum-vulnerable key agreement (return x25519.X25519PrivateKey.generate()) | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| code | `webcrypto.ts:6` | P-384 | quantum-vulnerable key agreement (subtle.generateKey({ name: "ECDH", namedCurve: "P-384) | pattern | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| tls | `127.0.0.1:44301` | key exchange | no ML-KEM hybrid key exchange (negotiates X25519; protocol TLSv1.3); recorded traffic is exposed to harvest-now-decrypt-later | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| tls | `127.0.0.1:44305` | key exchange | no ML-KEM hybrid key exchange (negotiates prime256v1; protocol TLSv1.2; a client offering only ML-KEM groups fell back to DH-2048); recorded traffic is exposed to harvest-now-decrypt-later; hybrid ML-KEM groups need TLS 1.3 | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |

## P2: signatures and long-lived keys

| Source | Location | Asset | Finding | Confidence | NIST transition |
|---|---|---|---|---|---|
| code | `Signer.java:5` | RSA | quantum-vulnerable signature (KeyPairGenerator.getInstance("RSA") | pattern | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| code | `Signer.java:7` | ECDSA | quantum-vulnerable signature (Signature.getInstance("SHA256withECDSA") | pattern | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| code | `payments.py:11` | RSA-2048 | quantum-vulnerable signature (return rsa.generate_private_key(public_exponent=65537, key_size=2048)) | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| code | `payments.py:19` | ECDSA-P-384 | quantum-vulnerable signature (return ec.generate_private_key(ec.SECP384R1())) | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| code | `payments.py:23` | Ed25519 | quantum-vulnerable signature (return ed25519.Ed25519PrivateKey.generate()) | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| code | `tls.go:15` | ECDSA-P-256 | quantum-vulnerable signature (ecdsa.GenerateKey(elliptic.P256()) | pattern | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| code | `webcrypto.ts:3` | RSA-4096 | quantum-vulnerable signature (generateKeyPairSync("rsa", { modulusLength: 4096) | pattern | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| code | `webcrypto.ts:4` | ECDSA-P-256 | quantum-vulnerable signature (generateKeyPairSync("ec", { namedCurve: "P-256) | pattern | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| file | `classic.lab.chain.pem (+1 more: classic.lab.pem)` | cert CN=classic.lab,O=qready lab | leaf key ECDSA-P-256 is quantum-vulnerable; Chrome recommends moving server keys off ECDSA P-256 | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| file | `classic.lab.chain.pem#1 (+5 more: classical-bundle.pem#1, classical-int.pem, expiring.lab.chain.pem#1, hybridkex.lab.chain.pem#1, tls12.lab.chain.pem#1)` | cert CN=classical-int,O=qready lab | CA key RSA-2048 is quantum-vulnerable | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| file | `classical-bundle.pem (+1 more: classical-root.pem)` | cert CN=classical-root,O=qready lab | CA key RSA-3072 is quantum-vulnerable; valid until 2036-12-03, past the 2035 disallow date | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| file | `expiring.lab.chain.pem (+1 more: expiring.lab.pem)` | cert CN=expiring.lab,O=qready lab | leaf key ECDSA-P-256 is quantum-vulnerable; Chrome recommends moving server keys off ECDSA P-256 | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| file | `hybridkex.lab.chain.pem (+1 more: hybridkex.lab.pem)` | cert CN=hybridkex.lab,O=qready lab | leaf key ECDSA-P-256 is quantum-vulnerable; Chrome recommends moving server keys off ECDSA P-256 | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| file | `revoked.lab.pem` | cert CN=revoked.lab,O=qready lab | leaf key ECDSA-P-256 is quantum-vulnerable; Chrome recommends moving server keys off ECDSA P-256 | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| file | `tls12.lab.chain.pem (+1 more: tls12.lab.pem)` | cert CN=tls12.lab,O=qready lab | leaf key RSA-2048 is quantum-vulnerable | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| hsm | `qready-lab/lab-rsa-3072` | RSA-3072 | HSM key RSA-3072 is quantum-vulnerable; plan ML-DSA keys (check HSM firmware support) | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| hsm | `qready-lab/lab-signing-v1` | ECDSA-P-256 | HSM key ECDSA-P-256 is quantum-vulnerable; plan ML-DSA keys (check HSM firmware support) | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| hsm | `qready-lab/lab-signing-v2` | ECDSA-P-256 | HSM key ECDSA-P-256 is quantum-vulnerable; plan ML-DSA keys (check HSM firmware support) | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| tls | `127.0.0.1:44301` | cert CN=classic.lab,O=qready lab | leaf key ECDSA-P-256 is quantum-vulnerable; Chrome recommends moving server keys off ECDSA P-256 | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| tls | `127.0.0.1:44303` | cert CN=hybridkex.lab,O=qready lab | leaf key ECDSA-P-256 is quantum-vulnerable; Chrome recommends moving server keys off ECDSA P-256 | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| tls | `127.0.0.1:44304` | cert CN=expiring.lab,O=qready lab | leaf key ECDSA-P-256 is quantum-vulnerable; Chrome recommends moving server keys off ECDSA P-256 | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| tls | `127.0.0.1:44305` | cert CN=tls12.lab,O=qready lab | leaf key RSA-2048 is quantum-vulnerable | confirmed | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |

## P3: quantum-safe or tracked

| Source | Location | Asset | Finding | Confidence | NIST transition |
|---|---|---|---|---|---|
| code | `Signer.java:9` | ML-DSA-65 | post-quantum signature (KeyPairGenerator.getInstance("ML-DSA-65") | pattern | FIPS 204 |
| code | `tls.go:17` | ML-KEM-768 | post-quantum kem (mlkem.GenerateKey768() | pattern | FIPS 203 |
| code | `tls.go:18` | X25519MLKEM768 | post-quantum kem (tls.X25519MLKEM768) | pattern | hybrid: ML-KEM (FIPS 203) protects the key exchange against a quantum attacker |
| deps | `go/go.mod` | github.com/cloudflare/circl | github.com/cloudflare/circl v1.6.1: post-quantum library (ML-KEM/ML-DSA or similar) | confirmed |  |
| deps | `go/go.mod` | go | go 1.23: no post-quantum algorithms in this version; upgrade: Go >= 1.24 has crypto/mlkem (ML-KEM) | confirmed |  |
| deps | `java/build.gradle` | org.bouncycastle:bcpkix-jdk18on | org.bouncycastle:bcpkix-jdk18on 1.80: Bouncy Castle >= 1.79 has ML-KEM, ML-DSA and SLH-DSA | confirmed |  |
| deps | `java/pom.xml` | java | java 21: no post-quantum algorithms in this version; upgrade: Java >= 24 has ML-KEM and ML-DSA in the JDK (JEP 496/497) | confirmed |  |
| deps | `java/pom.xml` | org.bouncycastle:bcprov-jdk18on | org.bouncycastle:bcprov-jdk18on 1.78.1: no post-quantum algorithms in this version; upgrade: Bouncy Castle >= 1.79 has ML-KEM, ML-DSA and SLH-DSA | confirmed |  |
| deps | `node/package-lock.json` | @noble/post-quantum | @noble/post-quantum 0.4.1: post-quantum library (ML-KEM/ML-DSA or similar) | confirmed |  |
| deps | `node/package-lock.json` | node-forge | node-forge 1.3.1: no post-quantum algorithms in this version; pure-JS RSA/ECC; no ML-KEM/ML-DSA | confirmed |  |
| deps | `node/package.json` | @noble/post-quantum | @noble/post-quantum 0.4.1: post-quantum library (ML-KEM/ML-DSA or similar) | confirmed |  |
| deps | `node/package.json` | node | node >=22: engines is a range; WebCrypto ML-KEM/ML-DSA needs Node.js >= 24.7.0 | pattern |  |
| deps | `node/package.json` | node-forge | node-forge 1.3.1: no post-quantum algorithms in this version; pure-JS RSA/ECC; no ML-KEM/ML-DSA | confirmed |  |
| deps | `py/pyproject.toml` | cryptography | cryptography: version not pinned; cryptography >= 49 has ML-KEM/ML-DSA with OpenSSL >= 3.5 (47-48 only in AWS-LC/BoringSSL builds) | pattern |  |
| deps | `py/requirements.txt` | cryptography | cryptography 46.0.1: no post-quantum algorithms in this version; upgrade: cryptography >= 49 has ML-KEM/ML-DSA with OpenSSL >= 3.5 (47-48 only in AWS-LC/BoringSSL builds) | confirmed |  |
| deps | `py/requirements.txt` | oqs | oqs 0.10.0: post-quantum library (ML-KEM/ML-DSA or similar) | confirmed |  |
| file | `pqc-int.pem (+1 more: pqc.lab.chain.pem#1)` | cert CN=pqc-int,O=qready lab | ML-DSA-65 key (quantum-safe) | confirmed | FIPS 204 |
| file | `pqc-root.pem` | cert CN=pqc-root,O=qready lab | ML-DSA-87 key (quantum-safe) | confirmed | FIPS 204 |
| file | `pqc.lab.chain.pem (+1 more: pqc.lab.pem)` | cert CN=pqc.lab,O=qready lab | ML-DSA-65 key (quantum-safe) | confirmed | FIPS 204 |
| tls | `127.0.0.1:44302` | cert CN=pqc.lab,O=qready lab | ML-DSA-65 key (quantum-safe) | confirmed | FIPS 204 |
| tls | `127.0.0.1:44302` | key exchange | supports X25519MLKEM768 (hybrid: ML-KEM (FIPS 203) protects the key exchange against a quantum attacker) | confirmed |  |
| tls | `127.0.0.1:44303` | key exchange | supports X25519MLKEM768 (hybrid: ML-KEM (FIPS 203) protects the key exchange against a quantum attacker) | confirmed |  |
| tls | `127.0.0.1:44304` | key exchange | supports X25519MLKEM768 (hybrid: ML-KEM (FIPS 203) protects the key exchange against a quantum attacker) | confirmed |  |
