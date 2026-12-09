# qready threat model

Scope: the qready CLI, its GitHub Action, the _qready fix_ workflow (Claude + GitHub App), the static website and
dashboard. Written 2026-12-06; update it when an entry point is added. Each control below names the code or test that
enforces it; anything without one is listed under residual risks.

## Assets

- The user's source tree, certificates and token metadata being scanned (confidentiality, integrity).
- The machine running qready, including its credentials (`~/.aws`, SSH keys, cloud tokens in the environment).
- In GitHub Actions: the job's OIDC token endpoint, the short-lived Claude token, the GitHub App installation token
  (write access to the repository's contents and pull requests).
- The HSM PIN, when a PKCS#11 token is inventoried.
- Trust in qready's output: a wrong "validated" or a missed P0 is a security failure in itself.

## Trust boundaries and untrusted inputs

Everything qready reads is untrusted: source files, dependency manifests, certificates, TLS server responses,
PKCS#11 tool output, policy files from a pull request, JSON passed to `qready diff`, model replies, and anything a
user drops into the dashboard.

## Entry points and controls

| Entry point                            | Threat                                                                  | Control                                                                                                                                                                                                                                                                                   | Evidence                                                                                                   |
| -------------------------------------- | ----------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `--tls host:port`                      | scanning hosts the user does not own; argument injection into `openssl` | explicit `host:port` only (no ranges, no lists from the network), max 256 targets, hostname regex, argument lists (no shell)                                                                                                                                                              | `tlsprobe.parse_target`, tests in `test_tls_and_certs.py`                                                  |
| `openssl` / `pkcs11-tool` subprocesses | command injection; PIN in process list                                  | fixed argument lists, no `shell=True`; PIN passed as `--pin env:QREADY_PKCS11_PIN`                                                                                                                                                                                                        | `hsm.py`, `test_list_token_keeps_pin_off_the_command_line`                                                 |
| Code and certificate walk              | symlink escape, huge files, binary blobs                                | symlinks not followed, vendored/build dirs and oversized files skipped                                                                                                                                                                                                                    | `codescan.iter_files`                                                                                      |
| Dependency manifests                   | XML entity attacks in `pom.xml`                                         | no XML parser: regex over text                                                                                                                                                                                                                                                            | `deps.py`                                                                                                  |
| Source code sent to an AI model        | prompt injection; secret leakage                                        | only ±12 lines of one file; PEM blocks, cloud keys, `password=`/`token=` values and long base64 redacted; code framed as untrusted data; the model can only return a diff                                                                                                                 | `ai.redact`, `ai.build_request`, `test_ai.py`                                                              |
| Model reply (patch)                    | edits outside scope; patch that hides instead of fixes                  | single-file scope; context must match; 8-stage validator: finding removed, no new P0/P1, security operations preserved, no added dynamic lookups, project tests in a sandbox                                                                                                              | `validate.py`, adversarial cases in `test_validate.py`                                                     |
| Project test command (sandbox)         | malicious build/test scripts reading host credentials or calling out    | Docker container: `--network none`, uid 65534, all capabilities dropped, `no-new-privileges`, CPU/memory/process limits, timeout; project streamed in as a tar (no bind mounts, no symlinks or devices); no host environment; `.git` and dotenv files excluded                            | `DockerRunner`; live check: DNS fails, uid 65534, 0 credential variables, no leftover containers or images |
| _qready fix_ workflow                  | untrusted inputs in shell; token theft by test code                     | inputs passed via environment and validated (`PATH:LINE` regex, no `..`, relative only); GITHUB*TOKEN read-only; tests run in the network-less container, so they cannot reach `ACTIONS_ID_TOKEN_REQUEST*\*`; the App token is minted only after validation; PRs are opened, never merged | `.github/workflows/qready-fix.yml`                                                                         |
| Claude authentication                  | long-lived key leak                                                     | no stored key: GitHub OIDC token exchanged for a 10-minute Claude token; Anthropic rule pinned to repo, `refs/heads/main`, `workflow_dispatch` and workflow name                                                                                                                          | `ai.exchange_identity_token`, Console rule `qready-fix`                                                    |
| GitHub App                             | over-broad permissions                                                  | Contents and Pull requests only, installed on this repository only                                                                                                                                                                                                                        | App settings                                                                                               |
| Dashboard / web demo                   | XSS from a crafted scan file; data exfiltration                         | every value escaped before insertion; files read with the File API and never uploaded; no third-party scripts in the dashboard                                                                                                                                                            | `docs/dashboard/app.js` (`esc`), `test_site.py`                                                            |
| `qready.toml` policy from a PR         | weakening the gate                                                      | exceptions need owner, reason and an expiry; expired exceptions become P0; changes are visible in review                                                                                                                                                                                  | `policy.py`, `test_policy.py`                                                                              |

## Residual risks (known, not solved)

1. **Weakened but present operations pass static checks.** A patch that keeps `compare_digest` but compares
   truncated tags, or lowers an iteration count, keeps the security-operation profile. Only project tests that check
   the property catch it (`validate_demo.py` shows a wrong-key patch caught by tests, not by static stages).
2. **The security-operation profile is heuristic.** It counts known call names (Python AST; regex for Go, Java,
   JavaScript). Unknown wrapper libraries are invisible to it, so "preserved" means "no known operation removed".
3. **Container isolation is not a VM.** A kernel or runtime escape would reach the host. Run validation on a
   disposable machine (as GitHub Actions does) for untrusted repositories.
4. **The setup step executes untrusted install scripts** with the same offline, non-root restrictions as tests.
   It sees the project copy (minus `.git` and dotenv files); dependencies must be prepared offline. Do not use
   `--setup-cmd` on a repository whose working tree holds other secrets. Container isolation is not a guarantee.
5. **Line-pattern scanners can be evaded** in Go, Java and JavaScript (string building, reflection). The validator's
   dynamic-lookup check covers patches, not pre-existing code.
6. **Interoperability and performance are not validated** for code patches. Statuses never claim them.
7. **Model provider exposure.** The redacted excerpt leaves the machine when a remote provider is configured (and
   qready says so on stderr first); `QREADY_AI_PROVIDER=ollama` keeps it local, and the `prompt-only` mode sends
   nothing.
