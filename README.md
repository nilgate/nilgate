# nilgate

`nilgate` is an open-source (Apache-2.0) suite of pre-release safety verification gates that run in CI, catch risky changes early before production, and emit structured evidence reports for every run.

> **Current status — Milestone `M0` (Foundation & Release Pipeline):**
> This repository currently ships the Go CLI kernel scaffold and signed release pipeline (`v0.0.1-alpha.0` pre-release). The first verification group, **`nilgate db` static** (PostgreSQL + Drizzle migration safety), launches in **`v0.1.0` (M1)**.
> Track live status and milestones at [nilgate.ap.vn](https://nilgate.ap.vn) and [Roadmap](https://nilgate.ap.vn/lo-trinh).

---

## Design Principles

- **Advisory-first & zero-config:** Rules start in advisory mode (`exit 0`) with concrete evidence and safe fix hints; teams opt in to blocking mode (`exit 1`) per rule.
- **Fail-closed on uncertainty:** Crashes, parse errors, timeouts, or unavailable environments never report `PASS` — they return `INCOMPLETE` (`exit 3`).
- **Single static Go binary (`CGO_ENABLED=0`):** Cross-compiled for Linux, macOS, and Windows with zero native C dependencies (see `ADR-001`: `libpg_query` via `wazero` WASM).
- **Evidence without secret leakage:** Structured redaction and sink guardrails prevent SQL literals, secrets, or PII from leaking into CI logs, SARIF, or PR comments.

---

## Exit Code Contract

When running one or more verification groups in a single invocation, `nilgate` resolves exit codes using strict precedence **`2 > 1 > 3 > 0`**:

| Exit Code | Status | Meaning |
|---:|---|---|
| `0` | `PASS` | Completed with no blocking findings (advisory findings may be present) |
| `1` | `FAIL` | One or more findings triggered by a rule configured in `blocking` mode |
| `2` | `ERROR` | Tool, CLI flag, or configuration error |
| `3` | `INCOMPLETE` | Verification could not finish safely (parse error, timeout, missing runtime) |

---

## Planned Verification Groups

| Command | Focus | Status |
|---|---|---|
| `nilgate db` | PostgreSQL & Drizzle migration preflight, `CONCURRENTLY` in tx wrapper, `_journal.json` DAG integrity, `DROP/RENAME` reference checks, signed `CatalogSnapshot` sizing (M2) | In progress (`v0.1.0` · M1) |
| `nilgate web` | Runtime layout failure diagnostics (3 viewports, sticky traps, obscured elements, CLS, hydration) | Planned |
| `nilgate trust` | Actual license resolution (fonts/icons/WASM, silent license shifts), copyleft layer checks | Planned |
| `nilgate ops` | Docker Compose reliability, path-filtered read-only Docker proxy, webhook contract CLI | Planned |
| `nilgate ai` | Offline synthetic prompt/tool-call schema CI, PII-scrubbed trace replay, RAG parse audits | Planned |

---

## Verifying Release Integrity (Cosign Keyless)

Every official release artifact is built with GoReleaser and its `checksums.txt` is signed using Sigstore Cosign keyless OIDC:

```bash
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/nilgate/nilgate/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  checksums.txt

sha256sum -c checksums.txt --ignore-missing
```

---

## Development

Requirements: Go `1.26+` (no C compiler needed).

```bash
CGO_ENABLED=0 go test -v ./...
CGO_ENABLED=0 go build -trimpath -o bin/nilgate ./cmd/nilgate
./bin/nilgate --version
```

---

## Community, Security & License

- **Website & Roadmap:** [https://nilgate.ap.vn](https://nilgate.ap.vn)
- **Maintainer:** `koolmaster`
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) (DCO `Signed-off-by` required: `git commit -s`)
- **Security:** See [SECURITY.md](SECURITY.md) — report vulnerabilities privately via GitHub Security Advisories
- **License:** [Apache-2.0](LICENSE)
