# StalwartGuard

**Bulletproof IMAP Server with Web3 Email Signing**

A fork of [Stalwart Mail Server](https://github.com/stalwartlabs/stalwart) v0.15.5 that adds two major feature sets:

1. **Guardian** — Anti-email-loss protection layer that prevents mass deletion, verifies body content, and creates shadow copies of every deleted email
2. **Web3 Signing** — MetaMask EIP-712 email signing with on-chain hash registration on [Sequentia](http://34.61.144.219:8545) blockchain

Built by [GenoBank.io](https://genobank.io) after losing 85,000 emails due to cascading IMAP failures that no existing mail server protected against.

---

## Quick Start

### Prerequisites

- Rust 1.75+ (`curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`)
- `libclang-dev` (`sudo apt install libclang-dev` on Ubuntu)

### Build

```bash
git clone https://github.com/duribebe/stalwart-guard.git
cd stalwart-guard
cargo build --release
```

### Run

```bash
# Start with default config
./target/release/stalwart-mail --config /etc/stalwart/config.toml

# Or use the CLI for initial setup
./target/release/stalwart-cli setup
```

### Run Tests

```bash
# Guardian + Web3 tests (fast, no external deps)
cargo test -p stalwart-guardian -p stalwart-web3 -p stalwart-web3-ui

# Full workspace tests
cargo test --workspace
```

---

## What Problems Does This Solve?

### The 85,000 Email Loss

Three cascading failures that no existing mail server prevents:

| Failure | What happened | Guardian protection |
|---------|--------------|-------------------|
| **Headers-only export** | Apple Mail's `source of msg` returned only IMAP-cached headers for 77% of messages | **Body integrity check** on ingest and FETCH — warns when headers-only content detected |
| **IMAP sync mass-delete** | Client connected to server with fewer messages, IMAP protocol deleted local copies to match | **Sync protection** — blocks if >3% of mailbox deleted in one session |
| **No deletion safety net** | Dovecot had zero protection against accidental mass deletion | **Soft-delete vault** — shadow copies of every deleted email with 30-day recovery |

### Web3 Email Signing

Traditional email authentication (SPF, DKIM, DMARC) proves the *server* sent the email. Web3 signing proves the *person* signed it — cryptographically tied to their Ethereum wallet.

---

## Guardian Features

### Sync Protection

Blocks mass deletion when an IMAP client tries to remove too many messages at once.

```toml
[guardian.sync-protection]
enabled = true
mode = "block"                    # "block" | "warn" | "shadow"
max-deletion-ratio = 0.03         # Block if >3% of mailbox deleted
max-deletions-per-session = 100   # Block if >100 deletes in window
deletion-window = "5m"            # Rate limit window
whitelist-ips = ["10.128.0.0/16"] # Trusted IPs bypass protection
```

**Modes:**
- `block` — Reject with IMAP `NO` response
- `warn` — Log warning, allow deletion
- `shadow` — Allow but create emergency shadow copies of everything

### Soft-Delete Vault

Every deleted email gets a shadow copy with a configurable recovery window.

```toml
[guardian.soft-delete]
enabled = true
grace-period = "30d"     # Keep shadow copies for 30 days
max-vault-size = "50GB"  # Per-account vault limit
purge-schedule = "0 3 * * *"  # Purge expired copies at 3 AM
```

### Body Integrity Check

Verifies every email has actual body content — not just headers.

- **On ingest:** Checks `raw_message` has a body section with ≥50 bytes after the header/body separator
- **On FETCH:** Verifies RFC822 response contains body before delivering to client
- Detects multipart MIME, text/plain, text/html parts

```toml
[guardian.body-integrity]
enabled = true
check-interval = "6h"     # Background health check frequency
sample-rate = 0.01         # Check 1% of messages per run
min-body-size = 50         # Minimum body bytes to be valid
alert-webhook = "https://hooks.slack.com/..."  # Optional alert
```

### Immutable Audit Log

Append-only ledger of every destructive operation. Never updated, never deleted.

Records: timestamp, account, action (delete/expunge/move/flag change), message IDs, client IP, session ID, protocol, content hash.

### Export Verification

Validates exported emails contain full body content before delivering to clients. Computes SHA-256 hash and compares with stored hash when available.

### Continuous Backup

Write-through replication to GCS/S3 with retry queue.

```toml
[guardian.backup]
enabled = true
provider = "gcs"           # "gcs" or "s3"
bucket = "my-mail-backup"
service-account-key = "/path/to/key.json"
backup-delay = "60s"       # Max delay before backup
retry-attempts = 3
```

---

## Web3 Email Signing

### How It Works

1. User visits `https://your-server/web3/sign` in browser
2. Connects MetaMask wallet
3. Fills in email details (to, subject, body)
4. MetaMask signs via EIP-712 `eth_signTypedData_v4`
5. Server adds `X-Web3-*` headers to the email
6. Optionally registers content hash on-chain

### Custom Email Headers

These are **additive** to DKIM — they don't replace existing email authentication.

```
X-Web3-Signature: 0x<65-byte EIP-712 signature>
X-Web3-Signer: 0x<20-byte wallet address>
X-Web3-Chain: 15132025
X-Web3-Content-Hash: sha256:<SHA-256 of email body>
X-Web3-Timestamp: <unix epoch>
X-Web3-Registry-Tx: 0x<tx hash>  (optional)
```

### REST API

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/web3/sign` | GET | MetaMask signing page |
| `/web3/verify` | GET | Signature verification page |
| `/web3/api/sign` | POST | Submit signed email data |
| `/web3/api/verify` | POST | Verify `X-Web3-*` headers in raw email |
| `/web3/api/domain` | GET | EIP-712 domain config |

### EIP-712 Domain

```json
{
  "name": "StalwartGuard",
  "version": "1",
  "chainId": 15132025
}
```

### EmailRegistry Smart Contract

On-chain registry for email content hashes on [Sequentia](http://34.61.144.219:8545) (chain ID: 15132025).

| Property | Value |
|----------|-------|
| Address | `0xb8dA11610f32CA31823DA9E74A258765d3aB47C6` |
| Chain | Sequentia (15132025) |

```solidity
// Register an email hash
function register(bytes32 contentHash, string messageId) external

// Verify registration
function verify(bytes32 contentHash)
    returns (address signer, uint256 timestamp, string messageId)

// Get all emails signed by a wallet
function getSignerEmails(address signer) returns (bytes32[])
```

---

## Project Structure

```
stalwart-guard/
├── STALWARTGUARD.md          # Detailed technical documentation
├── deployed-addresses.json   # On-chain contract addresses
│
├── crates/guardian/          # Anti-email-loss protection (1,220 lines)
│   └── src/
│       ├── middleware.rs     # Main entry point — coordinates all features
│       ├── sync_protection.rs# Per-session deletion tracking + blocking
│       ├── soft_delete.rs    # Shadow copy creation + vault management
│       ├── config.rs         # Full configuration with defaults
│       ├── health_check.rs   # Body integrity verification
│       ├── audit_log.rs      # Immutable append-only ledger
│       ├── export_verify.rs  # SHA-256 hash verification on export
│       └── backup.rs         # GCS/S3 write-through backup queue
│
├── crates/web3/              # Web3 signing layer (301 lines)
│   └── src/
│       ├── eip712.rs         # EIP-712 typed data structures
│       ├── headers.rs        # X-Web3-* header management
│       └── signer.rs         # secp256k1 ecrecover verification
│
├── crates/web3-ui/           # Browser UI (154 lines)
│   └── src/assets/
│       ├── sign.html         # MetaMask signing page
│       └── verify.html       # Signature verification page
│
└── crates/                   # Modified Stalwart files
    ├── imap/src/op/
    │   ├── expunge.rs        # Guardian IMAP interception
    │   ├── close.rs          # Client IP passthrough
    │   └── fetch.rs          # Export verification
    ├── email/src/message/
    │   └── ingest.rs         # Body integrity check on ingest
    ├── services/src/housekeeper/
    │   └── mod.rs            # Guardian cleanup task (every 5 min)
    └── http/src/
        └── request.rs        # Web3 REST API routes
```

---

## Tests

22 tests across all crates:

```
$ cargo test -p stalwart-guardian -p stalwart-web3 -p stalwart-web3-ui

running 19 tests (stalwart-guardian)
test sync_protection::tests::test_allow_small_deletion ... ok
test sync_protection::tests::test_block_mass_deletion ... ok
test sync_protection::tests::test_whitelist_bypass ... ok
test sync_protection::tests::test_rate_limit ... ok
test soft_delete::tests::test_verify_body_content_with_body ... ok
test soft_delete::tests::test_verify_body_content_headers_only ... ok
test soft_delete::tests::test_verify_body_content_no_separator ... ok
test soft_delete::tests::test_create_shadow_copy ... ok
test health_check::tests::test_valid_email ... ok
test health_check::tests::test_headers_only ... ok
test health_check::tests::test_no_separator ... ok
test health_check::tests::test_multipart ... ok
test export_verify::tests::test_complete_export ... ok
test export_verify::tests::test_headers_only_export ... ok
test middleware::tests::test_guardian_allows_small_expunge ... ok
test middleware::tests::test_guardian_blocks_mass_expunge ... ok
test middleware::tests::test_guardian_records_shadow ... ok
test middleware::tests::test_guardian_audit_entries ... ok
test middleware::tests::test_guardian_disabled ... ok
test result: ok. 19 passed

running 2 tests (stalwart-web3)
test headers::tests::test_to_header_lines ... ok
test headers::tests::test_from_email ... ok
test result: ok. 2 passed

running 1 test (doc-tests)
test crates/guardian/src/lib.rs - (line 27) ... ok
test result: ok. 1 passed
```

---

## Configuration Reference

Full Guardian configuration with defaults:

```toml
[guardian]
enabled = true

[guardian.soft-delete]
enabled = true
grace-period = "30d"
max-vault-size = "50GB"
purge-schedule = "0 3 * * *"

[guardian.sync-protection]
enabled = true
mode = "block"
max-deletion-ratio = 0.03
max-deletions-per-session = 100
deletion-window = "5m"
whitelist-ips = []

[guardian.body-integrity]
enabled = true
check-interval = "6h"
sample-rate = 0.01
min-body-size = 50
alert-webhook = ""

[guardian.backup]
enabled = false
provider = "gcs"
bucket = ""
service-account-key = ""
backup-delay = "60s"
retry-attempts = 3
retry-delay = "30s"
metadata-snapshot-interval = "60s"
```

---

## Development

### Adding a new Guardian check

1. Create a new module in `crates/guardian/src/`
2. Add it to `lib.rs`
3. Wire it into `middleware.rs` (the central coordinator)
4. Add tests
5. Intercept at the appropriate Stalwart crate (imap/email/services)

### Pulling upstream Stalwart updates

```bash
git fetch upstream
git merge upstream/main
# Resolve conflicts in the 6 modified Stalwart files
```

---

## License

- **Guardian, Web3, Web3-UI crates:** AGPL-3.0 (matching upstream Stalwart)
- **EmailRegistry.sol:** MIT
- **Original Stalwart code:** AGPL-3.0 ([Stalwart Labs LLC](https://stalw.art))

---

## Credits

- [Stalwart Mail Server](https://github.com/stalwartlabs/stalwart) by Stalwart Labs LLC — the foundation
- [GenoBank.io](https://genobank.io) — Guardian layer and Web3 signing
- Built with [Claude Code](https://claude.ai/claude-code) by Anthropic
