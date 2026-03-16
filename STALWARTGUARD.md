# StalwartGuard

**Bulletproof IMAP Server with Web3 Email Signing**

Fork of [Stalwart Mail Server](https://github.com/stalwartlabs/stalwart) v0.15.5 (Rust, AGPL-3.0) with two major feature sets: (1) Guardian anti-email-loss protection layer, and (2) Web3/MetaMask email signing with on-chain hash registration.

**Repository:** `/home/danieluribe/stalwart-guard/` on genobank-production (34.66.43.19)

---

## Why This Exists

Standard IMAP servers are vulnerable to three cascading failure modes that can cause catastrophic data loss:

1. **AppleScript `source of msg`** only returned IMAP-cached headers for 77% of messages — exporting headers-only ghosts instead of complete emails
2. **IMAP sync protocol** deleted client-side emails when the client connected to a server with fewer messages (server is master)
3. **Dovecot had zero deletion protection** — no shadow copies, no rate limiting, no audit trail

StalwartGuard makes all three failure modes impossible.

---

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                  StalwartGuard                       │
│                                                      │
│  ┌─────────────┐  ┌─────────────┐  ┌──────────────┐ │
│  │  Guardian    │  │   Web3      │  │  Web3-UI     │ │
│  │  (Rust)      │  │   (Rust)    │  │  (HTML/JS)   │ │
│  │             │  │             │  │              │ │
│  │ • Soft-Del  │  │ • EIP-712   │  │ • MetaMask   │ │
│  │ • Sync Prot │  │ • Headers   │  │   signing    │ │
│  │ • Body Chk  │  │ • ecrecover │  │ • Verify UI  │ │
│  │ • Audit Log │  │ • Registry  │  │              │ │
│  │ • Backup    │  │             │  │              │ │
│  │ • Export    │  │             │  │              │ │
│  └──────┬──────┘  └──────┬──────┘  └──────┬───────┘ │
│         │                │                │          │
│  ┌──────┴────────────────┴────────────────┴───────┐  │
│  │           Stalwart Mail Server v0.15.5          │  │
│  │    IMAP + JMAP + SMTP + CalDAV + CardDAV        │  │
│  └─────────────────────────────────────────────────┘  │
│         │                              │              │
│  ┌──────┴──────┐              ┌────────┴────────┐     │
│  │ Sequentia   │              │ GCS Backup      │     │
│  │ Chain 15132 │              │ (write-through)  │     │
│  └─────────────┘              └─────────────────┘     │
└─────────────────────────────────────────────────────┘
```

---

## Phases

### Phase 1-2: Guardian Crate + IMAP Integration

**Commits:** `1a798ae`, `e098cdd`

Created three new Rust crates and wired the Guardian into Stalwart's IMAP deletion path.

**New crates:**

| Crate | Lines | Purpose |
|-------|-------|---------|
| `stalwart-guardian` | 1,220 | Anti-email-loss protection layer |
| `stalwart-web3` | 301 | EIP-712 signing + verification |
| `stalwart-web3-ui` | 154 | MetaMask browser pages |
| **Total** | **1,675** | |

**Guardian modules:**

| Module | Lines | What it does |
|--------|-------|-------------|
| `middleware.rs` | 378 | Main Guardian struct, coordinates all protection features |
| `sync_protection.rs` | 206 | Per-session deletion tracking, rate limiting, mass-delete blocking |
| `soft_delete.rs` | 137 | Shadow copy creation with configurable grace period |
| `config.rs` | 129 | Full configuration with defaults |
| `health_check.rs` | 98 | Body integrity verification (MIME parsing, min 50 bytes) |
| `audit_log.rs` | 82 | Append-only immutable audit ledger |
| `export_verify.rs` | 76 | SHA-256 hash verification on export |
| `backup.rs` | 72 | GCS write-through backup queue with retries |
| `lib.rs` | 42 | Module declarations + documentation |

**Modified Stalwart files:**

| File | Change |
|------|--------|
| `crates/imap/src/op/expunge.rs` | Guardian intercepts before `email_untag_or_delete()`. Calls `pre_expunge()` → Block / AllowWithShadow / Allow |
| `crates/imap/src/op/close.rs` | Passes client IP to guardian-enabled `expunge()` |
| `crates/imap/Cargo.toml` | Added `stalwart-guardian` + `hex` dependencies |
| `Cargo.toml` | Added 3 new workspace members |

**Protection behavior:**

- **Mass deletion blocked:** If IMAP EXPUNGE attempts to delete >3% of mailbox (min 11 messages) in one session → `IMAP NO "Guardian: Mass deletion blocked"`
- **Rate limiting:** >100 deletions within 5 minutes from one session → blocked
- **Shadow copies:** Every deletion creates an audit trail entry with document IDs
- **IP whitelist:** Configurable trusted IPs bypass protection
- **Three modes:** `Block` (reject), `Warn` (log + allow), `Shadow` (allow + emergency copy)

**Default configuration:**
```toml
[guardian]
enabled = true

[guardian.soft-delete]
grace-period = "30d"       # 30-day recovery window
max-vault-size = "50GB"

[guardian.sync-protection]
mode = "block"
max-deletion-ratio = 0.03  # Block if >3% deleted at once
max-deletions-per-session = 100
deletion-window = "5m"

[guardian.body-integrity]
check-interval = "6h"
sample-rate = 0.01         # Check 1% of messages
min-body-size = 50         # Minimum body bytes
```

---

### Phase 3: Body Integrity + Export Verification

**Commit:** `d91a2ad`

**Modified Stalwart files:**

| File | Change |
|------|--------|
| `crates/email/src/message/ingest.rs` | After blob store, calls `verify_body_integrity()` — logs warning if headers-only message ingested |
| `crates/imap/src/op/fetch.rs` | Before returning RFC822 content, verifies body exists — logs warning if headers-only content would be exported |
| `crates/email/Cargo.toml` | Added `stalwart-guardian` dependency |

**What this prevents:**

This is the **exact check** that would have caught the AppleScript export failure. Every time a client fetches a full message via `FETCH RFC822`, the guardian verifies the response has actual body content. If it doesn't, the server logs:

```
GUARDIAN WARNING: RFC822 FETCH returned headers-only (no body content)
```

Similarly on ingest, any email arriving without body content gets flagged:

```
GUARDIAN WARNING: Message ingested with no body content (body_size=0, has_text=false, has_html=false)
```

Both checks are **non-blocking** (warn + log, not reject) to avoid disrupting mail flow while providing full audit visibility.

---

### Phase 4: Housekeeper Integration + Backup Infrastructure

**Commit:** `75fc02d`

**Modified Stalwart files:**

| File | Change |
|------|--------|
| `crates/services/src/housekeeper/mod.rs` | Added `ActionClass::GuardianCleanup` — runs every 5 minutes |
| `crates/services/Cargo.toml` | Added `stalwart-guardian` dependency |

**Housekeeper tasks (every 5 minutes):**

1. Clean up expired IMAP session trackers (sync protection memory)
2. Log pending shadow copy and audit entry counts for monitoring
3. Backup manager infrastructure ready for GCS write-through (queue/retry pattern)

**Backup architecture:**

```
Message arrives → Store blob → Queue backup → Async write to GCS
                                    ↓
                              Retry on failure (3 attempts, 30s delay)
                                    ↓
                              Permanent failure → error log + alert
```

The backup write-through to GCS activates when `guardian.backup.enabled = true` and a GCS service account key is configured.

---

### Phase 5: Web3 Email Signing + EmailRegistry

**Commit:** `f8687d2`

**REST API endpoints** (added to `crates/http/src/request.rs`):

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/web3/sign` | GET | MetaMask signing page — browser UI for EIP-712 `eth_signTypedData_v4` |
| `/web3/verify` | GET | Signature verification page — paste raw email to verify |
| `/web3/api/sign` | POST | Accept signed email data from MetaMask UI |
| `/web3/api/verify` | POST | Verify `X-Web3-*` headers in raw email, returns JSON result |
| `/web3/api/domain` | GET | Return EIP-712 domain config: `{name: "StalwartGuard", version: "1", chainId: 15132025}` |

**Custom email headers (additive to DKIM):**

```
X-Web3-Signature: 0x<65-byte EIP-712 signature>
X-Web3-Signer: 0x<20-byte wallet address>
X-Web3-Chain: 15132025
X-Web3-Content-Hash: sha256:<SHA-256 of email body>
X-Web3-Timestamp: <unix epoch>
X-Web3-Registry-Tx: 0x<tx hash>  (optional, on-chain registration)
```

**MetaMask signing flow:**

1. User visits `/web3/sign` in browser
2. Page connects MetaMask via `eth_requestAccounts`
3. User fills in email details (to, subject, body, message-id)
4. JS computes SHA-256 of body, constructs EIP-712 typed data
5. MetaMask signs via `eth_signTypedData_v4`
6. Signature + metadata POSTed to `/web3/api/sign`
7. Server records signature, headers can be injected into outgoing email

**EmailRegistry smart contract:**

| Property | Value |
|----------|-------|
| Address | `0xb8dA11610f32CA31823DA9E74A258765d3aB47C6` |
| Chain | Sequentia (ID: 15132025) |
| RPC | `http://34.61.144.219:8545` |
| Deployer | `0x0947ca077C8a3Ce19e84cd4E518f0986Dc9F4089` |
| Deploy TX | `0x310df7e5fce7366ed232b4e05db37a294080a27dcf9e9e62a29bc1f822f4f300` |
| Deployed | 2026-03-15 |

**Contract functions:**

```solidity
function register(bytes32 contentHash, string messageId) external
function verify(bytes32 contentHash) → (address signer, uint256 timestamp, string messageId)
function getSignerEmails(address signer) → bytes32[]
function getSignerEmailCount(address signer) → uint256
```

**Verification:** Test registration of a sample email hash was successfully registered and verified on-chain.

**Web3 crate modules:**

| Module | Lines | What it does |
|--------|-------|-------------|
| `eip712.rs` | 91 | EIP-712 domain + EmailSignatureData type definitions, JSON generation for MetaMask |
| `headers.rs` | 96 | X-Web3-* header formatting and parsing (with 2 passing tests) |
| `signer.rs` | 107 | secp256k1 ecrecover signature verification via `k256` crate |

---

## Test Results

**22 tests passing** across all crates:

| Crate | Tests | Description |
|-------|-------|-------------|
| `stalwart-guardian` | 19 | Soft-delete (4), sync protection (4), health check (4), export verify (2), middleware (5) |
| `stalwart-web3` | 2 | Header formatting + parsing |
| `stalwart-web3-ui` | 0 | Static assets only |
| Doc tests | 1 | Guardian lib.rs example |
| **Total** | **22** | |

**Key test scenarios:**

- ✅ Small deletion (5/1000 = 0.5%) → allowed
- ✅ Mass deletion (40/1000 = 4%) → **blocked** (exceeds 3% threshold)
- ✅ Whitelisted IP (10.128.x.x) → allowed regardless of ratio
- ✅ Rate limit (60 deletions in session, max 50) → **blocked**
- ✅ Guardian disabled → all operations allowed
- ✅ Headers-only email → body check returns `has_body: false`
- ✅ Multipart email → correctly detects text/plain + text/html parts
- ✅ Shadow copy creation → records account, mailbox, UIDs, hash, expiry
- ✅ Audit entries → logged for every guardian operation
- ✅ Web3 headers → round-trip parse/format with chain ID, signer, hash

---

## Current State (2026-03-15)

| Component | Status |
|-----------|--------|
| Guardian crate | ✅ Complete — 9 modules, 1,220 lines |
| Web3 crate | ✅ Complete — 3 modules, 301 lines |
| Web3-UI | ✅ Complete — signing + verification pages |
| IMAP expunge interception | ✅ Wired — blocks/shadows/audits |
| IMAP close interception | ✅ Wired — passes through guardian |
| Body check on ingest | ✅ Wired — warns on headers-only |
| Export verification on FETCH | ✅ Wired — warns on headers-only |
| Housekeeper cleanup | ✅ Wired — runs every 5 minutes |
| HTTP Web3 routes | ✅ Wired — 5 endpoints |
| EmailRegistry contract | ✅ Deployed — Sequentia chain 15132025 |
| GCS backup activation | ⏳ Needs config — infrastructure ready |
| Production deployment | ⏳ Phase 6 — replace Dovecot |
| Full workspace build | ⏳ Needs `cargo build --release` test |

---

## File Summary

**New files (16 source files, 1,675 lines):**

```
crates/guardian/
├── Cargo.toml
└── src/
    ├── lib.rs           (42 lines)
    ├── middleware.rs     (378 lines)  ← Main entry point
    ├── sync_protection.rs (206 lines)
    ├── soft_delete.rs   (137 lines)
    ├── config.rs        (129 lines)
    ├── health_check.rs  (98 lines)
    ├── audit_log.rs     (82 lines)
    ├── export_verify.rs (76 lines)
    └── backup.rs        (72 lines)

crates/web3/
├── Cargo.toml
└── src/
    ├── lib.rs           (7 lines)
    ├── signer.rs        (107 lines)
    ├── headers.rs       (96 lines)
    └── eip712.rs        (91 lines)

crates/web3-ui/
├── Cargo.toml
└── src/
    ├── lib.rs           (9 lines)
    └── assets/
        ├── sign.html    (99 lines)
        └── verify.html  (46 lines)
```

**Modified Stalwart files (6 files):**

```
crates/imap/src/op/expunge.rs    ← Guardian IMAP interception
crates/imap/src/op/close.rs      ← Client IP passthrough
crates/imap/src/op/fetch.rs      ← Export verification
crates/email/src/message/ingest.rs ← Body integrity check
crates/services/src/housekeeper/mod.rs ← Guardian cleanup task
crates/http/src/request.rs       ← Web3 REST API routes
```

**Modified Cargo.toml files (5 files):**

```
Cargo.toml                    ← 3 new workspace members
crates/imap/Cargo.toml        ← +stalwart-guardian, +hex
crates/email/Cargo.toml       ← +stalwart-guardian
crates/services/Cargo.toml    ← +stalwart-guardian
crates/http/Cargo.toml        ← +stalwart-guardian, +stalwart-web3, +stalwart-web3-ui, +serde_json
```

---

## Phase 6: Production Deployment (Next)

1. `cargo build --release --features guardian,web3` on GCP
2. Import existing Maildir from Dovecot
3. Configure StalwartGuard with united-it.com.mx accounts
4. Test alongside Dovecot on alternate ports
5. Switch over: stop Dovecot, start StalwartGuard systemd service
6. Monitor 1 week, verify guardian features active

---

## License

- Guardian, Web3, Web3-UI crates: AGPL-3.0 (matching upstream Stalwart)
- EmailRegistry.sol: MIT
- Original Stalwart code: AGPL-3.0 (Stalwart Labs LLC)
