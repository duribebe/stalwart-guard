//! # Stalwart Guardian
//!
//! Anti-email-loss protection layer for Stalwart Mail Server.
//!
//! ## Features
//!
//! - **Soft-Delete Vault**: Shadow copies of every deleted email with configurable
//!   grace period (default 30 days). No email is ever permanently lost without recovery window.
//!
//! - **IMAP Sync Protection**: Prevents mass deletion when an IMAP client syncs against
//!   a server with fewer messages. Blocks if >20% of mailbox deleted in one session.
//!
//! - **Full-Body Guarantee**: Verifies every email has actual body content at ingestion
//!   time. Rejects headers-only ghosts that plague IMAP cache exports.
//!
//! - **Continuous Backup**: Write-through replication to GCS/S3 within 60 seconds.
//!
//! - **Immutable Audit Log**: Append-only ledger of all destructive operations.
//!
//! - **Export Verification**: Validates exported emails contain full body content.
//!
//! ## Integration
//!
//! The Guardian operates as a middleware layer, intercepting destructive operations
//! before they reach Stalwart's core. Use [`middleware::Guardian`] as the main entry point.
//!
//! ```rust,no_run
//! use stalwart_guardian::middleware::Guardian;
//! use stalwart_guardian::config::GuardianConfig;
//!
//! let config = GuardianConfig::default();
//! let guardian = Guardian::from_config(config);
//! ```

pub mod audit_log;
pub mod backup;
pub mod config;
pub mod export_verify;
pub mod health_check;
pub mod middleware;
pub mod soft_delete;
pub mod sync_protection;
