//! Immutable audit log for all destructive email operations.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum AuditAction {
    Delete,
    Expunge,
    Move { from_mailbox: String, to_mailbox: String },
    FlagChange { added: Vec<String>, removed: Vec<String> },
    Export { format: String },
    Backup,
    Restore,
    MassDeleteBlocked,
    ShadowCopyCreated,
}

/// A single audit log entry. Append-only — never updated or deleted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: u64,
    pub timestamp: DateTime<Utc>,
    pub account_id: u32,
    pub action: AuditAction,
    pub message_ids: Vec<u32>,
    pub mailbox_id: u32,
    pub client_ip: String,
    pub client_id: String,
    pub session_id: String,
    pub protocol: String,
    pub details: String,
    pub content_hash: Option<String>,
}

pub struct AuditLog {
    enabled: bool,
    next_id: std::sync::atomic::AtomicU64,
}

impl AuditLog {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            next_id: std::sync::atomic::AtomicU64::new(1),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn create_entry(
        &self,
        account_id: u32,
        action: AuditAction,
        message_ids: Vec<u32>,
        mailbox_id: u32,
        client_ip: &str,
        client_id: &str,
        session_id: &str,
        protocol: &str,
        details: &str,
        content_hash: Option<String>,
    ) -> AuditEntry {
        let id = self.next_id.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        AuditEntry {
            id,
            timestamp: Utc::now(),
            account_id,
            action,
            message_ids,
            mailbox_id,
            client_ip: client_ip.to_string(),
            client_id: client_id.to_string(),
            session_id: session_id.to_string(),
            protocol: protocol.to_string(),
            details: details.to_string(),
            content_hash,
        }
    }
}
