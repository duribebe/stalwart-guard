//! Guardian middleware for Stalwart IMAP operations.
//!
//! This module provides the integration points between the Guardian layer
//! and Stalwart's IMAP/JMAP operations. It intercepts destructive operations
//! (EXPUNGE, DELETE, CLOSE) and applies guardian protections:
//!
//! 1. Sync protection: rate-limit and block mass deletions
//! 2. Soft-delete: create shadow copies before deletion
//! 3. Audit log: record all destructive operations
//! 4. Body verification: verify emails have content before export
//!
//! ## Integration Pattern
//!
//! Rather than deeply modifying Stalwart's internal crate code (which would
//! make upstream merges difficult), the guardian operates as a pre-hook:
//!
//! ```text
//! IMAP EXPUNGE → guardian.pre_expunge() → stalwart expunge() → guardian.post_expunge()
//! ```

use crate::audit_log::{AuditAction, AuditEntry, AuditLog};
use crate::config::GuardianConfig;
use crate::soft_delete::{ShadowCopy, SoftDeleteVault};
use crate::sync_protection::{DeletionVerdict, SyncProtection};

use std::sync::Arc;
use tokio::sync::RwLock;

/// The main Guardian instance that coordinates all protection features.
pub struct Guardian {
    pub config: GuardianConfig,
    pub soft_delete: SoftDeleteVault,
    pub sync_protection: SyncProtection,
    pub audit_log: AuditLog,
    /// Shadow copies pending persistence (flushed by housekeeper)
    pending_shadows: Arc<RwLock<Vec<PendingShadow>>>,
    /// Audit entries pending persistence
    pending_audits: Arc<RwLock<Vec<AuditEntry>>>,
}

/// A shadow copy with its raw message content, pending write to vault.
pub struct PendingShadow {
    pub shadow: ShadowCopy,
    pub raw_content: Vec<u8>,
}

/// Result of a pre-expunge check.
pub enum PreExpungeResult {
    /// Proceed with expunge normally
    Allow,
    /// Proceed but create shadow copies first
    AllowWithShadow { reason: String },
    /// Block the expunge entirely
    Block { reason: String },
}

impl Guardian {
    /// Create a new Guardian instance from configuration.
    pub fn from_config(config: GuardianConfig) -> Self {
        let soft_delete = SoftDeleteVault::new(
            config.soft_delete.enabled,
            config.soft_delete.grace_period_secs,
            config.soft_delete.max_vault_size,
        );

        let sync_protection = SyncProtection::new(
            config.sync_protection.enabled,
            config.sync_protection.mode.clone(),
            config.sync_protection.max_deletion_ratio,
            config.sync_protection.max_deletions_per_session,
            config.sync_protection.deletion_window_secs,
            config.sync_protection.whitelist_ips.clone(),
        );

        let audit_log = AuditLog::new(config.enabled);

        Self {
            config,
            soft_delete,
            sync_protection,
            audit_log,
            pending_shadows: Arc::new(RwLock::new(Vec::new())),
            pending_audits: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Pre-expunge check: called BEFORE any deletion occurs.
    ///
    /// This is the critical interception point that prevents mass deletion.
    /// Returns whether the expunge should proceed, be blocked, or proceed
    /// with shadow copies.
    pub async fn pre_expunge(
        &self,
        session_id: u64,
        client_ip: &str,
        deletion_count: u64,
        mailbox_total: u64,
        mailbox_name: &str,
        account_id: u32,
    ) -> PreExpungeResult {
        if !self.config.enabled {
            return PreExpungeResult::Allow;
        }

        // Check sync protection
        let verdict = self
            .sync_protection
            .check_deletion(
                &session_id.to_string(),
                client_ip,
                deletion_count,
                mailbox_total,
            )
            .await;

        match verdict {
            DeletionVerdict::Allow => {
                // Log normal expunge
                if self.audit_log.is_enabled() {
                    let entry = self.audit_log.create_entry(
                        account_id,
                        AuditAction::Expunge,
                        vec![], // IDs filled by caller
                        0,      // mailbox_id filled by caller
                        client_ip,
                        "",
                        &session_id.to_string(),
                        "IMAP",
                        &format!(
                            "EXPUNGE {} messages from {}",
                            deletion_count, mailbox_name
                        ),
                        None,
                    );
                    self.pending_audits.write().await.push(entry);
                }

                // If soft-delete is enabled, still create shadow copies
                if self.soft_delete.is_enabled() {
                    PreExpungeResult::AllowWithShadow {
                        reason: "Soft-delete shadow copy".to_string(),
                    }
                } else {
                    PreExpungeResult::Allow
                }
            }

            DeletionVerdict::Block { reason } => {
                // Log blocked attempt
                tracing::error!(
                    "GUARDIAN BLOCKED: {} (session={}, ip={}, account={})",
                    reason,
                    session_id,
                    client_ip,
                    account_id
                );

                if self.audit_log.is_enabled() {
                    let entry = self.audit_log.create_entry(
                        account_id,
                        AuditAction::MassDeleteBlocked,
                        vec![],
                        0,
                        client_ip,
                        "",
                        &session_id.to_string(),
                        "IMAP",
                        &reason,
                        None,
                    );
                    self.pending_audits.write().await.push(entry);
                }

                PreExpungeResult::Block { reason }
            }

            DeletionVerdict::Warn { reason } => {
                tracing::warn!(
                    "GUARDIAN WARNING: {} (session={}, ip={}, account={})",
                    reason,
                    session_id,
                    client_ip,
                    account_id
                );

                if self.audit_log.is_enabled() {
                    let entry = self.audit_log.create_entry(
                        account_id,
                        AuditAction::Expunge,
                        vec![],
                        0,
                        client_ip,
                        "",
                        &session_id.to_string(),
                        "IMAP",
                        &format!("WARNED: {}", reason),
                        None,
                    );
                    self.pending_audits.write().await.push(entry);
                }

                if self.soft_delete.is_enabled() {
                    PreExpungeResult::AllowWithShadow { reason }
                } else {
                    PreExpungeResult::Allow
                }
            }

            DeletionVerdict::ShadowCopy { reason } => {
                tracing::warn!(
                    "GUARDIAN SHADOW MODE: {} (session={}, ip={}, account={})",
                    reason,
                    session_id,
                    client_ip,
                    account_id
                );

                PreExpungeResult::AllowWithShadow { reason }
            }
        }
    }

    /// Record a shadow copy for a message being deleted.
    /// Called for each message when PreExpungeResult is AllowWithShadow.
    pub async fn record_shadow_copy(
        &self,
        account_id: u32,
        mailbox_name: &str,
        uids: &[u32],
        raw_content: Vec<u8>,
        client_ip: &str,
        session_id: u64,
    ) {
        if !self.soft_delete.is_enabled() {
            return;
        }

        let shadow = self.soft_delete.create_shadow_copy(
            account_id,
            mailbox_name,
            uids,
            &raw_content,
            client_ip,
            &session_id.to_string(),
            "IMAP",
        );

        // Log shadow copy creation
        if self.audit_log.is_enabled() {
            let entry = self.audit_log.create_entry(
                account_id,
                AuditAction::ShadowCopyCreated,
                uids.iter().map(|&u| u).collect(),
                0,
                client_ip,
                "",
                &session_id.to_string(),
                "IMAP",
                &format!(
                    "Shadow copy created: {} bytes, hash={}",
                    shadow.message_size, shadow.content_hash
                ),
                Some(shadow.content_hash.clone()),
            );
            self.pending_audits.write().await.push(entry);
        }

        self.pending_shadows.write().await.push(PendingShadow {
            shadow,
            raw_content,
        });
    }

    /// Drain pending shadow copies for persistence.
    pub async fn drain_shadows(&self) -> Vec<PendingShadow> {
        let mut shadows = self.pending_shadows.write().await;
        std::mem::take(&mut *shadows)
    }

    /// Drain pending audit entries for persistence.
    pub async fn drain_audits(&self) -> Vec<AuditEntry> {
        let mut audits = self.pending_audits.write().await;
        std::mem::take(&mut *audits)
    }

    /// Get counts of pending items (for monitoring).
    pub async fn pending_counts(&self) -> (usize, usize) {
        let shadows = self.pending_shadows.read().await.len();
        let audits = self.pending_audits.read().await.len();
        (shadows, audits)
    }

    /// Cleanup expired sessions in sync protection.
    pub async fn cleanup(&self) {
        self.sync_protection.cleanup_sessions().await;
    }
}

impl Default for Guardian {
    fn default() -> Self {
        Self::from_config(GuardianConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GuardianConfig;

    #[tokio::test]
    async fn test_guardian_allows_small_expunge() {
        let guardian = Guardian::default();
        let result = guardian
            .pre_expunge(1, "192.168.1.1", 5, 1000, "INBOX", 1)
            .await;
        // Should allow (with shadow since soft-delete is enabled by default)
        match result {
            PreExpungeResult::AllowWithShadow { .. } => {}
            _ => panic!("Expected AllowWithShadow"),
        }
    }

    #[tokio::test]
    async fn test_guardian_blocks_mass_expunge() {
        let guardian = Guardian::default();
        let result = guardian
            .pre_expunge(1, "192.168.1.1", 500, 1000, "INBOX", 1)
            .await;
        match result {
            PreExpungeResult::Block { reason } => {
                assert!(reason.contains("Mass deletion blocked"));
            }
            _ => panic!("Expected Block"),
        }
    }

    #[tokio::test]
    async fn test_guardian_records_shadow() {
        let guardian = Guardian::default();
        let content = b"From: a@b.com\r\n\r\nBody with enough content to verify".to_vec();
        guardian
            .record_shadow_copy(1, "INBOX", &[42], content, "1.2.3.4", 99)
            .await;

        let shadows = guardian.drain_shadows().await;
        assert_eq!(shadows.len(), 1);
        assert_eq!(shadows[0].shadow.account_id, 1);
        assert_eq!(shadows[0].shadow.original_mailbox, "INBOX");
    }

    #[tokio::test]
    async fn test_guardian_audit_entries() {
        let guardian = Guardian::default();
        // A small expunge should create an audit entry
        guardian
            .pre_expunge(1, "192.168.1.1", 3, 1000, "INBOX", 1)
            .await;

        let audits = guardian.drain_audits().await;
        assert!(!audits.is_empty());
        assert_eq!(audits[0].protocol, "IMAP");
    }

    #[tokio::test]
    async fn test_guardian_disabled() {
        let mut config = GuardianConfig::default();
        config.enabled = false;
        let guardian = Guardian::from_config(config);

        let result = guardian
            .pre_expunge(1, "192.168.1.1", 999, 1000, "INBOX", 1)
            .await;
        match result {
            PreExpungeResult::Allow => {}
            _ => panic!("Expected Allow when guardian is disabled"),
        }
    }
}
