//! Soft-delete vault: shadow copies of every deleted email.
//!
//! When any message deletion is requested (IMAP EXPUNGE, JMAP destroy, POP3 DELE),
//! the guardian intercepts and creates a shadow copy in an invisible vault mailbox.
//! The original deletion proceeds normally from the user's perspective.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A shadow copy of a deleted email stored in the guardian vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowCopy {
    pub id: String,
    pub account_id: u32,
    pub original_mailbox: String,
    pub original_uids: Vec<u32>,
    pub deleted_at: DateTime<Utc>,
    pub client_ip: String,
    pub session_id: String,
    pub protocol: String,
    pub content_hash: String,
    pub message_size: u64,
    pub expires_at: DateTime<Utc>,
}

/// The soft-delete vault manager.
pub struct SoftDeleteVault {
    enabled: bool,
    grace_period: chrono::Duration,
    max_vault_size: u64,
}

impl SoftDeleteVault {
    pub fn new(enabled: bool, grace_period_secs: u64, max_vault_size: u64) -> Self {
        Self {
            enabled,
            grace_period: chrono::Duration::seconds(grace_period_secs as i64),
            max_vault_size,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Create a shadow copy of a message before deletion.
    pub fn create_shadow_copy(
        &self,
        account_id: u32,
        original_mailbox: &str,
        original_uids: &[u32],
        message_content: &[u8],
        client_ip: &str,
        session_id: &str,
        protocol: &str,
    ) -> ShadowCopy {
        let now = Utc::now();
        let content_hash = hex::encode(Sha256::digest(message_content));
        let id = format!("shadow-{}-{}", now.timestamp_millis(), &content_hash[..8]);

        ShadowCopy {
            id,
            account_id,
            original_mailbox: original_mailbox.to_string(),
            original_uids: original_uids.to_vec(),
            deleted_at: now,
            client_ip: client_ip.to_string(),
            session_id: session_id.to_string(),
            protocol: protocol.to_string(),
            content_hash,
            message_size: message_content.len() as u64,
            expires_at: now + self.grace_period,
        }
    }

    /// Verify that a message has actual body content.
    /// Returns (has_body, body_size_bytes).
    pub fn verify_body_content(message: &[u8]) -> (bool, usize) {
        let sep_pos = message
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| p + 4)
            .or_else(|| {
                message
                    .windows(2)
                    .position(|w| w == b"\n\n")
                    .map(|p| p + 2)
            });

        match sep_pos {
            Some(pos) => {
                let body = &message[pos..];
                let body_len = body.iter().filter(|&&b| !b.is_ascii_whitespace()).count();
                (body_len >= 50, body_len)
            }
            None => (false, 0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_body_content_with_body() {
        let email = b"From: test@example.com\r\nTo: user@example.com\r\nSubject: Test\r\n\r\nThis is the body of the email message with enough content to pass the minimum threshold of fifty bytes.";
        let (has_body, size) = SoftDeleteVault::verify_body_content(email);
        assert!(has_body);
        assert!(size >= 50);
    }

    #[test]
    fn test_verify_body_content_headers_only() {
        let email = b"From: test@example.com\r\nTo: user@example.com\r\nSubject: Test\r\n\r\n";
        let (has_body, _) = SoftDeleteVault::verify_body_content(email);
        assert!(!has_body);
    }

    #[test]
    fn test_verify_body_content_no_separator() {
        let email = b"From: test@example.com\r\nTo: user@example.com\r\nSubject: Test";
        let (has_body, _) = SoftDeleteVault::verify_body_content(email);
        assert!(!has_body);
    }

    #[test]
    fn test_create_shadow_copy() {
        let vault = SoftDeleteVault::new(true, 86400, 1024 * 1024);
        let content = b"From: a@b.com\r\n\r\nBody content here with more than fifty bytes of real body text to satisfy the minimum.";
        let shadow = vault.create_shadow_copy(1, "INBOX", &[42], content, "1.2.3.4", "sess-1", "IMAP");
        assert_eq!(shadow.account_id, 1);
        assert_eq!(shadow.original_mailbox, "INBOX");
        assert!(shadow.expires_at > shadow.deleted_at);
    }
}
