//! IMAP sync mass-deletion protection.
//!
//! Prevents the catastrophic scenario where an IMAP client connects to a server
//! with fewer messages and deletes all local copies to match server state.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

use crate::config::SyncProtectionMode;

/// Per-session deletion tracking.
#[derive(Debug, Clone)]
pub struct SessionTracker {
    pub session_id: String,
    pub client_ip: String,
    pub deletions: u64,
    pub window_start: Instant,
    pub window_duration: Duration,
    pub max_per_window: u64,
}

impl SessionTracker {
    pub fn new(session_id: String, client_ip: String, window_secs: u64, max_per_window: u64) -> Self {
        Self {
            session_id,
            client_ip,
            deletions: 0,
            window_start: Instant::now(),
            window_duration: Duration::from_secs(window_secs),
            max_per_window,
        }
    }

    pub fn record_deletion(&mut self, count: u64) -> u64 {
        if self.window_start.elapsed() > self.window_duration {
            self.deletions = 0;
            self.window_start = Instant::now();
        }
        self.deletions += count;
        self.deletions
    }

    pub fn is_over_limit(&self) -> bool {
        self.deletions > self.max_per_window
    }
}

/// Result of a deletion check.
#[derive(Debug, PartialEq)]
pub enum DeletionVerdict {
    Allow,
    Block { reason: String },
    Warn { reason: String },
    ShadowCopy { reason: String },
}

/// The sync protection manager.
pub struct SyncProtection {
    enabled: bool,
    mode: SyncProtectionMode,
    max_deletion_ratio: f64,
    max_deletions_per_session: u64,
    deletion_window_secs: u64,
    whitelist_ips: Vec<String>,
    sessions: Arc<RwLock<HashMap<String, SessionTracker>>>,
}

impl SyncProtection {
    pub fn new(
        enabled: bool,
        mode: SyncProtectionMode,
        max_deletion_ratio: f64,
        max_deletions_per_session: u64,
        deletion_window_secs: u64,
        whitelist_ips: Vec<String>,
    ) -> Self {
        Self {
            enabled,
            mode,
            max_deletion_ratio,
            max_deletions_per_session,
            deletion_window_secs,
            whitelist_ips,
            sessions: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Check whether a batch deletion should be allowed.
    pub async fn check_deletion(
        &self,
        session_id: &str,
        client_ip: &str,
        deletion_count: u64,
        mailbox_total: u64,
    ) -> DeletionVerdict {
        if !self.enabled {
            return DeletionVerdict::Allow;
        }

        // Check IP whitelist
        if self.whitelist_ips.iter().any(|ip| client_ip.starts_with(ip)) {
            return DeletionVerdict::Allow;
        }

        // Check ratio
        let ratio = if mailbox_total > 0 {
            deletion_count as f64 / mailbox_total as f64
        } else {
            0.0
        };
        let ratio_exceeded = ratio > self.max_deletion_ratio && deletion_count > 10;

        // Check per-session rate
        let mut sessions = self.sessions.write().await;
        let tracker = sessions
            .entry(session_id.to_string())
            .or_insert_with(|| {
                SessionTracker::new(
                    session_id.to_string(),
                    client_ip.to_string(),
                    self.deletion_window_secs,
                    self.max_deletions_per_session,
                )
            });
        tracker.record_deletion(deletion_count);
        let rate_exceeded = tracker.is_over_limit();

        if !ratio_exceeded && !rate_exceeded {
            return DeletionVerdict::Allow;
        }

        let reason = if ratio_exceeded {
            format!(
                "Mass deletion blocked: {}/{} messages ({:.0}%) exceeds {:.0}% threshold. Client: {} Session: {}",
                deletion_count, mailbox_total, ratio * 100.0, self.max_deletion_ratio * 100.0,
                client_ip, session_id
            )
        } else {
            format!(
                "Rate limit exceeded: {} deletions in session (max {}). Client: {} Session: {}",
                tracker.deletions, self.max_deletions_per_session, client_ip, session_id
            )
        };

        match self.mode {
            SyncProtectionMode::Block => DeletionVerdict::Block { reason },
            SyncProtectionMode::Warn => DeletionVerdict::Warn { reason },
            SyncProtectionMode::Shadow => DeletionVerdict::ShadowCopy { reason },
        }
    }

    /// Clean up expired session trackers.
    pub async fn cleanup_sessions(&self) {
        let mut sessions = self.sessions.write().await;
        let window = Duration::from_secs(self.deletion_window_secs * 2);
        sessions.retain(|_, tracker| tracker.window_start.elapsed() < window);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_allow_small_deletion() {
        let sp = SyncProtection::new(true, SyncProtectionMode::Block, 0.03, 100, 300, vec![]);
        let verdict = sp.check_deletion("s1", "1.2.3.4", 5, 1000).await;
        assert_eq!(verdict, DeletionVerdict::Allow);
    }

    #[tokio::test]
    async fn test_block_mass_deletion() {
        let sp = SyncProtection::new(true, SyncProtectionMode::Block, 0.03, 100, 300, vec![]);
        // 40 out of 1000 = 4%, exceeds 3% threshold
        let verdict = sp.check_deletion("s1", "1.2.3.4", 40, 1000).await;
        match verdict {
            DeletionVerdict::Block { reason } => assert!(reason.contains("Mass deletion blocked")),
            other => panic!("Expected Block, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_whitelist_bypass() {
        let sp = SyncProtection::new(
            true, SyncProtectionMode::Block, 0.03, 100, 300,
            vec!["10.128.".to_string()],
        );
        let verdict = sp.check_deletion("s1", "10.128.0.5", 500, 1000).await;
        assert_eq!(verdict, DeletionVerdict::Allow);
    }

    #[tokio::test]
    async fn test_rate_limit() {
        let sp = SyncProtection::new(true, SyncProtectionMode::Block, 0.20, 50, 300, vec![]);
        for _ in 0..6 {
            sp.check_deletion("s1", "1.2.3.4", 10, 10000).await;
        }
        let verdict = sp.check_deletion("s1", "1.2.3.4", 1, 10000).await;
        match verdict {
            DeletionVerdict::Block { reason } => assert!(reason.contains("Rate limit")),
            other => panic!("Expected Block, got {:?}", other),
        }
    }
}
