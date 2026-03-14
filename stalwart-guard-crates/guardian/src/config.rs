//! Guardian configuration.

use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Top-level guardian configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardianConfig {
    pub enabled: bool,
    pub soft_delete: SoftDeleteConfig,
    pub sync_protection: SyncProtectionConfig,
    pub body_integrity: BodyIntegrityConfig,
    pub backup: BackupConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoftDeleteConfig {
    pub enabled: bool,
    /// How long to keep shadow copies before purging (default: 30 days)
    pub grace_period_secs: u64,
    /// Maximum vault size per account in bytes (default: 50GB)
    pub max_vault_size: u64,
    /// Cron expression for purge schedule
    pub purge_schedule: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncProtectionConfig {
    pub enabled: bool,
    /// Mode: "block", "warn", or "shadow"
    pub mode: SyncProtectionMode,
    /// Block if more than this ratio deleted in one session (default: 0.20)
    pub max_deletion_ratio: f64,
    /// Max deletions per session within the window (default: 100)
    pub max_deletions_per_session: u64,
    /// Time window for rate limiting in seconds (default: 300 = 5min)
    pub deletion_window_secs: u64,
    /// IPs exempt from sync protection
    pub whitelist_ips: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum SyncProtectionMode {
    /// Block mass deletion with IMAP NO response
    Block,
    /// Log warning but allow
    Warn,
    /// Allow but emergency shadow-copy everything
    Shadow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BodyIntegrityConfig {
    pub enabled: bool,
    /// How often to run background health check in seconds (default: 21600 = 6h)
    pub check_interval_secs: u64,
    /// Fraction of messages to sample per check (default: 0.01 = 1%)
    pub sample_rate: f64,
    /// Minimum body size in bytes to consider valid (default: 50)
    pub min_body_size: usize,
    /// Webhook URL for alerts
    pub alert_webhook: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupConfig {
    pub enabled: bool,
    /// "gcs" or "s3"
    pub provider: String,
    pub bucket: String,
    pub region: Option<String>,
    pub service_account_key: Option<String>,
    /// Max delay before backup in seconds (default: 60)
    pub backup_delay_secs: u64,
    pub retry_attempts: u32,
    pub retry_delay_secs: u64,
    /// How often to snapshot metadata in seconds (default: 60)
    pub metadata_snapshot_interval_secs: u64,
}

impl Default for GuardianConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            soft_delete: SoftDeleteConfig {
                enabled: true,
                grace_period_secs: 30 * 24 * 3600, // 30 days
                max_vault_size: 50 * 1024 * 1024 * 1024, // 50GB
                purge_schedule: "0 3 * * *".to_string(),
            },
            sync_protection: SyncProtectionConfig {
                enabled: true,
                mode: SyncProtectionMode::Block,
                max_deletion_ratio: 0.20,
                max_deletions_per_session: 100,
                deletion_window_secs: 300,
                whitelist_ips: vec![],
            },
            body_integrity: BodyIntegrityConfig {
                enabled: true,
                check_interval_secs: 21600,
                sample_rate: 0.01,
                min_body_size: 50,
                alert_webhook: None,
            },
            backup: BackupConfig {
                enabled: false,
                provider: "gcs".to_string(),
                bucket: String::new(),
                region: None,
                service_account_key: None,
                backup_delay_secs: 60,
                retry_attempts: 3,
                retry_delay_secs: 30,
                metadata_snapshot_interval_secs: 60,
            },
        }
    }
}

impl GuardianConfig {
    pub fn grace_period(&self) -> Duration {
        Duration::from_secs(self.soft_delete.grace_period_secs)
    }

    pub fn deletion_window(&self) -> Duration {
        Duration::from_secs(self.sync_protection.deletion_window_secs)
    }
}
