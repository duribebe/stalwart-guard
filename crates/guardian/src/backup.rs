//! Continuous backup to GCS/S3.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupItem {
    pub blob_key: String,
    pub account_id: u32,
    pub attempts: u32,
    pub queued_at: u64,
}

pub struct BackupManager {
    enabled: bool,
    max_retries: u32,
    retry_queue: Arc<RwLock<VecDeque<BackupItem>>>,
}

impl BackupManager {
    pub fn new(enabled: bool, max_retries: u32) -> Self {
        Self {
            enabled,
            max_retries,
            retry_queue: Arc::new(RwLock::new(VecDeque::new())),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub async fn queue_backup(&self, blob_key: String, account_id: u32) {
        if !self.enabled {
            return;
        }
        let item = BackupItem {
            blob_key,
            account_id,
            attempts: 0,
            queued_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        };
        self.retry_queue.write().await.push_back(item);
    }

    pub async fn next_item(&self) -> Option<BackupItem> {
        self.retry_queue.write().await.pop_front()
    }

    pub async fn requeue(&self, mut item: BackupItem) -> bool {
        item.attempts += 1;
        if item.attempts > self.max_retries {
            tracing::error!(
                "Guardian backup PERMANENTLY FAILED for blob {} after {} attempts",
                item.blob_key,
                item.attempts
            );
            return false;
        }
        self.retry_queue.write().await.push_back(item);
        true
    }

    pub async fn pending_count(&self) -> usize {
        self.retry_queue.read().await.len()
    }
}
