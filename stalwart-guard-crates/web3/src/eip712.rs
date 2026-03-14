//! EIP-712 typed data structures for email signing.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EIP712Domain {
    pub name: String,
    pub version: String,
    pub chain_id: u64,
}

impl Default for EIP712Domain {
    fn default() -> Self {
        Self {
            name: "StalwartGuard".to_string(),
            version: "1".to_string(),
            chain_id: 15132025, // Sequentia
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailSignatureData {
    pub from_wallet: String,
    pub to_email: String,
    pub subject: String,
    pub content_hash: String,
    pub timestamp: u64,
    pub message_id: String,
}

impl EmailSignatureData {
    pub fn from_email(
        from_wallet: &str,
        to_email: &str,
        subject: &str,
        body: &[u8],
        message_id: &str,
    ) -> Self {
        let content_hash = hex::encode(Sha256::digest(body));
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        Self {
            from_wallet: from_wallet.to_string(),
            to_email: to_email.to_string(),
            subject: subject.to_string(),
            content_hash,
            timestamp,
            message_id: message_id.to_string(),
        }
    }

    pub fn to_typed_data_json(&self, domain: &EIP712Domain) -> String {
        serde_json::json!({
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"}
                ],
                "Email": [
                    {"name": "from", "type": "address"},
                    {"name": "to", "type": "string"},
                    {"name": "subject", "type": "string"},
                    {"name": "contentHash", "type": "bytes32"},
                    {"name": "timestamp", "type": "uint256"},
                    {"name": "messageId", "type": "string"}
                ]
            },
            "primaryType": "Email",
            "domain": {
                "name": domain.name,
                "version": domain.version,
                "chainId": domain.chain_id
            },
            "message": {
                "from": self.from_wallet,
                "to": self.to_email,
                "subject": self.subject,
                "contentHash": format!("0x{}", self.content_hash),
                "timestamp": self.timestamp,
                "messageId": self.message_id
            }
        })
        .to_string()
    }
}
