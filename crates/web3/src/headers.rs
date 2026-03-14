//! Custom X-Web3-* email headers.

/// The set of Web3 headers added to signed emails.
#[derive(Debug, Clone)]
pub struct Web3Headers {
    pub signature: String,
    pub signer: String,
    pub chain_id: u64,
    pub content_hash: String,
    pub timestamp: u64,
    pub registry_tx: Option<String>,
}

impl Web3Headers {
    /// Format headers for insertion into email.
    pub fn to_header_lines(&self) -> String {
        let mut lines = format!(
            "X-Web3-Signature: {}\r\n\
             X-Web3-Signer: {}\r\n\
             X-Web3-Chain: {}\r\n\
             X-Web3-Content-Hash: sha256:{}\r\n\
             X-Web3-Timestamp: {}",
            self.signature, self.signer, self.chain_id, self.content_hash, self.timestamp
        );
        if let Some(ref tx) = self.registry_tx {
            lines.push_str(&format!("\r\nX-Web3-Registry-Tx: {}", tx));
        }
        lines
    }

    /// Parse Web3 headers from raw email text.
    pub fn from_email(raw: &[u8]) -> Option<Self> {
        let headers_str = String::from_utf8_lossy(raw);

        let signature = extract_header(&headers_str, "X-Web3-Signature")?;
        let signer = extract_header(&headers_str, "X-Web3-Signer")?;
        let chain_str = extract_header(&headers_str, "X-Web3-Chain")?;
        let content_hash_raw = extract_header(&headers_str, "X-Web3-Content-Hash")?;
        let content_hash = content_hash_raw
            .strip_prefix("sha256:")
            .unwrap_or(&content_hash_raw)
            .to_string();
        let timestamp_str = extract_header(&headers_str, "X-Web3-Timestamp")?;
        let registry_tx = extract_header(&headers_str, "X-Web3-Registry-Tx");

        Some(Self {
            signature,
            signer,
            chain_id: chain_str.parse().ok()?,
            content_hash,
            timestamp: timestamp_str.parse().ok()?,
            registry_tx,
        })
    }
}

fn extract_header(headers: &str, name: &str) -> Option<String> {
    let name_lower = name.to_lowercase();
    for line in headers.lines() {
        if line.to_lowercase().starts_with(&format!("{}:", name_lower)) {
            return Some(line.splitn(2, ':').nth(1)?.trim().to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_to_header_lines() {
        let h = Web3Headers {
            signature: "0xabc123".to_string(),
            signer: "0x5f5a60".to_string(),
            chain_id: 15132025,
            content_hash: "deadbeef".to_string(),
            timestamp: 1710000000,
            registry_tx: None,
        };
        let lines = h.to_header_lines();
        assert!(lines.contains("X-Web3-Signature: 0xabc123"));
        assert!(lines.contains("X-Web3-Chain: 15132025"));
    }

    #[test]
    fn test_from_email() {
        let raw = b"From: a@b.com\r\nX-Web3-Signature: 0xabc\r\nX-Web3-Signer: 0x123\r\nX-Web3-Chain: 15132025\r\nX-Web3-Content-Hash: sha256:deadbeef\r\nX-Web3-Timestamp: 1710000000\r\n\r\nBody";
        let h = Web3Headers::from_email(raw).unwrap();
        assert_eq!(h.signature, "0xabc");
        assert_eq!(h.signer, "0x123");
        assert_eq!(h.chain_id, 15132025);
        assert_eq!(h.content_hash, "deadbeef");
        assert_eq!(h.timestamp, 1710000000);
    }
}
