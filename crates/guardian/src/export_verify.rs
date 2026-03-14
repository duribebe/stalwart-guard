//! Export integrity verification.

use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct ExportVerification {
    pub has_body: bool,
    pub content_hash: String,
    pub content_size: usize,
    pub hash_matches: Option<bool>,
    pub warning: Option<String>,
}

/// Verify exported email content before delivering to client.
pub fn verify_export(exported_content: &[u8], stored_hash: Option<&str>) -> ExportVerification {
    let content_hash = hex::encode(Sha256::digest(exported_content));

    let has_body = {
        let sep = exported_content
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| p + 4)
            .or_else(|| {
                exported_content
                    .windows(2)
                    .position(|w| w == b"\n\n")
                    .map(|p| p + 2)
            });
        match sep {
            Some(pos) => {
                let body = &exported_content[pos..];
                body.iter().filter(|&&b| !b.is_ascii_whitespace()).count() >= 50
            }
            None => false,
        }
    };

    let hash_matches = stored_hash.map(|h| h == content_hash);

    let warning = if !has_body {
        Some("GUARDIAN WARNING: Exported email contains only headers (no body content). This may indicate a corrupted message.".to_string())
    } else if hash_matches == Some(false) {
        Some("GUARDIAN WARNING: Content hash mismatch. Content may have been modified.".to_string())
    } else {
        None
    };

    ExportVerification {
        has_body,
        content_hash,
        content_size: exported_content.len(),
        hash_matches,
        warning,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_complete_export() {
        let email = b"From: a@b.com\r\nSubject: Test\r\n\r\nThis is the body with enough content to pass the fifty byte minimum threshold for body verification.";
        let result = verify_export(email, None);
        assert!(result.has_body);
        assert!(result.warning.is_none());
    }

    #[test]
    fn test_headers_only_export() {
        let email = b"From: a@b.com\r\nSubject: Test\r\n\r\n";
        let result = verify_export(email, None);
        assert!(!result.has_body);
        assert!(result.warning.unwrap().contains("only headers"));
    }
}
