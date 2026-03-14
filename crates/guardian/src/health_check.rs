//! Full-body guarantee: verify emails have actual body content.

/// Result of a body integrity check.
#[derive(Debug, Clone)]
pub struct IntegrityResult {
    pub has_body: bool,
    pub body_size: usize,
    pub has_text_part: bool,
    pub has_html_part: bool,
    pub mime_parts: usize,
}

/// Check if raw email bytes contain actual body content.
/// This is the core function that prevents headers-only ghosts.
pub fn verify_body_integrity(raw: &[u8], min_body_size: usize) -> IntegrityResult {
    let (sep_pos, sep_len) = if let Some(pos) = find_subsequence(raw, b"\r\n\r\n") {
        (pos, 4)
    } else if let Some(pos) = find_subsequence(raw, b"\n\n") {
        (pos, 2)
    } else {
        return IntegrityResult {
            has_body: false,
            body_size: 0,
            has_text_part: false,
            has_html_part: false,
            mime_parts: 0,
        };
    };

    let body = &raw[sep_pos + sep_len..];
    let body_stripped_len = body.iter().filter(|&&b| !b.is_ascii_whitespace()).count();

    let body_lower: Vec<u8> = body.to_ascii_lowercase();
    let has_text = find_subsequence(&body_lower, b"content-type: text/plain").is_some()
        || find_subsequence(&body_lower, b"content-type:text/plain").is_some()
        || !is_multipart(raw);
    let has_html = find_subsequence(&body_lower, b"content-type: text/html").is_some()
        || find_subsequence(&body_lower, b"content-type:text/html").is_some();

    let mime_parts = body_lower.windows(2).filter(|w| w == b"--").count() / 2;

    IntegrityResult {
        has_body: body_stripped_len >= min_body_size,
        body_size: body_stripped_len,
        has_text_part: has_text,
        has_html_part: has_html,
        mime_parts: mime_parts.max(1),
    }
}

fn is_multipart(raw: &[u8]) -> bool {
    let header_end = find_subsequence(raw, b"\r\n\r\n")
        .or_else(|| find_subsequence(raw, b"\n\n"))
        .unwrap_or(raw.len());
    let headers = &raw[..header_end];
    let lower: Vec<u8> = headers.to_ascii_lowercase();
    find_subsequence(&lower, b"content-type: multipart").is_some()
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_email() {
        let email = b"From: a@b.com\r\nSubject: Hi\r\n\r\nThis is a complete email body with enough content to pass the minimum threshold for body verification checks.";
        let result = verify_body_integrity(email, 50);
        assert!(result.has_body);
        assert!(result.body_size >= 50);
    }

    #[test]
    fn test_headers_only() {
        let email = b"From: a@b.com\r\nSubject: Hi\r\nTo: c@d.com\r\n\r\n   \r\n";
        let result = verify_body_integrity(email, 50);
        assert!(!result.has_body);
    }

    #[test]
    fn test_no_separator() {
        let email = b"From: a@b.com\r\nSubject: Hi";
        let result = verify_body_integrity(email, 50);
        assert!(!result.has_body);
    }

    #[test]
    fn test_multipart() {
        let email = b"From: a@b.com\r\nContent-Type: multipart/mixed; boundary=abc\r\n\r\n--abc\r\nContent-Type: text/plain\r\n\r\nThis is the plain text body of a multipart email with enough content to pass verification.\r\n--abc\r\nContent-Type: text/html\r\n\r\n<p>HTML version with enough content to pass the fifty byte minimum threshold.</p>\r\n--abc--\r\n";
        let result = verify_body_integrity(email, 50);
        assert!(result.has_body);
        assert!(result.has_text_part);
        assert!(result.has_html_part);
    }
}
