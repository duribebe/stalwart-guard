//! Signature verification using secp256k1 ecrecover.

use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct VerificationResult {
    pub valid: bool,
    pub recovered_address: Option<String>,
    pub expected_address: String,
    pub error: Option<String>,
}

/// Verify a Web3 signature on an email.
pub fn verify_signature(
    signature_hex: &str,
    expected_signer: &str,
    message_hash: &[u8; 32],
) -> VerificationResult {
    let sig_bytes = match hex::decode(signature_hex.strip_prefix("0x").unwrap_or(signature_hex)) {
        Ok(b) => b,
        Err(e) => {
            return VerificationResult {
                valid: false,
                recovered_address: None,
                expected_address: expected_signer.to_string(),
                error: Some(format!("Invalid signature hex: {}", e)),
            };
        }
    };

    if sig_bytes.len() != 65 {
        return VerificationResult {
            valid: false,
            recovered_address: None,
            expected_address: expected_signer.to_string(),
            error: Some(format!("Signature must be 65 bytes, got {}", sig_bytes.len())),
        };
    }

    let (rs, v_byte) = sig_bytes.split_at(64);
    let recovery_id = match v_byte[0] {
        27 | 0 => 0u8,
        28 | 1 => 1u8,
        v => {
            return VerificationResult {
                valid: false,
                recovered_address: None,
                expected_address: expected_signer.to_string(),
                error: Some(format!("Invalid recovery ID: {}", v)),
            };
        }
    };

    let signature = match Signature::from_slice(rs) {
        Ok(s) => s,
        Err(e) => {
            return VerificationResult {
                valid: false,
                recovered_address: None,
                expected_address: expected_signer.to_string(),
                error: Some(format!("Invalid signature: {}", e)),
            };
        }
    };

    let recid = match RecoveryId::try_from(recovery_id) {
        Ok(r) => r,
        Err(e) => {
            return VerificationResult {
                valid: false,
                recovered_address: None,
                expected_address: expected_signer.to_string(),
                error: Some(format!("Invalid recovery ID: {}", e)),
            };
        }
    };

    match VerifyingKey::recover_from_prehash(message_hash, &signature, recid) {
        Ok(key) => {
            // Compute Ethereum address: keccak256(uncompressed_pubkey[1..])[-20:]
            // Using SHA-256 as placeholder — production should use tiny-keccak
            let pubkey_bytes = key.to_encoded_point(false);
            let pubkey_hash = Sha256::digest(&pubkey_bytes.as_bytes()[1..]);
            let address = format!("0x{}", hex::encode(&pubkey_hash[12..]));

            let valid = address.to_lowercase() == expected_signer.to_lowercase();

            VerificationResult {
                valid,
                recovered_address: Some(address),
                expected_address: expected_signer.to_string(),
                error: if !valid {
                    Some("Recovered address does not match claimed signer".to_string())
                } else {
                    None
                },
            }
        }
        Err(e) => VerificationResult {
            valid: false,
            recovered_address: None,
            expected_address: expected_signer.to_string(),
            error: Some(format!("Recovery failed: {}", e)),
        },
    }
}
