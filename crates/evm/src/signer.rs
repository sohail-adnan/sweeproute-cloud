//! Pure-Rust secp256k1 EIP-712 recoverable signer (works natively and on Cloudflare Workers WASM).
//!
//! In production, plug an AWS KMS / Azure Key Vault implementation into the `PolicySigner` trait
//! from `sweeproute-core`; use `LocalSecp256k1Signer` for dev, tests, or isolated secret-injected runners.

use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use sweeproute_core::{CoreError, PolicySigner};

use crate::{format_eip55, keccak256, parse_bytes32};

pub struct LocalSecp256k1Signer {
    signing_key: SigningKey,
    address: [u8; 20],
}

impl LocalSecp256k1Signer {
    pub fn from_hex_key(private_key_hex: &str) -> Result<Self, String> {
        let bytes = parse_bytes32(private_key_hex)?;
        Self::from_bytes(&bytes)
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, String> {
        let signing_key = SigningKey::from_slice(bytes)
            .map_err(|e| format!("invalid secp256k1 signing key: {e}"))?;
        let verifying_key = VerifyingKey::from(&signing_key);
        let uncompressed = verifying_key.to_encoded_point(false);
        // Ethereum address = last 20 bytes of keccak256(uncompressed_pubkey[1..65])
        let hash = keccak256(&uncompressed.as_bytes()[1..]);
        let mut address = [0u8; 20];
        address.copy_from_slice(&hash[12..32]);
        Ok(Self {
            signing_key,
            address,
        })
    }

    pub fn address(&self) -> [u8; 20] {
        self.address
    }

    pub fn address_eip55(&self) -> String {
        format_eip55(&self.address)
    }

    /// Signs a 32-byte EIP-712 digest and returns 65-byte Ethereum `(r || s || v)` where `v` is 27 or 28.
    pub fn sign_prehash_recoverable(&self, digest: &[u8; 32]) -> Result<[u8; 65], String> {
        let (sig, rec_id): (Signature, RecoveryId) = self
            .signing_key
            .sign_prehash_recoverable(digest)
            .map_err(|e| format!("signing failed: {e}"))?;
        let mut out = [0u8; 65];
        out[0..64].copy_from_slice(&sig.to_bytes());
        out[64] = rec_id.to_byte() + 27;
        Ok(out)
    }
}

impl PolicySigner for LocalSecp256k1Signer {
    fn sign_digest(&self, digest: &[u8; 32]) -> Result<Vec<u8>, CoreError> {
        self.sign_prehash_recoverable(digest)
            .map(|b| b.to_vec())
            .map_err(CoreError::InvalidInteger)
    }
}

/// Recovers the 20-byte Ethereum address from a 32-byte digest and 65-byte `(r || s || v)` signature.
pub fn recover_signer_address(digest: &[u8; 32], signature: &[u8]) -> Result<[u8; 20], String> {
    if signature.len() != 65 {
        return Err(format!("expected 65-byte signature, got {}", signature.len()));
    }
    let sig = Signature::from_slice(&signature[0..64])
        .map_err(|e| format!("invalid signature bytes: {e}"))?;
    let v = match signature[64] {
        27 | 28 => signature[64] - 27,
        0 | 1 => signature[64],
        other => return Err(format!("invalid recovery id v={other}")),
    };
    let rec_id = RecoveryId::from_byte(v).ok_or_else(|| "invalid recovery id".to_string())?;
    let vk = VerifyingKey::recover_from_prehash(digest, &sig, rec_id)
        .map_err(|e| format!("recovery failed: {e}"))?;
    let uncompressed = vk.to_encoded_point(false);
    let hash = keccak256(&uncompressed.as_bytes()[1..]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hash_fee_policy_digest, parse_address, FeePolicyRaw, ZERO_ADDRESS};

    #[test]
    fn signs_and_recovers_foundry_anvil_key_0x_a11ce() {
        // Same key used in SweepFactory.t.sol (`signerKey = 0xA11CE`)
        let pk = "0x00000000000000000000000000000000000000000000000000000000000a11ce";
        let signer = LocalSecp256k1Signer::from_hex_key(pk).unwrap();
        let factory = parse_address("0x1111111111111111111111111111111111111111").unwrap();
        let op = parse_address("0x00000000000000000000000000000000000009E2").unwrap();
        let policy = FeePolicyRaw {
            recipient: ZERO_ADDRESS,
            flat_fee_usd_micros: 500_000,
            platform_fee_bps: 50,
            operator_fee_bps: 200,
            epoch: 0,
            valid_until: 1_800_000_000,
            signature: Vec::new(),
        };

        let digest = hash_fee_policy_digest(84532, &factory, &op, &policy);
        let sig = signer.sign_prehash_recoverable(&digest).unwrap();
        assert!(sig[64] == 27 || sig[64] == 28);

        let recovered = recover_signer_address(&digest, &sig).unwrap();
        assert_eq!(recovered, signer.address());
    }
}
