use crate::CryptoError;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};

/// Ed25519 signing keypair wrapper (supports deterministic seed construction for reproducible tests).
pub struct SigningKeypair {
    signing_key: SigningKey,
}

/// Ed25519 public verification key with derived WeightForge `keyid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyRef {
    verifying_key: VerifyingKey,
    key_id: String,
}

impl SigningKeypair {
    /// Constructs an Ed25519 keypair from a 32-byte secret seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        Self { signing_key }
    }

    pub fn public_key(&self) -> PublicKeyRef {
        PublicKeyRef::from_verifying_key(self.signing_key.verifying_key())
    }

    pub fn key_id(&self) -> String {
        self.public_key().key_id().to_string()
    }

    pub(crate) fn sign_raw(&self, message: &[u8]) -> Signature {
        self.signing_key.sign(message)
    }
}

impl PublicKeyRef {
    pub fn from_verifying_key(verifying_key: VerifyingKey) -> Self {
        let key_id = derive_ed25519_key_id(verifying_key.as_bytes());
        Self {
            verifying_key,
            key_id,
        }
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, CryptoError> {
        let verifying_key = VerifyingKey::from_bytes(&bytes)
            .map_err(|e| CryptoError::InvalidPublicKey(e.to_string()))?;
        Ok(Self::from_verifying_key(verifying_key))
    }

    pub fn from_base64(encoded: &str) -> Result<Self, CryptoError> {
        let raw = B64.decode(encoded.trim())?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength(v.len()))?;
        Self::from_bytes(arr)
    }

    pub fn to_base64(&self) -> String {
        B64.encode(self.verifying_key.as_bytes())
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub(crate) fn verify_raw(&self, message: &[u8], sig: &Signature) -> bool {
        self.verifying_key.verify(message, sig).is_ok()
    }
}

/// Derives `wfkey:ed25519:<32-hex>` from the first 16 bytes (128 bits) of `BLAKE3(pubkey_bytes)`.
pub fn derive_ed25519_key_id(pubkey_bytes: &[u8; 32]) -> String {
    let hash = blake3::hash(pubkey_bytes);
    let prefix = hex::encode(&hash.as_bytes()[..16]);
    format!("wfkey:ed25519:{prefix}")
}
