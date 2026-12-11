use crate::CryptoError;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const KEYFILE_SCHEMA_VERSION: &str = "weightforge.keyfile/v1";

/// Serializable on-disk representation of an Ed25519 signing keypair (`0600` on Unix).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyFileV1 {
    pub schema_version: String,
    pub algorithm: String,
    pub key_id: String,
    pub public_key_b64: String,
    pub seed_b64: String,
}

/// Ed25519 signing keypair wrapper.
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
    /// Generates a fresh Ed25519 keypair from the operating system CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| CryptoError::Rng(e.to_string()))?;
        Ok(Self::from_seed(seed))
    }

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

    pub fn to_keyfile(&self) -> KeyFileV1 {
        let pubkey = self.public_key();
        KeyFileV1 {
            schema_version: KEYFILE_SCHEMA_VERSION.to_string(),
            algorithm: "ed25519".to_string(),
            key_id: pubkey.key_id().to_string(),
            public_key_b64: pubkey.to_base64(),
            seed_b64: B64.encode(self.signing_key.to_bytes()),
        }
    }

    pub fn from_keyfile(file: &KeyFileV1) -> Result<Self, CryptoError> {
        if file.schema_version != KEYFILE_SCHEMA_VERSION {
            return Err(CryptoError::InvalidKeyFile(format!(
                "unsupported schema_version '{}'",
                file.schema_version
            )));
        }
        if file.algorithm != "ed25519" {
            return Err(CryptoError::InvalidKeyFile(format!(
                "unsupported algorithm '{}'",
                file.algorithm
            )));
        }
        let raw_seed = B64.decode(file.seed_b64.trim())?;
        let seed: [u8; 32] = raw_seed
            .try_into()
            .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength(v.len()))?;
        let keypair = Self::from_seed(seed);
        if keypair.key_id() != file.key_id {
            return Err(CryptoError::InvalidKeyFile(
                "key_id does not match derived public key".to_string(),
            ));
        }
        Ok(keypair)
    }

    /// Saves the keypair to `path` with restricted `0600` permissions on Unix.
    pub fn save_to_path(&self, path: &Path) -> Result<(), CryptoError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_string_pretty(&self.to_keyfile())? + "\n";
        std::fs::write(path, json)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    /// Loads a keypair from a `KeyFileV1` JSON file.
    pub fn load_from_path(path: &Path) -> Result<Self, CryptoError> {
        let raw = std::fs::read_to_string(path)?;
        let keyfile: KeyFileV1 = serde_json::from_str(&raw)?;
        Self::from_keyfile(&keyfile)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_save_and_load_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("publisher.key.json");
        let kp = SigningKeypair::generate().expect("keygen");
        kp.save_to_path(&path).expect("save");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = SigningKeypair::load_from_path(&path).expect("load");
        assert_eq!(loaded.key_id(), kp.key_id());
        assert_eq!(loaded.public_key().to_base64(), kp.public_key().to_base64());
    }
}
