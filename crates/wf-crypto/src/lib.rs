pub mod digest;
pub mod dsse;
pub mod error;
pub mod keys;
pub mod trust;

pub use digest::{
    DualDigest, blake3_hex, dual_digest, hash_file_dual, manifest_digest, sha256_hex,
    verify_file_dual,
};
pub use dsse::{add_signature, decode_payload, pae, sign_jcs, verify_envelope};
pub use error::CryptoError;
pub use keys::{KEYFILE_SCHEMA_VERSION, KeyFileV1, PublicKeyRef, SigningKeypair};
pub use trust::{verify_manifest_with_trust_doc, verify_trust_doc_with_roots};
