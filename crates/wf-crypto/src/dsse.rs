use crate::{CryptoError, PublicKeyRef, SigningKeypair};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::Signature;
use serde::Serialize;
use wf_schema::{DsseEnvelopeV1, DsseSignature, jcs};

/// DSSE v1 Pre-Authentication Encoding (PAE):
/// `"DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload`
pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let header = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
    out
}

/// Canonicalizes `value` with RFC 8785 (JCS) and signs it inside a DSSE v1 envelope.
pub fn sign_jcs<T: Serialize>(
    payload_type: &str,
    value: &T,
    key: &SigningKeypair,
) -> Result<DsseEnvelopeV1, CryptoError> {
    let canonical = jcs::to_canonical_bytes(value)?;
    let signing_input = pae(payload_type, &canonical);
    let sig = key.sign_raw(&signing_input);

    Ok(DsseEnvelopeV1 {
        payload_type: payload_type.to_string(),
        payload: B64.encode(&canonical),
        signatures: vec![DsseSignature {
            keyid: key.key_id(),
            sig: B64.encode(sig.to_bytes()),
            cert_chain_pem: None,
        }],
    })
}

/// Appends an additional Ed25519 signature to an existing DSSE v1 envelope (multi-signature support).
pub fn add_signature(
    envelope: &mut DsseEnvelopeV1,
    key: &SigningKeypair,
) -> Result<(), CryptoError> {
    let payload_bytes = decode_payload(envelope)?;
    let signing_input = pae(&envelope.payload_type, &payload_bytes);
    let sig = key.sign_raw(&signing_input);

    envelope.signatures.push(DsseSignature {
        keyid: key.key_id(),
        sig: B64.encode(sig.to_bytes()),
        cert_chain_pem: None,
    });
    Ok(())
}

/// Decodes the raw canonical payload bytes from a DSSE envelope.
pub fn decode_payload(envelope: &DsseEnvelopeV1) -> Result<Vec<u8>, CryptoError> {
    Ok(B64.decode(envelope.payload.trim())?)
}

/// Verifies a DSSE v1 envelope against an expected `payloadType` and set of trusted Ed25519 keys.
///
/// Returns the list of trusted `keyid`s whose signatures cryptographically verified.
/// Fails closed if `payloadType` mismatches, there are no signatures, or zero trusted keys verify.
pub fn verify_envelope(
    envelope: &DsseEnvelopeV1,
    expected_payload_type: &str,
    trusted_keys: &[PublicKeyRef],
) -> Result<Vec<String>, CryptoError> {
    if envelope.payload_type != expected_payload_type {
        return Err(CryptoError::PayloadTypeMismatch {
            expected: expected_payload_type.to_string(),
            actual: envelope.payload_type.clone(),
        });
    }
    if envelope.signatures.is_empty() {
        return Err(CryptoError::NoSignatures);
    }

    let payload_bytes = decode_payload(envelope)?;
    let signing_input = pae(&envelope.payload_type, &payload_bytes);

    let mut verified_key_ids = Vec::new();

    for entry in &envelope.signatures {
        let Some(trusted) = trusted_keys.iter().find(|k| k.key_id() == entry.keyid) else {
            continue;
        };
        let sig_bytes = B64.decode(entry.sig.trim())?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|v: Vec<u8>| CryptoError::InvalidSignatureLength(v.len()))?;
        let sig = Signature::from_bytes(&sig_arr);
        if trusted.verify_raw(&signing_input, &sig)
            && !verified_key_ids.iter().any(|id| id == &entry.keyid)
        {
            verified_key_ids.push(entry.keyid.clone());
        }
    }

    if verified_key_ids.is_empty() {
        return Err(CryptoError::VerificationFailed);
    }

    Ok(verified_key_ids)
}
