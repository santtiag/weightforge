use crate::{CryptoError, PublicKeyRef, verify_envelope};
use chrono::{DateTime, Utc};
use wf_schema::{
    DsseEnvelopeV1, KeyAlgorithm, NamespaceTrustDocV1, PAYLOAD_TYPE_MANIFEST,
    PAYLOAD_TYPE_NAMESPACE_TRUST, TrustKeyEntry,
};

fn collect_active_ed25519_keys(
    entries: &[TrustKeyEntry],
    revoked_ids: &[String],
    now: DateTime<Utc>,
) -> Result<Vec<PublicKeyRef>, CryptoError> {
    let mut keys = Vec::new();
    for entry in entries {
        if entry.algorithm != KeyAlgorithm::Ed25519 {
            continue;
        }
        if revoked_ids.iter().any(|r| r == &entry.key_id) {
            continue;
        }
        if now < entry.not_before || now > entry.not_after {
            continue;
        }
        let pubkey = PublicKeyRef::from_base64(&entry.public_key_b64)?;
        if pubkey.key_id() != entry.key_id {
            continue;
        }
        keys.push(pubkey);
    }
    Ok(keys)
}

/// Verifies a DSSE-signed `ModelManifest` envelope against an active `NamespaceTrustDocV1`.
///
/// Enforces:
/// - `trust_doc.validate()`
/// - `trust_doc.expires_at > now`
/// - Signer key is active (`not_before <= now <= not_after`) and not in `revoked_key_ids`
/// - Valid Ed25519 DSSE signature with `PAYLOAD_TYPE_MANIFEST`
pub fn verify_manifest_with_trust_doc(
    envelope: &DsseEnvelopeV1,
    trust_doc: &NamespaceTrustDocV1,
    now: DateTime<Utc>,
) -> Result<Vec<String>, CryptoError> {
    trust_doc.validate()?;
    if trust_doc.expires_at <= now {
        return Err(CryptoError::TrustDocExpired(
            trust_doc.expires_at.to_rfc3339(),
        ));
    }
    let active_keys =
        collect_active_ed25519_keys(&trust_doc.publisher_keys, &trust_doc.revoked_key_ids, now)?;
    if active_keys.is_empty() {
        return Err(CryptoError::NoActiveTrustedKeys);
    }
    verify_envelope(envelope, PAYLOAD_TYPE_MANIFEST, &active_keys)
}

/// Verifies a DSSE-signed `NamespaceTrustDocV1` envelope against the active `root_keys`
/// of an authorizing trust document (or self-signed root keys on bootstrap version 1).
pub fn verify_trust_doc_with_roots(
    envelope: &DsseEnvelopeV1,
    authorizing_doc: &NamespaceTrustDocV1,
    now: DateTime<Utc>,
) -> Result<Vec<String>, CryptoError> {
    authorizing_doc.validate()?;
    let active_roots = collect_active_ed25519_keys(
        &authorizing_doc.root_keys,
        &authorizing_doc.revoked_key_ids,
        now,
    )?;
    if active_roots.is_empty() {
        return Err(CryptoError::NoActiveTrustedKeys);
    }
    verify_envelope(envelope, PAYLOAD_TYPE_NAMESPACE_TRUST, &active_roots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SigningKeypair, sign_jcs};
    use chrono::Duration;
    use wf_schema::{NAMESPACE_TRUST_SCHEMA_VERSION, TrustKeyEntry};

    fn make_entry(
        kp: &SigningKeypair,
        not_before: DateTime<Utc>,
        not_after: DateTime<Utc>,
    ) -> TrustKeyEntry {
        let pk = kp.public_key();
        TrustKeyEntry {
            key_id: pk.key_id().to_string(),
            algorithm: KeyAlgorithm::Ed25519,
            public_key_b64: pk.to_base64(),
            not_before,
            not_after,
        }
    }

    #[test]
    fn trust_doc_enforces_active_window_revocation_and_expiry() {
        let now = Utc::now();
        let root_kp = SigningKeypair::from_seed([0x11; 32]);
        let pub_kp = SigningKeypair::from_seed([0x22; 32]);

        let envelope = sign_jcs(
            PAYLOAD_TYPE_MANIFEST,
            &serde_json::json!({"ok": true}),
            &pub_kp,
        )
        .expect("sign");

        let mut doc = NamespaceTrustDocV1 {
            schema_version: NAMESPACE_TRUST_SCHEMA_VERSION.to_string(),
            namespace: "acme".to_string(),
            version: 1,
            updated_at: now - Duration::hours(1),
            expires_at: now + Duration::days(30),
            root_keys: vec![make_entry(
                &root_kp,
                now - Duration::days(1),
                now + Duration::days(365),
            )],
            publisher_keys: vec![make_entry(
                &pub_kp,
                now - Duration::days(1),
                now + Duration::days(30),
            )],
            revoked_key_ids: vec![],
        };

        // Valid
        let verified = verify_manifest_with_trust_doc(&envelope, &doc, now).expect("valid");
        assert_eq!(verified, vec![pub_kp.key_id()]);

        // Revoked key fails closed
        doc.revoked_key_ids.push(pub_kp.key_id());
        let err = verify_manifest_with_trust_doc(&envelope, &doc, now).expect_err("revoked");
        assert!(matches!(err, CryptoError::NoActiveTrustedKeys));
        doc.revoked_key_ids.clear();

        // Expired publisher key fails
        doc.publisher_keys[0].not_after = now - Duration::seconds(1);
        let err = verify_manifest_with_trust_doc(&envelope, &doc, now).expect_err("expired key");
        assert!(matches!(err, CryptoError::NoActiveTrustedKeys));

        // Expired trust doc fails
        doc.publisher_keys[0].not_after = now + Duration::days(30);
        doc.expires_at = now - Duration::seconds(1);
        let err = verify_manifest_with_trust_doc(&envelope, &doc, now).expect_err("expired doc");
        assert!(matches!(err, CryptoError::TrustDocExpired(_)));
    }
}
