//! Enterprise SSO (EdDSA JWT) verification and Role-Based Access Control (RBAC).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("malformed JWT: {0}")]
    MalformedToken(String),
    #[error("unsupported JWT algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("invalid JWT signature")]
    InvalidSignature,
    #[error("JWT expired at {0}")]
    Expired(i64),
    #[error("JWT not yet valid until {0}")]
    NotYetValid(i64),
    #[error("JWT audience mismatch: expected '{expected}', got '{actual}'")]
    AudienceMismatch { expected: String, actual: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnterpriseRole {
    Admin,
    ComplianceOfficer,
    Approver,
    Publisher,
    Reader,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    ApproveModel,
    ManagePolicies,
    PublishRelease,
    ManageMirrors,
    ReadAuditLog,
    PullModel,
}

pub fn has_permission(role: EnterpriseRole, perm: Permission) -> bool {
    match role {
        EnterpriseRole::Admin => true,
        EnterpriseRole::ComplianceOfficer => matches!(
            perm,
            Permission::ApproveModel
                | Permission::ManagePolicies
                | Permission::ReadAuditLog
                | Permission::PullModel
        ),
        EnterpriseRole::Approver => matches!(
            perm,
            Permission::ApproveModel | Permission::ReadAuditLog | Permission::PullModel
        ),
        EnterpriseRole::Publisher => {
            matches!(perm, Permission::PublishRelease | Permission::PullModel)
        }
        EnterpriseRole::Reader => matches!(perm, Permission::PullModel),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsoClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub email: String,
    pub roles: Vec<EnterpriseRole>,
    pub nbf: i64,
    pub exp: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct JwtHeader {
    alg: String,
    typ: String,
}

/// Issues a standard RFC 8037 EdDSA JWT (`header.payload.signature`).
pub fn issue_eddsa_jwt(claims: &SsoClaims, signing_seed: [u8; 32]) -> String {
    let header = JwtHeader {
        alg: "EdDSA".to_string(),
        typ: "JWT".to_string(),
    };
    let h_b64 = B64URL.encode(serde_json::to_vec(&header).expect("header json"));
    let p_b64 = B64URL.encode(serde_json::to_vec(claims).expect("claims json"));
    let signing_input = format!("{h_b64}.{p_b64}");

    let sk = SigningKey::from_bytes(&signing_seed);
    let sig = sk.sign(signing_input.as_bytes());
    let s_b64 = B64URL.encode(sig.to_bytes());
    format!("{signing_input}.{s_b64}")
}

/// Verifies an EdDSA JWT against trusted IdP public keys, audience, and timestamp window.
pub fn verify_eddsa_jwt(
    token: &str,
    trusted_verifying_keys: &[VerifyingKey],
    expected_aud: &str,
    now: DateTime<Utc>,
) -> Result<SsoClaims, AuthError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(AuthError::MalformedToken("expected 3 segments".to_string()));
    }

    let header_bytes = B64URL
        .decode(parts[0])
        .map_err(|e| AuthError::MalformedToken(e.to_string()))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|e| AuthError::MalformedToken(e.to_string()))?;
    if header.alg != "EdDSA" {
        return Err(AuthError::UnsupportedAlgorithm(header.alg));
    }

    let sig_bytes = B64URL
        .decode(parts[2])
        .map_err(|e| AuthError::MalformedToken(e.to_string()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| AuthError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    let signing_input = format!("{}.{}", parts[0], parts[1]);

    let sig_ok = trusted_verifying_keys
        .iter()
        .any(|vk| vk.verify(signing_input.as_bytes(), &sig).is_ok());
    if !sig_ok {
        return Err(AuthError::InvalidSignature);
    }

    let payload_bytes = B64URL
        .decode(parts[1])
        .map_err(|e| AuthError::MalformedToken(e.to_string()))?;
    let claims: SsoClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| AuthError::MalformedToken(e.to_string()))?;

    let now_ts = now.timestamp();
    if claims.exp <= now_ts {
        return Err(AuthError::Expired(claims.exp));
    }
    if claims.nbf > now_ts {
        return Err(AuthError::NotYetValid(claims.nbf));
    }
    if claims.aud != expected_aud {
        return Err(AuthError::AudienceMismatch {
            expected: expected_aud.to_string(),
            actual: claims.aud,
        });
    }

    Ok(claims)
}
