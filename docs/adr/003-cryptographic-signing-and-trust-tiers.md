# ADR-003: Cryptographic Signing (`wf-sig/v1`) and Three-Tier Trust Model

- **Status**: Accepted
- **Date**: 2026-12-11

## Context

WeightForge must guarantee cryptographic integrity and provenance without inventing custom cryptography, while honestly addressing the cold-start reality that upstream AI labs will not all sign WeightForge manifests on day one.

## Decision

1. Canonicalize all signed JSON documents with **RFC 8785 (JCS)**.
2. Wrap canonical payloads in **OpenSSF DSSE v1** envelopes using Pre-Authentication Encoding (`PAE`) for domain separation and native multi-signature support.
3. Require **Ed25519 (RFC 8032)** as the primary signature algorithm, with **ECDSA P-256** supported for keyless **Sigstore/Fulcio OIDC** CI/CD signing.
4. Manage namespace keys via a TUF-lite `NamespaceTrustDoc` (offline root keys, delegated time-bounded publisher keys, monotonic version, explicit revocation list) backed by an append-only Merkle **Transparency Log**.
5. Surface three explicit trust tiers to users:
   - **`VERIFIED_PUBLISHER`**: Valid signature from the upstream namespace key / OIDC identity.
   - **`COMMUNITY_ARCHIVE (N/M WITNESSES)`**: Quorum of `N` independent trusted archivists signing `archivist_witness` attestations over the same upstream revision and digests.
   - **`UNVERIFIED`**: Rejected by default (requires `--allow-unverified`, forbidden in enterprise policy mode).

## Consequences

- **Positive**: Immediate cryptographic integrity on day one for archived open-weight models without misleading users about upstream authorship; smooth upgrade path to native lab signing.
- **Trade-off**: Clients must maintain a trust root bundle (embedded + updateable via TUF).
