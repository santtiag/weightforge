# ADR-002: Immutable Release Manifests vs. Mutable Source Bundles

- **Status**: Accepted
- **Date**: 2026-12-11

## Context

Model weight hosting locations change over time: centralized hubs deprecate repos or gate access, BitTorrent trackers rotate, S3 buckets migrate, and community mirrors join or leave the network. Embedding source URLs inside the publisher-signed release manifest would force re-signing and break content-addressed digests whenever mirrors change.

## Decision

Strictly separate two independently signed schemas:
1. **`ModelManifest` (`weightforge.manifest/v1`)**: Strictly immutable. Contains model identity, semantic version, exact artifact list with digests (`blake3`, `sha256`, optional `blake3_bao_root` and `ipfs_cidv1`), architecture metadata, provenance, license, and EU AI Act compliance fields. Content-addressed by `manifest_digest = blake3(JCS(manifest))`.
2. **`SourceBundle` (`weightforge.sources/v1`)**: Mutable/replaceable and linked by `manifest_digest`. Advertises Hugging Face, ModelScope, BitTorrent/WebSeeds, IPFS, HTTP Mirrors, S3, and Git LFS locators.

## Consequences

- **Positive**: A model signed today retains the exact same `manifest_digest` and publisher signature indefinitely, even if every original hub disappears and weights migrate across mirrors/P2P networks.
- **Trade-off**: Resolution requires fetching both the `ModelManifest` envelope and one or more `SourceBundle` records (served together or cached cleanly by `manifest_digest`).
