# ADR-004: Dual Hashing Strategy (BLAKE3 + Bao Streaming + SHA-256)

- **Status**: Accepted
- **Date**: 2026-12-11

## Context

AI model shards routinely exceed 5–50 GB per file. Verifying a 70 GB model only after downloading all bytes wastes bandwidth and allows malicious peers/mirrors to execute resource-exhaustion attacks. Meanwhile, existing hubs (Hugging Face LFS, OCI, Ollama) standardize on SHA-256.

## Decision

1. Every artifact in `ModelManifest` MUST carry both **`blake3`** (64-hex) and **`sha256`** (64-hex).
2. Artifacts SHOULD carry **`blake3_bao_root`** (with `bao_chunk_group_log = 6`, i.e., 64 KiB verified chunks) so the downloader can verify byte ranges on the fly and ban corrupted sources within seconds.
3. Local Content-Addressable Storage (CAS) keys blobs by `blake3` digest, enabling instant deduplication across quantizations/fine-tunes and zero-copy hardlink/reflink materialization.

## Consequences

- **Positive**: Saturates NVMe speeds (4–10+ GB/s via SIMD BLAKE3), immediate bad-peer detection, and 100% interoperability with SHA-256 ecosystems.
- **Trade-off**: Publishers compute both BLAKE3 and SHA-256 once at manifest creation time (streamed in a single file pass).
