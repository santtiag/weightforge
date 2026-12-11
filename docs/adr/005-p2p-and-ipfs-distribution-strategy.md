# ADR-005: P2P (`librqbit` + WebSeeds) and IPFS Distribution Strategy

- **Status**: Accepted
- **Date**: 2026-12-11

## Context

WeightForge must distribute large model weights across P2P swarms, IPFS, and HTTP mirrors while keeping the CLI a clean, single-binary cross-platform build without fragile C++ FFI dependencies in early stages.

## Decision

1. Abstract all download backends behind a pluggable `SourceTransport` trait in `wf-transport`.
2. Use **`librqbit`** (pure Rust async/Tokio) as the default BitTorrent engine in Stages 1–2, leveraging **HTTP WebSeeds (BEP 19)** so HTTP mirrors and S3 buckets seamlessly feed BitTorrent peers.
3. Integrate **IPFS** via **Trustless Gateways (IPIP-402 CAR/raw verified blocks)** and optional local Kubo daemon pinning, avoiding embedding a heavy IPFS node inside every CLI invocation.
4. Keep metadata persistence lightweight: pin signed JSON manifests (10–100 KB) on IPFS and optionally anchor permanent snapshots on Arweave (never storing multi-GB weights on Arweave).
5. Preserve an optional feature-flagged escape hatch for `libtorrent-rasterbar` in Stage 4 if pure BitTorrent v2 hybrid swarms (BEP 52) prove necessary at scale.

## Consequences

- **Positive**: Fast, clean cross-compilation for Linux/macOS/Windows; unified HTTP+P2P swarming via WebSeeds; resilient metadata discovery via IPFS.
- **Trade-off**: `librqbit` BEP 52 edge cases must be monitored and mitigated by multi-source HTTP/mirror failover.
