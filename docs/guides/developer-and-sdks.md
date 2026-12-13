# WeightForge Developer & SDK Guide

This guide explains the Rust workspace architecture, Python & TypeScript SDKs, the `huggingface_hub` drop-in hook, and how to extend WeightForge with custom transports.

---

## 1. Rust Workspace Crate Map (Apache-2.0)

| Crate | Responsibility |
| :--- | :--- |
| `wf-schema` | Formal Rust structs for `ModelManifestV1`, `SourceBundleV1`, `NamespaceTrustDocV1`, `AttestationV1`, `DenylistV1`, `DsseEnvelopeV1`, RFC 8785 JCS canonicalization, and path-traversal invariants |
| `wf-crypto` | Ed25519 keygen/signing/verification, DSSE PAE, streaming dual `BLAKE3`+`SHA-256` digests, `NamespaceTrustDoc` trust-window checks, O(1) seek Proof-of-Availability & chunk Merkle trees |
| `wf-storage` | Local content-addressed store (CAS) backed by SQLite (`sqlx`), atomic staging, zero-copy hardlink materialization, GC, and air-gapped `.wf.tar` bundles |
| `wf-transport` | Pluggable `SourceTransport` trait, 7 concrete adapters (HF, ModelScope, BitTorrent/`librqbit`, IPFS, HTTP Mirror, S3, Git LFS), `SourceScoreboard`, striped parallel HTTP Range downloads, and local seeder |
| `wf-core` | High-level orchestration: 5 runtime exporters, OpenAI-compatible `serve`, EU AI Act & CycloneDX ML-BOM compliance engine, license clause analyzer, and reputation scoring |
| `wf-registry` | Axum federated Registry server (PostgreSQL 17 + SQLite backends), IPFS metadata pinning, BLAKE3 Merkle Transparency Log, peer federation sync, mirror directory, signed denylist (HTTP 451), and Prometheus `/metrics` |
| `wf-mirror` | Community & Enterprise mirror node daemon (`weightforge-mirror`), CAS HTTP Range server, O(1) PoA responder/verifier, selective replicator, and Prometheus `/metrics` |
| `wf-cli` | Multi-binary CLI (`weightforge` & `wf`) |

Isolated commercial package (`enterprise/wf-enterprise/`, excluded from root workspace):
- `auth.rs` (EdDSA JWT + RBAC), `policy.rs` (`EnterprisePolicy` + `ApprovalStore`), `audit.rs` (BLAKE3 hash-chained immutable audit log + DSSE export), `sync.rs` (air-gapped fleet delta planner).

---

## 2. Python SDK & `huggingface_hub` Drop-In Hook

The Python SDK (`sdks/python/src/weightforge/`) has **zero third-party runtime dependencies** and bridges the Registry HTTP API with the native Rust CLI CAS.

### How `patch_huggingface()` Works

1. Patches `snapshot_download` and `hf_hub_download` on `huggingface_hub` (and loaded submodules `file_download` / `_snapshot_download`).
2. Local filesystem paths (`Path(repo_id).exists()`) pass through untouched.
3. Remote `repo_id`s are resolved via `repo_map` -> explicit `revision` -> Registry `GET /v1/models/{ns}/{name}` latest release.
4. Executes `weightforge pull` (verifying Ed25519 DSSE signature + BLAKE3/SHA-256 digests) and `weightforge export huggingface` (zero-copy hardlinks into standard HF cache layout).
5. **Fail-Closed Security Guarantee**:
   - `ModelNotFoundError` (HTTP 404 / unregistered model) falls back to upstream Hugging Face **only** when `fallback_to_hf=True`.
   - `SecurityPolicyError` (signature mismatch, hash tamper, HTTP 451 denylist, `unsafe_pickle`, path traversal) **ALWAYS raises immediately** and never silently falls back to upstream Hugging Face.

---

## 3. TypeScript SDK

Located in `sdks/typescript/` (zero external runtime dependencies, Node 22+ native Ed25519 `node:crypto`):

```ts
import { WeightForgeClient, canonicalJcsString, verifyDsseEd25519 } from "./sdks/typescript/src/index.ts";

const client = new WeightForgeClient({ registryUrl: "http://127.0.0.1:8080" });
const models = await client.search({ q: "qwen", safeOnly: true });
```

---

## 4. Implementing a Custom `SourceTransport`

To add a new enterprise artifact backend (e.g., Artifactory, OCI/ORAS, GCS):
1. Implement `wf_transport::SourceTransport` (`async fn download_artifact(...)`).
2. Stream bytes into the staging file while returning `DownloadOutcome`; `wf-storage` automatically enforces streaming `BLAKE3` + `SHA-256` verification before committing to CAS.
3. Register the variant in `SourceLocator` (`wf-schema`) and `TransportRegistry` (`wf-transport`).
