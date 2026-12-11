# WeightForge Roadmap (Stages 0–6), SLOs & Risk Register

## 1. Product North Star Metrics & Production SLOs

- **Zero Single-Hub Dependency**: 100% of Tier-1 catalog models downloadable when Hugging Face and the primary Registry are simulated offline.
- **Cryptographic Integrity**: 0 corrupted bytes ever promoted to local CAS; malicious peer/mirror detected and isolated in `< 2 s` from first tampered 64 KiB Bao chunk.
- **Time-to-First-Verified-Model**: `< 90 s` from installing `weightforge` to pulling, verifying, and serving a small GGUF model locally.
- **Production SLOs (Stage 6)**:
  - Federated Registry availability: `99.95%` (`100%` critical reads with IPFS/cache fallback).
  - Manifest resolution latency (`GET /v1/models/{ns}/{name}/releases/{ver}`): `p95 < 80 ms`, `p99 < 200 ms`.
  - Local BLAKE3 verification throughput: `>= 2.0 GB/s` on NVMe; resume overhead `<= 1 chunk` per active shard after `SIGKILL`.

## 2. Stage Dependency Graph

```mermaid
flowchart LR
    S0["Stage 0: Foundation, Schemas, Crypto Spec & Monorepo"]
    S1["Stage 1: Core Registry + Basic CLI (HF + BT)"]
    S2["Stage 2: Multi-Source, Auto-Seed, Runtimes & SDKs"]
    S3["Stage 3: Web Dashboard & UX"]
    S4["Stage 4: Mirrors, PoA, Federation & Air-Gapped"]
    S5["Stage 5: Compliance, EU AI Act & Enterprise"]
    S6["Stage 6: Observability, Chaos, Docs & Launch"]

    S0 --> S1
    S1 --> S2
    S1 --> S3
    S2 --> S3
    S2 --> S4
    S3 --> S5
    S4 --> S5
    S4 --> S6
    S5 --> S6
```

## 3. Detailed Stage Breakdown

| Stage | Objectives | Key Deliverables | Exit Gate | Dependencies |
| :--- | :--- | :--- | :--- | :--- |
| **Stage 0** | Technical foundation & contracts | Rust workspace, 5 Draft 2020-12 JSON Schemas, `wf-sig/v1` spec, `openapi.v1.yaml`, golden vectors, ADRs 001–006, `docker-compose.dev.yml`, CI. | `cargo test --workspace`, `clippy -D warnings`, `fmt --check`, `docker compose config` all green. | None |
| **Stage 1** | Core Registry + Basic CLI | `wf-crypto` keygen/sign/verify, `wf-storage` (CAS + SQLite resume), `wf-registry` (Axum + Postgres + IPFS pin), `wf-transport` (HF + `librqbit` BT/WebSeed), `wf-cli` (`keygen`, `init`, `sign`, `publish`, `pull`, `verify`, `inspect`, `search`). | End-to-end verified multi-shard pull from HF & BT; corrupted chunk rejected; `SIGKILL` resume verified; >80% coverage in core/crypto. | Stage 0 |
| **Stage 2** | Multi-Source + Integrations + SDKs | ModelScope, IPFS Trustless Gateway, HTTP Mirrors, S3, Git LFS; adaptive scorer + mid-shard failover; `weightforge daemon` (auto-seed); Ollama, vLLM, llama.cpp, Transformers; `weightforge serve` (OpenAI API); Python (PyO3) & TS (NAPI-RS) SDKs. | Automatic failover when HF drops mid-download; `weightforge serve` passes `/v1/chat/completions`; Python SDK loads model into Transformers/vLLM. | Stage 1 |
| **Stage 3** | Web Dashboard & UX | Next.js App Router + OpenAPI-typed client: faceted explorer, trust/provenance inspector, license restriction matrix, mirror health map, local library (`weightforge ui`), publish wizard. | Lighthouse Perf/A11y >= 90; Playwright E2E flows green. | Stages 1–2 |
| **Stage 4** | Advanced Resilience & Mirrors | `weightforge-mirror` daemon; randomized BLAKE3 Proof-of-Availability (PoA); mirror ranking; federated Merkle Log sync + IPNS + optional Arweave; `weightforge bundle export/import` air-gapped mode; 10Gbps+ tuning. | 3-mirror simulation (honest/slow/corrupt): PoA bans corrupt mirror and ranks honest first; full air-gapped offline pull verified. | Stage 2 |
| **Stage 5** | Compliance, Security & Enterprise | License restriction extractor (MAU, MaaS, AUP, synthetic data); anti-pickle warnings; EU AI Act Art. 53 & CycloneDX ML-BOM export; `enterprise/` (OIDC/SAML SSO, RBAC, OPA/CEL policies, audit logs, private mirror fleet); signed denylist; `cargo-fuzz` hardening. | Signed EU AI Act + ML-BOM report generated; enterprise policy blocks pickle/disallowed license; 0 crashes after 24h fuzzing. | Stages 3–4 |
| **Stage 6** | Polish, Observability, Docs & Launch | OpenTelemetry + Grafana + SLO alerts; k6 load tests + chaos engineering; SRE runbooks; full docs portal; multi-platform packaging (Cargo/Homebrew/Docker/PyPI/npm) & OSS launch. | Load test meets `p95 < 80 ms` SLO; hub-outage chaos drill passed; reproducible signed releases. | Stages 4–5 |

## 4. Risk Register

| Risk | Impact | Mitigation |
| :--- | :---: | :--- |
| Cross-language JSON canonicalization drift | Critical | Strict RFC 8785 (JCS) + shared `spec/vectors/` CI suite + PyO3/NAPI-RS bindings over Rust core. |
| Cold-start upstream lab signing adoption | High | Honest 3-tier trust model (`VERIFIED_PUBLISHER` vs `COMMUNITY_ARCHIVE N/M`). |
| BitTorrent v2 (BEP 52) edge cases in `librqbit` | Medium | `SourceTransport` trait abstraction + WebSeeds (BEP 19) + HTTP mirrors; optional `libtorrent` flag in Stage 4. |
| PoA proxy-on-demand spoofing | High | Unpredictable random offset + nonce challenges + tight RTT timing + BLAKE3 Bao proofs. |
| Legal/content takedown liability | Critical | Federated independent operators + transparent signed hash Denylist + proactive license metadata. |
