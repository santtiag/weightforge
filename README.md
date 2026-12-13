# WeightForge — The Open-Weight AI Model Supply Chain Resilience & Compliance Layer

**WeightForge** is *"Sigstore + JFrog Artifactory + EU AI Act Compliance for AI Weights"*. It is an open-core, federated supply chain security, multi-source distribution, and governance platform that guarantees developers, ML teams, and regulated enterprises can discover, cryptographically verify, mirror, audit, and serve open-weight AI models—even during upstream hub outages, takedowns, or air-gapped deployments.

Unlike consumer P2P torrent archives limited to MIT/Apache-2.0 hobbies, WeightForge is engineered for **production MLOps, DevSecOps, and regulated enterprises**: corporate-friendly HTTPS/S3/private-mirror transports, publisher-signed cryptographic provenance, automated license & EU AI Act Art. 53 compliance, Proof-of-Availability SLAs, and zero-rewrite `huggingface_hub` drop-in adoption.

---

## Core Capabilities

- **Cryptographic Provenance & Integrity**: RFC 8785 JCS canonicalization, DSSE Ed25519 envelopes, dual `BLAKE3` + `SHA-256` verification, `NamespaceTrustDoc` key rotation/revocation, federated BLAKE3 Merkle Transparency Log, and `unsafe_pickle` format blocking.
- **Multi-Source Resilient Distribution**: 7 pluggable transports (`Hugging Face`, `ModelScope`, `S3`, `HTTP Mirrors`, `Git LFS`, `IPFS`, `BitTorrent + BEP-19 WebSeeds`), adaptive source scoring & corruption bans, parallel striped HTTP Range downloads, selective `--shards`, and offline air-gapped `.wf.tar` bundles.
- **Zero-Friction Ecosystem Adoption**:
  - **1-Line `huggingface_hub` Drop-In Hook**: `weightforge.patch_huggingface()` transparently routes existing `transformers`, `diffusers`, and `vLLM` code through verified WeightForge mirrors/CAS with strict enterprise fail-closed security.
  - **5 Zero-Copy Runtime Exporters**: `ollama`, `vllm`, `llamacpp`, `huggingface`, and `lmstudio` via hardlinked local CAS, plus an OpenAI-compatible `weightforge serve` endpoint.
  - **Web Dashboard (`weightforge ui`)**: Next.js 15 interface for model discovery, trust & license matrices, local library verification, mirror PoA health, and guided publishing.
- **Compliance & Governance**: Automated license restriction analyzer (e.g., Llama 700M MAU, non-commercial, AUP, synthetic data clauses), EU AI Act Art. 53 readiness reports, CycloneDX ML-BOM export, and signed HTTP 451 denylists.
- **Production Observability & Mirrors**: `weightforge-mirror` nodes with O(1) seek **Proof-of-Availability (PoA)**, Prometheus `/metrics` exposition, structured JSON logs, Grafana dashboards, and SLO alerts.
- **Strict Open-Core Boundary (ADR-006)**: Everything in `crates/`, `sdks/`, `web/`, and `spec/` is **Apache-2.0**. Commercial enterprise extensions (SSO/OIDC EdDSA JWT, RBAC, Policy & Approval Engine, BLAKE3 hash-chained immutable audit log, air-gapped fleet delta sync) live strictly isolated in `enterprise/wf-enterprise/`.

---

## Architecture Overview

```mermaid
flowchart LR
    DEV["CLI / Python SDK (hf_hook) / TS SDK / Web UI"] <--> REG["Federated Registry + Transparency Log + /metrics"]
    DEV <--> DATA["7 Transports: Private Mirrors / S3 / HF / ModelScope / Git LFS / IPFS / BT"]
    REG <--> MIRROR["weightforge-mirror Nodes (CAS + O(1) PoA + /metrics)"]
    DEV --> CAS[("Local Verified CAS (BLAKE3 + SHA-256)")]
    CAS -. "Zero-Copy Hardlinks / Serve / .wf.tar" .-> RT["Ollama / vLLM / llama.cpp / Transformers / LM Studio"]
    REG -. "Air-Gap / Governance" .-> ENT["wf-enterprise (SSO, RBAC, Policy, Hash-Chained Audit)"]
```

---

## Quickstart

### 1. CLI & Local Registry

```bash
# Build core binaries (Apache-2.0)
cargo build --release --bin weightforge --bin weightforge-registry --bin weightforge-mirror

# Start a federated registry node (SQLite for local dev, PostgreSQL 17 for prod)
weightforge-registry --bind 127.0.0.1:8080 --log-format pretty

# Generate publisher Ed25519 keys, sign, publish, and pull with mandatory verification
weightforge keygen --out pub.key.json --namespace acme --trust-out trust.env.json
weightforge init ./my-model --namespace acme --name llm-7b --version 1.0.0 --out manifest.json
weightforge sign manifest.json --key pub.key.json --out manifest.env.json
weightforge publish manifest.env.json --trust trust.env.json
weightforge pull acme/llm-7b:1.0.0 --concurrency 4
weightforge verify acme/llm-7b:1.0.0

# Export compliance reports (EU AI Act Art. 53 & CycloneDX ML-BOM)
weightforge compliance report spec/vectors/manifest_valid_safetensors.json --format eu-ai-act
weightforge compliance report spec/vectors/manifest_valid_gguf.json --format cyclonedx
```

### 2. Zero-Rewrite Python Adoption (`huggingface_hub` Drop-In Hook)

```python
import weightforge

# Strict enterprise mode: all transformers / diffusers / vllm downloads MUST come
# from verified WeightForge mirrors/CAS (set fallback_to_hf=True to allow upstream HF fallback
# for unregistered models; security/denylist/tamper errors ALWAYS fail closed).
weightforge.patch_huggingface(
    registry_url="http://127.0.0.1:8080",
    fallback_to_hf=False,
)

from transformers import AutoModelForCausalLM
model = AutoModelForCausalLM.from_pretrained("acme/llm-7b")
```

---

## Repository Layout

| Path | License | Purpose |
| :--- | :--- | :--- |
| `crates/` | Apache-2.0 | Unified Rust workspace (`wf-schema`, `wf-crypto`, `wf-core`, `wf-storage`, `wf-transport`, `wf-registry`, `wf-mirror`, `wf-cli`) |
| `spec/` | Apache-2.0 | JSON Schemas (Draft 2020-12), `wf-sig/v1` protocol spec, OpenAPI 3.1 contract, deterministic golden vectors |
| `sdks/python/` | Apache-2.0 | Python SDK, RFC 8785 JCS verifier, runtime helpers, and `huggingface_hub` drop-in hook |
| `sdks/typescript/` | Apache-2.0 | Zero-dependency TypeScript SDK with native Ed25519 DSSE & JCS verification |
| `web/` | Apache-2.0 | Next.js 15 + React 19 + Tailwind CSS v4 Web Dashboard |
| `deploy/` | Apache-2.0 | Dev Docker Compose, production Dockerfiles, Prometheus/Grafana/SLO alerts |
| `docs/` | Apache-2.0 | ADRs (`001`–`006`), User Guide, Developer/SDK Guide, SRE Runbooks, OSS Launch Plan |
| `enterprise/` | Commercial | Isolated `wf-enterprise` crate (SSO/OIDC EdDSA, RBAC, Policy Engine, Hash-Chained Audit Log, Air-Gap Delta Sync) |

---

## Documentation

- [User & CLI Guide](docs/guides/user-guide.md)
- [Developer & SDK Guide](docs/guides/developer-and-sdks.md)
- [SRE Operations & Incident Runbooks](docs/operations/sre-and-runbooks.md)
- [Open-Core Launch & Monetization Plan](docs/launch/oss-and-monetization-plan.md)
- [System Architecture](docs/architecture/system-overview.md) & [ADRs](docs/adr/001-tech-stack-and-monorepo.md)
