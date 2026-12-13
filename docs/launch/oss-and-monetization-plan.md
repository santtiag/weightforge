# WeightForge Open-Core Launch & Monetization Plan

## 1. Strategic Positioning

WeightForge is positioned as **The Open-Weight AI Model Supply Chain Resilience & Compliance Layer** (*"Sigstore + JFrog Artifactory + EU AI Act Compliance for AI Weights"*).

| Competitor / Category | Their Focus | WeightForge Differentiation |
| :--- | :--- | :--- |
| **Hugging Face / ModelScope** | Centralized social hub & model hosting | WeightForge is hub-agnostic: adds independent cryptographic provenance, multi-source failover, private mirrors, and offline air-gap resilience so teams have zero single-vendor lock-in. |
| **PirateFace (`pirateface.co`)** | Activist/hobbyist BitTorrent archive for MIT/Apache-2.0 HF models | Corporate-ready transports (HTTPS/S3/private mirrors/air-gap `.wf.tar`—no mandatory UDP BitTorrent), publisher DSSE signatures, full coverage of Llama/Gemma/Qwen/Mistral licenses, EU AI Act Art. 53 & CycloneDX ML-BOM, Proof-of-Availability SLAs, and enterprise SSO/RBAC/audit. |
| **Generic Artifact Registries (Artifactory/Harbor)** | Container/package binaries | Purpose-built for 10GB–700GB AI weights: BLAKE3 streaming chunk verification, `unsafe_pickle` blocking, AI license clause analysis, 5 AI runtime zero-copy exporters, and 1-line `huggingface_hub` drop-in hook. |

---

## 2. Open-Core Boundary (ADR-006)

- **100% Apache-2.0 Core (`crates/`, `sdks/`, `web/`, `spec/`)**:
  - Full cryptographic protocol (`wf-sig/v1`), CLI (`weightforge` / `wf`), all 7 transports, local CAS, 5 runtime exporters, `weightforge serve`, Python SDK + `huggingface_hub` hook, TypeScript SDK, federated `weightforge-registry`, community `weightforge-mirror` with PoA, base Web Dashboard, EU AI Act & CycloneDX report generator, and Prometheus `/metrics`.
- **Commercial Enterprise (`enterprise/wf-enterprise/`)**:
  - SSO/OIDC EdDSA JWT & granular RBAC.
  - Organization-wide Policy & Internal Approval Engine (enforce verified publishers, block `unsafe_pickle`, mandate EU AI Act summaries, license allowlists/denylists).
  - Tamper-evident BLAKE3 hash-chained Audit Log with signed DSSE compliance exports (SOC 2 / ISO 27001 / EU AI Act audits).
  - Air-gapped fleet delta synchronization & private mirror SLA coordination.

---

## 3. Commercial Tiers

| Tier | Target Audience | Key Included Capabilities | Suggested Pricing |
| :--- | :--- | :--- | :--- |
| **Community (OSS)** | Individual devs, researchers, OSS labs | Full Apache-2.0 CLI, SDKs (`patch_huggingface`), self-hosted Registry & Mirror, EU AI Act / CycloneDX reports | **Free (Apache-2.0)** |
| **Team / Pro** | AI startups & MLOps teams (5–50 seats) | Managed private mirror cache, SSO/OIDC, shared policy rules, compliance report retention, priority support | **$49 / seat / month** (or per-TB mirror egress) |
| **Enterprise / Air-Gap** | Banks, healthcare, defense, EU regulated orgs | Self-hosted `wf-enterprise`, RBAC & approval workflows, BLAKE3 hash-chained audit logs, air-gapped fleet delta sync, custom SLA & dedicated TAM | **Custom annual contract** (starting ~$25k–$50k/yr) |

---

## 4. Packaging, Distribution & Launch Checklist

### Release Artifacts (`v0.1.0`)
- [x] **CI/CD**: Unified 6-job GitHub Actions pipeline covering Rust Core, Enterprise, Python SDK (live E2E + `hf_hook`), TypeScript SDK, Next.js Web Dashboard, Observability JSON, and automated Open-Core boundary enforcement.
- [x] **Containers**: Multi-stage production Dockerfiles (`deploy/Dockerfile.registry`, `deploy/Dockerfile.mirror`) ready for GHCR (`ghcr.io/weightforge/registry:0.1.0`, `ghcr.io/weightforge/mirror:0.1.0`).
- [ ] **Binary Releases**: Cross-compiled GitHub Releases (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`) + Homebrew tap (`brew install weightforge/tap/weightforge`).
- [ ] **SDK Publishing**: `weightforge` on PyPI (`pip install weightforge`) and `@weightforge/sdk` on npm.

### Launch Week Playbook
1. **Day 1 (Show HN / DevSecOps & MLOps)**: Publish benchmark + technical post *"Why We Built Sigstore + Artifactory for Open-Weight AI (and a 1-Line `huggingface_hub` Drop-In Hook)"*.
2. **Day 2 (EU AI Act & Compliance)**: Publish practical guide generating CycloneDX ML-BOMs and Art. 53 readiness reports for Llama 3.3 and Qwen 2.5 in CI.
3. **Day 3 (Enterprise Design Partners)**: Onboard 5–10 regulated ML teams needing private mirrors, `unsafe_pickle` blocking, and air-gapped `.wf.tar` workflows.
