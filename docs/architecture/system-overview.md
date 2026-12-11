# WeightForge System Architecture Overview

## 1. Federated Topology & Plane Separation

WeightForge separates the **Client & Runtime Plane**, **Federated Metadata & Trust Plane**, and **Multi-Source Data Plane** so that no single centralized hub is ever a single point of failure.

```mermaid
flowchart TB
    subgraph Clients["Client & Runtime Plane"]
        CLI["weightforge CLI / Daemon"]
        SDK["SDKs (Python PyO3 / TypeScript NAPI-RS)"]
        WEB["Web Dashboard (Next.js)"]
        RT["Runtimes: Ollama / vLLM / llama.cpp / Transformers"]
        CAS[("Local Verified CAS + SQLite")]
        CLI --> CAS
        SDK --> CAS
        WEB --> CLI
        CAS -. "Hardlink / Serve OpenAI API" .-> RT
    end

    subgraph Control["Federated Metadata & Trust Plane"]
        REG1["Registry Node Primary"]
        REG2["Federated / Enterprise Registry"]
        TLOG["Transparency Log (Merkle Append-Only)"]
        IPFS_M[("IPFS Metadata Pinning")]
        ARW[("Arweave Archival (Optional)")]
        DB1[("PostgreSQL 17 + Valkey 8")]
        REG1 --> DB1
        REG1 --> TLOG
        REG1 --> IPFS_M
        REG1 -. "Optional Anchor" .-> ARW
        REG2 <--> |"Signed Log Sync + Checkpoints"| REG1
        REG2 <--> IPFS_M
    end

    subgraph Data["Multi-Source Data Plane"]
        HF["Hugging Face / ModelScope / Git LFS"]
        BT["BitTorrent Swarm + WebSeeds (librqbit)"]
        MIR["Community & Private Mirrors (HTTP Range / S3)"]
        IPFS_D["IPFS Trustless Gateways"]
        POA["Mirror Coordinator & PoA Verifier"]
        POA --> |"Random BLAKE3 Chunk Challenges"| MIR
        POA --> REG1
    end

    CLI <--> |"1. Resolve Manifest + Verify DSSE"| REG1
    CLI -. "Federated Failover" .-> REG2
    CLI -. "Hub-Free Fallback" .-> IPFS_M
    CLI <--> |"2. Parallel Verified Chunks"| HF
    CLI <--> |"2. P2P Pieces + WebSeeds"| BT
    CLI <--> |"2. Ranked Mirrors"| MIR
    CLI <--> |"2. Verified Blocks"| IPFS_D
```

## 2. Verified Pull Sequence

```mermaid
sequenceDiagram
    autonumber
    actor Dev as Developer / CI
    participant CLI as weightforge CLI
    participant Reg as Registry / Federation / IPFS
    participant Orch as Multi-Source Orchestrator
    participant Src as Sources (Mirrors / BT / HF / IPFS)
    participant CAS as Local Verified CAS

    Dev->>CLI: weightforge pull org/model:1.0.0
    CLI->>Reg: Resolve ref -> Manifest (JCS) + DSSE Envelope + SourceBundle
    CLI->>CLI: Canonicalize (RFC 8785) & compute manifest_digest (BLAKE3)
    CLI->>CLI: Verify DSSE sigs, Trust Roots, Revocations & Denylist
    CLI->>CLI: Evaluate Policy (license restrictions & pickle safety)
    CLI->>Orch: Plan shard downloads (skip blobs already in CAS)
    loop Parallel per Shard / Chunk (Resumable Bitmap)
        Orch->>Src: Request byte-ranges / BT pieces (scored by speed & PoA)
        Src-->>Orch: Stream chunk + Bao proof
        Orch->>Orch: Verify chunk digest immediately (64 KiB)
        alt Corrupted / Tampered Chunk
            Orch->>Orch: Ban source & failover mid-shard
        end
    end
    Orch->>CAS: Final dual-hash verify (BLAKE3 + SHA-256) & atomic commit
    CLI-->>Dev: Verified model ready (+ optional auto-seed)
```

## 3. Three-Tier Trust State Machine

```mermaid
stateDiagram-v2
    [*] --> ResolveManifest
    ResolveManifest --> CheckDenylist: Schema & Digest Valid
    CheckDenylist --> Blocked: Matches Active Signed Denylist
    CheckDenylist --> VerifySigs: Allowed

    VerifySigs --> PublisherVerified: Valid Upstream Publisher Sig (TUF / OIDC)
    VerifySigs --> ArchivistQuorum: Quorum >= N Independent Archivist Sigs
    VerifySigs --> Unverified: No Trusted Signature

    PublisherVerified --> PolicyCheck: "[VERIFIED PUBLISHER]"
    ArchivistQuorum --> PolicyCheck: "[ARCHIVED - N/M WITNESSES]"
    Unverified --> Blocked: Rejected by Default

    PolicyCheck --> VerifiedDownload: License & Format Safety Pass
    PolicyCheck --> Blocked: Policy Violation (Pickle / License)
    VerifiedDownload --> [*]
```
