# WeightForge User & CLI Guide

This guide covers daily workflows for ML engineers, researchers, and DevSecOps teams using the `weightforge` (alias `wf`) CLI and Web Dashboard.

---

## 1. Publisher Workflow: Keygen, Init, Sign & Publish

Every model release in WeightForge is backed by an immutable RFC 8785 JCS manifest signed inside a DSSE Ed25519 envelope.

```bash
# 1. Generate a publisher Ed25519 keypair (0600 permissions) and initial NamespaceTrustDoc
weightforge keygen \
  --out ~/.weightforge/keys/acme.key.json \
  --namespace acme \
  --trust-out acme-trust.env.json

# 2. Scan a local model directory and compute dual BLAKE3 + SHA-256 digests
weightforge init ./llama-3.3-70b \
  --namespace acme \
  --name llama-3.3-70b \
  --version 1.0.0 \
  --out manifest.json

# 3. Sign the canonical manifest into a DSSE envelope
weightforge sign manifest.json \
  --key ~/.weightforge/keys/acme.key.json \
  --out manifest.env.json

# 4. Publish trust document + signed release to the Registry
weightforge --registry http://127.0.0.1:8080 publish manifest.env.json \
  --trust acme-trust.env.json
```

---

## 2. Discovering, Pulling & Verifying Models

```bash
# Search the Registry (filtering out unsafe pickle formats)
weightforge search "llama" --safe-only

# Inspect manifest metadata, trust tier, and license flags
weightforge inspect acme/llama-3.3-70b:1.0.0

# Multi-source parallel pull with automatic failover, hash verification, and auto-seeding
weightforge pull acme/llama-3.3-70b:1.0.0 --concurrency 4 --auto-seed

# Selective shard download (e.g., only tokenizer + config + Q4_K_M GGUF)
weightforge pull qwen/qwen2.5-7b-instruct:1.0.0 --shards "*.json" --shards "*q4_k_m.gguf"

# Re-verify local CAS integrity against the signed manifest at any time
weightforge verify acme/llama-3.3-70b:1.0.0

# List or garbage-collect unreferenced blobs
weightforge list
weightforge rm acme/llama-3.3-70b:1.0.0
```

---

## 3. Exporting to AI Runtimes & Local OpenAI-Compatible Serving

WeightForge exports verified weights using **zero-copy hardlinks** from the local CAS:

```bash
weightforge export ollama qwen/qwen2.5-7b-instruct:1.0.0 --out ./exports/ollama
weightforge export vllm acme/llama-3.3-70b:1.0.0 --out ./exports/vllm
weightforge export llamacpp qwen/qwen2.5-7b-instruct:1.0.0 --out ./exports/llamacpp
weightforge export huggingface acme/llama-3.3-70b:1.0.0 --out ./exports/hf-cache
weightforge export lmstudio qwen/qwen2.5-7b-instruct:1.0.0 --out ./exports/lmstudio

# Start a local OpenAI-compatible HTTP server (/v1/models, /v1/chat/completions)
weightforge serve acme/llama-3.3-70b:1.0.0 --bind 127.0.0.1:8000
```

---

## 4. Offline & Air-Gapped Bundles (`.wf.tar`)

Transfer verified models across air-gapped networks with full offline Ed25519 signature verification:

```bash
# Export self-contained bundle (manifest DSSE + trust doc + verified CAS blobs)
weightforge bundle export acme/llama-3.3-70b:1.0.0 --out acme-llama-1.0.0.wf.tar

# On the air-gapped host (zero network access required):
weightforge bundle import acme-llama-1.0.0.wf.tar
```

---

## 5. License Analysis, EU AI Act & CycloneDX ML-BOM

```bash
# Generate EU AI Act Art. 53 compliance readiness report
weightforge compliance report spec/vectors/manifest_valid_safetensors.json --format eu-ai-act

# Export CycloneDX ML-BOM with dual SHA-256 + BLAKE3 hashes
weightforge compliance report spec/vectors/manifest_valid_gguf.json --format cyclonedx --out ml-bom.json

# Sign the compliance report as a verifiable DSSE attestation
weightforge compliance report manifest.json --format eu-ai-act --sign-key pub.key.json --out report.env.json

# Analyze raw license text for commercial thresholds, AUP, and synthetic-data clauses
weightforge compliance analyze-license ./LICENSE
```

---

## 6. Local Daemon & Web Dashboard

```bash
# Start local auto-seeding & library API daemon
weightforge daemon --bind 127.0.0.1:8787

# Launch Web Dashboard pointing at the Registry + local daemon
weightforge ui --registry http://127.0.0.1:8080 --daemon http://127.0.0.1:8787
```
