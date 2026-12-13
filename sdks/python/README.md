# WeightForge Python SDK

Zero-dependency Python SDK bridging the WeightForge Federated Registry HTTP API and native Rust CLI (`weightforge`) verified CAS, plus a **1-line drop-in hook for `huggingface_hub`**.

## Quickstart: Zero-Rewrite `huggingface_hub` Hook

Route existing `transformers`, `diffusers`, `sentence-transformers`, and `vLLM` workloads through verified WeightForge mirrors and local CAS without changing model-loading code:

```python
import weightforge

# Hybrid mode (default): verified WeightForge first, fallback to upstream HF for unregistered models.
# Security/tamper/HTTP 451 denylist/unsafe_pickle errors ALWAYS fail closed (never fall back).
weightforge.patch_huggingface(registry_url="http://127.0.0.1:8080")

# Strict enterprise / air-gapped mode (blocks all unregistered upstream HF pulls):
with weightforge.huggingface_patched(
    registry_url="https://registry.internal:8080",
    fallback_to_hf=False,
    repo_map={"meta-llama/Llama-3.3-70B-Instruct": "meta/llama-3.3-70b-instruct:1.0.0"},
):
    from huggingface_hub import snapshot_download
    model_dir = snapshot_download("meta-llama/Llama-3.3-70B-Instruct")
```

## Direct Client & Runtime Helpers

```python
from weightforge import WeightForgeClient, hydrate_hf_cache, vllm_engine_args, export_ollama_modelfile

client = WeightForgeClient(registry_url="http://127.0.0.1:8080")
results = client.search(query="qwen", safe_only=True)
client.pull("qwen/qwen2.5-7b-instruct:1.0.0", concurrency=4)

snapshot_dir = hydrate_hf_cache("qwen/qwen2.5-7b-instruct:1.0.0", "./hf-cache", client=client)
vllm_kwargs = vllm_engine_args("qwen/qwen2.5-7b-instruct:1.0.0", "./vllm-model", client=client)
modelfile = export_ollama_modelfile("qwen/qwen2.5-7b-instruct:1.0.0", "./ollama-out", client=client)
```

## Running Tests

```bash
cargo build --bin weightforge --bin weightforge-registry
PYTHONPATH=sdks/python/src python3 -m unittest discover -s sdks/python/tests -v
```
