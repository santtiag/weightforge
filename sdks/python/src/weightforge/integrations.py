"""Ecosystem runtime helpers for Hugging Face Transformers, vLLM, and Ollama."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .client import WeightForgeClient


def hydrate_hf_cache(
    reference: str,
    out_dir: str | Path,
    *,
    client: WeightForgeClient | None = None,
    pull_if_missing: bool = True,
    allow_unverified: bool = False,
) -> Path:
    """Ensures `reference` is verified locally and hydrates a zero-copy Hugging Face offline cache snapshot.

    Returns the verified snapshot directory ready for:
        `AutoModelForCausalLM.from_pretrained(snapshot_dir, local_files_only=True)`
    """
    wf = client or WeightForgeClient()
    if pull_if_missing:
        wf.pull(reference, allow_unverified=allow_unverified)
    res = wf.export("huggingface", reference, out_dir)
    return Path(res["output_dir"])


def vllm_engine_args(
    reference: str,
    out_dir: str | Path,
    *,
    client: WeightForgeClient | None = None,
    pull_if_missing: bool = True,
    allow_unverified: bool = False,
) -> dict[str, Any]:
    """Returns verified local model arguments ready for `vllm.LLM(**args)` or `vllm serve`."""
    wf = client or WeightForgeClient()
    if pull_if_missing:
        wf.pull(reference, allow_unverified=allow_unverified)
    res = wf.export("vllm", reference, out_dir)
    return {
        "model": res["output_dir"],
        "served_model_name": res["model_ref"],
        "manifest_digest": res["manifest_digest"],
        "trust_remote_code": False,
    }


def export_ollama_modelfile(
    reference: str,
    out_dir: str | Path,
    *,
    client: WeightForgeClient | None = None,
    pull_if_missing: bool = True,
    allow_unverified: bool = False,
) -> Path:
    """Exports a verified GGUF model and generates an Ollama `Modelfile` in `out_dir`."""
    wf = client or WeightForgeClient()
    if pull_if_missing:
        wf.pull(reference, allow_unverified=allow_unverified)
    res = wf.export("ollama", reference, out_dir)
    return Path(res["output_dir"]) / "Modelfile"
