"""Zero-friction drop-in hook for `huggingface_hub` (`transformers`, `diffusers`, `vllm`).

Usage:
    import weightforge

    # Route huggingface_hub downloads through WeightForge verified CAS/mirrors,
    # falling back to upstream Hugging Face only for unregistered repos:
    weightforge.patch_huggingface(registry_url="https://registry.internal:8080")

    # Or enforce strict enterprise / air-gapped verified-only mode:
    weightforge.patch_huggingface(
        registry_url="https://registry.internal:8080",
        fallback_to_hf=False,
    )
"""

from __future__ import annotations

import importlib
import os
import shutil
import sys
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any, Iterator

from .client import ModelNotFoundError, WeightForgeClient, WeightForgeError

_SECURITY_ERROR_MARKERS = (
    "tamper",
    "hash mismatch",
    "digest mismatch",
    "signature",
    "unverified",
    "unsafe_pickle",
    "unsafe pickle",
    "denylist",
    "http 451",
    "451",
    "unavailable for legal reasons",
    "integrity verification failed",
)


class SecurityPolicyError(WeightForgeError):
    """Raised when a model fails cryptographic verification, denylist, or format safety checks.

    Unlike `ModelNotFoundError`, security errors NEVER silently fall back to upstream Hugging Face,
    even when `fallback_to_hf=True`.
    """


@dataclass
class HfHookConfig:
    client: WeightForgeClient | None = None
    cache_dir: Path | None = None
    fallback_to_hf: bool = True
    allow_unverified: bool = False
    allow_unsafe_pickle: bool = False
    repo_map: dict[str, str] | None = None


@dataclass
class _PatchState:
    config: HfHookConfig
    client: WeightForgeClient
    cache_dir: Path
    snapshot_cache: dict[str, Path]
    originals: list[tuple[ModuleType, str, Any]]


_ACTIVE_STATE: _PatchState | None = None


def _is_security_error(msg: str) -> bool:
    lower = msg.lower()
    return any(marker in lower for marker in _SECURITY_ERROR_MARKERS)


def _classify_cli_error(exc: WeightForgeError) -> WeightForgeError:
    msg = str(exc)
    if _is_security_error(msg):
        return SecurityPolicyError(msg, status_code=exc.status_code)
    lower = msg.lower()
    if exc.status_code == 404 or "not found" in lower or "http 404" in lower:
        return ModelNotFoundError(msg, status_code=404)
    return exc


def _resolve_reference(
    repo_id: str,
    revision: str | None,
    config: HfHookConfig,
    client: WeightForgeClient,
) -> str:
    if config.repo_map and repo_id in config.repo_map:
        return config.repo_map[repo_id]

    parts = repo_id.split("/")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise ModelNotFoundError(
            f"repo_id '{repo_id}' is not a valid 'namespace/name' WeightForge identifier",
            status_code=404,
        )
    namespace, name = parts

    if revision and revision not in ("main", "HEAD"):
        if revision.startswith("blake3:") or "." in revision:
            return f"{namespace}/{name}:{revision}"

    detail = client.get_model(namespace, name)
    releases = detail.get("releases") or []
    if not releases:
        raise ModelNotFoundError(
            f"model '{namespace}/{name}' has no published releases in WeightForge Registry",
            status_code=404,
        )
    latest_version = releases[0]["version"]
    return f"{namespace}/{name}:{latest_version}"


def _link_or_copy(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists() or dst.is_symlink():
        dst.unlink()
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)


def _materialize_local_dir(snapshot_dir: Path, local_dir: Path) -> Path:
    local_dir.mkdir(parents=True, exist_ok=True)
    for item in snapshot_dir.rglob("*"):
        if item.is_file():
            rel = item.relative_to(snapshot_dir)
            _link_or_copy(item, local_dir / rel)
    return local_dir


def _ensure_verified_snapshot(
    repo_id: str,
    revision: str | None,
    state: _PatchState,
) -> Path:
    ref = _resolve_reference(repo_id, revision, state.config, state.client)
    cached = state.snapshot_cache.get(ref)
    if cached is not None and cached.is_dir():
        return cached

    try:
        state.client.pull(
            ref,
            allow_unverified=state.config.allow_unverified,
            allow_unsafe_pickle=state.config.allow_unsafe_pickle,
        )
        export_res = state.client.export("huggingface", ref, state.cache_dir)
    except WeightForgeError as exc:
        raise _classify_cli_error(exc) from exc

    snapshot_dir = Path(export_res["output_dir"])
    state.snapshot_cache[ref] = snapshot_dir
    return snapshot_dir


def is_huggingface_patched() -> bool:
    """Returns True if the WeightForge drop-in hook is currently active."""
    return _ACTIVE_STATE is not None


def unpatch_huggingface() -> None:
    """Restores all patched `huggingface_hub` functions to their original implementations."""
    global _ACTIVE_STATE
    if _ACTIVE_STATE is None:
        return
    for mod, attr, original in reversed(_ACTIVE_STATE.originals):
        setattr(mod, attr, original)
    _ACTIVE_STATE = None


def patch_huggingface(
    *,
    client: WeightForgeClient | None = None,
    registry_url: str | None = None,
    home: str | Path | None = None,
    cli_bin: str | Path = "weightforge",
    cache_dir: str | Path | None = None,
    fallback_to_hf: bool = True,
    allow_unverified: bool = False,
    allow_unsafe_pickle: bool = False,
    repo_map: dict[str, str] | None = None,
    module: ModuleType | None = None,
) -> HfHookConfig:
    """Transparently routes `huggingface_hub` downloads through WeightForge verified CAS/mirrors.

    Patches `snapshot_download` and `hf_hub_download` on `huggingface_hub` (and loaded submodules).
    Local filesystem paths pass straight through. Security/integrity/denylist errors ALWAYS fail
    closed and raise `SecurityPolicyError` without falling back to upstream Hugging Face.
    """
    global _ACTIVE_STATE
    if _ACTIVE_STATE is not None:
        unpatch_huggingface()

    wf_client = client or WeightForgeClient(
        registry_url=registry_url,
        home=home,
        cli_bin=cli_bin,
    )
    resolved_cache = (
        Path(cache_dir)
        if cache_dir is not None
        else (
            wf_client.home / "hf-hook-cache"
            if wf_client.home is not None
            else Path.home() / ".weightforge" / "hf-hook-cache"
        )
    )
    resolved_cache.mkdir(parents=True, exist_ok=True)

    config = HfHookConfig(
        client=wf_client,
        cache_dir=resolved_cache,
        fallback_to_hf=fallback_to_hf,
        allow_unverified=allow_unverified,
        allow_unsafe_pickle=allow_unsafe_pickle,
        repo_map=dict(repo_map) if repo_map else None,
    )

    target_mod = (
        module
        if module is not None
        else sys.modules.get("huggingface_hub") or importlib.import_module("huggingface_hub")
    )

    orig_snapshot = getattr(target_mod, "snapshot_download", None)
    orig_file_dl = getattr(target_mod, "hf_hub_download", None)

    state = _PatchState(
        config=config,
        client=wf_client,
        cache_dir=resolved_cache,
        snapshot_cache={},
        originals=[],
    )

    def wrapped_snapshot_download(
        repo_id: str,
        *args: Any,
        revision: str | None = None,
        local_dir: str | Path | None = None,
        **kwargs: Any,
    ) -> str:
        if Path(str(repo_id)).exists():
            if orig_snapshot is not None:
                return orig_snapshot(
                    repo_id, *args, revision=revision, local_dir=local_dir, **kwargs
                )
            return str(repo_id)

        try:
            snapshot_dir = _ensure_verified_snapshot(repo_id, revision, state)
            if local_dir is not None:
                return str(_materialize_local_dir(snapshot_dir, Path(local_dir)))
            return str(snapshot_dir)
        except SecurityPolicyError:
            raise
        except ModelNotFoundError:
            if config.fallback_to_hf and orig_snapshot is not None:
                return orig_snapshot(
                    repo_id, *args, revision=revision, local_dir=local_dir, **kwargs
                )
            raise

    def wrapped_hf_hub_download(
        repo_id: str,
        filename: str,
        *args: Any,
        subfolder: str | None = None,
        revision: str | None = None,
        local_dir: str | Path | None = None,
        **kwargs: Any,
    ) -> str:
        if Path(str(repo_id)).exists():
            if orig_file_dl is not None:
                return orig_file_dl(
                    repo_id,
                    filename,
                    *args,
                    subfolder=subfolder,
                    revision=revision,
                    local_dir=local_dir,
                    **kwargs,
                )
            rel = Path(subfolder) / filename if subfolder else Path(filename)
            return str(Path(repo_id) / rel)

        rel = Path(subfolder) / filename if subfolder else Path(filename)
        if rel.is_absolute() or ".." in rel.parts:
            raise SecurityPolicyError(f"invalid artifact path traversal rejected: '{rel}'")

        try:
            snapshot_dir = _ensure_verified_snapshot(repo_id, revision, state)
            candidate = snapshot_dir / rel
            if not candidate.is_file():
                raise ModelNotFoundError(
                    f"artifact '{rel}' not found in verified WeightForge snapshot for '{repo_id}'",
                    status_code=404,
                )
            if local_dir is not None:
                dest = Path(local_dir) / rel
                _link_or_copy(candidate, dest)
                return str(dest)
            return str(candidate)
        except SecurityPolicyError:
            raise
        except ModelNotFoundError:
            if config.fallback_to_hf and orig_file_dl is not None:
                return orig_file_dl(
                    repo_id,
                    filename,
                    *args,
                    subfolder=subfolder,
                    revision=revision,
                    local_dir=local_dir,
                    **kwargs,
                )
            raise

    def _patch_attr(mod: ModuleType, attr: str, replacement: Any) -> None:
        if hasattr(mod, attr):
            state.originals.append((mod, attr, getattr(mod, attr)))
            setattr(mod, attr, replacement)

    if orig_snapshot is not None:
        _patch_attr(target_mod, "snapshot_download", wrapped_snapshot_download)
    if orig_file_dl is not None:
        _patch_attr(target_mod, "hf_hub_download", wrapped_hf_hub_download)

    if module is None:
        file_dl_sub = sys.modules.get("huggingface_hub.file_download")
        if file_dl_sub is not None and orig_file_dl is not None:
            _patch_attr(file_dl_sub, "hf_hub_download", wrapped_hf_hub_download)
        snap_sub = sys.modules.get("huggingface_hub._snapshot_download")
        if snap_sub is not None and orig_snapshot is not None:
            _patch_attr(snap_sub, "snapshot_download", wrapped_snapshot_download)

    _ACTIVE_STATE = state
    return config


@contextmanager
def huggingface_patched(**kwargs: Any) -> Iterator[HfHookConfig]:
    """Context manager that enables `patch_huggingface(...)` and cleanly unpatches on exit."""
    cfg = patch_huggingface(**kwargs)
    try:
        yield cfg
    finally:
        unpatch_huggingface()
