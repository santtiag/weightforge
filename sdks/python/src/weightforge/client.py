"""WeightForge Python client bridging the federated Registry HTTP API and native Rust CLI core."""

from __future__ import annotations

import json
import os
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


class WeightForgeError(RuntimeError):
    """Raised when a Registry API call or native weightforge CLI operation fails."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class ModelNotFoundError(WeightForgeError):
    """Raised when a requested model or release does not exist in the WeightForge Registry."""


class WeightForgeClient:
    """Client for interacting with a WeightForge Registry and local verified CAS."""

    def __init__(
        self,
        registry_url: str | None = None,
        home: str | Path | None = None,
        cli_bin: str | Path = "weightforge",
    ) -> None:
        self.registry_url = (
            registry_url or os.environ.get("WEIGHTFORGE_REGISTRY") or "http://127.0.0.1:8080"
        ).rstrip("/")
        self.home = Path(home) if home is not None else None
        self.cli_bin = str(cli_bin)

    def _get_json(self, path: str, params: dict[str, Any] | None = None) -> Any:
        url = f"{self.registry_url}{path}"
        if params:
            filtered = {k: v for k, v in params.items() if v is not None}
            if filtered:
                url = f"{url}?{urllib.parse.urlencode(filtered)}"
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = ""
            try:
                body = exc.read().decode("utf-8", errors="replace").strip()
            except Exception:
                pass
            detail = f": {body}" if body else ""
            if exc.code == 404:
                raise ModelNotFoundError(
                    f"GET {url} failed: HTTP 404{detail}", status_code=404
                ) from exc
            raise WeightForgeError(
                f"GET {url} failed: HTTP {exc.code}{detail}", status_code=exc.code
            ) from exc
        except Exception as exc:
            raise WeightForgeError(f"GET {url} failed: {exc}") from exc

    def _run_cli_json(self, args: list[str]) -> Any:
        cmd = [self.cli_bin, "--registry", self.registry_url, "--json"]
        if self.home is not None:
            cmd.extend(["--home", str(self.home)])
        cmd.extend(args)

        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise WeightForgeError(
                f"weightforge CLI exited with {proc.returncode}: {proc.stderr.strip()}"
            )
        return json.loads(proc.stdout)

    # ---------------- HTTP Registry API ----------------

    def health(self) -> dict[str, Any]:
        return self._get_json("/v1/health")

    def search(
        self,
        query: str | None = None,
        namespace: str | None = None,
        license_category: str | None = None,
        fmt: str | None = None,
        runtime: str | None = None,
        safe_only: bool = False,
    ) -> dict[str, Any]:
        return self._get_json(
            "/v1/models",
            {
                "q": query,
                "namespace": namespace,
                "license_category": license_category,
                "format": fmt,
                "runtime": runtime,
                "safe_only": "true" if safe_only else None,
            },
        )

    def get_model(self, namespace: str, name: str) -> dict[str, Any]:
        return self._get_json(f"/v1/models/{namespace}/{name}")

    def get_release(self, namespace: str, name: str, version: str) -> dict[str, Any]:
        return self._get_json(f"/v1/models/{namespace}/{name}/releases/{version}")

    def get_manifest(self, digest: str) -> dict[str, Any]:
        return self._get_json(f"/v1/manifests/{digest}")

    def get_sources(self, digest: str) -> dict[str, Any]:
        return self._get_json(f"/v1/sources/{digest}")

    def get_checkpoint(self) -> dict[str, Any]:
        return self._get_json("/v1/federation/checkpoint")

    # ---------------- Native Verified Core Operations ----------------

    def pull(
        self,
        reference: str,
        *,
        allow_unverified: bool = False,
        allow_unsafe_pickle: bool = False,
        source: str | None = None,
        concurrency: int = 4,
        shards: list[str] | None = None,
        auto_seed: bool = False,
    ) -> dict[str, Any]:
        args = ["pull", reference, "--concurrency", str(concurrency)]
        if allow_unverified:
            args.append("--allow-unverified")
        if allow_unsafe_pickle:
            args.append("--allow-unsafe-pickle")
        if source:
            args.extend(["--source", source])
        if shards:
            for pattern in shards:
                args.extend(["--shards", pattern])
        if auto_seed:
            args.append("--auto-seed")
        return self._run_cli_json(args)

    def verify(self, reference: str) -> dict[str, Any]:
        return self._run_cli_json(["verify", reference])

    def list_models(self) -> dict[str, Any]:
        return self._run_cli_json(["list"])

    def export(self, runtime: str, reference: str, out_dir: str | Path) -> dict[str, Any]:
        return self._run_cli_json(["export", runtime, reference, "--out", str(out_dir)])
