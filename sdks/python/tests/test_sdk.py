from __future__ import annotations

import hashlib
import http.server
import json
import socket
import subprocess
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path

from weightforge import (
    ModelNotFoundError,
    SecurityPolicyError,
    WeightForgeClient,
    WeightForgeError,
    canonical_jcs_bytes,
    canonical_jcs_str,
    dsse_pae,
    huggingface_patched,
    hydrate_hf_cache,
    is_huggingface_patched,
    patch_huggingface,
    unpatch_huggingface,
    vllm_engine_args,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestPythonSdk(unittest.TestCase):
    def test_jcs_and_pae_match_golden_vector_bit_for_bit(self) -> None:
        manifest = json.loads(
            (REPO_ROOT / "spec/vectors/manifest_valid_gguf.json").read_text("utf-8")
        )
        golden = json.loads(
            (REPO_ROOT / "spec/vectors/dsse_ed25519_golden.json").read_text("utf-8")
        )

        jcs_str = canonical_jcs_str(manifest)
        self.assertEqual(jcs_str, golden["canonical_jcs"])

        jcs_bytes = canonical_jcs_bytes(manifest)
        self.assertEqual(hashlib.sha256(jcs_bytes).hexdigest(), golden["canonical_sha256"])

        pae_bytes = dsse_pae("application/vnd.weightforge.manifest.v1+json", jcs_bytes)
        self.assertEqual(hashlib.sha256(pae_bytes).hexdigest(), golden["pae_sha256"])

        # RFC 8785 UTF-16 code unit ordering check
        ordered = canonical_jcs_str({"\ufb33": 1, "\U0001f600": 2, "€": 3, "1": 4, "\r": 5})
        self.assertEqual(ordered, '{"\\r":5,"1":4,"€":3,"\U0001f600":2,"\ufb33":1}')

    def test_live_registry_pull_verify_and_transformers_vllm_integrations(self) -> None:
        wf_bin = REPO_ROOT / "target/debug/weightforge"
        reg_bin = REPO_ROOT / "target/debug/weightforge-registry"
        if not wf_bin.exists() or not reg_bin.exists():
            self.skipTest("Rust binaries not built yet; run cargo build --bin weightforge --bin weightforge-registry")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            model_dir = tmp_path / "model_src"
            model_dir.mkdir()
            weights = b"python-sdk-verified-safetensors-weights"
            cfg = b'{"model_type": "llama"}'
            (model_dir / "model.safetensors").write_bytes(weights)
            (model_dir / "config.json").write_bytes(cfg)

            # Start local HTTP mirror serving model_dir
            file_port = _free_port()

            class QuietHandler(http.server.SimpleHTTPRequestHandler):
                def __init__(self, *args, **kwargs):
                    super().__init__(*args, directory=str(model_dir), **kwargs)

                def log_message(self, format, *args):
                    pass

            httpd = http.server.ThreadingHTTPServer(("127.0.0.1", file_port), QuietHandler)
            http_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            http_thread.start()

            # Start real weightforge-registry on ephemeral port with SQLite
            reg_port = _free_port()
            reg_url = f"http://127.0.0.1:{reg_port}"
            reg_db = tmp_path / "registry.db"
            reg_proc = subprocess.Popen(
                [
                    str(reg_bin),
                    "--bind",
                    f"127.0.0.1:{reg_port}",
                    "--database-url",
                    f"sqlite://{reg_db}?mode=rwc",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            try:
                client = WeightForgeClient(
                    registry_url=reg_url,
                    home=tmp_path / "wf_home",
                    cli_bin=wf_bin,
                )
                # Wait for registry health
                for _ in range(40):
                    try:
                        if client.health().get("status") == "ok":
                            break
                    except Exception:
                        time.sleep(0.1)
                else:
                    self.fail("weightforge-registry did not become healthy")

                # Keygen, init, sign, and publish via CLI
                key_file = tmp_path / "pub.key.json"
                trust_env = tmp_path / "trust.env.json"
                manifest_json = tmp_path / "manifest.json"
                manifest_env = tmp_path / "manifest.env.json"
                sources_json = tmp_path / "sources.json"
                sources_env = tmp_path / "sources.env.json"

                subprocess.run(
                    [
                        str(wf_bin),
                        "keygen",
                        "--out",
                        str(key_file),
                        "--namespace",
                        "pysdk",
                        "--trust-out",
                        str(trust_env),
                    ],
                    check=True,
                    capture_output=True,
                )
                subprocess.run(
                    [
                        str(wf_bin),
                        "init",
                        str(model_dir),
                        "--namespace",
                        "pysdk",
                        "--name",
                        "demo",
                        "--version",
                        "1.0.0",
                        "--out",
                        str(manifest_json),
                    ],
                    check=True,
                    capture_output=True,
                )
                subprocess.run(
                    [
                        str(wf_bin),
                        "sign",
                        str(manifest_json),
                        "--key",
                        str(key_file),
                        "--out",
                        str(manifest_env),
                    ],
                    check=True,
                    capture_output=True,
                )
                # Compute manifest digest by publishing first
                pub_out = subprocess.run(
                    [
                        str(wf_bin),
                        "--registry",
                        reg_url,
                        "publish",
                        str(manifest_env),
                        "--trust",
                        str(trust_env),
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                digest = [
                    line.split(":", 1)[1].strip()
                    for line in pub_out.stdout.splitlines()
                    if line.startswith("ManifestDigest:")
                ][0]

                # Register HTTP mirror source
                sources_payload = {
                    "schema_version": "weightforge.sources/v1",
                    "manifest_digest": digest,
                    "updated_at": "2026-12-11T18:00:00Z",
                    "sources": [
                        {
                            "id": "py-http-mirror",
                            "kind": "http_mirror",
                            "mirror_id": "local-py",
                            "base_url": f"http://127.0.0.1:{file_port}",
                            "layout": "path_tree",
                            "supports_range": False,
                            "region": "local",
                        }
                    ],
                }
                sources_json.write_text(json.dumps(sources_payload), encoding="utf-8")
                subprocess.run(
                    [
                        str(wf_bin),
                        "sign",
                        str(sources_json),
                        "--key",
                        str(key_file),
                        "--out",
                        str(sources_env),
                    ],
                    check=True,
                    capture_output=True,
                )
                subprocess.run(
                    [
                        str(wf_bin),
                        "--registry",
                        reg_url,
                        "publish",
                        str(manifest_env),
                        "--sources",
                        str(sources_env),
                    ],
                    check=True,
                    capture_output=True,
                )

                # Exercise Python SDK end-to-end!
                search_res = client.search(query="demo", namespace="pysdk", safe_only=True)
                self.assertEqual(len(search_res["items"]), 1)
                self.assertEqual(search_res["items"][0]["trust_tier"], "verified_publisher")

                pull_res = client.pull("pysdk/demo:1.0.0")
                self.assertEqual(pull_res["trust_tier"], "verified_publisher")
                self.assertEqual(pull_res["downloaded_artifacts"], 2)

                verify_res = client.verify("pysdk/demo:1.0.0")
                self.assertEqual(verify_res["status"], "verified")
                self.assertEqual(verify_res["files_verified"], 2)

                hf_snapshot = hydrate_hf_cache(
                    "pysdk/demo:1.0.0", tmp_path / "hf_cache", client=client, pull_if_missing=False
                )
                self.assertTrue((hf_snapshot / "model.safetensors").exists())
                self.assertTrue((hf_snapshot / "config.json").exists())

                vllm_args = vllm_engine_args(
                    "pysdk/demo:1.0.0", tmp_path / "vllm_out", client=client, pull_if_missing=False
                )
                self.assertEqual(vllm_args["served_model_name"], "pysdk/demo:1.0.0")
                self.assertEqual(vllm_args["trust_remote_code"], False)

                # Exercise live drop-in huggingface_hub hook with zero upstream HF calls
                upstream_calls: list[tuple[str, str]] = []
                fake_hf = types.ModuleType("huggingface_hub")

                def orig_snapshot_download(repo_id: str, **kwargs):
                    upstream_calls.append(("snapshot_download", repo_id))
                    return f"upstream://{repo_id}"

                def orig_hf_hub_download(repo_id: str, filename: str, **kwargs):
                    upstream_calls.append(("hf_hub_download", f"{repo_id}/{filename}"))
                    return f"upstream://{repo_id}/{filename}"

                fake_hf.snapshot_download = orig_snapshot_download  # type: ignore[attr-defined]
                fake_hf.hf_hub_download = orig_hf_hub_download  # type: ignore[attr-defined]

                with huggingface_patched(
                    client=client,
                    cache_dir=tmp_path / "hook_cache",
                    fallback_to_hf=False,
                    module=fake_hf,
                ):
                    self.assertTrue(is_huggingface_patched())
                    snap_path = Path(fake_hf.snapshot_download("pysdk/demo"))
                    self.assertEqual((snap_path / "model.safetensors").read_bytes(), weights)
                    self.assertEqual((snap_path / "config.json").read_bytes(), cfg)

                    local_out = tmp_path / "hook_local_dir"
                    cfg_path = Path(
                        fake_hf.hf_hub_download("pysdk/demo", "config.json", local_dir=local_out)
                    )
                    self.assertEqual(cfg_path, local_out / "config.json")
                    self.assertEqual(cfg_path.read_bytes(), cfg)
                    self.assertEqual(upstream_calls, [])

                self.assertFalse(is_huggingface_patched())
            finally:
                reg_proc.terminate()
                reg_proc.wait(timeout=5)
                httpd.shutdown()

    def test_hf_hook_strict_mode_vs_fallback_and_never_bypasses_security_errors(self) -> None:
        class StubClient(WeightForgeClient):
            def __init__(self, mode: str) -> None:
                super().__init__(registry_url="http://127.0.0.1:1")
                self.mode = mode

            def get_model(self, namespace: str, name: str):
                if self.mode == "not_found":
                    raise ModelNotFoundError("HTTP 404 not found", status_code=404)
                return {"namespace": namespace, "name": name, "releases": [{"version": "1.0.0"}]}

            def pull(self, reference: str, **kwargs):
                if self.mode == "security_error":
                    raise WeightForgeError("HTTP 451 denylist: blocked by security policy")
                raise AssertionError("unexpected pull")

        upstream_calls: list[str] = []
        fake_hf = types.ModuleType("huggingface_hub")
        fake_hf.snapshot_download = lambda repo_id, **kw: (  # type: ignore[attr-defined]
            upstream_calls.append(repo_id) or f"upstream://{repo_id}"
        )
        fake_hf.hf_hub_download = lambda repo_id, filename, **kw: (  # type: ignore[attr-defined]
            upstream_calls.append(f"{repo_id}/{filename}") or f"upstream://{repo_id}/{filename}"
        )

        with tempfile.TemporaryDirectory() as tmp:
            # 1. Strict enterprise mode (fallback_to_hf=False) rejects unregistered repos
            with huggingface_patched(
                client=StubClient("not_found"),
                cache_dir=Path(tmp) / "c1",
                fallback_to_hf=False,
                module=fake_hf,
            ):
                with self.assertRaises(ModelNotFoundError):
                    fake_hf.snapshot_download("unknown/model")
                self.assertEqual(upstream_calls, [])

            # 2. Fallback mode (fallback_to_hf=True) delegates unregistered repos to upstream HF
            with huggingface_patched(
                client=StubClient("not_found"),
                cache_dir=Path(tmp) / "c2",
                fallback_to_hf=True,
                module=fake_hf,
            ):
                res = fake_hf.snapshot_download("unknown/model")
                self.assertEqual(res, "upstream://unknown/model")
                self.assertEqual(upstream_calls, ["unknown/model"])

            # 3. Security/denylist/tamper errors NEVER fall back even when fallback_to_hf=True
            upstream_calls.clear()
            with huggingface_patched(
                client=StubClient("security_error"),
                cache_dir=Path(tmp) / "c3",
                fallback_to_hf=True,
                module=fake_hf,
            ):
                with self.assertRaises(SecurityPolicyError):
                    fake_hf.snapshot_download("evil/model")
                with self.assertRaises(SecurityPolicyError):
                    fake_hf.hf_hub_download("evil/model", "../etc/passwd")
                self.assertEqual(upstream_calls, [])

    def test_hf_hook_patch_and_unpatch_restores_originals(self) -> None:
        fake_hf = types.ModuleType("huggingface_hub")

        def orig_snap(repo_id: str, **kw):
            return f"orig-snap:{repo_id}"

        def orig_dl(repo_id: str, filename: str, **kw):
            return f"orig-dl:{repo_id}:{filename}"

        fake_hf.snapshot_download = orig_snap  # type: ignore[attr-defined]
        fake_hf.hf_hub_download = orig_dl  # type: ignore[attr-defined]

        with tempfile.TemporaryDirectory() as tmp:
            patch_huggingface(cache_dir=tmp, module=fake_hf)
            self.assertTrue(is_huggingface_patched())
            self.assertIsNot(fake_hf.snapshot_download, orig_snap)
            self.assertIsNot(fake_hf.hf_hub_download, orig_dl)

            unpatch_huggingface()
            self.assertFalse(is_huggingface_patched())
            self.assertIs(fake_hf.snapshot_download, orig_snap)
            self.assertIs(fake_hf.hf_hub_download, orig_dl)


if __name__ == "__main__":
    unittest.main()
