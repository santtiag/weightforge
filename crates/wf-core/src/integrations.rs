use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use wf_schema::ModelManifestV1;
use wf_storage::{ContentStore as _, LocalStore};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportRuntime {
    Ollama,
    Huggingface,
    Vllm,
    Llamacpp,
    Lmstudio,
}

impl ExportRuntime {
    pub fn as_str(&self) -> &'static str {
        match self {
            ExportRuntime::Ollama => "ollama",
            ExportRuntime::Huggingface => "huggingface",
            ExportRuntime::Vllm => "vllm",
            ExportRuntime::Llamacpp => "llamacpp",
            ExportRuntime::Lmstudio => "lmstudio",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportResult {
    pub runtime: ExportRuntime,
    pub model_ref: String,
    pub manifest_digest: String,
    pub output_dir: PathBuf,
    pub primary_artifact: Option<PathBuf>,
    pub generated_files: Vec<PathBuf>,
    pub next_command: String,
}

fn link_or_copy(src: &Path, dest: &Path) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    if dest.exists() {
        std::fs::remove_file(dest).map_err(|e| format!("rm {}: {e}", dest.display()))?;
    }
    if std::fs::hard_link(src, dest).is_err() {
        std::fs::copy(src, dest)
            .map_err(|e| format!("copy {} -> {}: {e}", src.display(), dest.display()))?;
    }
    Ok(())
}

/// Verifies an installed model and exports it with zero-copy CAS hardlinks for a target AI runtime.
pub async fn export_installed_model(
    store: &LocalStore,
    reference: &str,
    runtime: ExportRuntime,
    out_dir: &Path,
) -> Result<ExportResult, String> {
    let (record, _) = store
        .verify_installed_model(reference)
        .await
        .map_err(|e| format!("integrity verification failed before export: {e}"))?;
    let manifest: ModelManifestV1 = serde_json::from_str(&record.manifest_json)
        .map_err(|e| format!("corrupt stored manifest: {e}"))?;

    let model_ref = format!("{}/{}:{}", record.namespace, record.name, record.version);
    let digest_hex = record
        .manifest_digest
        .strip_prefix("blake3:")
        .unwrap_or(&record.manifest_digest);

    std::fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed creating {}: {e}", out_dir.display()))?;

    let mut generated_files = Vec::new();

    match runtime {
        ExportRuntime::Ollama => {
            let gguf = manifest
                .artifacts
                .iter()
                .find(|a| a.path.to_lowercase().ends_with(".gguf"))
                .ok_or_else(|| {
                    format!("model '{model_ref}' has no .gguf artifact required for Ollama export")
                })?;

            let blob = store
                .blob_path(&gguf.digests.blake3)
                .map_err(|e| e.to_string())?;
            let gguf_name = Path::new(&gguf.path)
                .file_name()
                .ok_or_else(|| "invalid gguf filename".to_string())?;
            let gguf_dest = out_dir.join(gguf_name);
            link_or_copy(&blob, &gguf_dest)?;

            let mut modelfile = format!("FROM ./{}\n", gguf_name.to_string_lossy());
            if let Some(ctx) = manifest.model.context_length {
                modelfile.push_str(&format!("PARAMETER num_ctx {ctx}\n"));
            }
            modelfile.push_str(&format!(
                "LICENSE \"\"\"{}\"\"\"\n",
                manifest.license.spdx_expression
            ));

            let modelfile_path = out_dir.join("Modelfile");
            std::fs::write(&modelfile_path, modelfile).map_err(|e| e.to_string())?;
            generated_files.push(modelfile_path.clone());

            let ollama_tag = format!("{}-{}:{}", record.namespace, record.name, record.version);
            Ok(ExportResult {
                runtime,
                model_ref,
                manifest_digest: record.manifest_digest,
                output_dir: out_dir.to_path_buf(),
                primary_artifact: Some(gguf_dest),
                generated_files,
                next_command: format!("ollama create {ollama_tag} -f {}", modelfile_path.display()),
            })
        }

        ExportRuntime::Huggingface => {
            // Standard HF Hub offline cache layout: models--<ns>--<name>/snapshots/<digest_hex>/ + refs/main
            let repo_dir = out_dir.join(format!("models--{}--{}", record.namespace, record.name));
            let snapshot_dir = repo_dir.join("snapshots").join(digest_hex);
            let refs_dir = repo_dir.join("refs");
            std::fs::create_dir_all(&snapshot_dir).map_err(|e| e.to_string())?;
            std::fs::create_dir_all(&refs_dir).map_err(|e| e.to_string())?;

            for art in &manifest.artifacts {
                let blob = store
                    .blob_path(&art.digests.blake3)
                    .map_err(|e| e.to_string())?;
                link_or_copy(&blob, &snapshot_dir.join(&art.path))?;
            }
            let ref_main = refs_dir.join("main");
            std::fs::write(&ref_main, format!("{digest_hex}\n")).map_err(|e| e.to_string())?;
            generated_files.push(ref_main);

            Ok(ExportResult {
                runtime,
                model_ref,
                manifest_digest: record.manifest_digest,
                output_dir: snapshot_dir.clone(),
                primary_artifact: Some(snapshot_dir.clone()),
                generated_files,
                next_command: format!(
                    "HF_HUB_OFFLINE=1 python3 -c \"from transformers import AutoModelForCausalLM; AutoModelForCausalLM.from_pretrained('{}', local_files_only=True)\"",
                    snapshot_dir.display()
                ),
            })
        }

        ExportRuntime::Vllm => {
            let model_out = out_dir.join(format!(
                "{}-{}-{}",
                record.namespace, record.name, record.version
            ));
            std::fs::create_dir_all(&model_out).map_err(|e| e.to_string())?;

            for art in &manifest.artifacts {
                let blob = store
                    .blob_path(&art.digests.blake3)
                    .map_err(|e| e.to_string())?;
                link_or_copy(&blob, &model_out.join(&art.path))?;
            }

            let dtype = match manifest.model.precision.as_str() {
                "bf16" => "bfloat16",
                "fp16" => "float16",
                _ => "auto",
            };
            let script_path = model_out.join("run-vllm.sh");
            let cmd = format!(
                "vllm serve \"{}\" --served-model-name \"{model_ref}\" --dtype {dtype}",
                model_out.display()
            );
            std::fs::write(
                &script_path,
                format!("#!/usr/bin/env bash\nset -euo pipefail\n{cmd}\n"),
            )
            .map_err(|e| e.to_string())?;
            generated_files.push(script_path);

            Ok(ExportResult {
                runtime,
                model_ref,
                manifest_digest: record.manifest_digest,
                output_dir: model_out.clone(),
                primary_artifact: Some(model_out),
                generated_files,
                next_command: cmd,
            })
        }

        ExportRuntime::Llamacpp => {
            let gguf = manifest
                .artifacts
                .iter()
                .find(|a| a.path.to_lowercase().ends_with(".gguf"))
                .ok_or_else(|| {
                    format!(
                        "model '{model_ref}' has no .gguf artifact required for llama.cpp export"
                    )
                })?;

            let blob = store
                .blob_path(&gguf.digests.blake3)
                .map_err(|e| e.to_string())?;
            let gguf_name = Path::new(&gguf.path)
                .file_name()
                .ok_or_else(|| "invalid gguf filename".to_string())?;
            let gguf_dest = out_dir.join(gguf_name);
            link_or_copy(&blob, &gguf_dest)?;

            let ctx = manifest.model.context_length.unwrap_or(4096);
            let cmd = format!(
                "llama-server -m \"{}\" --alias \"{model_ref}\" --ctx-size {ctx} --port 8080",
                gguf_dest.display()
            );
            let script_path = out_dir.join("run-llama-server.sh");
            std::fs::write(
                &script_path,
                format!("#!/usr/bin/env bash\nset -euo pipefail\n{cmd}\n"),
            )
            .map_err(|e| e.to_string())?;
            generated_files.push(script_path);

            Ok(ExportResult {
                runtime,
                model_ref,
                manifest_digest: record.manifest_digest,
                output_dir: out_dir.to_path_buf(),
                primary_artifact: Some(gguf_dest),
                generated_files,
                next_command: cmd,
            })
        }

        ExportRuntime::Lmstudio => {
            let gguf = manifest
                .artifacts
                .iter()
                .find(|a| a.path.to_lowercase().ends_with(".gguf"))
                .ok_or_else(|| {
                    format!(
                        "model '{model_ref}' has no .gguf artifact required for LM Studio export"
                    )
                })?;

            let blob = store
                .blob_path(&gguf.digests.blake3)
                .map_err(|e| e.to_string())?;
            let target_dir = out_dir.join(&record.namespace).join(&record.name);
            let gguf_name = Path::new(&gguf.path)
                .file_name()
                .ok_or_else(|| "invalid gguf filename".to_string())?;
            let gguf_dest = target_dir.join(gguf_name);
            link_or_copy(&blob, &gguf_dest)?;

            Ok(ExportResult {
                runtime,
                model_ref,
                manifest_digest: record.manifest_digest,
                output_dir: target_dir,
                primary_artifact: Some(gguf_dest.clone()),
                generated_files,
                next_command: format!("lms load \"{}\"", gguf_dest.display()),
            })
        }
    }
}
