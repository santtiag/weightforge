import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildSearchParams,
  decodeDssePayload,
  formatBytes,
  formatParams,
  hasUnsafePickle,
  summarizeLicenseRisk,
} from "../src/lib/logic.ts";
import type { DsseEnvelopeV1, ModelManifestV1 } from "../src/lib/types.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../..");

test("decodeDssePayload decodes golden DSSE envelope into ModelManifestV1", () => {
  const envelope = JSON.parse(
    readFileSync(
      resolve(REPO_ROOT, "spec/vectors/dsse_envelope_valid.json"),
      "utf8",
    ),
  ) as DsseEnvelopeV1;

  const manifest = decodeDssePayload<ModelManifestV1>(envelope);
  assert.equal(manifest.id.namespace, "qwen");
  assert.equal(manifest.id.name, "qwen2.5-7b-instruct");
  assert.equal(hasUnsafePickle(manifest), false);

  const risk = summarizeLicenseRisk(manifest.license);
  assert.equal(risk.level, "low");
  assert.equal(risk.label, "Permissive OSI");
});

test("summarizeLicenseRisk detects MAU threshold and synthetic data restrictions", () => {
  const manifest = JSON.parse(
    readFileSync(
      resolve(REPO_ROOT, "spec/vectors/manifest_valid_safetensors.json"),
      "utf8",
    ),
  ) as ModelManifestV1;

  const risk = summarizeLicenseRisk(manifest.license);
  assert.equal(risk.level, "caution");
  assert(risk.flags.some((f) => f.includes("700,000,000")));
  assert(risk.flags.some((f) => f.includes("Synthetic data")));
});

test("buildSearchParams and formatting helpers handle faceted filters cleanly", () => {
  const qs = buildSearchParams({
    q: "llama",
    licenseCategory: "osi_approved",
    format: "gguf",
    runtime: "all",
    safeOnly: true,
  }).toString();

  assert.equal(
    qs,
    "q=llama&license_category=osi_approved&format=gguf&safe_only=true",
  );
  assert.equal(formatBytes(1024 * 1024 * 512), "512 MB");
  assert.equal(formatParams(70_600_000_000), "70.6B");
});
