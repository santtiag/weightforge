import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import http from "node:http";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  PAYLOAD_TYPE_MANIFEST,
  PAYLOAD_TYPE_SOURCES,
  WeightForgeClient,
  canonicalJcsBytes,
  canonicalJcsString,
  dssePae,
  verifyDsseEd25519,
} from "../src/index.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../../..");

test("TypeScript RFC 8785 JCS + PAE + Ed25519 DSSE matches golden vector bit-for-bit", () => {
  const manifest = JSON.parse(
    readFileSync(
      resolve(REPO_ROOT, "spec/vectors/manifest_valid_gguf.json"),
      "utf8",
    ),
  );
  const golden = JSON.parse(
    readFileSync(
      resolve(REPO_ROOT, "spec/vectors/dsse_ed25519_golden.json"),
      "utf8",
    ),
  );

  // 1. Canonical JCS & SHA-256 match bit-for-bit
  const jcsStr = canonicalJcsString(manifest);
  assert.equal(jcsStr, golden.canonical_jcs);

  const jcsBytes = canonicalJcsBytes(manifest);
  const sha256 = createHash("sha256").update(jcsBytes).digest("hex");
  assert.equal(sha256, golden.canonical_sha256);

  // 2. PAE matches golden PAE SHA-256
  const paeBytes = dssePae(PAYLOAD_TYPE_MANIFEST, jcsBytes);
  const paeSha256 = createHash("sha256").update(paeBytes).digest("hex");
  assert.equal(paeSha256, golden.pae_sha256);

  // 3. Real Ed25519 DSSE cryptographic verification passes
  const trusted = [
    { keyId: golden.key_id as string, publicKeyB64: golden.public_key_b64 as string },
  ];
  const verified = verifyDsseEd25519(
    golden.envelope,
    PAYLOAD_TYPE_MANIFEST,
    trusted,
  );
  assert.deepEqual(verified, [golden.key_id]);

  // 4. Single-byte tamper MUST fail
  const tamperedPayload = Buffer.from(golden.envelope.payload, "base64");
  tamperedPayload[0] ^= 0x01;
  assert.throws(() =>
    verifyDsseEd25519(
      { ...golden.envelope, payload: tamperedPayload.toString("base64") },
      PAYLOAD_TYPE_MANIFEST,
      trusted,
    ),
  );

  // 5. PayloadType substitution MUST fail PAE
  assert.throws(() =>
    verifyDsseEd25519(
      { ...golden.envelope, payloadType: PAYLOAD_TYPE_SOURCES },
      PAYLOAD_TYPE_SOURCES,
      trusted,
    ),
  );
});

test("WeightForgeClient queries Registry HTTP endpoints cleanly", async () => {
  const server = http.createServer((req, res) => {
    res.setHeader("Content-Type", "application/json");
    if (req.url?.startsWith("/v1/health")) {
      res.end(JSON.stringify({ status: "ok", version: "0.1.0", node_id: "wf-node-1" }));
      return;
    }
    if (req.url?.startsWith("/v1/models")) {
      res.end(
        JSON.stringify({
          items: [
            {
              namespace: "qwen",
              name: "qwen2.5-7b",
              latest_version: "1.0.0",
              latest_digest: "blake3:" + "a".repeat(64),
              license_spdx: "Apache-2.0",
              license_category: "osi_approved",
              parameter_count: 7_000_000_000,
              formats: ["gguf"],
              trust_tier: "verified_publisher",
            },
          ],
        }),
      );
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ code: "not_found", message: "not found" }));
  });

  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const addr = server.address();
  assert(addr && typeof addr !== "string");

  try {
    const client = new WeightForgeClient({
      registryUrl: `http://127.0.0.1:${addr.port}`,
    });
    const health = await client.health();
    assert.equal(health.status, "ok");

    const search = await client.search({ q: "qwen", format: "gguf", safeOnly: true });
    assert.equal(search.items.length, 1);
    assert.equal(search.items[0].trust_tier, "verified_publisher");
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
});
