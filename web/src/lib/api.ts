import { buildSearchParams, decodeDssePayload, type SearchFilters } from "./logic";
import type {
  DaemonStatus,
  DsseEnvelopeV1,
  LocalInstalledModel,
  MirrorInfo,
  ModelDetail,
  ModelManifestV1,
  ModelSummary,
  RegistryHealth,
  ReleaseResolution,
  SourceBundleV1,
  TransparencyCheckpoint,
  TransparencyLogEntry,
} from "./types";

export const REGISTRY_URL = (
  process.env.NEXT_PUBLIC_REGISTRY_URL || "http://127.0.0.1:8080"
).replace(/\/+$/, "");

export const DAEMON_URL = (
  process.env.NEXT_PUBLIC_DAEMON_URL || "http://127.0.0.1:8787"
).replace(/\/+$/, "");

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, {
    ...init,
    headers: {
      Accept: "application/json",
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...init?.headers,
    },
    cache: "no-store",
  });
  if (!resp.ok) {
    const text = await resp.text().catch(() => "");
    throw new Error(`HTTP ${resp.status}: ${text || resp.statusText}`);
  }
  return (await resp.json()) as T;
}

export async function getRegistryHealth(): Promise<RegistryHealth> {
  return fetchJson<RegistryHealth>(`${REGISTRY_URL}/v1/health`);
}

export async function searchModels(
  filters: SearchFilters = {},
): Promise<ModelSummary[]> {
  const qs = buildSearchParams(filters).toString();
  const url = `${REGISTRY_URL}/v1/models${qs ? `?${qs}` : ""}`;
  const data = await fetchJson<{ items: ModelSummary[] }>(url);
  return data.items;
}

export async function getModelDetail(
  namespace: string,
  name: string,
): Promise<ModelDetail> {
  return fetchJson<ModelDetail>(
    `${REGISTRY_URL}/v1/models/${encodeURIComponent(namespace)}/${encodeURIComponent(name)}`,
  );
}

export async function getReleaseResolution(
  namespace: string,
  name: string,
  version: string,
): Promise<ReleaseResolution> {
  return fetchJson<ReleaseResolution>(
    `${REGISTRY_URL}/v1/models/${encodeURIComponent(namespace)}/${encodeURIComponent(name)}/releases/${encodeURIComponent(version)}`,
  );
}

export async function getSourcesForDigest(
  digest: string,
): Promise<SourceBundleV1[]> {
  const data = await fetchJson<{ bundles: DsseEnvelopeV1[] }>(
    `${REGISTRY_URL}/v1/sources/${encodeURIComponent(digest)}`,
  );
  const out: SourceBundleV1[] = [];
  for (const env of data.bundles) {
    try {
      out.push(decodeDssePayload<SourceBundleV1>(env));
    } catch {
      // ignore malformed source bundle
    }
  }
  return out;
}

export async function getCheckpoint(): Promise<TransparencyCheckpoint> {
  return fetchJson<TransparencyCheckpoint>(
    `${REGISTRY_URL}/v1/federation/checkpoint`,
  );
}

export async function getFederationLog(
  limit = 50,
): Promise<TransparencyLogEntry[]> {
  const data = await fetchJson<{ entries: TransparencyLogEntry[] }>(
    `${REGISTRY_URL}/v1/federation/log?since=0&limit=${limit}`,
  );
  return data.entries;
}

export async function getMirrors(): Promise<MirrorInfo[]> {
  const data = await fetchJson<{ mirrors: MirrorInfo[] }>(
    `${REGISTRY_URL}/v1/mirrors`,
  );
  return data.mirrors;
}

export async function publishTrustDoc(
  namespace: string,
  envelope: DsseEnvelopeV1,
): Promise<void> {
  const resp = await fetch(
    `${REGISTRY_URL}/v1/namespaces/${encodeURIComponent(namespace)}/trust`,
    {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(envelope),
    },
  );
  if (!resp.ok) {
    throw new Error(`PUT trust failed (${resp.status}): ${await resp.text()}`);
  }
}

export async function publishReleaseEnvelope(
  namespace: string,
  name: string,
  envelope: DsseEnvelopeV1,
): Promise<{ manifest_digest: string; ipfs_cid: string | null; log_index: number }> {
  return fetchJson(
    `${REGISTRY_URL}/v1/models/${encodeURIComponent(namespace)}/${encodeURIComponent(name)}/releases`,
    {
      method: "POST",
      body: JSON.stringify(envelope),
    },
  );
}

export async function submitSourceEnvelope(
  digest: string,
  envelope: DsseEnvelopeV1,
): Promise<void> {
  const resp = await fetch(
    `${REGISTRY_URL}/v1/sources/${encodeURIComponent(digest)}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(envelope),
    },
  );
  if (!resp.ok) {
    throw new Error(`POST sources failed (${resp.status}): ${await resp.text()}`);
  }
}

export async function getDaemonStatus(): Promise<DaemonStatus> {
  return fetchJson<DaemonStatus>(`${DAEMON_URL}/v1/daemon/status`);
}

export async function getLocalModels(): Promise<LocalInstalledModel[]> {
  const data = await fetchJson<{ models: LocalInstalledModel[] }>(
    `${DAEMON_URL}/v1/daemon/models`,
  );
  return data.models;
}

export async function verifyLocalModel(
  namespace: string,
  name: string,
  version: string,
): Promise<{ status: string; files_verified?: number; error?: string }> {
  const resp = await fetch(
    `${DAEMON_URL}/v1/daemon/verify/${encodeURIComponent(namespace)}/${encodeURIComponent(name)}/${encodeURIComponent(version)}`,
    { method: "POST" },
  );
  return (await resp.json()) as {
    status: string;
    files_verified?: number;
    error?: string;
  };
}

/**
 * Explicitly labeled illustrative sample catalog for standalone UI preview when no local registry is running.
 */
export const ILLUSTRATIVE_SAMPLE_CATALOG: ModelSummary[] = [
  {
    namespace: "qwen",
    name: "qwen2.5-7b-instruct",
    latest_version: "1.0.0-q4km",
    latest_digest:
      "blake3:72a673eb5979cd3b13833258ced24275ce86cd709bbe467f240fb61d2d4f7350",
    license_spdx: "Apache-2.0",
    license_category: "osi_approved",
    parameter_count: 7_615_616_512,
    formats: ["gguf"],
    trust_tier: "verified_publisher",
  },
  {
    namespace: "meta",
    name: "llama-3.3-70b-instruct",
    latest_version: "1.0.0",
    latest_digest:
      "blake3:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    license_spdx: "LicenseRef-Llama-3.3-Community",
    license_category: "source_available_restricted",
    parameter_count: 70_600_000_000,
    formats: ["safetensors"],
    trust_tier: "verified_publisher",
  },
  {
    namespace: "deepseek",
    name: "deepseek-r1-distill-qwen-14b",
    latest_version: "1.0.0",
    latest_digest:
      "blake3:4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
    license_spdx: "MIT",
    license_category: "osi_approved",
    parameter_count: 14_770_000_000,
    formats: ["safetensors", "gguf"],
    trust_tier: "community_archive",
  },
];

export function decodeManifestFromEnvelope(
  envelope: DsseEnvelopeV1,
): ModelManifestV1 {
  return decodeDssePayload<ModelManifestV1>(envelope);
}
