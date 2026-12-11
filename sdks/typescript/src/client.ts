import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type { DsseEnvelopeV1 } from "./dsse.ts";

const execFileAsync = promisify(execFile);

export interface WeightForgeClientOptions {
  registryUrl?: string;
  home?: string;
  cliBin?: string;
}

export interface ModelSummary {
  namespace: string;
  name: string;
  latest_version: string;
  latest_digest: string;
  license_spdx: string;
  license_category: string;
  parameter_count: number;
  formats: string[];
  trust_tier: string;
}

export interface SearchResponse {
  items: ModelSummary[];
  next_cursor?: string | null;
}

export interface ReleaseResolution {
  manifest_digest: string;
  trust_tier: string;
  ipfs_cid?: string | null;
  envelope: DsseEnvelopeV1;
}

export interface TransparencyCheckpoint {
  tree_size: number;
  root_hash_blake3: string;
  timestamp: string;
  node_signature: string;
}

export class WeightForgeClient {
  readonly registryUrl: string;
  readonly home?: string;
  readonly cliBin: string;

  constructor(options: WeightForgeClientOptions = {}) {
    this.registryUrl = (
      options.registryUrl ??
      process.env.WEIGHTFORGE_REGISTRY ??
      "http://127.0.0.1:8080"
    ).replace(/\/+$/, "");
    this.home = options.home;
    this.cliBin = options.cliBin ?? "weightforge";
  }

  private async getJson<T>(
    path: string,
    query?: Record<string, string | undefined>,
  ): Promise<T> {
    const url = new URL(`${this.registryUrl}${path}`);
    if (query) {
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined) url.searchParams.set(k, v);
      }
    }
    const resp = await fetch(url, { headers: { Accept: "application/json" } });
    if (!resp.ok) {
      const text = await resp.text();
      throw new Error(`GET ${url} failed (${resp.status}): ${text}`);
    }
    return (await resp.json()) as T;
  }

  async health(): Promise<{ status: string; version: string; node_id: string }> {
    return this.getJson("/v1/health");
  }

  async search(params: {
    q?: string;
    namespace?: string;
    format?: string;
    runtime?: string;
    safeOnly?: boolean;
  } = {}): Promise<SearchResponse> {
    return this.getJson("/v1/models", {
      q: params.q,
      namespace: params.namespace,
      format: params.format,
      runtime: params.runtime,
      safe_only: params.safeOnly ? "true" : undefined,
    });
  }

  async getRelease(
    namespace: string,
    name: string,
    version: string,
  ): Promise<ReleaseResolution> {
    return this.getJson(`/v1/models/${namespace}/${name}/releases/${version}`);
  }

  async getManifest(digest: string): Promise<DsseEnvelopeV1> {
    return this.getJson(`/v1/manifests/${digest}`);
  }

  async getCheckpoint(): Promise<TransparencyCheckpoint> {
    return this.getJson("/v1/federation/checkpoint");
  }

  async pull(
    reference: string,
    opts: { allowUnverified?: boolean; shards?: string[]; autoSeed?: boolean } = {},
  ): Promise<Record<string, unknown>> {
    const args = ["--registry", this.registryUrl, "--json"];
    if (this.home) args.push("--home", this.home);
    args.push("pull", reference);
    if (opts.allowUnverified) args.push("--allow-unverified");
    if (opts.autoSeed) args.push("--auto-seed");
    if (opts.shards) {
      for (const s of opts.shards) args.push("--shards", s);
    }
    const { stdout } = await execFileAsync(this.cliBin, args);
    return JSON.parse(stdout) as Record<string, unknown>;
  }
}
