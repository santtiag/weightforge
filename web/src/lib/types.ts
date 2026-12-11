export interface DsseSignature {
  keyid: string;
  sig: string;
  cert_chain_pem?: string | null;
}

export interface DsseEnvelopeV1 {
  payloadType: string;
  payload: string;
  signatures: DsseSignature[];
}

export type TrustTier = "verified_publisher" | "community_archive" | "unverified";

export type LicenseCategory =
  | "osi_approved"
  | "source_available_restricted"
  | "rail"
  | "research_only"
  | "custom"
  | "unknown";

export interface ModelSummary {
  namespace: string;
  name: string;
  latest_version: string;
  latest_digest: string;
  license_spdx: string;
  license_category: LicenseCategory | string;
  parameter_count: number;
  formats: string[];
  trust_tier: TrustTier | string;
}

export interface ModelDetail {
  namespace: string;
  name: string;
  releases: Array<{
    version: string;
    manifest_digest: string;
    created_at: string;
    total_size_bytes: number;
  }>;
}

export interface ReleaseResolution {
  manifest_digest: string;
  trust_tier: TrustTier | string;
  ipfs_cid?: string | null;
  envelope: DsseEnvelopeV1;
}

export interface Artifact {
  path: string;
  size_bytes: number;
  media_type: string;
  role: string;
  shard?: { index: number; total: number } | null;
  digests: {
    blake3: string;
    sha256: string;
    blake3_bao_root?: string | null;
    bao_chunk_group_log?: number | null;
    ipfs_cidv1?: string | null;
  };
  security: {
    format_safety: "safe_tensor_format" | "unsafe_pickle" | "unknown";
    contains_executable_code: boolean;
  };
}

export interface LicenseInfo {
  spdx_expression: string;
  category: LicenseCategory | string;
  license_file_path?: string | null;
  license_file_sha256?: string | null;
  restrictions: {
    commercial_use: "allowed" | "restricted" | "prohibited" | "unknown";
    threshold?: { metric: string; limit: number; clause_ref: string } | null;
    maas_allowed?: boolean | null;
    synthetic_data_for_non_derivative_models:
      | "allowed"
      | "restricted"
      | "prohibited"
      | "unknown";
    acceptable_use_policy_required: boolean;
    attribution_required: boolean;
    geographic_restrictions: string[];
  };
}

export interface ModelManifestV1 {
  schema_version: string;
  id: {
    namespace: string;
    name: string;
    version: string;
    variant?: string | null;
  };
  created_at: string;
  publisher: {
    entity: string;
    namespace: string;
    contact?: string | null;
    assertion_role: string;
  };
  model: {
    family: string;
    architecture: string;
    tasks: string[];
    modalities_in: string[];
    modalities_out: string[];
    parameter_count: number;
    precision: string;
    quantization?: string | null;
    context_length?: number | null;
    formats: string[];
    compatible_runtimes: string[];
    languages: string[];
  };
  provenance: {
    base_model_digest?: string | null;
    upstream_sources: Array<{
      platform: string;
      locator: string;
      revision: string;
      observed_at: string;
    }>;
  };
  license: LicenseInfo;
  compliance: {
    eu_ai_act: {
      gpai_systemic_risk?: boolean | null;
      training_compute_flops?: number | null;
      training_data_summary_artifact?: string | null;
    };
  };
  model_card: {
    artifact_path?: string | null;
    summary: string;
  };
  totals: {
    artifact_count: number;
    total_size_bytes: number;
  };
  artifacts: Artifact[];
}

export interface SourceLocator {
  id: string;
  kind:
    | "huggingface"
    | "modelscope"
    | "bittorrent"
    | "ipfs"
    | "http_mirror"
    | "s3"
    | "git_lfs";
  repo_id?: string;
  revision?: string;
  endpoint?: string | null;
  magnet_uri?: string;
  infohash_v1?: string | null;
  root_cidv1?: string;
  gateways?: string[];
  mirror_id?: string;
  base_url?: string;
  layout?: string;
  region?: string | null;
  bucket?: string;
  prefix?: string;
  repo_url?: string;
  commit_sha?: string;
}

export interface SourceBundleV1 {
  schema_version: string;
  manifest_digest: string;
  updated_at: string;
  sources: SourceLocator[];
}

export interface RegistryHealth {
  status: string;
  version: string;
  node_id: string;
  ipfs_connected: boolean;
}

export interface TransparencyCheckpoint {
  tree_size: number;
  root_hash_blake3: string;
  timestamp: string;
  node_signature: string;
}

export interface TransparencyLogEntry {
  index: number;
  timestamp: string;
  entry_type: string;
  digest: string;
}

export interface MirrorInfo {
  mirror_id: string;
  base_url: string;
  region: string;
  uptime_score: number;
  poa_score: number;
  status: string;
}

export interface DaemonStatus {
  status: string;
  active_seeds: number;
  bytes_served: number;
  requests_served: number;
  max_upload_kbps?: number | null;
  seed_ratio: number;
  uptime_secs: number;
}

export interface LocalInstalledModel {
  namespace: string;
  name: string;
  version: string;
  manifest_digest: string;
  trust_tier: string;
  materialized_dir: string;
  installed_at: string;
  seeding_enabled: boolean;
}
