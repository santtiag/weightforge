import type { DsseEnvelopeV1, LicenseInfo, ModelManifestV1 } from "./types.ts";

export interface SearchFilters {
  q?: string;
  namespace?: string;
  licenseCategory?: string;
  format?: string;
  runtime?: string;
  safeOnly?: boolean;
}

export interface LicenseRiskSummary {
  level: "low" | "caution" | "restricted";
  label: string;
  flags: string[];
}

/**
 * Decodes a Base64-encoded DSSE v1 payload into a typed JSON object (works in both browser and Node).
 */
export function decodeDssePayload<T>(envelope: DsseEnvelopeV1): T {
  const b64 = envelope.payload.trim();
  let jsonStr: string;
  if (typeof Buffer !== "undefined") {
    jsonStr = Buffer.from(b64, "base64").toString("utf8");
  } else {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    jsonStr = new TextDecoder("utf-8").decode(bytes);
  }
  return JSON.parse(jsonStr) as T;
}

export function buildSearchParams(filters: SearchFilters): URLSearchParams {
  const params = new URLSearchParams();
  if (filters.q && filters.q.trim()) params.set("q", filters.q.trim());
  if (filters.namespace && filters.namespace.trim()) {
    params.set("namespace", filters.namespace.trim());
  }
  if (filters.licenseCategory && filters.licenseCategory !== "all") {
    params.set("license_category", filters.licenseCategory);
  }
  if (filters.format && filters.format !== "all") {
    params.set("format", filters.format);
  }
  if (filters.runtime && filters.runtime !== "all") {
    params.set("runtime", filters.runtime);
  }
  if (filters.safeOnly) {
    params.set("safe_only", "true");
  }
  return params;
}

export function summarizeLicenseRisk(license: LicenseInfo): LicenseRiskSummary {
  const flags: string[] = [];
  const r = license.restrictions;

  if (r.commercial_use === "prohibited") {
    flags.push("Commercial use prohibited");
  } else if (r.commercial_use === "restricted") {
    flags.push("Commercial use restricted");
  }
  if (r.threshold) {
    flags.push(
      `Threshold: ${r.threshold.limit.toLocaleString("en-US")} ${r.threshold.metric} (${r.threshold.clause_ref})`,
    );
  }
  if (r.maas_allowed === false) {
    flags.push("Model-as-a-Service (MaaS) restricted");
  }
  if (r.synthetic_data_for_non_derivative_models === "prohibited") {
    flags.push("Synthetic data for other models prohibited");
  }
  if (r.acceptable_use_policy_required) {
    flags.push("Acceptable Use Policy required");
  }
  if (r.geographic_restrictions.length > 0) {
    flags.push(`Geographic limits: ${r.geographic_restrictions.join(", ")}`);
  }

  if (
    license.category === "osi_approved" &&
    r.commercial_use === "allowed" &&
    flags.length === 0
  ) {
    return {
      level: "low",
      label: "Permissive OSI",
      flags: ["Unrestricted commercial & MaaS use"],
    };
  }

  if (
    r.commercial_use === "prohibited" ||
    license.category === "research_only"
  ) {
    return {
      level: "restricted",
      label: "Non-Commercial / Restricted",
      flags,
    };
  }

  return {
    level: "caution",
    label: "Conditional License",
    flags: flags.length > 0 ? flags : ["Review full license text before production use"],
  };
}

export function hasUnsafePickle(manifest: ModelManifestV1): boolean {
  return manifest.artifacts.some(
    (a) => a.security.format_safety === "unsafe_pickle",
  );
}

export function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const idx = Math.min(
    Math.floor(Math.log(bytes) / Math.log(1024)),
    units.length - 1,
  );
  const val = bytes / Math.pow(1024, idx);
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(2)} ${units[idx]}`;
}

export function formatParams(count: number): string {
  if (count >= 1e9) return `${(count / 1e9).toFixed(1)}B`;
  if (count >= 1e6) return `${(count / 1e6).toFixed(0)}M`;
  return count.toLocaleString("en-US");
}
