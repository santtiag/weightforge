"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import {
  ArrowLeft,
  ShieldAlert,
  ShieldCheck,
  Scale,
  FileCode2,
  Globe,
  Terminal,
} from "lucide-react";
import {
  decodeManifestFromEnvelope,
  getModelDetail,
  getReleaseResolution,
  getSourcesForDigest,
} from "@/lib/api";
import {
  formatBytes,
  formatParams,
  hasUnsafePickle,
  summarizeLicenseRisk,
} from "@/lib/logic";
import type {
  ModelDetail,
  ModelManifestV1,
  ReleaseResolution,
  SourceBundleV1,
} from "@/lib/types";
import { CopyButton, TrustBadge } from "./Badges";

export function ModelDetailView({
  namespace,
  name,
}: {
  namespace: string;
  name: string;
}) {
  const [detail, setDetail] = useState<ModelDetail | null>(null);
  const [selectedVersion, setSelectedVersion] = useState<string>("");
  const [resolution, setResolution] = useState<ReleaseResolution | null>(null);
  const [manifest, setManifest] = useState<ModelManifestV1 | null>(null);
  const [sources, setSources] = useState<SourceBundleV1[]>([]);
  const [cliTab, setCliTab] = useState<"pull" | "ollama" | "hf" | "serve">("pull");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);

    getModelDetail(namespace, name)
      .then(async (d) => {
        if (!active) return;
        setDetail(d);
        const ver = d.releases[0]?.version;
        if (!ver) {
          setError("This model has no published releases.");
          return;
        }
        setSelectedVersion(ver);
        const res = await getReleaseResolution(namespace, name, ver);
        if (!active) return;
        setResolution(res);
        setManifest(decodeManifestFromEnvelope(res.envelope));
        const bundles = await getSourcesForDigest(res.manifest_digest).catch(
          () => [],
        );
        if (active) setSources(bundles);
      })
      .catch((err) => {
        if (active) {
          setError(err instanceof Error ? err.message : "Failed to load model");
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [namespace, name]);

  const handleVersionChange = async (ver: string) => {
    setSelectedVersion(ver);
    setLoading(true);
    try {
      const res = await getReleaseResolution(namespace, name, ver);
      setResolution(res);
      setManifest(decodeManifestFromEnvelope(res.envelope));
      const bundles = await getSourcesForDigest(res.manifest_digest).catch(() => []);
      setSources(bundles);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed loading version");
    } finally {
      setLoading(false);
    }
  };

  if (loading && !manifest) {
    return (
      <div className="space-y-4 animate-pulse">
        <div className="h-6 w-64 bg-[#e5e7eb] rounded" />
        <div className="h-32 bg-white border border-[#e5e7eb] rounded-lg" />
        <div className="h-48 bg-white border border-[#e5e7eb] rounded-lg" />
      </div>
    );
  }

  if (error || !manifest || !resolution) {
    return (
      <div className="space-y-4">
        <Link
          href="/"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-[#4b5563] hover:text-[#111827]"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Explorer
        </Link>
        <div className="bg-white border border-[#e5e7eb] rounded-lg p-5">
          <h1 className="text-base font-semibold text-[#111827]">
            Unable to load {namespace}/{name}
          </h1>
          <p className="text-xs text-[#4b5563] mt-1">
            {error || "Model release not found on the connected Registry."}
          </p>
        </div>
      </div>
    );
  }

  const ref = `${namespace}/${name}:${selectedVersion}`;
  const licenseRisk = summarizeLicenseRisk(manifest.license);
  const unsafePickle = hasUnsafePickle(manifest);
  const allLocators = sources.flatMap((b) => b.sources);

  const cliCommands = {
    pull: `weightforge pull ${ref} --auto-seed`,
    ollama: `weightforge export ollama ${ref} --out ./ollama-export`,
    hf: `weightforge export huggingface ${ref} --out ./hf-cache`,
    serve: `weightforge serve ${ref} --bind 127.0.0.1:11435`,
  };

  return (
    <div className="space-y-6">
      <Link
        href="/"
        className="inline-flex items-center gap-1.5 text-xs font-medium text-[#4b5563] hover:text-[#111827]"
      >
        <ArrowLeft className="h-3.5 w-3.5" />
        Back to Explorer
      </Link>

      {/* Header */}
      <div className="bg-white border border-[#e5e7eb] rounded-lg p-5 space-y-4">
        <div className="flex flex-col md:flex-row md:items-start md:justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="text-xl font-semibold tracking-[-0.02em] text-[#111827]">
                <span className="text-[#6b7280]">{namespace}/</span>
                {name}
              </h1>
              <TrustBadge tier={resolution.trust_tier} />
              {unsafePickle && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium bg-[#fef2f2] text-[#b91c1c] border border-[#fecaca]">
                  <ShieldAlert className="h-3.5 w-3.5" strokeWidth={1.75} />
                  Contains unsafe_pickle
                </span>
              )}
            </div>
            <p className="text-sm text-[#4b5563] max-w-[70ch]">
              {manifest.model_card.summary}
            </p>
          </div>

          {detail && detail.releases.length > 0 && (
            <div className="flex items-center gap-2 shrink-0">
              <label htmlFor="ver-select" className="text-xs text-[#4b5563]">
                Version
              </label>
              <select
                id="ver-select"
                value={selectedVersion}
                onChange={(e) => void handleVersionChange(e.target.value)}
                className="px-2.5 py-1.5 text-xs font-mono-code rounded-md border border-[#e5e7eb] bg-[#fafafb] text-[#111827]"
              >
                {detail.releases.map((r) => (
                  <option key={r.version} value={r.version}>
                    {r.version}
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-[#e5e7eb] text-xs">
          <div className="flex flex-wrap items-center gap-4 text-[#4b5563] tabular-nums">
            <span>
              Parameters:{" "}
              <strong className="text-[#111827]">
                {formatParams(manifest.model.parameter_count)}
              </strong>
            </span>
            <span>
              Precision:{" "}
              <strong className="font-mono-code text-[#111827]">
                {manifest.model.precision}
              </strong>
            </span>
            <span>
              Total size:{" "}
              <strong className="text-[#111827]">
                {formatBytes(manifest.totals.total_size_bytes)}
              </strong>
            </span>
            <span>
              Publisher:{" "}
              <strong className="text-[#111827]">
                {manifest.publisher.entity}
              </strong>
            </span>
          </div>
          <div className="flex items-center gap-2">
            <code className="font-mono-code text-[11px] bg-[#f3f4f6] px-2 py-1 rounded border border-[#e5e7eb] text-[#111827]">
              {resolution.manifest_digest}
            </code>
            <CopyButton value={resolution.manifest_digest} label="Copy digest" />
          </div>
        </div>

        {/* CLI Command Tabs */}
        <div className="pt-2 space-y-2">
          <div className="flex items-center gap-1 border-b border-[#e5e7eb]">
            {(
              [
                ["pull", "Pull & Verify"],
                ["ollama", "Ollama"],
                ["hf", "Transformers"],
                ["serve", "OpenAI Serve"],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setCliTab(key)}
                className={`px-3 py-1.5 text-xs font-medium border-b-2 -mb-px transition-colors cursor-pointer ${
                  cliTab === key
                    ? "border-[#0f766e] text-[#0f766e]"
                    : "border-transparent text-[#4b5563] hover:text-[#111827]"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
          <div className="flex items-center justify-between gap-3 bg-[#f3f4f6] border border-[#e5e7eb] rounded-md px-3 py-2">
            <div className="flex items-center gap-2 min-w-0">
              <Terminal className="h-3.5 w-3.5 text-[#4b5563] shrink-0" strokeWidth={1.5} />
              <code className="font-mono-code text-xs text-[#111827] truncate">
                {cliCommands[cliTab]}
              </code>
            </div>
            <CopyButton value={cliCommands[cliTab]} />
          </div>
        </div>
      </div>

      {/* Two-Column Grid: License & Compliance + Cryptographic Provenance */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* License & Compliance */}
        <section className="bg-white border border-[#e5e7eb] rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-[#111827] flex items-center gap-2">
              <Scale className="h-4 w-4 text-[#0f766e]" strokeWidth={1.5} />
              License & Compliance Matrix
            </h2>
            <span
              className={`px-2 py-0.5 rounded-full text-xs font-medium border ${
                licenseRisk.level === "low"
                  ? "bg-[#ecfdf5] text-[#047857] border-[#a7f3d0]"
                  : licenseRisk.level === "restricted"
                    ? "bg-[#fef2f2] text-[#b91c1c] border-[#fecaca]"
                    : "bg-[#fffbeb] text-[#b45309] border-[#fde68a]"
              }`}
            >
              {licenseRisk.label}
            </span>
          </div>

          <dl className="divide-y divide-[#e5e7eb] text-xs">
            <Row label="SPDX Expression" value={manifest.license.spdx_expression} mono />
            <Row
              label="Commercial Use"
              value={manifest.license.restrictions.commercial_use}
            />
            <Row
              label="Threshold"
              value={
                manifest.license.restrictions.threshold
                  ? `${manifest.license.restrictions.threshold.limit.toLocaleString("en-US")} ${manifest.license.restrictions.threshold.metric} (${manifest.license.restrictions.threshold.clause_ref})`
                  : "None declared"
              }
            />
            <Row
              label="Model-as-a-Service (MaaS)"
              value={
                manifest.license.restrictions.maas_allowed === null ||
                manifest.license.restrictions.maas_allowed === undefined
                  ? "Unspecified"
                  : manifest.license.restrictions.maas_allowed
                    ? "Allowed"
                    : "Restricted / Prohibited"
              }
            />
            <Row
              label="Synthetic Data (Other Models)"
              value={manifest.license.restrictions.synthetic_data_for_non_derivative_models}
            />
            <Row
              label="Acceptable Use Policy"
              value={
                manifest.license.restrictions.acceptable_use_policy_required
                  ? "Required"
                  : "Not required"
              }
            />
            <Row
              label="EU AI Act GPAI Systemic Risk"
              value={
                manifest.compliance.eu_ai_act.gpai_systemic_risk === null ||
                manifest.compliance.eu_ai_act.gpai_systemic_risk === undefined
                  ? "Not declared"
                  : manifest.compliance.eu_ai_act.gpai_systemic_risk
                    ? "Yes (>10^25 FLOPs)"
                    : "No"
              }
            />
            <Row
              label="Training Data Summary"
              value={
                manifest.compliance.eu_ai_act.training_data_summary_artifact ||
                "Not bundled"
              }
              mono
            />
          </dl>
        </section>

        {/* Cryptographic Provenance */}
        <section className="bg-white border border-[#e5e7eb] rounded-lg p-5 space-y-4">
          <h2 className="text-sm font-semibold text-[#111827] flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-[#0f766e]" strokeWidth={1.5} />
            Cryptographic Provenance & Signatures
          </h2>

          <dl className="divide-y divide-[#e5e7eb] text-xs">
            <Row label="DSSE Payload Type" value={resolution.envelope.payloadType} mono />
            <Row
              label="Signatures"
              value={`${resolution.envelope.signatures.length} Ed25519 signature(s)`}
            />
            <Row
              label="Signer Key IDs"
              value={resolution.envelope.signatures.map((s) => s.keyid).join(", ")}
              mono
            />
            <Row
              label="IPFS Metadata CID"
              value={resolution.ipfs_cid || "Not pinned on this node"}
              mono
            />
            <Row
              label="Weight Format Safety"
              value={
                unsafePickle
                  ? "WARNING: contains unsafe_pickle weights"
                  : "All weight artifacts use safe tensor formats"
              }
            />
            <Row
              label="Upstream Sources"
              value={
                manifest.provenance.upstream_sources.length > 0
                  ? manifest.provenance.upstream_sources
                      .map((u) => `${u.platform}:${u.locator}@${u.revision.slice(0, 10)}`)
                      .join(", ")
                  : "Native WeightForge release"
              }
              mono
            />
          </dl>
        </section>
      </div>

      {/* Multi-Source Distribution Table */}
      <section className="bg-white border border-[#e5e7eb] rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#e5e7eb] flex items-center justify-between">
          <h2 className="text-sm font-semibold text-[#111827] flex items-center gap-2">
            <Globe className="h-4 w-4 text-[#0f766e]" strokeWidth={1.5} />
            Multi-Source Distribution ({allLocators.length})
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#e5e7eb] bg-[#f9fafb] text-[11px] font-semibold uppercase tracking-wide text-[#4b5563]">
                <th className="py-2 px-4">Kind</th>
                <th className="py-2 px-4">Source ID</th>
                <th className="py-2 px-4">Locator</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#e5e7eb]">
              {allLocators.length === 0 ? (
                <tr>
                  <td colSpan={3} className="py-6 px-4 text-center text-[#6b7280]">
                    No signed SourceBundles registered yet for this digest.
                  </td>
                </tr>
              ) : (
                allLocators.map((src, idx) => (
                  <tr key={`${src.id}-${idx}`}>
                    <td className="py-2.5 px-4 font-mono-code font-medium text-[#0f766e]">
                      {src.kind}
                    </td>
                    <td className="py-2.5 px-4 font-mono-code text-[#111827]">{src.id}</td>
                    <td className="py-2.5 px-4 font-mono-code text-[#4b5563] break-all">
                      {src.base_url ||
                        src.repo_id ||
                        src.magnet_uri ||
                        src.root_cidv1 ||
                        src.repo_url ||
                        src.bucket ||
                        "—"}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Artifacts & Shards Table */}
      <section className="bg-white border border-[#e5e7eb] rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#e5e7eb]">
          <h2 className="text-sm font-semibold text-[#111827] flex items-center gap-2">
            <FileCode2 className="h-4 w-4 text-[#0f766e]" strokeWidth={1.5} />
            Verified Artifacts & Shards ({manifest.artifacts.length})
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#e5e7eb] bg-[#f9fafb] text-[11px] font-semibold uppercase tracking-wide text-[#4b5563]">
                <th className="py-2 px-4">Path</th>
                <th className="py-2 px-4">Role / Shard</th>
                <th className="py-2 px-4">Size</th>
                <th className="py-2 px-4">BLAKE3 / SHA-256</th>
                <th className="py-2 px-4">Safety</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#e5e7eb]">
              {manifest.artifacts.map((art) => (
                <tr key={art.path}>
                  <td className="py-2.5 px-4 font-mono-code text-[#111827] font-medium">
                    {art.path}
                  </td>
                  <td className="py-2.5 px-4 text-[#4b5563]">
                    {art.role}
                    {art.shard ? ` (${art.shard.index}/${art.shard.total})` : ""}
                  </td>
                  <td className="py-2.5 px-4 tabular-nums text-[#111827]">
                    {formatBytes(art.size_bytes)}
                  </td>
                  <td className="py-2.5 px-4 font-mono-code text-[11px] text-[#4b5563]">
                    <div>b3: {art.digests.blake3.slice(0, 20)}...</div>
                    <div>s256: {art.digests.sha256.slice(0, 20)}...</div>
                  </td>
                  <td className="py-2.5 px-4">
                    {art.security.format_safety === "unsafe_pickle" ? (
                      <span className="text-[#b91c1c] font-medium">unsafe_pickle</span>
                    ) : (
                      <span className="text-[#047857]">{art.security.format_safety}</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

function Row({
  label,
  value,
  mono = false,
}: {
  label: string;
  value: string;
  mono?: boolean;
}) {
  return (
    <div className="py-2 flex flex-col sm:flex-row sm:justify-between gap-1">
      <dt className="text-[#4b5563] shrink-0">{label}</dt>
      <dd
        className={`text-[#111827] sm:text-right break-all ${
          mono ? "font-mono-code text-[11px]" : "font-medium"
        }`}
      >
        {value}
      </dd>
    </div>
  );
}
