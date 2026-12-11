"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { Search, ShieldCheck, AlertCircle, RefreshCw } from "lucide-react";
import {
  ILLUSTRATIVE_SAMPLE_CATALOG,
  REGISTRY_URL,
  searchModels,
} from "@/lib/api";
import { formatParams } from "@/lib/logic";
import type { ModelSummary } from "@/lib/types";
import { CopyButton, TrustBadge } from "./Badges";

export function ModelExplorer() {
  const [query, setQuery] = useState("");
  const [licenseCategory, setLicenseCategory] = useState("all");
  const [format, setFormat] = useState("all");
  const [runtime, setRuntime] = useState("all");
  const [safeOnly, setSafeOnly] = useState(true);

  const [models, setModels] = useState<ModelSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [sampleMode, setSampleMode] = useState(false);

  const loadModels = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const items = await searchModels({
        q: query,
        licenseCategory,
        format,
        runtime,
        safeOnly,
      });
      setModels(items);
      setSampleMode(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to reach registry");
      setModels([]);
    } finally {
      setLoading(false);
    }
  }, [query, licenseCategory, format, runtime, safeOnly]);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadModels();
    }, 150);
    return () => clearTimeout(timer);
  }, [loadModels]);

  const enableIllustrativePreview = () => {
    const filtered = ILLUSTRATIVE_SAMPLE_CATALOG.filter((m) => {
      if (licenseCategory !== "all" && m.license_category !== licenseCategory) {
        return false;
      }
      if (format !== "all" && !m.formats.includes(format)) {
        return false;
      }
      if (query.trim()) {
        const hay = `${m.namespace}/${m.name} ${m.license_spdx}`.toLowerCase();
        if (!hay.includes(query.trim().toLowerCase())) return false;
      }
      return true;
    });
    setModels(filtered);
    setSampleMode(true);
    setError(null);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-[-0.02em] text-[#111827]">
            Model Registry Explorer
          </h1>
          <p className="text-sm text-[#4b5563] mt-0.5">
            Cryptographically signed open-weight releases indexed across federated registries.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadModels()}
          className="inline-flex items-center gap-1.5 self-start sm:self-auto px-3 py-1.5 rounded-md text-xs font-medium border border-[#e5e7eb] bg-white text-[#374151] hover:bg-[#f9fafb] transition-colors duration-150 cursor-pointer"
        >
          <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.5} />
          Refresh
        </button>
      </div>

      {/* Filter Toolbar */}
      <div className="bg-white border border-[#e5e7eb] rounded-lg p-3 flex flex-col lg:flex-row gap-3">
        <div className="relative flex-1">
          <Search
            className="h-4 w-4 text-[#6b7280] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            strokeWidth={1.5}
          />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search by namespace, model name, or summary..."
            aria-label="Search models"
            className="w-full pl-9 pr-3 py-1.5 text-sm rounded-md border border-[#e5e7eb] bg-[#fafafb] text-[#111827] placeholder:text-[#6b7280] focus:bg-white"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={licenseCategory}
            onChange={(e) => setLicenseCategory(e.target.value)}
            aria-label="Filter by license category"
            className="px-2.5 py-1.5 text-xs font-medium rounded-md border border-[#e5e7eb] bg-white text-[#374151]"
          >
            <option value="all">All licenses</option>
            <option value="osi_approved">OSI Approved</option>
            <option value="source_available_restricted">Restricted</option>
            <option value="rail">RAIL</option>
            <option value="research_only">Research Only</option>
          </select>

          <select
            value={format}
            onChange={(e) => setFormat(e.target.value)}
            aria-label="Filter by weight format"
            className="px-2.5 py-1.5 text-xs font-medium rounded-md border border-[#e5e7eb] bg-white text-[#374151]"
          >
            <option value="all">All formats</option>
            <option value="safetensors">safetensors</option>
            <option value="gguf">gguf</option>
          </select>

          <select
            value={runtime}
            onChange={(e) => setRuntime(e.target.value)}
            aria-label="Filter by compatible runtime"
            className="px-2.5 py-1.5 text-xs font-medium rounded-md border border-[#e5e7eb] bg-white text-[#374151]"
          >
            <option value="all">All runtimes</option>
            <option value="vllm">vLLM</option>
            <option value="ollama">Ollama</option>
            <option value="llama.cpp">llama.cpp</option>
            <option value="transformers">Transformers</option>
          </select>

          <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border border-[#e5e7eb] bg-[#fafafb] text-xs font-medium text-[#374151] cursor-pointer select-none">
            <input
              type="checkbox"
              checked={safeOnly}
              onChange={(e) => setSafeOnly(e.target.checked)}
              className="accent-[#0f766e]"
            />
            <ShieldCheck className="h-3.5 w-3.5 text-[#0f766e]" strokeWidth={1.5} />
            Safe weights only
          </label>
        </div>
      </div>

      {/* Sample Mode Notice */}
      {sampleMode && (
        <div className="rounded-lg border border-[#fde68a] bg-[#fffbeb] px-4 py-2.5 text-xs text-[#92400e] flex flex-wrap items-center justify-between gap-2">
          <span>
            Showing <strong>illustrative sample catalog</strong> (live registry at{" "}
            <code className="font-mono-code">{REGISTRY_URL}</code> is offline).
          </span>
          <button
            type="button"
            onClick={() => void loadModels()}
            className="underline font-medium cursor-pointer"
          >
            Retry live registry
          </button>
        </div>
      )}

      {/* Connection Error State */}
      {error && !sampleMode && (
        <div className="rounded-lg border border-[#e5e7eb] bg-white p-5 space-y-3">
          <div className="flex items-start gap-2.5">
            <AlertCircle
              className="h-5 w-5 text-[#b45309] shrink-0 mt-0.5"
              strokeWidth={1.5}
            />
            <div className="space-y-1">
              <h2 className="text-sm font-semibold text-[#111827]">
                Registry unreachable at {REGISTRY_URL}
              </h2>
              <p className="text-xs text-[#4b5563]">
                Start your local federated registry node, or load an explicitly labeled illustrative
                sample dataset to explore the interface.
              </p>
              <pre className="mt-2 p-2.5 rounded-md bg-[#f3f4f6] border border-[#e5e7eb] font-mono-code text-xs text-[#111827] overflow-x-auto">
                cargo run --bin weightforge-registry -- --bind 127.0.0.1:8080
              </pre>
            </div>
          </div>
          <div className="flex items-center gap-2 pt-1">
            <button
              type="button"
              onClick={() => void loadModels()}
              className="px-3 py-1.5 rounded-md text-xs font-medium bg-[#0f766e] text-white hover:bg-[#115e59] transition-colors duration-150 cursor-pointer"
            >
              Retry Connection
            </button>
            <button
              type="button"
              onClick={enableIllustrativePreview}
              className="px-3 py-1.5 rounded-md text-xs font-medium border border-[#e5e7eb] bg-white text-[#374151] hover:bg-[#f9fafb] cursor-pointer"
            >
              Preview sample catalog (illustrative)
            </button>
          </div>
        </div>
      )}

      {/* Catalog Table */}
      {(!error || sampleMode) && (
        <div className="bg-white border border-[#e5e7eb] rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#e5e7eb] bg-[#f9fafb] text-[11px] font-semibold uppercase tracking-wide text-[#4b5563]">
                  <th className="py-2.5 px-4">Model</th>
                  <th className="py-2.5 px-4">Trust Tier</th>
                  <th className="py-2.5 px-4">License</th>
                  <th className="py-2.5 px-4">Params & Formats</th>
                  <th className="py-2.5 px-4 text-right">Pull Command</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#e5e7eb] text-sm">
                {loading &&
                  Array.from({ length: 4 }).map((_, i) => (
                    <tr key={i} className="animate-pulse">
                      <td className="py-3.5 px-4">
                        <div className="h-4 w-48 bg-[#e5e7eb] rounded" />
                        <div className="h-3 w-28 bg-[#f3f4f6] rounded mt-1.5" />
                      </td>
                      <td className="py-3.5 px-4">
                        <div className="h-5 w-28 bg-[#e5e7eb] rounded-full" />
                      </td>
                      <td className="py-3.5 px-4">
                        <div className="h-4 w-24 bg-[#e5e7eb] rounded" />
                      </td>
                      <td className="py-3.5 px-4">
                        <div className="h-4 w-24 bg-[#e5e7eb] rounded" />
                      </td>
                      <td className="py-3.5 px-4 text-right">
                        <div className="h-7 w-24 bg-[#e5e7eb] rounded ml-auto" />
                      </td>
                    </tr>
                  ))}

                {!loading && models.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-10 px-4 text-center">
                      <p className="text-sm font-medium text-[#111827]">
                        No models match these filters
                      </p>
                      <p className="text-xs text-[#4b5563] mt-1">
                        Publish a signed release via{" "}
                        <Link href="/publish" className="text-[#0f766e] underline">
                          Publish Model
                        </Link>{" "}
                        or run{" "}
                        <code className="font-mono-code bg-[#f3f4f6] px-1.5 py-0.5 rounded">
                          weightforge publish
                        </code>
                        .
                      </p>
                    </td>
                  </tr>
                )}

                {!loading &&
                  models.map((m) => {
                    const pullCmd = `weightforge pull ${m.namespace}/${m.name}:${m.latest_version}`;
                    return (
                      <tr
                        key={`${m.namespace}/${m.name}`}
                        className="hover:bg-[#f9fafb] transition-colors duration-100"
                      >
                        <td className="py-3 px-4">
                          <Link
                            href={`/models/${encodeURIComponent(m.namespace)}/${encodeURIComponent(m.name)}`}
                            className="font-medium text-[#111827] hover:text-[#0f766e]"
                          >
                            <span className="text-[#6b7280]">{m.namespace}/</span>
                            {m.name}
                          </Link>
                          <div className="flex items-center gap-2 mt-0.5 text-xs text-[#6b7280] font-mono-code">
                            <span>v{m.latest_version}</span>
                            <span>·</span>
                            <span className="truncate max-w-[180px]">{m.latest_digest}</span>
                          </div>
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <TrustBadge tier={m.trust_tier} />
                        </td>
                        <td className="py-3 px-4">
                          <div className="font-mono-code text-xs text-[#111827]">
                            {m.license_spdx}
                          </div>
                          <div className="text-xs text-[#6b7280] mt-0.5">
                            {m.license_category.replaceAll("_", " ")}
                          </div>
                        </td>
                        <td className="py-3 px-4 tabular-nums">
                          <div className="text-xs font-medium text-[#111827]">
                            {formatParams(m.parameter_count)} params
                          </div>
                          <div className="flex flex-wrap gap-1 mt-1">
                            {m.formats.map((f) => (
                              <span
                                key={f}
                                className="px-1.5 py-0.5 rounded text-[11px] font-mono-code bg-[#f3f4f6] text-[#374151] border border-[#e5e7eb]"
                              >
                                {f}
                              </span>
                            ))}
                          </div>
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap">
                          <CopyButton value={pullCmd} label="Copy pull" />
                        </td>
                      </tr>
                    );
                  })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
