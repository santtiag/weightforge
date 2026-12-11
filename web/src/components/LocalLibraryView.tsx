"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import {
  HardDrive,
  RefreshCw,
  CheckCircle2,
  XCircle,
  Radio,
} from "lucide-react";
import {
  DAEMON_URL,
  getDaemonStatus,
  getLocalModels,
  verifyLocalModel,
} from "@/lib/api";
import { formatBytes } from "@/lib/logic";
import type { DaemonStatus, LocalInstalledModel } from "@/lib/types";
import { TrustBadge } from "./Badges";

export function LocalLibraryView() {
  const [status, setStatus] = useState<DaemonStatus | null>(null);
  const [models, setModels] = useState<LocalInstalledModel[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [verifyState, setVerifyState] = useState<
    Record<string, { state: "verifying" | "ok" | "fail"; detail: string }>
  >({});

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [st, mods] = await Promise.all([
        getDaemonStatus(),
        getLocalModels(),
      ]);
      setStatus(st);
      setModels(mods);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Local WeightForge daemon unreachable",
      );
      setStatus(null);
      setModels([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleVerify = async (m: LocalInstalledModel) => {
    const key = m.manifest_digest;
    setVerifyState((prev) => ({
      ...prev,
      [key]: { state: "verifying", detail: "Hashing BLAKE3 + SHA-256..." },
    }));
    try {
      const res = await verifyLocalModel(m.namespace, m.name, m.version);
      if (res.status === "verified") {
        setVerifyState((prev) => ({
          ...prev,
          [key]: {
            state: "ok",
            detail: `${res.files_verified ?? 0} files verified`,
          },
        }));
      } else {
        setVerifyState((prev) => ({
          ...prev,
          [key]: {
            state: "fail",
            detail: res.error || "Integrity verification failed",
          },
        }));
      }
    } catch (err) {
      setVerifyState((prev) => ({
        ...prev,
        [key]: {
          state: "fail",
          detail: err instanceof Error ? err.message : "Request failed",
        },
      }));
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-[-0.02em] text-[#111827]">
            Local CAS Library & Auto-Seeding
          </h1>
          <p className="text-sm text-[#4b5563] mt-0.5">
            Verified models stored on disk and served via your local WeightForge daemon.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="inline-flex items-center gap-1.5 self-start px-3 py-1.5 rounded-md text-xs font-medium border border-[#e5e7eb] bg-white text-[#374151] hover:bg-[#f9fafb] cursor-pointer"
        >
          <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.5} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="bg-white border border-[#e5e7eb] rounded-lg p-5 space-y-3">
          <div className="flex items-start gap-2.5">
            <HardDrive
              className="h-5 w-5 text-[#4b5563] shrink-0 mt-0.5"
              strokeWidth={1.5}
            />
            <div className="space-y-1">
              <h2 className="text-sm font-semibold text-[#111827]">
                Local daemon is not running at {DAEMON_URL}
              </h2>
              <p className="text-xs text-[#4b5563]">
                Start the WeightForge daemon to inspect your local verified CAS, trigger on-demand
                integrity checks, and seed downloaded models over HTTP Range / WebSeed.
              </p>
              <pre className="mt-2 p-2.5 rounded-md bg-[#f3f4f6] border border-[#e5e7eb] font-mono-code text-xs text-[#111827] overflow-x-auto">
                weightforge daemon --bind 127.0.0.1:8787
              </pre>
            </div>
          </div>
        </div>
      )}

      {status && (
        <div className="bg-white border border-[#e5e7eb] rounded-lg px-5 py-3.5 flex flex-wrap items-center gap-x-8 gap-y-2 text-xs tabular-nums">
          <div className="flex items-center gap-2">
            <Radio className="h-4 w-4 text-[#047857]" strokeWidth={1.5} />
            <span className="font-semibold text-[#111827]">Daemon Online</span>
          </div>
          <div>
            Active Seeds:{" "}
            <strong className="text-[#111827]">{status.active_seeds}</strong>
          </div>
          <div>
            Bytes Served:{" "}
            <strong className="text-[#111827]">
              {formatBytes(status.bytes_served)}
            </strong>
          </div>
          <div>
            Requests:{" "}
            <strong className="text-[#111827]">{status.requests_served}</strong>
          </div>
          <div>
            Target Seed Ratio:{" "}
            <strong className="text-[#111827]">{status.seed_ratio.toFixed(1)}x</strong>
          </div>
        </div>
      )}

      {!error && (
        <div className="bg-white border border-[#e5e7eb] rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-[#e5e7eb] bg-[#f9fafb] text-[11px] font-semibold uppercase tracking-wide text-[#4b5563]">
                  <th className="py-2.5 px-4">Installed Model</th>
                  <th className="py-2.5 px-4">Trust Tier</th>
                  <th className="py-2.5 px-4">Auto-Seeding</th>
                  <th className="py-2.5 px-4">Local Path</th>
                  <th className="py-2.5 px-4 text-right">Integrity Check</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#e5e7eb]">
                {loading && (
                  <tr>
                    <td colSpan={5} className="py-6 px-4 text-xs text-[#6b7280]">
                      Loading local CAS inventory...
                    </td>
                  </tr>
                )}
                {!loading && models.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-10 px-4 text-center">
                      <p className="text-sm font-medium text-[#111827]">
                        No models installed in local CAS
                      </p>
                      <p className="text-xs text-[#4b5563] mt-1">
                        Pull a verified model from the{" "}
                        <Link href="/" className="text-[#0f766e] underline">
                          Model Explorer
                        </Link>{" "}
                        using{" "}
                        <code className="font-mono-code bg-[#f3f4f6] px-1.5 py-0.5 rounded">
                          weightforge pull &lt;ns/model:ver&gt; --auto-seed
                        </code>
                        .
                      </p>
                    </td>
                  </tr>
                )}
                {!loading &&
                  models.map((m) => {
                    const check = verifyState[m.manifest_digest];
                    return (
                      <tr key={m.manifest_digest}>
                        <td className="py-3 px-4">
                          <div className="font-medium text-[#111827]">
                            {m.namespace}/{m.name}:{m.version}
                          </div>
                          <div className="font-mono-code text-[11px] text-[#6b7280] mt-0.5">
                            {m.manifest_digest.slice(0, 32)}...
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <TrustBadge tier={m.trust_tier} />
                        </td>
                        <td className="py-3 px-4 text-xs">
                          {m.seeding_enabled ? (
                            <span className="text-[#047857] font-medium">Seeding</span>
                          ) : (
                            <span className="text-[#6b7280]">Inactive</span>
                          )}
                        </td>
                        <td className="py-3 px-4 font-mono-code text-[11px] text-[#4b5563] max-w-[220px] truncate">
                          {m.materialized_dir}
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-2">
                            {check && check.state === "ok" && (
                              <span className="inline-flex items-center gap-1 text-xs text-[#047857]">
                                <CheckCircle2 className="h-3.5 w-3.5" />
                                {check.detail}
                              </span>
                            )}
                            {check && check.state === "fail" && (
                              <span className="inline-flex items-center gap-1 text-xs text-[#b91c1c]">
                                <XCircle className="h-3.5 w-3.5" />
                                {check.detail}
                              </span>
                            )}
                            <button
                              type="button"
                              onClick={() => void handleVerify(m)}
                              disabled={check?.state === "verifying"}
                              className="px-2.5 py-1 rounded-md text-xs font-medium border border-[#e5e7eb] bg-white text-[#374151] hover:bg-[#f9fafb] disabled:opacity-50 cursor-pointer"
                            >
                              {check?.state === "verifying"
                                ? "Verifying..."
                                : "Verify Integrity"}
                            </button>
                          </div>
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
