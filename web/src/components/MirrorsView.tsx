"use client";

import { useCallback, useEffect, useState } from "react";
import { Network, RefreshCw, ShieldCheck, Server } from "lucide-react";
import {
  REGISTRY_URL,
  getCheckpoint,
  getFederationLog,
  getMirrors,
  getRegistryHealth,
} from "@/lib/api";
import type {
  MirrorInfo,
  RegistryHealth,
  TransparencyCheckpoint,
  TransparencyLogEntry,
} from "@/lib/types";
import { CopyButton } from "./Badges";

export function MirrorsView() {
  const [health, setHealth] = useState<RegistryHealth | null>(null);
  const [checkpoint, setCheckpoint] = useState<TransparencyCheckpoint | null>(null);
  const [logEntries, setLogEntries] = useState<TransparencyLogEntry[]>([]);
  const [mirrors, setMirrors] = useState<MirrorInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [h, ckpt, log, m] = await Promise.all([
        getRegistryHealth(),
        getCheckpoint(),
        getFederationLog(25),
        getMirrors(),
      ]);
      setHealth(h);
      setCheckpoint(ckpt);
      setLogEntries(log);
      setMirrors(m);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to query registry");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-[-0.02em] text-[#111827]">
            Mirrors & Federation Health
          </h1>
          <p className="text-sm text-[#4b5563] mt-0.5">
            Live Merkle Transparency Log checkpoints, IPFS pinning status, and mirror node availability.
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
        <div className="bg-white border border-[#e5e7eb] rounded-lg p-5 text-xs text-[#4b5563]">
          <p className="font-semibold text-sm text-[#111827]">
            Unable to connect to Registry ({REGISTRY_URL})
          </p>
          <p className="mt-1">{error}</p>
        </div>
      )}

      {!error && (
        <>
          {/* Registry & Merkle Checkpoint Panel */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <section className="bg-white border border-[#e5e7eb] rounded-lg p-5 space-y-3">
              <h2 className="text-sm font-semibold text-[#111827] flex items-center gap-2">
                <Server className="h-4 w-4 text-[#0f766e]" strokeWidth={1.5} />
                Registry Node Identity
              </h2>
              {loading || !health ? (
                <div className="h-24 bg-[#f3f4f6] rounded animate-pulse" />
              ) : (
                <dl className="divide-y divide-[#e5e7eb] text-xs">
                  <div className="py-2 flex justify-between gap-2">
                    <dt className="text-[#4b5563]">Status</dt>
                    <dd className="font-medium text-[#047857] uppercase">
                      {health.status}
                    </dd>
                  </div>
                  <div className="py-2 flex justify-between gap-2">
                    <dt className="text-[#4b5563]">Version</dt>
                    <dd className="font-mono-code text-[#111827]">{health.version}</dd>
                  </div>
                  <div className="py-2 flex justify-between gap-2">
                    <dt className="text-[#4b5563]">Node Signing Key</dt>
                    <dd className="font-mono-code text-[11px] text-[#111827] truncate max-w-[240px]">
                      {health.node_id}
                    </dd>
                  </div>
                  <div className="py-2 flex justify-between gap-2">
                    <dt className="text-[#4b5563]">IPFS Metadata Pinning</dt>
                    <dd
                      className={
                        health.ipfs_connected
                          ? "text-[#047857] font-medium"
                          : "text-[#6b7280]"
                      }
                    >
                      {health.ipfs_connected ? "Connected" : "Not configured"}
                    </dd>
                  </div>
                </dl>
              )}
            </section>

            <section className="bg-white border border-[#e5e7eb] rounded-lg p-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-[#111827] flex items-center gap-2">
                  <ShieldCheck className="h-4 w-4 text-[#0f766e]" strokeWidth={1.5} />
                  Signed Merkle Transparency Checkpoint
                </h2>
                {checkpoint && (
                  <CopyButton
                    value={checkpoint.root_hash_blake3}
                    label="Copy root"
                  />
                )}
              </div>
              {loading || !checkpoint ? (
                <div className="h-24 bg-[#f3f4f6] rounded animate-pulse" />
              ) : (
                <dl className="divide-y divide-[#e5e7eb] text-xs">
                  <div className="py-2 flex justify-between gap-2 tabular-nums">
                    <dt className="text-[#4b5563]">Tree Size</dt>
                    <dd className="font-semibold text-[#111827]">
                      {checkpoint.tree_size} entries
                    </dd>
                  </div>
                  <div className="py-2 flex justify-between gap-2">
                    <dt className="text-[#4b5563]">BLAKE3 Merkle Root</dt>
                    <dd className="font-mono-code text-[11px] text-[#111827] truncate max-w-[260px]">
                      {checkpoint.root_hash_blake3}
                    </dd>
                  </div>
                  <div className="py-2 flex justify-between gap-2">
                    <dt className="text-[#4b5563]">Checkpoint Time</dt>
                    <dd className="font-mono-code text-[11px] text-[#4b5563]">
                      {checkpoint.timestamp}
                    </dd>
                  </div>
                  <div className="py-2 flex justify-between gap-2">
                    <dt className="text-[#4b5563]">Node Signature</dt>
                    <dd className="font-mono-code text-[11px] text-[#4b5563] truncate max-w-[220px]">
                      {checkpoint.node_signature}
                    </dd>
                  </div>
                </dl>
              )}
            </section>
          </div>

          {/* Registered Mirrors Table */}
          <section className="bg-white border border-[#e5e7eb] rounded-lg overflow-hidden">
            <div className="px-5 py-3.5 border-b border-[#e5e7eb]">
              <h2 className="text-sm font-semibold text-[#111827] flex items-center gap-2">
                <Network className="h-4 w-4 text-[#0f766e]" strokeWidth={1.5} />
                Mirror Nodes ({mirrors.length})
              </h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[#e5e7eb] bg-[#f9fafb] text-[11px] font-semibold uppercase tracking-wide text-[#4b5563]">
                    <th className="py-2 px-4">Mirror ID</th>
                    <th className="py-2 px-4">Endpoint</th>
                    <th className="py-2 px-4">Region</th>
                    <th className="py-2 px-4">Uptime / PoA</th>
                    <th className="py-2 px-4">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#e5e7eb]">
                  {mirrors.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-8 px-4 text-center text-[#4b5563]">
                        No external mirror nodes registered yet. Community & Enterprise mirror
                        daemons with Proof-of-Availability scoring join this directory in Stage 4.
                      </td>
                    </tr>
                  ) : (
                    mirrors.map((m) => (
                      <tr key={m.mirror_id}>
                        <td className="py-2.5 px-4 font-mono-code font-medium text-[#111827]">
                          {m.mirror_id}
                        </td>
                        <td className="py-2.5 px-4 font-mono-code text-[#4b5563]">
                          {m.base_url}
                        </td>
                        <td className="py-2.5 px-4 text-[#4b5563]">{m.region}</td>
                        <td className="py-2.5 px-4 tabular-nums text-[#111827]">
                          {(m.uptime_score * 100).toFixed(1)}% / {(m.poa_score * 100).toFixed(1)}%
                        </td>
                        <td className="py-2.5 px-4 font-medium text-[#047857]">
                          {m.status}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>

          {/* Append-only Log Table */}
          <section className="bg-white border border-[#e5e7eb] rounded-lg overflow-hidden">
            <div className="px-5 py-3.5 border-b border-[#e5e7eb]">
              <h2 className="text-sm font-semibold text-[#111827]">
                Recent Transparency Log Entries ({logEntries.length})
              </h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[#e5e7eb] bg-[#f9fafb] text-[11px] font-semibold uppercase tracking-wide text-[#4b5563]">
                    <th className="py-2 px-4">Index</th>
                    <th className="py-2 px-4">Entry Type</th>
                    <th className="py-2 px-4">Digest / Reference</th>
                    <th className="py-2 px-4">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#e5e7eb]">
                  {logEntries.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="py-6 px-4 text-center text-[#6b7280]">
                        No log entries recorded yet.
                      </td>
                    </tr>
                  ) : (
                    logEntries.map((entry) => (
                      <tr key={entry.index}>
                        <td className="py-2 px-4 font-mono-code tabular-nums text-[#6b7280]">
                          #{entry.index}
                        </td>
                        <td className="py-2 px-4 font-mono-code text-[#0f766e]">
                          {entry.entry_type}
                        </td>
                        <td className="py-2 px-4 font-mono-code text-[#111827] break-all">
                          {entry.digest}
                        </td>
                        <td className="py-2 px-4 font-mono-code text-[#6b7280] whitespace-nowrap">
                          {entry.timestamp}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
