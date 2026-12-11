"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { Upload, CheckCircle2, AlertTriangle, Terminal } from "lucide-react";
import {
  decodeManifestFromEnvelope,
  publishReleaseEnvelope,
  publishTrustDoc,
  submitSourceEnvelope,
} from "@/lib/api";
import {
  decodeDssePayload,
  formatBytes,
  hasUnsafePickle,
  summarizeLicenseRisk,
} from "@/lib/logic";
import type { DsseEnvelopeV1, ModelManifestV1 } from "@/lib/types";

export function PublishWizard() {
  const [manifestEnvText, setManifestEnvText] = useState("");
  const [trustEnvText, setTrustEnvText] = useState("");
  const [sourcesEnvText, setSourcesEnvText] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [published, setPublished] = useState<{
    namespace: string;
    name: string;
    version: string;
    manifest_digest: string;
    log_index: number;
    ipfs_cid: string | null;
  } | null>(null);

  const preview = useMemo<{
    manifest: ModelManifestV1 | null;
    envelope: DsseEnvelopeV1 | null;
    parseError: string | null;
  }>(() => {
    if (!manifestEnvText.trim()) {
      return { manifest: null, envelope: null, parseError: null };
    }
    try {
      const env = JSON.parse(manifestEnvText) as DsseEnvelopeV1;
      if (!env.payloadType || !env.payload || !Array.isArray(env.signatures)) {
        return {
          manifest: null,
          envelope: null,
          parseError: "Expected a DSSE v1 envelope with payloadType, payload, and signatures[].",
        };
      }
      const manifest = decodeManifestFromEnvelope(env);
      if (!manifest?.id?.namespace || !manifest?.id?.name || !manifest?.artifacts) {
        return {
          manifest: null,
          envelope: null,
          parseError: "Decoded payload is not a valid ModelManifest v1 document.",
        };
      }
      return { manifest, envelope: env, parseError: null };
    } catch (err) {
      return {
        manifest: null,
        envelope: null,
        parseError: err instanceof Error ? err.message : "Invalid JSON",
      };
    }
  }, [manifestEnvText]);

  const handlePublish = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!preview.manifest || !preview.envelope) return;
    setSubmitting(true);
    setSubmitError(null);
    setPublished(null);

    try {
      if (trustEnvText.trim()) {
        const trustEnv = JSON.parse(trustEnvText) as DsseEnvelopeV1;
        const trustDoc = decodeDssePayload<{ namespace: string }>(trustEnv);
        await publishTrustDoc(trustDoc.namespace, trustEnv);
      }

      const res = await publishReleaseEnvelope(
        preview.manifest.id.namespace,
        preview.manifest.id.name,
        preview.envelope,
      );

      if (sourcesEnvText.trim()) {
        const srcEnv = JSON.parse(sourcesEnvText) as DsseEnvelopeV1;
        await submitSourceEnvelope(res.manifest_digest, srcEnv);
      }

      setPublished({
        namespace: preview.manifest.id.namespace,
        name: preview.manifest.id.name,
        version: preview.manifest.id.version,
        manifest_digest: res.manifest_digest,
        log_index: res.log_index,
        ipfs_cid: res.ipfs_cid,
      });
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : "Publish failed");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-[-0.02em] text-[#111827]">
          Publish Signed Model Release
        </h1>
        <p className="text-sm text-[#4b5563] mt-0.5">
          Submit a DSSE-signed ModelManifest envelope (and optional NamespaceTrustDoc / SourceBundle)
          to the connected federated Registry.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <form onSubmit={handlePublish} className="lg:col-span-2 space-y-4">
          <div className="bg-white border border-[#e5e7eb] rounded-lg p-4 space-y-2">
            <label
              htmlFor="manifest-env"
              className="block text-xs font-semibold text-[#111827]"
            >
              1. Signed ModelManifest DSSE Envelope (JSON) *
            </label>
            <textarea
              id="manifest-env"
              rows={8}
              value={manifestEnvText}
              onChange={(e) => setManifestEnvText(e.target.value)}
              placeholder='{"payloadType":"application/vnd.weightforge.manifest.v1+json","payload":"...","signatures":[...]}'
              className="w-full p-2.5 rounded-md border border-[#e5e7eb] bg-[#fafafb] font-mono-code text-xs text-[#111827] focus:bg-white"
              required
            />
            {preview.parseError && (
              <p className="text-xs text-[#b91c1c]">{preview.parseError}</p>
            )}
          </div>

          {preview.manifest && (
            <div className="bg-[#f0fdfa] border border-[#99f6e4] rounded-lg p-4 space-y-2 text-xs">
              <div className="font-semibold text-[#115e59]">
                Decoded Manifest Preview:{" "}
                <span className="font-mono-code">
                  {preview.manifest.id.namespace}/{preview.manifest.id.name}:
                  {preview.manifest.id.version}
                </span>
              </div>
              <div className="flex flex-wrap gap-x-6 gap-y-1 text-[#134e4a] tabular-nums">
                <span>
                  Artifacts: <strong>{preview.manifest.artifacts.length}</strong> (
                  {formatBytes(preview.manifest.totals.total_size_bytes)})
                </span>
                <span>
                  License:{" "}
                  <strong className="font-mono-code">
                    {preview.manifest.license.spdx_expression}
                  </strong>{" "}
                  ({summarizeLicenseRisk(preview.manifest.license).label})
                </span>
                <span>
                  Signatures: <strong>{preview.envelope?.signatures.length}</strong>
                </span>
              </div>
              {hasUnsafePickle(preview.manifest) && (
                <div className="flex items-center gap-1.5 text-[#b91c1c] font-medium pt-1">
                  <AlertTriangle className="h-3.5 w-3.5" />
                  Warning: Manifest includes unsafe_pickle weight artifacts.
                </div>
              )}
            </div>
          )}

          <div className="bg-white border border-[#e5e7eb] rounded-lg p-4 space-y-2">
            <label
              htmlFor="trust-env"
              className="block text-xs font-semibold text-[#111827]"
            >
              2. NamespaceTrustDoc DSSE Envelope (Optional — required for first-time verified namespace)
            </label>
            <textarea
              id="trust-env"
              rows={4}
              value={trustEnvText}
              onChange={(e) => setTrustEnvText(e.target.value)}
              placeholder='Optional signed application/vnd.weightforge.namespace-trust.v1+json envelope'
              className="w-full p-2.5 rounded-md border border-[#e5e7eb] bg-[#fafafb] font-mono-code text-xs text-[#111827] focus:bg-white"
            />
          </div>

          <div className="bg-white border border-[#e5e7eb] rounded-lg p-4 space-y-2">
            <label
              htmlFor="sources-env"
              className="block text-xs font-semibold text-[#111827]"
            >
              3. Signed SourceBundle DSSE Envelope (Optional — advertises mirrors, HF, BitTorrent, IPFS)
            </label>
            <textarea
              id="sources-env"
              rows={4}
              value={sourcesEnvText}
              onChange={(e) => setSourcesEnvText(e.target.value)}
              placeholder='Optional signed application/vnd.weightforge.sources.v1+json envelope'
              className="w-full p-2.5 rounded-md border border-[#e5e7eb] bg-[#fafafb] font-mono-code text-xs text-[#111827] focus:bg-white"
            />
          </div>

          {submitError && (
            <div className="rounded-lg border border-[#fecaca] bg-[#fef2f2] p-3 text-xs text-[#b91c1c]">
              {submitError}
            </div>
          )}

          {published && (
            <div className="rounded-lg border border-[#a7f3d0] bg-[#ecfdf5] p-4 space-y-1.5 text-xs text-[#065f46]">
              <div className="flex items-center gap-1.5 font-semibold text-sm">
                <CheckCircle2 className="h-4 w-4" />
                Release published and appended to Transparency Log (#{published.log_index})
              </div>
              <div className="font-mono-code break-all">
                Digest: {published.manifest_digest}
              </div>
              {published.ipfs_cid && (
                <div className="font-mono-code">IPFS CID: {published.ipfs_cid}</div>
              )}
              <div className="pt-1">
                <Link
                  href={`/models/${encodeURIComponent(published.namespace)}/${encodeURIComponent(published.name)}`}
                  className="underline font-medium"
                >
                  Inspect published model &rarr;
                </Link>
              </div>
            </div>
          )}

          <button
            type="submit"
            disabled={!preview.manifest || submitting}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md text-xs font-semibold bg-[#0f766e] text-white hover:bg-[#115e59] disabled:opacity-50 transition-colors cursor-pointer"
          >
            <Upload className="h-3.5 w-3.5" strokeWidth={1.75} />
            {submitting ? "Publishing..." : "Publish Signed Release"}
          </button>
        </form>

        {/* CLI Reference Sidebar */}
        <aside className="bg-white border border-[#e5e7eb] rounded-lg p-5 space-y-3 h-fit">
          <h2 className="text-sm font-semibold text-[#111827] flex items-center gap-2">
            <Terminal className="h-4 w-4 text-[#0f766e]" strokeWidth={1.5} />
            Generate Envelopes via CLI
          </h2>
          <p className="text-xs text-[#4b5563]">
            Private keys never leave your workstation. Sign manifests offline using the Rust CLI,
            then publish via CLI or this form:
          </p>
          <pre className="p-3 rounded-md bg-[#f3f4f6] border border-[#e5e7eb] font-mono-code text-[11px] text-[#111827] overflow-x-auto leading-relaxed">{`# 1. Generate Ed25519 key + trust doc
weightforge keygen --namespace acme

# 2. Hash model dir (BLAKE3 + SHA-256)
weightforge init ./model-dir \\
  --namespace acme --name my-llm \\
  --version 1.0.0 --license Apache-2.0 \\
  --torrent

# 3. Sign canonical JCS into DSSE v1
weightforge sign manifest.json \\
  --key weightforge.key.json \\
  --out manifest.env.json

# 4. Publish directly from CLI
weightforge publish manifest.env.json \\
  --trust acme.trust.envelope.json`}</pre>
        </aside>
      </div>
    </div>
  );
}
