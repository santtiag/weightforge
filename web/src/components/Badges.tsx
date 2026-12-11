"use client";

import { useState } from "react";
import { Check, Copy, ShieldCheck, Users, ShieldAlert } from "lucide-react";

export function TrustBadge({ tier }: { tier: string }) {
  if (tier === "verified_publisher") {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium bg-[#ecfdf5] text-[#047857] border border-[#a7f3d0]">
        <ShieldCheck className="h-3.5 w-3.5" strokeWidth={1.75} />
        Verified Publisher
      </span>
    );
  }
  if (tier === "community_archive") {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium bg-[#eff6ff] text-[#1d4ed8] border border-[#bfdbfe]">
        <Users className="h-3.5 w-3.5" strokeWidth={1.75} />
        Community Archive
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium bg-[#fef2f2] text-[#b91c1c] border border-[#fecaca]">
      <ShieldAlert className="h-3.5 w-3.5" strokeWidth={1.75} />
      Unverified
    </span>
  );
}

export function CopyButton({
  value,
  label = "Copy",
}: {
  value: string;
  label?: string;
}) {
  const [copied, setCopied] = useState(false);

  const onCopy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      // clipboard unavailable in insecure context
    }
  };

  return (
    <button
      type="button"
      onClick={onCopy}
      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium border border-[#e5e7eb] bg-white text-[#374151] hover:bg-[#f9fafb] hover:text-[#111827] transition-colors duration-150 cursor-pointer"
    >
      {copied ? (
        <>
          <Check className="h-3.5 w-3.5 text-[#047857]" strokeWidth={1.75} />
          <span>Copied</span>
        </>
      ) : (
        <>
          <Copy className="h-3.5 w-3.5" strokeWidth={1.5} />
          <span>{label}</span>
        </>
      )}
    </button>
  );
}
