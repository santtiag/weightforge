"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import {
  Compass,
  HardDrive,
  Network,
  Upload,
  ShieldCheck,
  Menu,
  X,
} from "lucide-react";
import {
  DAEMON_URL,
  REGISTRY_URL,
  getDaemonStatus,
  getRegistryHealth,
} from "@/lib/api";

const NAV_ITEMS = [
  { href: "/", label: "Explore", icon: Compass },
  { href: "/library", label: "Local Library", icon: HardDrive },
  { href: "/mirrors", label: "Mirrors & Federation", icon: Network },
  { href: "/publish", label: "Publish Model", icon: Upload },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [registryOnline, setRegistryOnline] = useState<boolean | null>(null);
  const [daemonOnline, setDaemonOnline] = useState<boolean | null>(null);

  useEffect(() => {
    let active = true;
    getRegistryHealth()
      .then(() => active && setRegistryOnline(true))
      .catch(() => active && setRegistryOnline(false));
    getDaemonStatus()
      .then(() => active && setDaemonOnline(true))
      .catch(() => active && setDaemonOnline(false));
    return () => {
      active = false;
    };
  }, []);

  return (
    <div className="min-h-screen flex bg-[#fafafb] text-[#111827]">
      {/* Desktop Sidebar */}
      <aside className="hidden md:flex md:w-60 md:flex-col border-r border-[#e5e7eb] bg-[#f3f4f6] shrink-0">
        <div className="h-14 px-4 flex items-center gap-2.5 border-b border-[#e5e7eb]">
          <span className="inline-flex h-7 w-7 items-center justify-center rounded-md bg-[#0f766e] text-white">
            <ShieldCheck className="h-4 w-4" strokeWidth={1.75} />
          </span>
          <span className="font-semibold tracking-[-0.02em] text-sm text-[#111827]">
            WeightForge
          </span>
        </div>

        <nav className="flex-1 p-3 space-y-1" aria-label="Main navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive =
              item.href === "/"
                ? pathname === "/" || pathname.startsWith("/models/")
                : pathname.startsWith(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`flex items-center gap-2.5 px-3 py-2 rounded-md text-sm font-medium transition-colors duration-150 ${
                  isActive
                    ? "bg-white text-[#0f766e] border border-[#e5e7eb]"
                    : "text-[#4b5563] hover:text-[#111827] hover:bg-[#e5e7eb]/60 border border-transparent"
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" strokeWidth={1.5} />
                <span>{item.label}</span>
              </Link>
            );
          })}
        </nav>

        <div className="p-3 border-t border-[#e5e7eb] space-y-2 text-xs">
          <div className="flex items-center justify-between text-[#4b5563]">
            <span>Registry</span>
            <StatusDot online={registryOnline} />
          </div>
          <div className="font-mono-code text-[11px] text-[#6b7280] truncate">
            {REGISTRY_URL}
          </div>
          <div className="flex items-center justify-between text-[#4b5563] pt-1">
            <span>Local Daemon</span>
            <StatusDot online={daemonOnline} />
          </div>
          <div className="font-mono-code text-[11px] text-[#6b7280] truncate">
            {DAEMON_URL}
          </div>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Mobile Header */}
        <header className="md:hidden h-14 px-4 border-b border-[#e5e7eb] bg-white flex items-center justify-between">
          <Link href="/" className="flex items-center gap-2 font-semibold text-sm">
            <span className="inline-flex h-7 w-7 items-center justify-center rounded-md bg-[#0f766e] text-white">
              <ShieldCheck className="h-4 w-4" strokeWidth={1.75} />
            </span>
            <span>WeightForge</span>
          </Link>
          <button
            type="button"
            onClick={() => setMobileOpen((v) => !v)}
            className="p-2 rounded-md border border-[#e5e7eb] text-[#374151]"
            aria-label="Toggle navigation menu"
          >
            {mobileOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>
        </header>

        {mobileOpen && (
          <nav className="md:hidden border-b border-[#e5e7eb] bg-[#f3f4f6] p-3 space-y-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  onClick={() => setMobileOpen(false)}
                  className="flex items-center gap-2.5 px-3 py-2 rounded-md text-sm font-medium text-[#374151] hover:bg-white"
                >
                  <Icon className="h-4 w-4" strokeWidth={1.5} />
                  <span>{item.label}</span>
                </Link>
              );
            })}
          </nav>
        )}

        <main className="flex-1 w-full max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-6">
          {children}
        </main>
      </div>
    </div>
  );
}

function StatusDot({ online }: { online: boolean | null }) {
  if (online === null) {
    return (
      <span className="inline-flex items-center gap-1.5 text-[#6b7280]">
        <span className="h-2 w-2 rounded-full bg-[#9ca3af]" />
        Checking
      </span>
    );
  }
  if (online) {
    return (
      <span className="inline-flex items-center gap-1.5 text-[#047857] font-medium">
        <span className="h-2 w-2 rounded-full bg-[#059669]" />
        Online
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-[#6b7280]">
      <span className="h-2 w-2 rounded-full bg-[#d1d5db]" />
      Offline
    </span>
  );
}
