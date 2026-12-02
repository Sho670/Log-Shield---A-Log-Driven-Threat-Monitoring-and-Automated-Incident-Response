"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  LayoutDashboard,
  Activity,
  Globe2,
  ShieldAlert,
  BrainCircuit,
  BarChart3,
  Siren,
  FileText,
  Users,
  Settings,
  ShieldCheck,
} from "lucide-react";
import { cn } from "@/lib/utils";

const navItems = [
  { href: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { href: "/live-monitoring", label: "Live Monitoring", icon: Activity },
  { href: "/threat-intelligence", label: "Threat Intelligence", icon: Globe2 },
  { href: "/attacks", label: "Detected Attacks", icon: ShieldAlert },
  { href: "/predictions", label: "AI Predictions", icon: BrainCircuit },
  { href: "/analytics", label: "Analytics", icon: BarChart3 },
  { href: "/incidents", label: "Incident Response", icon: Siren },
  { href: "/reports", label: "Reports", icon: FileText },
  { href: "/users", label: "Users", icon: Users },
  { href: "/settings", label: "Settings", icon: Settings },
];

export function Sidebar() {
  const pathname = usePathname();

  return (
    <aside className="fixed left-0 top-0 z-40 hidden h-screen w-64 flex-col border-r border-border bg-surface/80 backdrop-blur-md md:flex">
      <div className="flex items-center gap-2 px-6 py-5">
        <ShieldCheck className="h-7 w-7 text-primary" />
        <span className="text-lg font-bold tracking-tight text-slate-100">
          Log<span className="text-primary">SHIELD</span>
        </span>
      </div>

      <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-2">
        {navItems.map(({ href, label, icon: Icon }) => {
          const active = pathname?.startsWith(href);
          return (
            <Link
              key={href}
              href={href}
              className={cn(
                "flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors",
                active
                  ? "bg-primary/15 text-primary shadow-glow"
                  : "text-slate-400 hover:bg-surfaceLight hover:text-slate-100"
              )}
            >
              <Icon className="h-4 w-4" />
              {label}
            </Link>
          );
        })}
      </nav>

      <div className="border-t border-border px-4 py-4 text-xs text-slate-500">
        LogSHIELD v0.1.0 &middot; Self-hosted
      </div>
    </aside>
  );
}
