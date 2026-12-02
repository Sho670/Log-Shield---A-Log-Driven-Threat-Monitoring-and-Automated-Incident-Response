"use client";

import { Bell, Search, UserCircle } from "lucide-react";

export function Topbar() {
  return (
    <header className="sticky top-0 z-30 flex h-16 items-center justify-between border-b border-border bg-surface/60 px-6 backdrop-blur-md">
      <div className="flex w-full max-w-md items-center gap-2 rounded-lg border border-border bg-surfaceLight px-3 py-2">
        <Search className="h-4 w-4 text-slate-500" />
        <input
          type="text"
          placeholder="Search IPs, users, events..."
          className="w-full bg-transparent text-sm text-slate-200 placeholder:text-slate-500 focus:outline-none"
        />
      </div>

      <div className="flex items-center gap-4">
        <button className="relative rounded-lg p-2 text-slate-400 hover:bg-surfaceLight hover:text-slate-100">
          <Bell className="h-5 w-5" />
          <span className="absolute right-1.5 top-1.5 h-2 w-2 rounded-full bg-severity-critical" />
        </button>
        <div className="flex items-center gap-2 text-sm text-slate-300">
          <UserCircle className="h-6 w-6 text-slate-400" />
          <span>Analyst</span>
        </div>
      </div>
    </header>
  );
}
