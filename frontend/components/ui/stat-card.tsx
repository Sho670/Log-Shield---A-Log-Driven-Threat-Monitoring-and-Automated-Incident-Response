"use client";

import { motion } from "framer-motion";
import { LucideIcon } from "lucide-react";
import { cn } from "@/lib/utils";

interface StatCardProps {
  label: string;
  value: string | number;
  icon: LucideIcon;
  accent?: "primary" | "accent" | "cyan" | "critical";
  trend?: string;
}

const accentMap = {
  primary: "text-primary bg-primary/10",
  accent: "text-accent bg-accent/10",
  cyan: "text-cyan bg-cyan/10",
  critical: "text-severity-critical bg-severity-critical/10",
};

export function StatCard({ label, value, icon: Icon, accent = "primary", trend }: StatCardProps) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.3 }}
      className="glass-card flex items-center justify-between"
    >
      <div>
        <p className="text-sm text-slate-400">{label}</p>
        <p className="mt-1 text-2xl font-semibold text-slate-100">{value}</p>
        {trend && <p className="mt-1 text-xs text-slate-500">{trend}</p>}
      </div>
      <div className={cn("rounded-lg p-3", accentMap[accent])}>
        <Icon className="h-5 w-5" />
      </div>
    </motion.div>
  );
}
