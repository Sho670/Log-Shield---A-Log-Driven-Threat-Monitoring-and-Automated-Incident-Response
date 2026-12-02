import type { Config } from "tailwindcss";

const config: Config = {
  darkMode: "class",
  content: [
    "./app/**/*.{ts,tsx}",
    "./components/**/*.{ts,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        background: "#0a0e17",
        surface: "#0f1420",
        surfaceLight: "#161c2c",
        border: "#232a3d",
        primary: {
          DEFAULT: "#3b82f6", // blue
          light: "#60a5fa",
          dark: "#1d4ed8",
        },
        accent: {
          DEFAULT: "#a855f7", // purple
          light: "#c084fc",
        },
        cyan: {
          DEFAULT: "#22d3ee",
        },
        severity: {
          critical: "#ef4444",
          high: "#f97316",
          medium: "#eab308",
          low: "#3b82f6",
          info: "#64748b",
        },
      },
      backgroundImage: {
        "grid-pattern":
          "linear-gradient(rgba(59,130,246,0.05) 1px, transparent 1px), linear-gradient(90deg, rgba(59,130,246,0.05) 1px, transparent 1px)",
      },
      boxShadow: {
        glow: "0 0 20px rgba(59,130,246,0.35)",
        "glow-purple": "0 0 20px rgba(168,85,247,0.35)",
      },
      backdropBlur: {
        xs: "2px",
      },
    },
  },
  plugins: [require("tailwindcss-animate")],
};

export default config;
