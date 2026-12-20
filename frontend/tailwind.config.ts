import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./src/pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        "dark-bg": "#0a0e27",
        "dark-card": "#111833",
        "dark-border": "#1e2749",
        "primary": "#00d9ff",
        "primary-dark": "#00a8cc",
        "accent": "#7c3aed",
        "success": "#10b981",
        "warning": "#f59e0b",
        "error": "#ef4444",
      },
      fontFamily: {
        "sans": ["system-ui", "sans-serif"],
        "mono": ["Fira Code", "monospace"],
      },
    },
  },
  plugins: [],
};
export default config;
