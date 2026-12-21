import type { Metadata, Viewport } from "next";
import type { ReactNode } from "react";
import { AuthProvider } from "@/components/AuthProvider";
import "./globals.css";

export const metadata: Metadata = {
  title: "Code Passport — Provenance Intelligence",
  description: "Traceable code provenance, cryptographic attestations and independent artifact verification.",
};

export const viewport: Viewport = { width: "device-width", initialScale: 1 };

interface RootLayoutProps { readonly children: ReactNode; }

export default function RootLayout({ children }: RootLayoutProps) {
  return <html lang="en"><body><AuthProvider>{children}</AuthProvider></body></html>;
}
