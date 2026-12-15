import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Code Passport",
  description: "Every AI commit deserves a passport. Verifiable software provenance.",
  viewport: "width=device-width, initial-scale=1",
};

interface RootLayoutProps {
  readonly children: React.ReactNode;
}

export default function RootLayout({ children }: RootLayoutProps) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
