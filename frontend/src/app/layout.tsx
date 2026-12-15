import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Code Passport",
  description: "Every AI commit deserves a passport. Verifiable software provenance.",
  viewport: "width=device-width, initial-scale=1",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
