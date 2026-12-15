"use client";

import Link from "next/link";
import { Zap } from "lucide-react";

export default function Navigation() {
  return (
    <nav className="border-b border-dark-border bg-dark-bg/80 backdrop-blur sticky top-0 z-50">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="flex justify-between items-center h-16">
          <Link href="/" className="flex items-center gap-2">
            <Zap className="w-6 h-6 text-primary" />
            <span className="font-bold text-lg">Code Passport</span>
          </Link>

          <div className="flex items-center gap-6">
            <Link href="/" className="text-sm text-gray-400 hover:text-primary transition">
              Home
            </Link>
            <Link href="/dashboard" className="text-sm text-gray-400 hover:text-primary transition">
              Dashboard
            </Link>
            <Link href="/workspace" className="btn btn-primary text-sm">
              Start Here
            </Link>
          </div>
        </div>
      </div>
    </nav>
  );
}
