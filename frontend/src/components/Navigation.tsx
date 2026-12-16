import Link from "next/link";
import { Zap } from "lucide-react";

export default function Navigation() {
  return (
    <nav aria-label="Primary navigation" className="sticky top-0 z-50 border-b border-dark-border bg-dark-bg/80 backdrop-blur">
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="flex min-h-16 flex-wrap items-center justify-between gap-3 py-2">
          <Link aria-label="Code Passport home" className="flex items-center gap-2" href="/">
            <Zap aria-hidden="true" className="h-6 w-6 text-primary" />
            <span className="text-lg font-bold">Code Passport</span>
          </Link>

          <div className="flex flex-wrap items-center gap-3 sm:gap-6">
            <Link className="text-sm text-gray-400 transition-colors hover:text-primary" href="/">
              Home
            </Link>
            <Link className="text-sm text-gray-400 transition-colors hover:text-primary" href="/dashboard">
              Demo Dashboard
            </Link>
            <Link className="btn btn-primary text-sm" href="/workspace">
              Start Demo
            </Link>
          </div>
        </div>
      </div>
    </nav>
  );
}
