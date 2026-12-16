import Navigation from "@/components/Navigation";
import ProcessStep from "@/components/ProcessStep";
import Link from "next/link";
import {
  ArrowRight,
  CheckCircle,
  Code2,
  FileText,
  Lock,
  Shield,
  Zap,
} from "lucide-react";

const processSteps = [
  {
    number: 1,
    title: "Declare Authorship",
    description: "Choose a human, AI-assisted, or AI-autonomous label. The demo does not verify that declaration.",
    icon: <Code2 aria-hidden="true" className="h-6 w-6 text-primary" />,
  },
  {
    number: 2,
    title: "Enter or Paste Code",
    description: "Paste code locally or step through a fixed sample template; no AI provider is contacted.",
    icon: <FileText aria-hidden="true" className="h-6 w-6 text-primary" />,
  },
  {
    number: 3,
    title: "Review the Sample",
    description: "Explore the review screen. No automated risk analysis or security scan runs in this frontend.",
    icon: <Shield aria-hidden="true" className="h-6 w-6 text-primary" />,
  },
  {
    number: 4,
    title: "Simulate Approval",
    description: "A local UI state demonstrates the approval step; it is not real authorization.",
    icon: <CheckCircle aria-hidden="true" className="h-6 w-6 text-primary" />,
  },
  {
    number: 5,
    title: "Preview the Result",
    description: "The preview explicitly shows that no passport, digest, or cryptographic signature was created.",
    icon: <Lock aria-hidden="true" className="h-6 w-6 text-primary" />,
  },
  {
    number: 6,
    title: "No External Submission",
    description: "Nothing is sent to Sigstore Rekor, and no independent verification is available in this demo.",
    icon: <Zap aria-hidden="true" className="h-6 w-6 text-primary" />,
  },
];

const plannedCapabilities = [
  {
    icon: <Lock aria-hidden="true" className="mb-4 h-8 w-8 text-primary" />,
    title: "Cryptographic Signing",
    description: "A future integrated product may create and verify signatures. This frontend prototype does not sign artifacts.",
  },
  {
    icon: <Shield aria-hidden="true" className="mb-4 h-8 w-8 text-primary" />,
    title: "Provenance Records",
    description: "Backend-backed provenance is planned for a separate integration phase; no record is created here.",
  },
  {
    icon: <Zap aria-hidden="true" className="mb-4 h-8 w-8 text-primary" />,
    title: "Transparency Log",
    description: "Rekor integration is not connected in this standalone UI, and the demo creates no log entry.",
  },
  {
    icon: <Code2 aria-hidden="true" className="mb-4 h-8 w-8 text-primary" />,
    title: "Authorship Labels",
    description: "The demo lets you explore declared labels; it cannot independently prove who or what wrote code.",
  },
  {
    icon: <CheckCircle aria-hidden="true" className="mb-4 h-8 w-8 text-primary" />,
    title: "Approval Workflow",
    description: "Approval controls only change local UI state and do not authorize or enforce any action.",
  },
  {
    icon: <FileText aria-hidden="true" className="mb-4 h-8 w-8 text-primary" />,
    title: "Verifiable Artifact",
    description: "No artifact package is issued or verified by this frontend prototype.",
  },
];

export default function Home() {
  return (
    <main className="min-h-screen bg-dark-bg">
      <Navigation />

      <section aria-labelledby="hero-title" className="border-b border-dark-border">
        <div className="mx-auto max-w-7xl px-4 py-20 sm:px-6 sm:py-32 lg:px-8">
          <div className="text-center">
            <p className="mb-4 inline-flex rounded-full border border-warning/30 bg-warning/5 px-3 py-1 text-xs font-medium text-warning">
              Standalone frontend demo — no backend, AI, signing, or Rekor services connected
            </p>
            <h1 className="mb-6 bg-gradient-to-r from-primary to-accent bg-clip-text text-transparent" id="hero-title">
              Explore the Code Passport UI
            </h1>
            <p className="mx-auto mb-8 max-w-2xl text-xl text-gray-400">
              Walk through a provenance workflow prototype. All approval and passport states are local simulations; this interface does not create or verify attestations.
            </p>
            <div className="flex flex-wrap justify-center gap-4">
              <Link className="btn btn-primary px-8 py-3 text-lg" href="/workspace">
                Try the Demo <ArrowRight aria-hidden="true" className="ml-2 inline h-5 w-5" />
              </Link>
              <Link className="btn btn-secondary px-8 py-3 text-lg" href="#features">
                Planned Capabilities
              </Link>
            </div>
          </div>

          <section aria-label="Demo facts" className="mx-auto mt-16 grid max-w-3xl grid-cols-1 gap-4 sm:grid-cols-3">
            <div className="text-center"><div className="text-3xl font-bold text-primary">3</div><p className="text-sm text-gray-400">Authorship labels</p></div>
            <div className="text-center"><div className="text-3xl font-bold text-primary">1</div><p className="text-sm text-gray-400">Local demo workflow</p></div>
            <div className="text-center"><div className="text-3xl font-bold text-primary">0</div><p className="text-sm text-gray-400">External services called</p></div>
          </section>
        </div>
      </section>

      <section aria-labelledby="process-title" className="border-b border-dark-border">
        <div className="mx-auto max-w-7xl px-4 py-20 sm:px-6 sm:py-32 lg:px-8">
          <h2 className="mb-4 text-center" id="process-title">How the Demo Works</h2>
          <p className="mx-auto mb-16 max-w-3xl text-center text-sm text-gray-400">
            These screens illustrate a possible future workflow. They do not create production provenance or enforce approval.
          </p>
          <div className="relative grid gap-6 md:grid-cols-3">
            {processSteps.map((step) => (
              <div className="relative" key={step.number}>
                <ProcessStep {...step} />
              </div>
            ))}
          </div>
        </div>
      </section>

      <section aria-labelledby="features-title" className="border-b border-dark-border" id="features">
        <div className="mx-auto max-w-7xl px-4 py-20 sm:px-6 sm:py-32 lg:px-8">
          <h2 className="mb-4 text-center" id="features-title">Planned Product Capabilities</h2>
          <p className="mx-auto mb-16 max-w-3xl text-center text-sm text-warning">
            Illustrative roadmap only. None of these security, signing, verification, or external-service capabilities is active in this standalone frontend.
          </p>
          <div className="grid gap-8 md:grid-cols-3">
            {plannedCapabilities.map((capability) => (
              <article className="card" key={capability.title}>
                {capability.icon}
                <h3>{capability.title}</h3>
                <p className="mt-2 text-sm text-gray-400">{capability.description}</p>
              </article>
            ))}
          </div>
        </div>
      </section>

      <section className="border-b border-dark-border bg-gradient-to-r from-dark-card to-dark-bg/50" aria-labelledby="cta-title">
        <div className="mx-auto max-w-7xl px-4 py-16 sm:px-6 sm:py-24 lg:px-8">
          <div className="text-center">
            <h2 className="mb-6" id="cta-title">Explore the Local Prototype</h2>
            <p className="mx-auto mb-8 max-w-2xl text-gray-400">
              Try the UI flow with clearly marked mock data. Nothing is persisted or sent to an external service.
            </p>
            <Link className="btn btn-primary px-8 py-3 text-lg" href="/workspace">
              Open Demo Workspace <ArrowRight aria-hidden="true" className="ml-2 inline h-5 w-5" />
            </Link>
          </div>
        </div>
      </section>

      <footer className="border-t border-dark-border">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-6 px-4 py-12 sm:px-6 lg:px-8">
          <p className="text-sm text-gray-500">Code Passport UI prototype. Mock data and simulated interactions only.</p>
          <nav aria-label="Project links" className="flex flex-wrap gap-6">
            <a className="text-sm text-gray-400 transition-colors hover:text-primary" href="https://github.com/defender-777/code-passport/blob/main/frontend/README.md" rel="noopener noreferrer" target="_blank">
              Docs<span className="sr-only"> (opens in a new tab)</span>
            </a>
            <a className="text-sm text-gray-400 transition-colors hover:text-primary" href="https://github.com/defender-777/code-passport" rel="noopener noreferrer" target="_blank">
              GitHub<span className="sr-only"> (opens in a new tab)</span>
            </a>
            <a className="text-sm text-gray-400 transition-colors hover:text-primary" href="https://github.com/defender-777/code-passport/issues" rel="noopener noreferrer" target="_blank">
              Issues<span className="sr-only"> (opens in a new tab)</span>
            </a>
          </nav>
        </div>
      </footer>
    </main>
  );
}
