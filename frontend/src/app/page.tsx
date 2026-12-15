"use client";

import Navigation from "@/components/Navigation";
import ProcessStep from "@/components/ProcessStep";
import Link from "next/link";
import {
  ArrowRight,
  Code2,
  FileText,
  Lock,
  CheckCircle,
  Zap,
  Shield,
} from "lucide-react";

export default function Home() {
  const processSteps = [
    {
      number: 1,
      title: "Select Authorship",
      description: "Choose how your code was created: human, AI-assisted, or AI autonomous.",
      icon: <Code2 className="w-6 h-6 text-primary" />,
    },
    {
      number: 2,
      title: "Generate or Submit Code",
      description:
        "Provide a prompt for AI to generate code, or submit your own code artifact.",
      icon: <FileText className="w-6 h-6 text-primary" />,
    },
    {
      number: 3,
      title: "Risk Classification",
      description: "The system automatically classifies risk and flags items needing approval.",
      icon: <Shield className="w-6 h-6 text-primary" />,
    },
    {
      number: 4,
      title: "Human Approval",
      description: "Review, approve, or reject code with full provenance context.",
      icon: <CheckCircle className="w-6 h-6 text-primary" />,
    },
    {
      number: 5,
      title: "Cryptographic Signing",
      description: "Generate SHA-256 hash and sign with Ed25519 for authenticity.",
      icon: <Lock className="w-6 h-6 text-primary" />,
    },
    {
      number: 6,
      title: "Obtain Attestation",
      description: "Submit to Sigstore Rekor for independent verification.",
      icon: <Zap className="w-6 h-6 text-primary" />,
    },
  ];

  return (
    <main className="min-h-screen bg-dark-bg">
      <Navigation />

      {/* Hero Section */}
      <section className="border-b border-dark-border">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-20 sm:py-32">
          <div className="text-center">
            <h1 className="mb-6 bg-gradient-to-r from-primary to-accent bg-clip-text text-transparent">
              Every AI Commit Deserves a Passport
            </h1>
            <p className="text-xl text-gray-400 mb-8 max-w-2xl mx-auto">
              Record authorship, model identity, human approval, and cryptographic attestations. Build verifiable software with Code Passport.
            </p>
            <div className="flex gap-4 justify-center">
              <Link href="/workspace" className="btn btn-primary text-lg px-8 py-3">
                Get Started <ArrowRight className="w-5 h-5 inline ml-2" />
              </Link>
              <Link href="#features" className="btn btn-secondary text-lg px-8 py-3">
                Learn More
              </Link>
            </div>
          </div>

          {/* Quick Stats */}
          <div className="grid grid-cols-3 gap-4 mt-16 max-w-3xl mx-auto">
            <div className="text-center">
              <div className="text-3xl font-bold text-primary">100%</div>
              <p className="text-sm text-gray-400">Verifiable</p>
            </div>
            <div className="text-center">
              <div className="text-3xl font-bold text-primary">Zero</div>
              <p className="text-sm text-gray-400">Trust Required</p>
            </div>
            <div className="text-center">
              <div className="text-3xl font-bold text-primary">Forever</div>
              <p className="text-sm text-gray-400">Immutable Record</p>
            </div>
          </div>
        </div>
      </section>

      {/* Process Section */}
      <section className="border-b border-dark-border">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-20 sm:py-32">
          <h2 className="text-center mb-16">How Code Passport Works</h2>
          <div className="grid md:grid-cols-3 gap-6 relative">
            {processSteps.map((step) => (
              <div key={step.number} className="relative">
                <ProcessStep {...step} />
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Features Section */}
      <section id="features" className="border-b border-dark-border">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-20 sm:py-32">
          <h2 className="text-center mb-16">Enterprise-Grade Security</h2>
          <div className="grid md:grid-cols-3 gap-8">
            <div className="card">
              <Lock className="w-8 h-8 text-primary mb-4" />
              <h3>Cryptographic Signing</h3>
              <p className="text-gray-400 text-sm mt-2">
                Ed25519 signatures ensure authenticity. SHA-256 hashing creates immutable identities.
              </p>
            </div>
            <div className="card">
              <Shield className="w-8 h-8 text-primary mb-4" />
              <h3>in-toto Provenance</h3>
              <p className="text-gray-400 text-sm mt-2">
                Complete chain of custody from authorship through approval and deployment.
              </p>
            </div>
            <div className="card">
              <Zap className="w-8 h-8 text-primary mb-4" />
              <h3>Sigstore Integration</h3>
              <p className="text-gray-400 text-sm mt-2">
                Rekor transparency log provides independent verification without external trust.
              </p>
            </div>
            <div className="card">
              <Code2 className="w-8 h-8 text-primary mb-4" />
              <h3>Multi-Author Support</h3>
              <p className="text-gray-400 text-sm mt-2">
                Track human, AI-assisted, and AI autonomous code with model identity and versioning.
              </p>
            </div>
            <div className="card">
              <CheckCircle className="w-8 h-8 text-primary mb-4" />
              <h3>Approval Workflows</h3>
              <p className="text-gray-400 text-sm mt-2">
                Risk-based approval workflows ensure code quality before attestation.
              </p>
            </div>
            <div className="card">
              <FileText className="w-8 h-8 text-primary mb-4" />
              <h3>Verifiable Artifact</h3>
              <p className="text-gray-400 text-sm mt-2">
                Code Passport contains all metadata for reproducible verification by third parties.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* CTA Section */}
      <section className="bg-gradient-to-r from-dark-card to-dark-bg/50 border-b border-dark-border">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-16 sm:py-24">
          <div className="text-center">
            <h2 className="mb-6">Build Verifiable Software Today</h2>
            <p className="text-gray-400 mb-8 max-w-2xl mx-auto">
              Whether you're generating code with AI or collaborating with humans, every commit gets a cryptographic passport.
            </p>
            <Link href="/workspace" className="btn btn-primary text-lg px-8 py-3">
              Start Generating Passports <ArrowRight className="w-5 h-5 inline ml-2" />
            </Link>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="border-t border-dark-border">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-12">
          <div className="flex justify-between items-center">
            <p className="text-sm text-gray-500">
              © 2024 Code Passport. Cryptographic provenance for the AI era.
            </p>
            <div className="flex gap-6">
              <a 
                href="https://github.com/defender-777/code-passport/blob/main/README.md" 
                target="_blank"
                rel="noopener noreferrer"
                className="text-sm text-gray-400 hover:text-primary transition"
              >
                Docs
              </a>
              <a 
                href="https://github.com/defender-777/code-passport" 
                target="_blank"
                rel="noopener noreferrer"
                className="text-sm text-gray-400 hover:text-primary transition"
              >
                GitHub
              </a>
              <a 
                href="https://github.com/defender-777/code-passport/issues" 
                target="_blank"
                rel="noopener noreferrer"
                className="text-sm text-gray-400 hover:text-primary transition"
              >
                Status
              </a>
            </div>
          </div>
        </div>
      </footer>
    </main>
  );
}
