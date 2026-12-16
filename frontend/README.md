# Code Passport Frontend

Standalone Next.js 15 / React / TypeScript UI prototype for exploring a software-provenance workflow. The frontend currently uses local page state and static sample data only. It does not call the FastAPI backend, an AI model, authentication, signing services, or Sigstore Rekor.

## Architecture

```text
src/
├── app/
│   ├── layout.tsx             # Root metadata, viewport, and global styles
│   ├── icon.svg               # Browser/app icon
│   ├── globals.css            # Tailwind layers, shared controls, reduced-motion support
│   ├── page.tsx               # Landing page and demo disclosure
│   ├── dashboard/page.tsx     # Static sample dashboard and local report download
│   └── workspace/page.tsx     # Simulated authorship/review/approval flow
├── components/
│   ├── Navigation.tsx         # Shared navigation
│   ├── ProcessStep.tsx        # Landing-page process card
│   └── StatCard.tsx           # Dashboard metric card
└── data/
    └── demoData.ts            # Sample templates, labels, metrics, and records
```

`src/data/demoData.ts` keeps mock values separate from presentation components so a later, separately scoped integration can replace them.

## Requirements and installation

Use Node.js 18.18 or later (Node.js 20 LTS or later recommended) and npm. Install from the committed lockfile:

```bash
cd frontend
npm ci
```

No environment file or API key is required. The application currently reads no environment variables. Do not place secrets in `NEXT_PUBLIC_*` variables; Next.js exposes those values in browser bundles.

## Development and validation

```bash
npm run dev
npm run lint
npx tsc --noEmit
npm run build
npm audit
```

The development server is normally available at `http://localhost:3000`. The project does not currently include a dedicated unit or browser-test runner, so use the manual checklist below in addition to the commands above.

## Demo behavior and limits

- The authorship choice is a user-declared label; it is not verified.
- The AI-autonomous path selects a fixed sample template by display label. Its note is not sent to a model and does not affect the template.
- Pasted code remains in the current page state; this frontend does not upload or persist it.
- Approval checkboxes and the resulting “approved” state are local UI simulation only. They do not grant authorization or enforce policy.
- The passport screen is a preview. It does not create a passport, hash, signature, provenance statement, DSSE envelope, or Rekor entry. Downloading that preview is intentionally unavailable.
- Dashboard metrics and records are illustrative static values. The sample report button downloads those values as a JSON file marked as demo data.
- Clipboard use depends on browser support and permission; a user-visible message is shown if it is unavailable or denied.

## Manual review checklist

1. Open `/`, `/dashboard`, and `/workspace` at desktop, tablet, and mobile widths.
2. Use keyboard navigation and verify visible focus, labeled inputs, and button names.
3. In the workspace, try all authorship choices, an empty input, sample-template selection, copy with clipboard permission denied, approval with each confirmation unchecked, approval after both confirmations, and rejection.
4. Confirm the UI never states that a real signature, hash, passport, risk scan, or Rekor submission occurred.
5. On the dashboard, open and close sample record details and download the JSON sample report.
6. Enable the operating system's reduced-motion preference and verify transitions and smooth scrolling are suppressed.

## Future integration boundary

Backend APIs, authentication/authorization, real approval decisions, AI code generation, cryptographic signing, provenance generation, and Rekor publication/verification are not part of this frontend stabilization work. The UI must not be treated as an authorization or security boundary; future integration must enforce those decisions on the backend.
