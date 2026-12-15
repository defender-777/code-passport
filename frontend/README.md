# Code Passport - Frontend

Premium dark developer-tool aesthetic for Code Passport, a software provenance platform that records authorship, AI model involvement, human approval, and cryptographic attestations.

## Overview

This is the Next.js frontend for Code Passport. It provides:

- **Landing Page**: Hero section, process visualization, security features
- **Dashboard**: Statistics, recent provenance records, quick actions
- **Code Workspace**: Multi-step workflow for creating code passports
  - Authorship selection (Human, AI-Assisted, AI Autonomous)
  - Code generation or submission
  - Human approval workflows
  - Passport generation and verification

## Tech Stack

- **Framework**: Next.js 15 with TypeScript
- **Styling**: Tailwind CSS
- **UI Components**: React
- **Icons**: Lucide React
- **Build Tool**: Node.js/npm

## Getting Started

### Prerequisites

- Node.js 18+ 
- npm or yarn

### Installation

1. Install dependencies:
```bash
npm install
```

2. Create environment file:
```bash
cp .env.example .env.local
```

3. Update `.env.local` with your backend API URL (optional for local development):
```env
NEXT_PUBLIC_API_URL=http://localhost:8000
```

### Development

Start the development server:

```bash
npm run dev
```

The application will be available at `http://localhost:3000`

### Build

Build for production:

```bash
npm run build
```

Start production server:

```bash
npm start
```

## Project Structure

```
src/
├── app/
│   ├── layout.tsx          # Root layout
│   ├── globals.css         # Global styles
│   ├── page.tsx            # Landing page
│   ├── dashboard/
│   │   └── page.tsx        # Dashboard
│   └── workspace/
│       └── page.tsx        # Code generation workspace
└── components/
    ├── Navigation.tsx      # Top navigation
    ├── ProcessStep.tsx     # Process visualization component
    └── StatCard.tsx        # Statistics display component
```

## Features

### Landing Page (`/`)
- Headline: "Every AI Commit Deserves a Passport"
- Six-step process visualization
- Enterprise security features
- Call-to-action buttons

### Dashboard (`/dashboard`)
- Key statistics (total passports, verified artifacts, AI-assisted commits)
- Recent provenance records table
- Quick actions
- Verification status

### Workspace (`/workspace`)
Multi-step workflow:

1. **Authorship Selection**
   - Human Only
   - AI-Assisted
   - AI Autonomous

2. **Code Input**
   - Prompt input (for AI generation)
   - Code submission (for human/assisted)
   - AI model selector

3. **Output Review**
   - Code display with syntax highlighting
   - Copy functionality
   - Authorship metadata
   - Risk classification

4. **Human Approval**
   - Risk assessment display
   - Approval checkboxes
   - Approve/Reject actions

5. **Passport Display**
   - Passport ID
   - Author and model information
   - Approval status
   - SHA-256 hash
   - Cryptographic signature status
   - Sigstore Rekor reference
   - Verification status checklist

## Styling

The application uses a premium dark developer-tool aesthetic:

- **Primary Color**: Cyan (#00d9ff)
- **Accent Color**: Purple (#7c3aed)
- **Background**: Very dark navy (#0a0e27)
- **Card Background**: Slightly lighter (#111833)
- **Borders**: Muted blue (#1e2749)

Custom Tailwind CSS components:
- `.btn` / `.btn-primary` / `.btn-secondary` / `.btn-accent`: Button variants
- `.card`: Styled card containers
- `.input` / `.textarea`: Form elements
- `.select`: Select dropdowns

## Environment Variables

See `.env.example` for available configuration:

- `NEXT_PUBLIC_API_URL`: Backend API endpoint
- `NEXT_PUBLIC_ENVIRONMENT`: Development/production flag
- `NEXT_PUBLIC_BACKEND_URL`: Backend service URL
- `NEXT_PUBLIC_REKOR_URL`: Sigstore Rekor endpoint
- `NEXT_PUBLIC_OPENROUTER_API_KEY`: Optional local AI model key

## API Integration

The frontend is designed for easy integration with the backend:

### Expected Backend Endpoints

```
POST /api/generate      # Generate code with AI
POST /api/passport      # Create passport
GET  /api/passports     # List passports
GET  /api/passport/:id  # Get passport details
POST /api/approve       # Approve code
```

Code is currently using mock data and simulated API calls. Update the components to call actual backend endpoints as needed.

## Testing

Currently no test framework is configured. The application can be tested manually through the UI or by integrating a test runner like Jest and React Testing Library.

## Deployment

### Vercel (Recommended for Next.js)

```bash
npm run build
vercel deploy
```

### Docker

```dockerfile
FROM node:18-alpine
WORKDIR /app
COPY . .
RUN npm install
RUN npm run build
EXPOSE 3000
CMD ["npm", "start"]
```

## Development Notes

- All pages use the `"use client"` directive for interactivity
- Navigation is consistent across all pages
- Loading states are simulated (replace with actual API calls)
- Error handling can be enhanced with actual backend integration
- Responsive design works on mobile, tablet, and desktop

## Future Enhancements

- API integration with backend service
- Real code generation via OpenRouter
- Authentication and user accounts
- Code syntax highlighting for more languages
- Passport sharing and verification UI
- GitHub integration
- Dark/light mode toggle
- Mobile-optimized forms

## Support

For questions about the Code Passport project, refer to the main repository:
https://github.com/defender-777/code-passport
