# Sentinel Dashboard

React + TypeScript front end for Sentinel. It renders the alert feed, alert
detail with evidence and remediation steps, passive telemetry, and the MITRE
ATT&CK matrix.

## Stack

- React 19 and TypeScript, bundled with Vite
- Tailwind CSS v4 with shadcn/ui components
- lucide-react icons

## Commands

| Command | Purpose |
| --- | --- |
| `npm ci` | Install the exact dependency versions from the lockfile |
| `npm run dev` | Development server on http://localhost:5173 |
| `npm run build` | Type-check with `tsc` and bundle to `dist/` |
| `npm run lint` | Lint with oxlint |
| `npm run format` | Format `src/` with prettier |

## Layout

```
src/
├── App.tsx                 entry component
├── SentinelDashboard.tsx   dashboard screens and state
├── components/ui/          shadcn/ui primitives
├── lib/utils.ts            class name helper
└── index.css               Tailwind entry and theme tokens
```

## Data

The dashboard currently renders mock records so the interface can be built
ahead of the backend. The record shape it expects is the alert and event format
in [../docs/data-format.md](../docs/data-format.md); sample fixtures are in
[../sample_data/](../sample_data/).

Planned API endpoints, marked with `TODO` comments in the source:

| Call | Purpose |
| --- | --- |
| `POST /api/alerts/{id}/ack` | Acknowledge an alert |
| `GET /api/logs/recent` | Live telemetry stream |
| `POST /api/settings` | Persist detector settings |
| `POST /api/model/retrain` | Retrain the Isolation Forest |

The backend is Flask (`requirements.txt`); the comments in the source still say
FastAPI and should be corrected when the API is wired up.
