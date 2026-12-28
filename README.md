# PhishGuard AI — AI-Based Phishing Detection System

Offline lexical & heuristic phishing scanner for suspicious URLs and emails. **Safety guarantee: submitted URLs are NEVER visited or fetched.**

- **Stack**: React + Vite + TypeScript + Tailwind | Express + TypeScript + Prisma + Zod + JWT | PostgreSQL 15+ | Vitest + Supertest
- **Schema**: `users`, `scanned_urls`, `email_scans`, `detection_results`, `risk_indicators`, `scan_history` ([database/schema.sql](database/schema.sql)).
- **Detections**: IP hosts, `@` redirect obfuscation, punycode homoglyphs, subdomain nesting, high-risk TLDs, Shannon domain entropy, brand impersonation, urgency phrasing, credential requests, and sender domain mismatch.
- **Run Backend**: `cd backend && npm install && npx prisma generate && npx prisma db push && npm run dev` (port `5006`). Tests: `npm test`.
- **Run Frontend**: `cd frontend && npm install && npm run dev` (port `5178`). Build: `npm run build`.
- **License**: MIT.
