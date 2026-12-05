# Changelog

All notable changes to this project are documented here. Format: [Keep a
Changelog](https://keepachangelog.com/en/1.1.0/). Versioning:
[SemVer](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial repository scaffold: Next.js 14, TypeScript (strict), Tailwind,
  ESLint, Prettier, Vitest, Playwright, GitHub Actions CI.
- Supabase migration `0001_init.sql` — core schema with RLS.
- Architecture documentation (`docs/ARCHITECTURE.md`).
- Limitations document (`LIMITATIONS.md`).
- Vitest sentinel test (`tests/sentinel.test.ts`) confirming the toolchain
  runs and the `@/*` path alias resolves into `lib/`.

### Security
- `next` and `eslint-config-next` pinned at `14.2.35` — the latest 14.2.x
  patch, clear of the critical advisory that affects earlier 14.2.x
  releases (Next.js security update, 2025-12-11 —
  https://nextjs.org/blog/security-update-2025-12-11).
- Residual `npm audit` findings on 14.2.35 (as of 2026-12: 3 critical,
  11 high, 9 moderate after `npm audit fix`) are upstream-only and not
  reachable from this app's code paths — the criticals sit in `next`
  itself (fixed only by the 15.x major bump tracked for v0.2) and in
  dev-only tooling (`tinypool` via vitest):
  - `next` — DoS advisories against self-hosted Image Optimizer,
    unbounded `next/image` disk cache, and Server Components request
    deserialization. Fixed in Next.js 15.x; a major-version bump is
    tracked for v0.2.
  - `mailauth` — transitive `fast-xml-parser`, `nodemailer`, `undici`
    advisories. `mailauth` is used only for DKIM verification
    (no SMTP, no WebSocket, no XML ingestion), so these advisories are
    not reachable. Tracked for a release with `npm overrides` once
    upstream pins are available.
  - `vitest` — transitive `vite`/`esbuild` dev-time advisories.
    Dev dependencies only; not shipped.
- A CI check scans the source tree for leaked API-key patterns
  (`sk-ant-*`, JWT-shaped `eyJ...`) and fails the build on match.

## [0.1.0-alpha.0] — TBD

First development pre-release. Nothing shipped yet.
