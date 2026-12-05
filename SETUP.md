# Setup

## Clone and verify (no secrets needed)

```bash
git clone https://github.com/johuting/phishmail-triage.git
cd phishmail-triage
npm ci
npm test          # 268 unit tests, all external calls mocked
npm run typecheck
npm run build     # production build succeeds with zero configuration
```

Everything above works with no `.env.local` and no accounts. External
services (Anthropic, Supabase, threat-intel feeds) are mocked in tests
and lazy-loaded in the build.

Node `>=18.17` (tested on Node 20 and 26).

## Running the app locally

The live pipeline needs real services:

```bash
cp .env.example .env.local
```

| Variable | Where to get it |
|---|---|
| `ANTHROPIC_API_KEY` | console.anthropic.com — used for tactic classification only; the verdict is deterministic |
| `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY` | A free Supabase project; apply the migrations in `supabase/` |
| `VT_API_KEY` | virustotal.com free tier (optional — the URL analyzer degrades gracefully) |
| `PHISHTANK_API_KEY` | phishtank.org (optional) |
| `URLHAUS_ENDPOINT`, `OPENPHISH_FEED_URL` | Public feed URLs, defaults in `.env.example` |

Then:

```bash
npm run dev
```

Open http://localhost:3000, sign in, and drop an `.eml` on the analyze
page. Synthetic test emails live in `tests/corpus/`.

## End-to-end tests

```bash
npx playwright install chromium
npm run test:e2e
```

The e2e suite needs the dev stack above (Supabase + keys) to be
configured.
