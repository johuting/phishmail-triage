# phishmail-triage

Automated phishing email triage for small security teams — turns a
user-reported `.eml` into a defensible verdict in under 60 seconds.

[![CI](https://github.com/johuting/phishmail-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/johuting/phishmail-triage/actions/workflows/ci.yml)
![Tests](https://img.shields.io/badge/tests-265%20unit%20%2B%2011%20e2e-brightgreen)
![Coverage](https://img.shields.io/badge/scope-pipeline%20%2B%20UI%20%2B%20persistence-blue)
![License](https://img.shields.io/badge/license-MIT-black)

## Live demo

→ https://phishmail.tokscore.com  *(deploys with v0.1.0)*

## Walkthrough

60–90 second Loom: *(link added when v0.1.0 ships)*

![Report page placeholder](docs/img/report.png) *(screenshot ships
with v0.1.0)*

## What this is

A tool that demonstrates how I think about SOC automation. A user
reports a suspicious email; the tool runs the same checks an L1 analyst
would and produces output a real SOC consumes:

- Risk score (deterministic 0–100, every contribution traceable)
- Verdict band: `benign` / `benign-with-caveats` / `suspicious` /
  `phishing` / `malicious`
- Indicators of Compromise (defanged, by category)
- MITRE ATT&CK technique mapping (validated against pinned v15.1 STIX)
- STAR-format case summary, ready to paste into Jira / ServiceNow
- Sentinel KQL and Defender XDR hunt queries
- Raw-findings accordion (every contribution that fired in scoring)

It does not replace the analyst. It compresses the keyboard-and-alt-tab
labour between the decisions the analyst still owns.

## How it works

```
.eml ──┐
       ├─▶ parse (mailparser, nested forwards, CRLF preservation)
       ├─▶ auth   (SPF + DKIM + DMARC + display-name + homoglyph)
       ├─▶ URLs   (extract → normalise → reputation × 4 → WHOIS)
       ├─▶ files  (md5/sha1/sha256 → VirusTotal → magic-byte check)
       │
       └─▶ feature vector ──▶ Claude (forced tool-use) ─┐
                                                        ▼
                              deterministic scoring (LLM capped at 20/100)
                                                        │
                                                        ▼
                          STAR summary + IOCs + MITRE + KQL ──▶ /report/[id]
```

1. **Parse** the raw `.eml` with `mailparser` — headers, Received
   chain, bodies, nested forwards (depth-capped), attachments.
2. **Authenticate** — SPF lookup, DKIM verification via `mailauth`,
   DMARC alignment, display-name spoofing against a 55-brand list,
   IDN homoglyph detection.
3. **Extract and score URLs** — unwrap Safelinks / Proofpoint /
   Mimecast / AMP / shorteners, query VirusTotal + URLhaus +
   OpenPhish + PhishTank, detect label/href mismatch, flag
   suspicious TLDs and credential-harvest paths, look up domain age
   via WHOIS.
4. **Hash attachments** and look the hashes up (never the file
   contents) against VirusTotal; flag dangerous extensions and
   macro-bearing Office files.
5. **LLM reasoning** — Claude classifies social-engineering tactics,
   impersonated brand, and requested action via structured tool-use.
   The system prompt treats the email body as untrusted data and
   rejects in-body instructions; a delimiter-sanitisation layer
   neutralises injection attempts before they reach the model.
6. **Score** — deterministic 0–100 from weighted features; the LLM
   contribution is capped at 20 so a prompt-injected model cannot
   alone push a case to `phishing` (proven by property tests in
   `lib/pipeline/score.property.test.ts`).
7. **Report** — STAR summary, defanged IOCs, MITRE ATT&CK techniques,
   recommended actions, Sentinel/Defender KQL, raw-findings
   accordion.

Full architecture: [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md).

## Tech

Next.js 14 (App Router, RSC + Server Actions) · TypeScript strict ·
Tailwind · Anthropic Claude (forced tool-use, Haiku fallback) ·
Supabase (Postgres + RLS + magic-link auth) · `mailparser` /
`mailauth` · VirusTotal v3 · URLhaus · OpenPhish · PhishTank ·
MITRE ATT&CK Enterprise v15.1 · Vitest + fast-check · Playwright.

## Quality gates

| Gate | Status |
|---|---|
| `npm run typecheck` | passes (TypeScript strict, `noUncheckedIndexedAccess`) |
| `npm run lint` | passes (ESLint, no-explicit-any warning, prettier) |
| `npm test` | 265 unit + property + integration tests |
| `npm run test:e2e` | 11 Playwright tests over rendered routes |
| `npm run build` | production build succeeds, no leaked secrets |
| Prompt-injection corpus | 15 fixtures, every one asserts non-`benign` verdict |

## Setup

1. `cp .env.example .env.local` and fill in the Supabase + Anthropic + VT keys.
2. `npm install`
3. Apply the three Supabase migrations under `supabase/migrations/`
   in order (`0001_init.sql`, `0002_cases_report_json.sql`,
   `0003_rate_limit_function.sql`).
4. `npm run dev` — http://localhost:3000

Full setup walkthrough including how to seed an organisation and run
the first triage: [`SETUP.md`](./SETUP.md).

## Status

v0.1.0-alpha. Actively maintained.
Not production-hardened — see [`LIMITATIONS.md`](./LIMITATIONS.md) for
what the tool explicitly does not do, including the scope of the
prompt-injection defence and the bounded role of the LLM in the
verdict.

## AI collaboration note

This project was built with Claude as a design collaborator and pair
programmer. The architecture decisions, threat model, scoring
algorithm, prompt-injection defence, and test strategy are mine.
The LLM-driven components are deliberately bounded by deterministic
logic — Claude's contribution to the score is capped at 20 of 100
and the `phishing` band starts at 75, so a prompt-injected model
cannot alone produce a `phishing` verdict; see
[`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) §6.9 for how and why,
and `lib/pipeline/score.property.test.ts` for the property-based
tests that prove it. Every line of code was reviewed before being
committed.

## License

MIT. Built by Marvellous Ojo · [ToksCore Labs](https://tokscore.com).
