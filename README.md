# phishmail-triage

Automated phishing email triage for small security teams — turns a user-reported
`.eml` into a defensible verdict in under 60 seconds.

## Live demo

https://phishmail.tokscore.com *(coming v0.1.0)*

## Walkthrough

60-second Loom: *(link added at v0.1.0)*

## What this is

A tool I built to demonstrate how I think about SOC automation. A user reports
a suspicious email; the tool runs the same checks an L1 analyst would (SPF/DKIM/DMARC,
URL reputation across VirusTotal / URLhaus / OpenPhish, attachment hash lookup,
social-engineering classification) and produces a defensible verdict: risk score,
IOCs, MITRE ATT&CK mapping, STAR-format case summary, and a Sentinel KQL hunt query
ready to paste into Defender XDR.

It does not replace the analyst. It compresses the keyboard-and-alt-tab labour
between the decisions the analyst still owns.

## How it works

1. **Parse** the raw `.eml` with `mailparser` — headers, Received chain, bodies,
   nested forwards, attachments.
2. **Authenticate** — SPF lookup, DKIM verification via `mailauth`, DMARC alignment,
   display-name spoofing, homoglyph detection.
3. **Extract and score URLs** — unwrap Safelinks / shorteners, query VirusTotal +
   URLhaus + OpenPhish + PhishTank, detect label/href mismatch, flag suspicious
   TLDs and credential-harvest paths.
4. **Hash attachments** and look the hashes up (never the file contents) against
   VirusTotal; flag dangerous types and macro-bearing Office files.
5. **LLM reasoning** — Claude classifies social-engineering tactics, impersonated
   brand, and requested action via structured tool-use. The prompt treats the email
   body as untrusted data and rejects in-body instructions.
6. **Score** — deterministic 0–100 from weighted features; the LLM contribution
   is capped so a prompt-injected model cannot alone push a case to `phishing`.
7. **Report** — STAR summary, defanged IOCs, MITRE ATT&CK techniques, recommended
   actions, Sentinel KQL hunt query, raw-findings accordion.

Full architecture: [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md).

## Tech

Next.js 14 (App Router) · TypeScript (strict) · Anthropic Claude (tool-use) ·
Supabase (Postgres + RLS + Auth) · Vercel · VirusTotal · URLhaus · OpenPhish ·
MITRE ATT&CK Enterprise v15.1.

## Status

v0.1.0-alpha. Actively maintained.
Not production-hardened — see [`LIMITATIONS.md`](./LIMITATIONS.md) for what the
tool explicitly does not do.

## AI collaboration note

This project was built with Claude as a design collaborator and pair programmer.
The architecture decisions, threat model, scoring algorithm, and test strategy
are mine. The LLM-driven components are deliberately bounded by deterministic
logic — see [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) §6.9 for how and why.
Every line of code was reviewed before being committed.

## License

MIT. Built by Marvellous Ojo · [ToksCore Labs](https://tokscore.com).
