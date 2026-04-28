# Limitations

What this tool deliberately does not do. Listed here because claiming
capabilities we don't have is the fastest way to lose credibility with a
senior reviewer. This page mirrors `docs/ARCHITECTURE.md` §11 and is
displayed verbatim in the footer of every triage report.

## No dynamic attachment execution

We compute MD5, SHA-1, and SHA-256 hashes and look them up against
VirusTotal. We do not detonate attachments. Macro-bearing Office files
(`.docm`, `.xlsm`, `.doc` with CFBF signatures) are flagged but not
executed. Macro analysis belongs in a sandbox (Joe Sandbox, Cuckoo, CAPE)
with change-controlled infrastructure we do not model here.

## No live URL rendering or browser emulation

We unwrap known redirectors (Microsoft Safelinks, Proofpoint URL Defense,
Mimecast, shorteners) with single HEAD requests capped at three hops. We
do not fetch page bodies. We do not render JavaScript. A page that
appears benign on HEAD but is malicious when rendered will not be
detected by this tool alone.

## No SMTP replay

We do not forward messages to a mail-server honeypot. The pipeline is
purely analytical — every check is performed on the message we already
have.

## No user-impersonation detection beyond heuristics

We flag display-name spoofing (brand name in the From display, unknown
sending domain) against a curated list of ~55 commonly-impersonated
brands, and we flag IDN homoglyphs (Cyrillic / Greek lookalikes after
NFKC normalisation). We do not maintain an identity graph of your users
and we cannot detect a compromised internal account sending phishing
from its legitimate mailbox.

## No threat-intel deduplication across tenants

Each case stands alone. We do not cluster related phishing reports —
neither within a single tenant (campaign attribution) nor across
tenants (shared-IOC detection). The `indicators` table makes this
possible at v1.0+ once we ship a privacy story for cross-tenant
sharing.

## No automated remediation

The tool produces *recommended actions* (block sender, purge messages,
force password reset, add hash to indicator list). The analyst executes
them. Auto-remediation in SOC tooling requires change-control that is
out of scope for a self-serve portfolio tool.

## The LLM is bounded by design

Claude classifies social-engineering tactics (urgency, authority, fear,
…) and the requested action (click_link, wire_transfer, …) over the
*structured* feature vector the deterministic pipeline produces. Its
contribution to the risk score is capped at 20 of 100, and the
`phishing` band starts at 75. **A prompt-injected LLM cannot, on its
own, push a clean message into the `phishing` band.** Property tests
in `lib/pipeline/score.property.test.ts` lock this in. Accepting a
narrower LLM role is itself a limitation — we lose some context the
LLM might catch — but it is the limitation we chose deliberately.

## Prompt injection is defended, not eliminated

The visible body is wrapped in `<email_body>...</email_body>`
delimiters and the system prompt explicitly tells the model to treat
everything inside those tags as untrusted data. Delimiter-closure
attempts in the body are rewritten to `[email_body-open]` /
`[email_body-close]` before the body is sent. We maintain a
15-fixture regression corpus in `tests/fixtures/injection/`. None of
this is the same as a formal proof; a sufficiently novel injection
technique we have not seen will get through. The 20-point LLM cap
contains the blast radius if it does.

## Reputation feeds can disagree

URLhaus, OpenPhish, PhishTank, and VirusTotal have different detection
philosophies. A URL may be clean on one and flagged on another. The
tool reports every source's verdict independently and weights them
into the aggregate score. If all four disagree, the report says so.

## Rate limits apply

VirusTotal free tier is 4 requests/minute, 500/day. A report with
many URLs will be slow or will see some URLs returned with
`rate_limited: true`. The tool degrades gracefully — a rate-limited
URL contributes zero to the score rather than failing the whole
pipeline. The `/api/triage` endpoint itself rate-limits anonymous
callers (10/hour per IP) and authenticated users (100/hour).

## Retention is short by intent

Submitted email bodies live in Supabase for 30 days, then a
scheduled function redacts the raw content and the LLM reasoning
field. Cases are hard-deleted after 180 days unless flagged
`retained: true`. Long-term threat-intel storage is the consumer's
responsibility — push hashes and IOCs to your own pipeline before
the retention window closes.

## PII handling is conservative, not perfect

Before any text is sent to Anthropic we run `redactPii()` over the
visible body, replacing email addresses, phone numbers, SIN / NI /
SSN numbers, and credit-card-shaped digit strings with `<email>`,
`<phone>`, `<gov-id>`, `<cc>` tokens. Counts are reported on every
case so reviewers can see how much was redacted. Free-text evidence
that takes a non-standard PII shape may slip through. Treat reports
as internal documents, not public.

## Organisational-domain alignment is naive

DMARC alignment uses a last-two-labels heuristic to compute the
organisational domain. ccTLDs like `.co.uk`, `.com.br`, and
`.gov.au` will be misclassified. Full PSL (Public Suffix List)
integration is tracked for v0.2.

## Not a certification

The tool's verdict is a triage decision, not a legal determination.
A `phishing` verdict does not establish intent, attribution, or
liability. An incident report built on this tool's output is a
starting point, not a finished artefact.
