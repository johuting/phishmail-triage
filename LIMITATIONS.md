# Limitations

What this tool deliberately does not do. Listed here because claiming
capabilities we don't have is the fastest way to lose credibility with a
senior reviewer.

## No dynamic attachment execution

We compute MD5, SHA-1, and SHA-256 hashes and look them up against
VirusTotal. We do not detonate attachments. Macro-bearing Office files
(`.docm`, `.xlsm`, `.doc` with CFBF signatures) are flagged but not
executed. Macro analysis belongs in a sandbox (Joe Sandbox, Cuckoo, CAPE)
with change-controlled infrastructure we do not model here.

## No live URL rendering or browser emulation

We unwrap known redirectors (Microsoft Safelinks, Proofpoint URL Defense,
Mimecast, shorteners) with single HEAD requests capped at three hops. We do
not fetch page bodies. We do not render JavaScript. A page that appears
benign on HEAD but is malicious when rendered will not be detected by this
tool alone.

## No SMTP replay

We do not forward messages to a mail-server honeypot. The pipeline is
purely analytical — every check is performed on the message we already
have.

## No user-impersonation detection beyond heuristics

We flag display-name spoofing (brand name in display, unknown sending
domain) and homoglyph domains. We do not maintain an identity graph of
your users and we cannot detect a compromised internal account sending
from its legitimate mailbox.

## No campaign clustering across cases

Each case stands alone. Clustering similar phishing reports across your
tenant is v1.0+ work.

## No automated remediation

The tool produces *recommended actions* (block sender, purge messages,
force password reset, add hash to indicator list). The analyst executes
them. Auto-remediation in SOC tooling requires change-control that is
out of scope for a self-serve portfolio tool.

## Reputation feeds can disagree

URLhaus, OpenPhish, PhishTank, and VirusTotal have different detection
philosophies. A URL may be clean on one and flagged on another. The tool
reports every source's verdict independently and weights them into the
aggregate score. If all four disagree, the report says so.

## Rate limits apply

VirusTotal free tier is 4 requests/minute, 500/day. A report with many
URLs will be slow or will see some URLs returned with `rate_limited: true`.
The tool degrades gracefully — a rate-limited URL contributes zero to the
score rather than failing the whole pipeline.

## PII handling is conservative, not perfect

We redact obvious PII (email addresses, phone numbers, SIN/NI numbers,
credit-card-shaped strings) before shipping any content to third parties.
Free-text evidence the user types in the UI may still contain names or
internal identifiers. Treat reports as internal documents, not public.

## Not a certification

The tool's verdict is a triage decision, not a legal determination. A
`phishing` verdict does not establish intent, attribution, or liability.
An incident report built on this tool's output is a starting point, not
a finished artefact.
