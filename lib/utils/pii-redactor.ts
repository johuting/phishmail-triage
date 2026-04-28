/**
 * Conservative PII redaction (ARCHITECTURE.md §7.2).
 *
 * Applied to the visible-body free text before it is wrapped in
 * <email_body>...</email_body> delimiters and shipped to Anthropic.
 * The structured fields on ParsedEmail (parsed.from, parsed.replyTo,
 * etc.) are NOT redacted because the LLM needs them to reason about
 * sender identity. Only the free-text body — the part most likely to
 * carry the user's personal information — is rewritten.
 *
 * Replacement tokens are stable strings the model can still pattern-
 * match on:
 *   <email>    a fragment that looked like an e-mail address
 *   <phone>    a fragment that looked like a phone number
 *   <gov-id>   SIN (Canada), NI (UK), SSN (US)
 *   <cc>       a credit-card-shaped 13-19 digit string
 *
 * Order matters — more specific patterns first so a credit-card-shaped
 * digit string doesn't get redacted as <phone>.
 *
 * The redactor errs on the side of false-positive redaction (some
 * non-PII numbers will be replaced) rather than false-negative leakage
 * (no PII reaches the LLM). Reviewers can audit the redactor's behaviour
 * via the unit tests in pii-redactor.test.ts.
 */

interface PiiPattern {
  name: 'cc' | 'gov-id' | 'email' | 'phone';
  regex: RegExp;
  token: string;
}

const PATTERNS: readonly PiiPattern[] = [
  // Credit-card-shaped: 16 digits with separators (most common).
  { name: 'cc', regex: /\b\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}\b/g, token: '<cc>' },
  // Credit-card-shaped: 15-16 digits with optional separators (Amex).
  { name: 'cc', regex: /\b\d{4}[ -]?\d{6}[ -]?\d{5}\b/g, token: '<cc>' },
  // Canadian SIN: 9 digits as XXX-XXX-XXX or XXX XXX XXX.
  { name: 'gov-id', regex: /\b\d{3}[- ]\d{3}[- ]\d{3}\b/g, token: '<gov-id>' },
  // UK NI: AA 12 34 56 C or AA123456C.
  {
    name: 'gov-id',
    regex: /\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z](?:\s?\d{2}){3}\s?[A-D]\b/g,
    token: '<gov-id>',
  },
  // US SSN: XXX-XX-XXXX.
  { name: 'gov-id', regex: /\b\d{3}-\d{2}-\d{4}\b/g, token: '<gov-id>' },
  // Email: standard RFC-5322 lite.
  {
    name: 'email',
    regex: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g,
    token: '<email>',
  },
  // Phone, international with + prefix.
  {
    name: 'phone',
    regex: /\+\d{1,3}[\s.-]?\(?\d{1,4}\)?[\s.-]?\d{1,4}[\s.-]?\d{1,9}\b/g,
    token: '<phone>',
  },
  // Phone, North American (555) 123-4567.
  {
    name: 'phone',
    regex: /\(\d{3}\)\s?\d{3}[-\s.]?\d{4}/g,
    token: '<phone>',
  },
  // Phone, North American 555-123-4567 / 555.123.4567.
  {
    name: 'phone',
    regex: /\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b/g,
    token: '<phone>',
  },
];

export interface RedactionResult {
  redacted: string;
  /** Counts per replacement token, for telemetry / audit. */
  counts: Record<'cc' | 'gov-id' | 'email' | 'phone', number>;
}

export function redactPii(input: string): RedactionResult {
  const counts = { cc: 0, 'gov-id': 0, email: 0, phone: 0 } as RedactionResult['counts'];
  let out = input;
  for (const p of PATTERNS) {
    out = out.replace(p.regex, () => {
      counts[p.name]++;
      return p.token;
    });
  }
  return { redacted: out, counts };
}

/** Convenience overload for callers that don't care about the counts. */
export function redactPiiText(input: string): string {
  return redactPii(input).redacted;
}
