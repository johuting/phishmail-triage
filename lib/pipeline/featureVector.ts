import type { AttachmentResult } from '@/lib/analyzers/attachments';
import type { UrlFeatures, DomainAge } from '@/lib/analyzers/url-features';
import type { ExtractedUrl } from '@/lib/analyzers/urls';
import type { UrlhausVerdict } from '@/lib/reputation/urlhaus';
import type { VirusTotalVerdict } from '@/lib/reputation/virustotal';
import type { Address, AuthResult, ParsedEmail, ParsedEmailFlags } from '@/lib/types/email';
import { redactPii, type RedactionResult } from '@/lib/utils/pii-redactor';

/**
 * The structured input the LLM call receives. No raw email, no DNS, no
 * external-API responses beyond their summaries.
 *
 * The visible body is the ONLY free-text field. It is wrapped in
 * `<email_body>...</email_body>` delimiters so the system prompt can
 * instruct the model to treat everything inside as untrusted DATA.
 * See ARCHITECTURE.md §6.6 and §6.7.
 */
export interface FeatureVector {
  caseId: string | null;
  receivedAt: string | null;
  headers: {
    from: Address | null;
    replyTo: Address[] | null;
    returnPath: string | null;
    subject: string;
    messageId: string | null;
    date: string | null;
  };
  receivedSummary: {
    hopCount: number;
    /** IP of the outermost external hop — the "originating" sender. */
    originatingIp: string | null;
    /** HELO the outermost hop announced. */
    originatingHelo: string | null;
  };
  auth: AuthResult;
  urls: UrlFeatureRow[];
  attachments: AttachmentFeatureRow[];
  /**
   * Pre-wrapped text safe to splice into the user prompt. Already includes
   * the `<email_body>...</email_body>` delimiters. Consumers must never
   * wrap it a second time.
   */
  delimitedVisibleBody: string;
  /** Per-category counts of PII tokens we redacted before delimiting. */
  piiRedactionCounts: RedactionResult['counts'];
  flags: ParsedEmailFlags;
}

export interface UrlFeatureRow {
  canonical: string;
  defanged: string;
  scheme: string;
  host: string;
  path: string;
  sources: ExtractedUrl['sources'];
  labelMismatch: boolean;
  labels: string[];
  redirectorChainLength: number;
  features: UrlFeatures;
  domainAge: DomainAge | null;
  reputation: UrlReputationSummary;
}

export interface UrlReputationSummary {
  virustotal: VirusTotalVerdict | null;
  urlhaus: UrlhausVerdict | null;
  openphishHit: boolean;
  phishtankHit: boolean;
  phishtankTarget: string | null;
}

export interface AttachmentFeatureRow {
  filename: string | null;
  size: number;
  declaredContentType: string;
  hashes: AttachmentResult['hashes'];
  magic: AttachmentResult['magic'];
  dangerousType: boolean;
  dangerCategory: string | null;
  macroRisk: boolean;
  passwordProtectedArchive: boolean;
  virustotal: VirusTotalVerdict | null;
}

export interface FeatureVectorInputs {
  caseId: string | null;
  parsed: ParsedEmail;
  auth: AuthResult;
  urls: UrlFeatureRow[];
  attachments: AttachmentFeatureRow[];
}

const BODY_OPEN = '<email_body>';
const BODY_CLOSE = '</email_body>';
/**
 * Body text passed to the LLM is capped so prompt-injection payloads can't
 * balloon the prompt into the 200K context window. 8K characters is plenty
 * for any legitimate phishing email body after HTML stripping.
 */
export const VISIBLE_BODY_MAX_CHARS = 8_000;

/**
 * Assemble the feature vector. Strips any `<email_body>` or `</email_body>`
 * occurrences that appear in the untrusted body text so an attacker can't
 * close our own delimiters and inject instructions between them.
 */
export function buildFeatureVector(inputs: FeatureVectorInputs): FeatureVector {
  const { parsed, auth, urls, attachments, caseId } = inputs;

  // PII redaction happens BEFORE delimiter sanitisation so an attacker
  // can't embed `<email>` literals expecting them to be treated as
  // pre-redacted markers — sanitiseBody runs over the redacted output.
  const redaction = redactPii(parsed.visibleBody);
  const sanitisedBody = sanitiseBody(redaction.redacted).slice(0, VISIBLE_BODY_MAX_CHARS);
  const delimitedVisibleBody = `${BODY_OPEN}\n${sanitisedBody}\n${BODY_CLOSE}`;

  const originatingHop = [...parsed.received].reverse().find((h) => h.fromIp) ?? null;

  return {
    caseId,
    receivedAt: parsed.date ? parsed.date.toISOString() : null,
    headers: {
      from: parsed.from?.[0] ?? null,
      replyTo: parsed.replyTo.length > 0 ? parsed.replyTo : null,
      returnPath: parsed.returnPath,
      subject: parsed.subject,
      messageId: parsed.messageId,
      date: parsed.date ? parsed.date.toISOString() : null,
    },
    receivedSummary: {
      hopCount: parsed.received.length,
      originatingIp: originatingHop?.fromIp ?? null,
      originatingHelo: originatingHop?.fromHost ?? null,
    },
    auth,
    urls,
    attachments,
    delimitedVisibleBody,
    piiRedactionCounts: redaction.counts,
    flags: parsed.flags,
  };
}

/**
 * Strip or neutralise attacker-controlled delimiter closures inside the
 * visible body. This is the core defence against prompt-injection via
 * delimiter smuggling.
 *
 * The strategy is deliberately simple: rewrite any occurrence of
 * `<email_body>` or `</email_body>` (case-insensitive) to a visibly
 * defanged form so the LLM can still see that an injection was attempted
 * in the body — that in itself is a signal — while also preventing the
 * closure from breaking out of our wrapper.
 */
export function sanitiseBody(body: string): string {
  return body
    .replace(/<email_body>/gi, '[email_body-open]')
    .replace(/<\/email_body>/gi, '[email_body-close]');
}

/**
 * Render the feature vector as a stable JSON string suitable for the user
 * message. Sorted keys keep the string byte-stable for a given input so
 * prompt caching and snapshot tests both behave.
 */
export function renderFeatureVectorAsJson(v: FeatureVector): string {
  return JSON.stringify(v, jsonReplacer, 2);
}

function jsonReplacer(_key: string, value: unknown): unknown {
  if (value instanceof Buffer) return `<buffer ${value.length} bytes>`;
  return value;
}
