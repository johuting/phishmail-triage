/**
 * Core types for parsed email and authentication analysis.
 *
 * Shapes correspond 1:1 to the outputs described in docs/ARCHITECTURE.md
 * §6.2 (MIME parsing) and §6.3 (authentication checks). Every downstream
 * analyser (URL reputation, attachment hashing, scoring, LLM feature vector)
 * consumes these types.
 */

export interface Address {
  /** Display-name as it appeared on the header, pre-normalisation. Null if absent. */
  displayName: string | null;
  /** Lower-cased, trimmed e-mail address. */
  address: string;
  /** Lower-cased domain of {@link address}; empty string if the address is malformed. */
  domain: string;
  /** The raw fragment of the header this address was parsed from. */
  raw: string;
}

export interface ReceivedHop {
  /** The full original `Received:` header value, minus the field name. */
  raw: string;
  /** `from <host>` — host the hop claims to be from (may be spoofed). */
  fromHost: string | null;
  /** `from <host> (<name> [<ip>])` — IP literal if present; null otherwise. */
  fromIp: string | null;
  /** `by <host>` — receiving MTA. */
  byHost: string | null;
  /** `with <protocol>` — e.g. `ESMTPS`, `ESMTP`, `SMTP`. */
  withProtocol: string | null;
  /** Timestamp on the Received line, parsed; null if unparseable. */
  timestamp: Date | null;
}

export interface ParsedAttachment {
  filename: string | null;
  contentType: string;
  contentDisposition: string | null;
  size: number;
  /** Raw bytes — hashes are computed downstream, not here. */
  content: Buffer;
}

/** Flags surfaced during parsing that downstream analysers treat as signals. */
export interface ParsedEmailFlags {
  /** True when no `From:` header was present. Strong phishing signal on its own. */
  missingFrom: boolean;
  /** True when `From:` contained more than one address. */
  multipleFrom: boolean;
  /** True when `Date:` was missing (we fall back to earliest Received timestamp). */
  missingDate: boolean;
  /** True when mailparser failed and the regex fallback was used. */
  parserDegraded: boolean;
  /** True when nested `message/rfc822` depth exceeded {@link MAX_NESTING_DEPTH}. */
  nestingDepthExceeded: boolean;
}

export interface ParsedEmail {
  messageId: string | null;
  /** Either the `Date:` header or, if absent, the earliest `Received:` timestamp. */
  date: Date | null;
  subject: string;
  /** Null when the `From:` header is missing entirely. Otherwise always non-empty. */
  from: Address[] | null;
  /** Primary From domain — always derived from `from[0]` when present. */
  fromDomain: string | null;
  to: Address[];
  cc: Address[];
  bcc: Address[];
  replyTo: Address[];
  /** `Return-Path:` header, stripped of `<>`; null if absent. */
  returnPath: string | null;
  returnPathDomain: string | null;
  /** `Received:` chain in header order (top = closest to recipient). */
  received: ReceivedHop[];
  /** Plain-text body — decoded, may be empty. */
  textBody: string;
  /** Raw HTML body; null if the message had no HTML alternative. */
  htmlBody: string | null;
  /**
   * Visible body text derived from HTML (scripts/styles/comments stripped) or
   * {@link textBody} when no HTML is present. This is the ONLY free-text
   * input shipped to the LLM — see ARCHITECTURE.md §6.6.
   */
  visibleBody: string;
  attachments: ParsedAttachment[];
  /** Nested `message/rfc822` forwards, recursively parsed, depth-capped at {@link MAX_NESTING_DEPTH}. */
  nestedForwards: ParsedEmail[];
  /** Normalised (CRLF, BOM-stripped) source. Kept for re-parsing, hashing, DKIM. */
  raw: string;
  flags: ParsedEmailFlags;
}

export const MAX_NESTING_DEPTH = 3;

// ----------------------------------------------------------------------------
// Authentication types (ARCHITECTURE.md §6.3)
// ----------------------------------------------------------------------------

export type SpfVerdict =
  | 'pass'
  | 'fail'
  | 'softfail'
  | 'neutral'
  | 'none'
  | 'permerror'
  | 'temperror';

export interface SpfResult {
  verdict: SpfVerdict;
  returnPathDomain: string | null;
  /** IP literal from the first external Received hop. */
  sendingIp: string | null;
  /** The raw `v=spf1 ...` record if one was found, else null. */
  record: string | null;
  reason: string;
}

export type DkimSignatureStatus =
  | 'pass'
  | 'fail'
  | 'neutral'
  | 'none'
  | 'permerror'
  | 'temperror';

export interface DkimSignatureResult {
  signingDomain: string;
  selector: string;
  status: DkimSignatureStatus;
  /** Whether `d=<signingDomain>` aligns with the `From:` organisational domain. */
  alignedWithFrom: boolean;
  reason: string;
}

export interface DkimResult {
  /** `pass` if any signature passed; `none` if no signatures; else `fail`. */
  verdict: 'pass' | 'fail' | 'none';
  signatures: DkimSignatureResult[];
}

export type DmarcPolicy = 'none' | 'quarantine' | 'reject';

export interface DmarcAlignmentMode {
  spf: 'strict' | 'relaxed';
  dkim: 'strict' | 'relaxed';
}

export interface DmarcResult {
  verdict: 'pass' | 'fail' | 'none';
  policy: DmarcPolicy | null;
  subdomainPolicy: DmarcPolicy | null;
  /** `pct=` value from the DMARC record, 0-100; null when unspecified. */
  percentage: number | null;
  spfAligned: boolean;
  dkimAligned: boolean;
  alignmentMode: DmarcAlignmentMode;
  fromDomain: string | null;
  reason: string;
}

export interface DisplayNameSpoofResult {
  spoofed: boolean;
  /** Name of the brand claimed by the display-name, if one matched. */
  matchedBrand: string | null;
  /** Legitimate sending domains for that brand. */
  legitimateDomains: string[];
  /** The actual From domain — where the message really came from. */
  actualDomain: string | null;
}

export interface HomoglyphResult {
  suspicious: boolean;
  fromDomain: string | null;
  /** `xn--...` punycode form when the domain is an IDN. */
  punycode: string | null;
  /** NFKC-normalised, punycode-decoded Unicode form. */
  normalised: string | null;
  /** Unicode codepoints in the domain that fall outside basic ASCII. */
  nonAsciiCodepoints: number[];
}

export interface AuthResult {
  spf: SpfResult;
  dkim: DkimResult;
  dmarc: DmarcResult;
  displayNameSpoof: DisplayNameSpoofResult;
  homoglyph: HomoglyphResult;
}
