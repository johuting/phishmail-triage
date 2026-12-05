import { dkimVerify } from 'mailauth/lib/dkim/verify';
import { dmarc as mailauthDmarc } from 'mailauth/lib/dmarc';
import { spf as mailauthSpf } from 'mailauth/lib/spf';

import type {
  DisplayNameSpoofResult,
  DkimResult,
  DkimSignatureResult,
  DkimSignatureStatus,
  DmarcPolicy,
  DmarcResult,
  HomoglyphResult,
  ParsedEmail,
  SpfResult,
  SpfVerdict,
} from '@/lib/types/email';

import { BRANDS, type Brand } from './auth.brand-list';
import type { DnsResolveFn } from './dns';

/**
 * Evaluates SPF against the parsed email.
 *
 * Algorithm (ARCHITECTURE.md §6.3):
 *  1. Choose a sender domain: prefer Return-Path, fall back to From.
 *  2. Locate the originating IP — the last (outermost) `Received:` hop
 *     with an IP literal. The Received chain is stored top = closest
 *     to recipient, so the outermost hop is `received[last]`.
 *  3. Ask mailauth to evaluate RFC 7208 mechanics against our resolver.
 *  4. Map mailauth's verdict into our {@link SpfVerdict} shape.
 *
 * A receiver-generated `Authentication-Results` header is never trusted;
 * we re-evaluate independently. Spoofed `Authentication-Results` is a
 * documented technique.
 */
export async function evaluateSpf(
  parsed: ParsedEmail,
  resolver: DnsResolveFn,
): Promise<SpfResult> {
  const senderDomain = parsed.returnPathDomain ?? parsed.fromDomain ?? null;
  const sender =
    parsed.returnPath ??
    parsed.from?.[0]?.address ??
    (senderDomain ? `postmaster@${senderDomain}` : null);
  const sendingIp = firstExternalSendingIp(parsed);
  const helo =
    parsed.received[parsed.received.length - 1]?.fromHost ??
    senderDomain ??
    null;

  if (!senderDomain || !sender) {
    return {
      verdict: 'none',
      returnPathDomain: senderDomain,
      sendingIp,
      record: null,
      reason: 'No Return-Path or From domain to query.',
    };
  }

  if (!sendingIp) {
    return {
      verdict: 'none',
      returnPathDomain: senderDomain,
      sendingIp: null,
      record: null,
      reason: 'No originating IP found in the Received chain.',
    };
  }

  try {
    const result = await mailauthSpf({
      sender,
      ip: sendingIp,
      helo: helo ?? senderDomain,
      mta: 'phishmail-triage.local',
      resolver,
    });

    return {
      verdict: normaliseVerdict(result?.status?.result),
      returnPathDomain: senderDomain,
      sendingIp,
      record: typeof result?.rr === 'string' ? result.rr : null,
      reason: typeof result?.status?.comment === 'string' ? result.status.comment : '',
    };
  } catch (err) {
    return {
      verdict: 'temperror',
      returnPathDomain: senderDomain,
      sendingIp,
      record: null,
      reason: (err as Error).message,
    };
  }
}

function firstExternalSendingIp(parsed: ParsedEmail): string | null {
  for (let i = parsed.received.length - 1; i >= 0; i--) {
    const ip = parsed.received[i]?.fromIp;
    if (ip && !isPrivateIp(ip)) return ip;
  }
  for (let i = parsed.received.length - 1; i >= 0; i--) {
    const ip = parsed.received[i]?.fromIp;
    if (ip) return ip;
  }
  return null;
}

function isPrivateIp(ip: string): boolean {
  return (
    ip.startsWith('10.') ||
    ip.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(ip) ||
    ip === '127.0.0.1' ||
    ip === '::1' ||
    ip.startsWith('fe80:')
  );
}

const VALID_VERDICTS: readonly SpfVerdict[] = [
  'pass',
  'fail',
  'softfail',
  'neutral',
  'none',
  'permerror',
  'temperror',
] as const;

function normaliseVerdict(raw: unknown): SpfVerdict {
  if (typeof raw === 'string' && (VALID_VERDICTS as readonly string[]).includes(raw)) {
    return raw as SpfVerdict;
  }
  return 'none';
}

// ---------------------------------------------------------------------------
// DKIM
// ---------------------------------------------------------------------------

/**
 * Verifies every DKIM signature on a parsed email.
 *
 * parsed.raw is already CRLF-normalised by lib/parsers/parseEmail.ts — the
 * RFC 6376 (and mailauth) require on-the-wire CRLF bytes for signature
 * verification, so re-emitting from the parsed tree would silently
 * invalidate signatures.
 *
 * Output verdict semantics (ARCHITECTURE.md §6.3):
 *   none  — no DKIM-Signature header present
 *   pass  — at least one signature verified
 *   fail  — signatures present, none verified
 */
export async function verifyDkim(
  parsed: ParsedEmail,
  resolver: DnsResolveFn,
): Promise<DkimResult> {
  try {
    const result = await dkimVerify(parsed.raw, { resolver });
    const rawResults = (result.results ?? []) as MailauthDkimResult[];

    // mailauth always emits at least one results entry. When there is no
    // DKIM-Signature header at all, that entry is a placeholder with
    // status.result='none' and no signingDomain — surface this as
    // verdict='none' with zero signatures.
    const realSignatures = rawResults.filter(
      (r) => typeof r.signingDomain === 'string' && r.signingDomain.length > 0,
    );
    if (realSignatures.length === 0) return { verdict: 'none', signatures: [] };

    const signatures = realSignatures.map(toDkimSignatureResult);
    const anyPassed = signatures.some((s) => s.status === 'pass');
    return { verdict: anyPassed ? 'pass' : 'fail', signatures };
  } catch (err) {
    return {
      verdict: 'fail',
      signatures: [
        {
          signingDomain: parsed.fromDomain ?? '',
          selector: '',
          status: 'temperror',
          alignedWithFrom: false,
          reason: (err as Error).message,
        },
      ],
    };
  }
}

const DKIM_STATUSES: readonly DkimSignatureStatus[] = [
  'pass',
  'fail',
  'neutral',
  'none',
  'permerror',
  'temperror',
] as const;

interface MailauthDkimResult {
  signingDomain?: string;
  selector?: string;
  /**
   * `status.aligned` is a string (the aligned domain) when the signing
   * domain aligns with From, or falsy/undefined when it does not.
   */
  status?: { result?: string; aligned?: string | boolean } | string;
  info?: string;
}

// ---------------------------------------------------------------------------
// DMARC
// ---------------------------------------------------------------------------

/**
 * Evaluates DMARC against the parsed email plus the SPF and DKIM results.
 *
 * Alignment (ARCHITECTURE.md §6.3):
 *   - SPF-aligned when Return-Path domain equals From domain (strict) or
 *     shares the organisational domain (relaxed).
 *   - DKIM-aligned when at least one verified DKIM signature has d=
 *     aligned with From.
 *
 * DMARC passes when SPF is aligned AND passed, OR DKIM is aligned AND
 * passed. mailauth computes this for us once we feed it the verified
 * SPF/DKIM inputs.
 */
export async function evaluateDmarc(
  parsed: ParsedEmail,
  spfResult: SpfResult,
  dkimResult: DkimResult,
  resolver: DnsResolveFn,
): Promise<DmarcResult> {
  const fromDomain = parsed.fromDomain ?? null;

  if (!fromDomain) {
    return emptyDmarcResult(null, 'No From domain to evaluate DMARC against.');
  }

  const spfDomains =
    spfResult.verdict === 'pass' && spfResult.returnPathDomain
      ? [spfResult.returnPathDomain]
      : [];
  const dkimDomains = dkimResult.signatures
    .filter((s) => s.status === 'pass')
    .map((s) => ({
      domain: s.signingDomain,
      aligned: s.alignedWithFrom,
    }));

  try {
    const result = await mailauthDmarc({
      headerFrom: fromDomain,
      spfDomains,
      dkimDomains,
      resolver,
    });

    if (result === false || !result) {
      return emptyDmarcResult(fromDomain, 'No DMARC record published.');
    }

    const verdict = normaliseDmarcVerdict(result.status?.result);

    // mailauth returns a structured result even when no DMARC record is
    // published; surface that as a more actionable reason than the bare
    // string "none".
    const fallbackReason =
      verdict === 'none' && !result.rr ? 'No DMARC record published.' : result.status?.result ?? '';

    return {
      verdict,
      policy: normaliseDmarcPolicy(result.p ?? result.policy ?? null),
      subdomainPolicy: normaliseDmarcPolicy(result.sp ?? null),
      percentage: typeof result.pct === 'number' ? result.pct : null,
      spfAligned: spfDomains.includes(fromDomain) || sharesOrgDomain(fromDomain, spfDomains),
      dkimAligned: dkimDomains.some((d) => d.aligned),
      alignmentMode: { spf: 'relaxed', dkim: 'relaxed' },
      fromDomain,
      reason:
        typeof result.status?.comment === 'string' ? result.status.comment : fallbackReason,
    };
  } catch (err) {
    return {
      verdict: 'fail',
      policy: null,
      subdomainPolicy: null,
      percentage: null,
      spfAligned: false,
      dkimAligned: false,
      alignmentMode: { spf: 'relaxed', dkim: 'relaxed' },
      fromDomain,
      reason: (err as Error).message,
    };
  }
}

function emptyDmarcResult(fromDomain: string | null, reason: string): DmarcResult {
  return {
    verdict: 'none',
    policy: null,
    subdomainPolicy: null,
    percentage: null,
    spfAligned: false,
    dkimAligned: false,
    alignmentMode: { spf: 'relaxed', dkim: 'relaxed' },
    fromDomain,
    reason,
  };
}

function normaliseDmarcVerdict(raw: unknown): DmarcResult['verdict'] {
  if (raw === 'pass' || raw === 'fail' || raw === 'none') return raw;
  return 'none';
}

function normaliseDmarcPolicy(raw: unknown): DmarcPolicy | null {
  if (raw === 'none' || raw === 'quarantine' || raw === 'reject') return raw;
  return null;
}

function sharesOrgDomain(fromDomain: string, candidates: string[]): boolean {
  const fromOrg = organisationalDomain(fromDomain);
  return candidates.some((c) => organisationalDomain(c) === fromOrg);
}

/**
 * A naive organisational-domain extractor: the last two labels.
 *
 * This is deliberately not the Public Suffix List — PSL lookups require a
 * large data file (1000+ suffixes) and are out of scope for v0.1. The
 * two-label heuristic produces the right answer for the overwhelming
 * majority of consumer and enterprise domains; the known mis-cases (ccTLDs
 * like .co.uk, .com.br) are tracked as a v0.2 improvement.
 */
function organisationalDomain(domain: string): string {
  const parts = domain.toLowerCase().split('.');
  if (parts.length <= 2) return domain.toLowerCase();
  return parts.slice(-2).join('.');
}

function toDkimSignatureResult(r: MailauthDkimResult): DkimSignatureResult {
  const statusObj = typeof r.status === 'object' && r.status !== null ? r.status : null;
  const rawStatus = statusObj?.result ?? (typeof r.status === 'string' ? r.status : undefined);
  const status: DkimSignatureStatus =
    typeof rawStatus === 'string' && (DKIM_STATUSES as readonly string[]).includes(rawStatus)
      ? (rawStatus as DkimSignatureStatus)
      : 'permerror';
  return {
    signingDomain: r.signingDomain ?? '',
    selector: r.selector ?? '',
    status,
    alignedWithFrom: Boolean(statusObj?.aligned),
    reason: r.info ?? '',
  };
}

// ---------------------------------------------------------------------------
// Display-name spoof detection
// ---------------------------------------------------------------------------

/**
 * Flags display-name spoofing when the From display-name claims a brand
 * (e.g. "Microsoft Support") but the actual sending domain is not one of
 * that brand's registered domains. See ARCHITECTURE.md §6.3.
 *
 * The brand list in lib/analyzers/auth.brand-list.ts is deliberately
 * small at v0.1 — we prefer a curated 55-entry list that produces near-
 * zero false positives over a large list that flags every mention of
 * "Microsoft" in a sentence.
 */
export function detectDisplayNameSpoof(parsed: ParsedEmail): DisplayNameSpoofResult {
  const displayName = parsed.from?.[0]?.displayName ?? null;
  const actualDomain = parsed.fromDomain ?? null;

  if (!displayName || !actualDomain) {
    return { spoofed: false, matchedBrand: null, legitimateDomains: [], actualDomain };
  }

  const normalised = displayName.toLowerCase();
  for (const brand of BRANDS) {
    if (!mentionsBrand(normalised, brand)) continue;
    if (isLegitimateForBrand(actualDomain, brand)) {
      return { spoofed: false, matchedBrand: brand.name, legitimateDomains: [...brand.domains], actualDomain };
    }
    return {
      spoofed: true,
      matchedBrand: brand.name,
      legitimateDomains: [...brand.domains],
      actualDomain,
    };
  }

  return { spoofed: false, matchedBrand: null, legitimateDomains: [], actualDomain };
}

function mentionsBrand(normalised: string, brand: Brand): boolean {
  const candidates = [brand.name, ...brand.aliases];
  for (const c of candidates) {
    const needle = c.toLowerCase();
    if (!needle) continue;
    // Require word-boundary match so "apple" doesn't hit "pineapple".
    const escaped = needle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(`(^|[^a-z0-9])${escaped}($|[^a-z0-9])`, 'i');
    if (re.test(normalised)) return true;
  }
  return false;
}

function isLegitimateForBrand(actualDomain: string, brand: Brand): boolean {
  const lower = actualDomain.toLowerCase();
  return brand.domains.some((d) => lower === d || lower.endsWith('.' + d));
}

// ---------------------------------------------------------------------------
// Homoglyph detection
// ---------------------------------------------------------------------------

/**
 * Flags IDN / homoglyph abuse when the From domain contains any codepoint
 * outside the basic ASCII range after NFKC normalisation. mailparser has
 * already decoded `xn--` punycode into its Unicode form by the time we
 * see it, so a Cyrillic lookalike shows up directly as non-ASCII here.
 *
 * Deliberately conservative: any non-ASCII codepoint is surfaced. A more
 * nuanced "mixed-script within a brand lookalike" check sits in v0.2.
 */
export function detectHomoglyph(parsed: ParsedEmail): HomoglyphResult {
  const fromDomain = parsed.fromDomain ?? null;
  if (!fromDomain) {
    return {
      suspicious: false,
      fromDomain: null,
      punycode: null,
      normalised: null,
      nonAsciiCodepoints: [],
    };
  }

  const normalised = fromDomain.normalize('NFKC');
  const nonAsciiCodepoints: number[] = [];
  for (const ch of normalised) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && cp > 0x7f) nonAsciiCodepoints.push(cp);
  }

  let punycode: string | null = null;
  if (nonAsciiCodepoints.length > 0) {
    try {
      punycode = new URL(`http://${fromDomain}`).hostname;
    } catch {
      punycode = null;
    }
  }

  return {
    suspicious: nonAsciiCodepoints.length > 0,
    fromDomain,
    punycode,
    normalised,
    nonAsciiCodepoints,
  };
}
