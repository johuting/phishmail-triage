import { spf as mailauthSpf } from 'mailauth/lib/spf';

import type {
  ParsedEmail,
  SpfResult,
  SpfVerdict,
} from '@/lib/types/email';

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
