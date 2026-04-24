/**
 * Pure URL normalisation used by the URL analyser and the IOC-defanger.
 *
 * Every function in this module is synchronous and side-effect-free. The
 * HEAD-request step that unwraps generic shorteners (bit.ly, t.co, tinyurl,
 * ...) lives in lib/analyzers/urls.ts because it needs network; the
 * mappings here cover the "link-wrapper" redirectors that encode their
 * target inline (Safelinks, Proofpoint, Mimecast, AMP) and so don't need
 * network to unwrap.
 *
 * See ARCHITECTURE.md §6.4.
 */

/** Tracking parameters stripped during canonicalisation. */
export const TRACKING_PARAMS = new Set([
  'utm_source',
  'utm_medium',
  'utm_campaign',
  'utm_term',
  'utm_content',
  'utm_id',
  'utm_name',
  'fbclid',
  'gclid',
  'dclid',
  'msclkid',
  'mc_cid',
  'mc_eid',
  'yclid',
  '_hsenc',
  '_hsmi',
  'vero_id',
]);

/** Known "link-wrapper" redirector patterns whose target is encoded inline. */
interface InlineWrapper {
  matches: (u: URL) => boolean;
  unwrap: (u: URL) => string | null;
}

const INLINE_WRAPPERS: InlineWrapper[] = [
  // Microsoft Safelinks: https://<tenant>.safelinks.protection.outlook.com/?url=<encoded>&...
  {
    matches: (u) => /(^|\.)safelinks\.protection\.outlook\.com$/i.test(u.hostname),
    unwrap: (u) => u.searchParams.get('url'),
  },
  // Proofpoint URL defense (v2 + v3): https://urldefense.com/v3/__<target>__;<b64>!
  // Also https://urldefense.proofpoint.com/v2/url?u=<encoded>&...
  {
    matches: (u) => /(^|\.)urldefense\.(com|proofpoint\.com)$/i.test(u.hostname),
    unwrap: (u) => proofpointTarget(u),
  },
  // Mimecast: https://protect-<region>.mimecast.com/s/<token>?... (no inline target)
  // We surface the token as the "canonical" so downstream still sees it as
  // one URL, and the HTTP-level unwrap in lib/analyzers/urls.ts can resolve
  // the real destination.
  {
    matches: (u) => /(^|\.)mimecast\.com$/i.test(u.hostname),
    unwrap: () => null,
  },
  // Google AMP: https://www.google.com/amp/s/<target-without-scheme>
  {
    matches: (u) =>
      /(^|\.)google\.(com|ca|co\.uk)$/i.test(u.hostname) && u.pathname.startsWith('/amp/s/'),
    unwrap: (u) => {
      const rest = u.pathname.slice('/amp/s/'.length);
      if (!rest) return null;
      // AMP drops the scheme; assume https unless the original started with s/.
      return rest.startsWith('http') ? rest : `https://${rest}${u.search}`;
    },
  },
];

function proofpointTarget(u: URL): string | null {
  // v2: ?u=<urlencoded>
  const v2 = u.searchParams.get('u');
  if (v2) {
    // Proofpoint v2 uses a custom encoding where '_' replaces '/' and '-' may
    // replace other chars. Reverse the most common substitution.
    return decodeURIComponent(v2.replace(/_/g, '/').replace(/-/g, '%'));
  }
  // v3: /v3/__<target>__;...
  const m = /\/v3\/__([^!]+?)__;/.exec(u.pathname + u.search);
  if (m?.[1]) {
    try {
      return decodeURIComponent(m[1]);
    } catch {
      return m[1];
    }
  }
  return null;
}

export interface NormalisedUrl {
  /** Input, untouched. */
  raw: string;
  /**
   * Canonical form: lowercased scheme + host, tracking params stripped,
   * known link-wrappers unwrapped to their underlying target. The "single
   * URL" a reputation check should query.
   */
  canonical: string;
  /** Defanged form safe to render in a report (hxxp://evil[.]com). */
  defanged: string;
  /** `canonical`'s scheme. */
  scheme: string;
  /** `canonical`'s host. */
  host: string;
  /** `canonical`'s path. */
  path: string;
  /**
   * Chain of intermediate forms produced during normalisation. Starts with
   * {@link raw}; each unwrap of a link-wrapper appends the new target.
   * A longer-than-1 chain is itself a signal (redirector_chain_length).
   */
  chain: string[];
}

const MAX_INLINE_UNWRAPS = 3;

/**
 * Normalise a URL without touching the network.
 *
 * Unparseable input (data:, javascript:, bare tokens, mailto:, or URLs
 * containing control characters) is returned with {@link NormalisedUrl.canonical}
 * set to the raw input and scheme/host best-effort. Callers should gate
 * downstream analysis on `scheme === 'http' || scheme === 'https'`.
 */
export function normaliseUrl(raw: string): NormalisedUrl {
  const trimmed = raw.trim();
  const chain: string[] = [trimmed];
  let current = trimmed;

  for (let i = 0; i < MAX_INLINE_UNWRAPS; i++) {
    const parsed = safeParseUrl(current);
    if (!parsed) break;
    const wrapper = INLINE_WRAPPERS.find((w) => w.matches(parsed));
    if (!wrapper) break;
    const target = wrapper.unwrap(parsed);
    if (!target || target === current) break;
    current = target;
    chain.push(current);
  }

  const parsed = safeParseUrl(current);
  if (!parsed) {
    return {
      raw: trimmed,
      canonical: trimmed,
      defanged: defang(trimmed),
      scheme: schemeOf(trimmed),
      host: hostOf(trimmed),
      path: '',
      chain,
    };
  }

  parsed.protocol = parsed.protocol.toLowerCase();
  parsed.hostname = parsed.hostname.toLowerCase();

  for (const key of [...parsed.searchParams.keys()]) {
    if (TRACKING_PARAMS.has(key.toLowerCase())) parsed.searchParams.delete(key);
  }

  const canonical = parsed.toString();
  return {
    raw: trimmed,
    canonical,
    defanged: defang(canonical),
    scheme: parsed.protocol.replace(/:$/, ''),
    host: parsed.hostname,
    path: parsed.pathname,
    chain,
  };
}

/** Defang a URL so analysts can paste it into tools without clicking it. */
export function defang(url: string): string {
  return url
    .replace(/^https?:/i, (m) => m.replace(/http/i, 'hxxp'))
    .replace(/ftp:/i, 'fxp:')
    .replace(/\./g, '[.]')
    .replace(/@/g, '[@]');
}

/** Defang a bare domain. */
export function defangDomain(domain: string): string {
  return domain.replace(/\./g, '[.]');
}

/** Defang an IPv4 literal. */
export function defangIp(ip: string): string {
  return ip.replace(/\./g, '[.]');
}

function safeParseUrl(s: string): URL | null {
  try {
    return new URL(s);
  } catch {
    return null;
  }
}

function schemeOf(s: string): string {
  const m = /^([a-z][a-z0-9+.-]*):/i.exec(s);
  return m?.[1]?.toLowerCase() ?? '';
}

function hostOf(s: string): string {
  const m = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]+)/i.exec(s);
  return m?.[1]?.toLowerCase() ?? '';
}
