import type { ExtractedUrl } from './urls';
import { BRANDS } from './auth.brand-list';

/**
 * Host-level heuristics that downstream scoring and the LLM feature vector
 * consume. See ARCHITECTURE.md §6.4.
 *
 * Everything in this module is pure. The WHOIS-backed domain-age lookup
 * is async and lives in {@link resolveDomainAge}, behind an injected
 * lookup function so tests never touch live WHOIS.
 */

/**
 * TLDs with documented abuse ratios well above the mean. The list is
 * intentionally small — every entry should be defensible against an
 * "isn't .org used by millions of legitimate sites?" challenge. Grow
 * this over time as corpus data justifies it.
 *
 * Sources: Spamhaus TLD Reputation, Google Registry's own warnings on
 * the .zip and .mov TLDs, abuse.ch URLhaus weekly reports.
 */
export const SUSPICIOUS_TLDS: ReadonlySet<string> = new Set([
  'zip',
  'mov',
  'xyz',
  'top',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'link',
  'click',
  'icu',
  'loan',
  'win',
  'work',
  'online',
  'site',
  'store',
  'shop',
  'live',
  'rest',
  'country',
  'monster',
]);

/**
 * Paths that contain any of these tokens are strong credential-harvest
 * indicators. Each token is checked as a word against case-folded path
 * segments — "login" hits `/login`, `/my-login`, `/secure-login/step2`
 * but not e.g. `/product-photologist-bio`.
 */
export const CREDENTIAL_HARVEST_KEYWORDS: readonly string[] = [
  'login',
  'signin',
  'sign-in',
  'verify',
  'verification',
  'account',
  'secure',
  'security',
  'update',
  'confirm',
  'authorize',
  'authentication',
  'unlock',
  'password',
  'reset',
  'recover',
  'portal',
  'webmail',
  'mail-box',
];

/**
 * Hosts belonging to known URL shortening services. Keeping this explicit
 * lets scoring treat shorteners as a feature rather than guessing from
 * short hostnames.
 */
export const SHORTENER_HOSTS: ReadonlySet<string> = new Set([
  'bit.ly',
  't.co',
  'tinyurl.com',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'bl.ink',
  'rebrand.ly',
  'cutt.ly',
  'shorturl.at',
  'rb.gy',
  'tiny.cc',
  'snip.ly',
]);

export interface BrandImpersonation {
  detected: boolean;
  /** Name of the impersonated brand (from auth.brand-list). */
  brandName: string | null;
  /** The brand's legitimate domain that was found as a subdomain label. */
  matchedDomain: string | null;
  /** The actual organisational domain the URL belongs to. */
  actualOrgDomain: string | null;
}

export interface UrlFeatures {
  hasIpHost: boolean;
  /** True if the host is or contains any xn--... label. */
  punycodeHost: boolean;
  /** True if the host's TLD is in {@link SUSPICIOUS_TLDS}. */
  suspiciousTld: boolean;
  /** The final label of the host, lower-cased. Empty when the host is an IP. */
  tld: string;
  /** True if the host is a known shortener service. */
  usesShortener: boolean;
  /** Number of intermediate URLs produced during inline-wrapper unwrap. 0 if none. */
  redirectorChainLength: number;
  /** Lower-cased keywords from {@link CREDENTIAL_HARVEST_KEYWORDS} found in the path. */
  credentialHarvestKeywordsInPath: string[];
  /** See {@link BrandImpersonation}. */
  brandImpersonation: BrandImpersonation;
}

/**
 * Compute host- and path-level features for a single extracted URL.
 */
export function computeUrlFeatures(url: ExtractedUrl): UrlFeatures {
  const host = url.host.toLowerCase();
  const labels = host ? host.split('.') : [];
  const hasIpHost = isIpLiteral(host);
  const tld = hasIpHost || labels.length <= 1 ? '' : (labels[labels.length - 1] ?? '');
  const punycodeHost = labels.some((l) => l.startsWith('xn--'));
  const suspiciousTld = !hasIpHost && SUSPICIOUS_TLDS.has(tld);
  const usesShortener = SHORTENER_HOSTS.has(host);

  // chain length >1 means at least one unwrap happened; the wrapper-to-target
  // hop counts as 1 redirector step.
  const redirectorChainLength = Math.max(0, url.chain.length - 1);

  const credentialHarvestKeywordsInPath = findCredentialHarvestKeywords(url.path);

  const brandImpersonation = detectBrandImpersonationInSubdomain(host);

  return {
    hasIpHost,
    punycodeHost,
    suspiciousTld,
    tld,
    usesShortener,
    redirectorChainLength,
    credentialHarvestKeywordsInPath,
    brandImpersonation,
  };
}

function isIpLiteral(host: string): boolean {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
  if (/^\[?[0-9a-f:]+\]?$/i.test(host) && host.includes(':')) return true;
  return false;
}

function findCredentialHarvestKeywords(path: string): string[] {
  const lower = path.toLowerCase();
  const found: string[] = [];
  for (const kw of CREDENTIAL_HARVEST_KEYWORDS) {
    const escaped = kw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(`(^|[^a-z0-9])${escaped}($|[^a-z0-9])`, 'i');
    if (re.test(lower)) found.push(kw);
  }
  return found;
}

function detectBrandImpersonationInSubdomain(host: string): BrandImpersonation {
  if (!host || isIpLiteral(host)) {
    return { detected: false, brandName: null, matchedDomain: null, actualOrgDomain: null };
  }

  const labels = host.split('.');
  const actualOrgDomain = labels.slice(-2).join('.');

  // Walk every suffix of length 2+ up to the second-to-last two labels: these
  // are the "subdomain" candidates. For `microsoft.com.login.evil.tld` with
  // labels ['microsoft', 'com', 'login', 'evil', 'tld'], the candidates are:
  //   microsoft.com
  //   microsoft.com.login
  //   microsoft.com.login.evil  (skipped — would match the full org already)
  // We check suffixes that exclude the last two labels (the actualOrgDomain).
  for (let start = 0; start < labels.length - 2; start++) {
    for (let len = 2; start + len <= labels.length - 2; len++) {
      const candidate = labels.slice(start, start + len).join('.');
      for (const brand of BRANDS) {
        if (
          brand.domains.includes(candidate) &&
          !brand.domains.some((d) => actualOrgDomain === d || host.endsWith('.' + d))
        ) {
          return {
            detected: true,
            brandName: brand.name,
            matchedDomain: candidate,
            actualOrgDomain,
          };
        }
      }
    }
  }

  return { detected: false, brandName: null, matchedDomain: null, actualOrgDomain };
}

// ---------------------------------------------------------------------------
// WHOIS-backed domain age
// ---------------------------------------------------------------------------

/**
 * Abstraction over WHOIS. In production this wraps `whoiser`; in tests it's
 * a fake that returns static records. The cache layer is a separate
 * concern owned by lib/reputation/cache.ts.
 */
export type WhoisLookupFn = (domain: string) => Promise<WhoisRecord>;

export interface WhoisRecord {
  domain: string;
  /** "Created Date" or "Creation Date" parsed into an ISO timestamp string. */
  createdAt: string | null;
  registrar: string | null;
}

export interface DomainAge {
  /** Days since registration; null if WHOIS did not surface a creation date. */
  days: number | null;
  createdAt: Date | null;
  registrar: string | null;
}

const MS_PER_DAY = 24 * 60 * 60 * 1000;

/**
 * Resolve a domain's age via an injected WHOIS lookup. Returns null-valued
 * fields on any lookup error — this function must never throw, because a
 * single flaky WHOIS query should not fail the whole triage pipeline.
 */
export async function resolveDomainAge(domain: string, lookup: WhoisLookupFn): Promise<DomainAge> {
  try {
    const record = await lookup(domain);
    if (!record.createdAt) {
      return { days: null, createdAt: null, registrar: record.registrar };
    }
    const createdAt = new Date(record.createdAt);
    if (Number.isNaN(createdAt.getTime())) {
      return { days: null, createdAt: null, registrar: record.registrar };
    }
    const days = Math.floor((Date.now() - createdAt.getTime()) / MS_PER_DAY);
    return { days, createdAt, registrar: record.registrar };
  } catch {
    return { days: null, createdAt: null, registrar: null };
  }
}

/**
 * Production WHOIS lookup via the `whoiser` package. Wraps its raw output
 * into our {@link WhoisRecord} shape. Never throws — it returns
 * nulls on parse failure so the analyser degrades gracefully.
 */
export async function whoiserLookup(domain: string): Promise<WhoisRecord> {
  // Dynamically import so environments without network access (CI, unit
  // tests) can load the URL-features module without pulling whoiser's
  // transitive DNS wiring.
  const whoiser = await import('whoiser');
  const raw = (await whoiser.domain(domain)) as Record<string, Record<string, unknown>>;
  // whoiser returns { '<registrar>': { 'Created Date': '...', ... }, ... }
  const servers = Object.values(raw);
  for (const server of servers) {
    const created =
      stringField(server['Created Date']) ??
      stringField(server['Creation Date']) ??
      stringField(server['created']) ??
      stringField(server['creation_date']);
    const registrar = stringField(server['Registrar']);
    if (created) return { domain, createdAt: created, registrar };
    if (registrar) return { domain, createdAt: null, registrar };
  }
  return { domain, createdAt: null, registrar: null };
}

function stringField(v: unknown): string | null {
  if (typeof v === 'string') return v;
  if (Array.isArray(v) && typeof v[0] === 'string') return v[0];
  return null;
}
