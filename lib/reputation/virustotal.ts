import { cacheKey, DEFAULT_TTL_SECONDS, type ThreatCache } from './cache';
import { tokenBucket, type RateLimiter } from './rate-limiter';

/**
 * VirusTotal v3 reputation client. Respects the free tier's
 * 4-requests/minute budget via a module-scope token bucket and caches
 * every response for 24h via {@link ThreatCache}.
 *
 * When the `VT_API_KEY` env var is unset the client is fully disabled —
 * every lookup returns `{ disabled: true, ... }` without touching the
 * network. This matches ARCHITECTURE.md §2 rule 3 ("If I can't get a
 * live key, I ship it disabled with clear docs, never stubbed.")
 *
 * See ARCHITECTURE.md §6.4.
 */

export interface VirusTotalVerdict {
  /** True when no API key is configured — no HTTP call was made. */
  disabled: boolean;
  /** True when the 4/min free-tier budget was exceeded. */
  rateLimited: boolean;
  /** True when the 5-second HTTP timeout fired. */
  timeout: boolean;
  /** Other HTTP or parse error surfaced as a string, if any. */
  error: string | null;
  /** Engines that marked the indicator malicious. */
  malicious: number;
  /** Engines that marked the indicator suspicious. */
  suspicious: number;
  /** Engines that marked the indicator harmless. */
  harmless: number;
  /** Engines that did not detect. */
  undetected: number;
  /** ISO 8601 timestamp of the most recent VT analysis. */
  lastAnalysisDate: string | null;
  /** Community reputation score from VT; null when absent. */
  reputation: number | null;
  /** The raw v3 identifier (base64url for URLs; the hash / domain itself otherwise). */
  identifier: string;
}

export interface VirusTotalClient {
  lookupUrl(url: string): Promise<VirusTotalVerdict>;
  lookupDomain(domain: string): Promise<VirusTotalVerdict>;
  lookupFileHash(sha256: string): Promise<VirusTotalVerdict>;
}

export type FetchFn = (input: string, init?: RequestInit) => Promise<Response>;

export interface VirusTotalClientOptions {
  /** From the VT_API_KEY env var. Empty/null = disabled. */
  apiKey: string | null | undefined;
  cache: ThreatCache;
  /** Defaults to a 4/min free-tier bucket. */
  rateLimiter?: RateLimiter;
  fetchFn?: FetchFn;
  /** Override for tests that need a faster timeout. */
  timeoutMs?: number;
}

const BASE_URL = 'https://www.virustotal.com/api/v3';
const DEFAULT_TIMEOUT_MS = 5_000;

export function virusTotalClient(options: VirusTotalClientOptions): VirusTotalClient {
  const {
    apiKey,
    cache,
    // 4 requests / minute = one refill every 15s, bucket capacity 4.
    // A fresh bucket per client — the production Server Action composes
    // one client per request path, and sharing a module-scope bucket
    // leaks limiter state between independent callers (and tests).
    rateLimiter = tokenBucket({ capacity: 4, refillIntervalMs: 15_000 }),
    fetchFn = globalThis.fetch,
    timeoutMs = DEFAULT_TIMEOUT_MS,
  } = options;

  const enabled = typeof apiKey === 'string' && apiKey.length > 0;

  async function lookup(
    indicatorType: 'url' | 'domain' | 'sha256',
    rawValue: string,
    apiPath: string,
    identifier: string,
  ): Promise<VirusTotalVerdict> {
    const base: VirusTotalVerdict = {
      disabled: !enabled,
      rateLimited: false,
      timeout: false,
      error: null,
      malicious: 0,
      suspicious: 0,
      harmless: 0,
      undetected: 0,
      lastAnalysisDate: null,
      reputation: null,
      identifier,
    };

    if (!enabled) return base;

    const key = cacheKey('virustotal', indicatorType, rawValue);
    const cached = await cache.get<VirusTotalVerdict>(key);
    if (cached) return cached;

    if (!rateLimiter.tryAcquire()) {
      return { ...base, rateLimited: true };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetchFn(`${BASE_URL}${apiPath}`, {
        method: 'GET',
        headers: { 'x-apikey': apiKey as string, Accept: 'application/json' },
        signal: controller.signal,
      });
      clearTimeout(timer);

      if (response.status === 429) return { ...base, rateLimited: true };
      if (response.status === 404) {
        // Unknown indicator — VT has never seen it. Cache the all-zeros result
        // so a second call in the same window does not re-hit the budget.
        const unknown = { ...base, malicious: 0, suspicious: 0, harmless: 0, undetected: 0 };
        await cache.set(key, unknown, DEFAULT_TTL_SECONDS);
        return unknown;
      }
      if (!response.ok) {
        return { ...base, error: `HTTP ${response.status}` };
      }

      const body = (await response.json()) as VirusTotalV3Response;
      const attrs = body?.data?.attributes;
      if (!attrs) return { ...base, error: 'malformed VirusTotal response' };

      const stats = attrs.last_analysis_stats ?? {};
      const verdict: VirusTotalVerdict = {
        ...base,
        malicious: toNumber(stats.malicious),
        suspicious: toNumber(stats.suspicious),
        harmless: toNumber(stats.harmless),
        undetected: toNumber(stats.undetected),
        lastAnalysisDate:
          typeof attrs.last_analysis_date === 'number'
            ? new Date(attrs.last_analysis_date * 1000).toISOString()
            : null,
        reputation: typeof attrs.reputation === 'number' ? attrs.reputation : null,
      };
      await cache.set(key, verdict, DEFAULT_TTL_SECONDS);
      return verdict;
    } catch (err) {
      clearTimeout(timer);
      if ((err as Error).name === 'AbortError') return { ...base, timeout: true };
      return { ...base, error: (err as Error).message };
    }
  }

  return {
    async lookupUrl(url: string): Promise<VirusTotalVerdict> {
      const id = urlToV3Identifier(url);
      return lookup('url', url, `/urls/${id}`, id);
    },
    async lookupDomain(domain: string): Promise<VirusTotalVerdict> {
      return lookup('domain', domain, `/domains/${encodeURIComponent(domain)}`, domain);
    },
    async lookupFileHash(sha256: string): Promise<VirusTotalVerdict> {
      return lookup('sha256', sha256, `/files/${encodeURIComponent(sha256)}`, sha256);
    },
  };
}

/**
 * VirusTotal v3 URL identifier: base64url(url) with padding stripped.
 * Exported so tests can assert the identifier independently of HTTP.
 */
export function urlToV3Identifier(url: string): string {
  return Buffer.from(url, 'utf8').toString('base64url');
}

interface VirusTotalV3Response {
  data?: {
    attributes?: {
      last_analysis_stats?: {
        malicious?: number;
        suspicious?: number;
        harmless?: number;
        undetected?: number;
      };
      last_analysis_date?: number;
      reputation?: number;
    };
  };
}

function toNumber(v: unknown): number {
  return typeof v === 'number' && Number.isFinite(v) ? v : 0;
}
