import { cacheKey, DEFAULT_TTL_SECONDS, type ThreatCache } from './cache';
import type { FetchFn } from './virustotal';

/**
 * URLhaus reputation client (abuse.ch). No API key required, free tier.
 *
 * Queried via `POST /v1/url/` with a form-encoded body. See
 * https://urlhaus-api.abuse.ch/#urls for the full response shape.
 *
 * ARCHITECTURE.md §6.4.
 */

export type UrlhausQueryStatus =
  | 'ok'
  | 'no_results'
  | 'invalid_url'
  | 'http_post_expected'
  | 'timeout'
  | 'error'
  | 'disabled';

export interface UrlhausVerdict {
  queryStatus: UrlhausQueryStatus;
  /** True when the 5-second HTTP timeout fired. */
  timeout: boolean;
  /** Any other error surfaced as a string (never throws). */
  error: string | null;
  /** URLhaus threat classification, e.g. 'malware_download', 'phishing'. */
  threat: string | null;
  /** `online` | `offline` | `unknown`. */
  urlStatus: string | null;
  /** Tags URLhaus has applied (e.g. ["Formbook", "exe"]). */
  tags: string[];
  /** Date the URL was added to URLhaus, if known. */
  dateAdded: string | null;
  /** Human-readable URLhaus reference URL for analysts. */
  reference: string | null;
}

export interface UrlhausClient {
  lookupUrl(url: string): Promise<UrlhausVerdict>;
}

export interface UrlhausClientOptions {
  /** Override the default endpoint via env (URLHAUS_ENDPOINT). */
  endpoint?: string;
  cache: ThreatCache;
  fetchFn?: FetchFn;
  /** When true, all lookups return {queryStatus: 'disabled'} with no HTTP. */
  disabled?: boolean;
  timeoutMs?: number;
}

const DEFAULT_ENDPOINT = 'https://urlhaus-api.abuse.ch/v1/url/';
const DEFAULT_TIMEOUT_MS = 5_000;

export function urlhausClient(options: UrlhausClientOptions): UrlhausClient {
  const {
    endpoint = DEFAULT_ENDPOINT,
    cache,
    fetchFn = globalThis.fetch,
    disabled = false,
    timeoutMs = DEFAULT_TIMEOUT_MS,
  } = options;

  function baseVerdict(): UrlhausVerdict {
    return {
      queryStatus: disabled ? 'disabled' : 'no_results',
      timeout: false,
      error: null,
      threat: null,
      urlStatus: null,
      tags: [],
      dateAdded: null,
      reference: null,
    };
  }

  return {
    async lookupUrl(url: string): Promise<UrlhausVerdict> {
      if (disabled) return { ...baseVerdict(), queryStatus: 'disabled' };

      const key = cacheKey('urlhaus', 'url', url);
      const cached = await cache.get<UrlhausVerdict>(key);
      if (cached) return cached;

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const body = new URLSearchParams({ url });
        const response = await fetchFn(endpoint, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: body.toString(),
          signal: controller.signal,
        });
        clearTimeout(timer);

        if (!response.ok) {
          return { ...baseVerdict(), queryStatus: 'error', error: `HTTP ${response.status}` };
        }

        const parsed = (await response.json()) as UrlhausV1Response;
        const verdict: UrlhausVerdict = {
          queryStatus: normaliseQueryStatus(parsed.query_status),
          timeout: false,
          error: null,
          threat: typeof parsed.threat === 'string' ? parsed.threat : null,
          urlStatus: typeof parsed.url_status === 'string' ? parsed.url_status : null,
          tags: Array.isArray(parsed.tags) ? parsed.tags.filter((t) => typeof t === 'string') : [],
          dateAdded: typeof parsed.date_added === 'string' ? parsed.date_added : null,
          reference: typeof parsed.urlhaus_reference === 'string' ? parsed.urlhaus_reference : null,
        };
        // Cache both positive hits AND no_results. Re-triaging the same URL
        // inside the TTL window should be a zero-cost no-op.
        await cache.set(key, verdict, DEFAULT_TTL_SECONDS);
        return verdict;
      } catch (err) {
        clearTimeout(timer);
        if ((err as Error).name === 'AbortError') {
          return { ...baseVerdict(), queryStatus: 'timeout', timeout: true };
        }
        return { ...baseVerdict(), queryStatus: 'error', error: (err as Error).message };
      }
    },
  };
}

const VALID_STATUSES: readonly UrlhausQueryStatus[] = [
  'ok',
  'no_results',
  'invalid_url',
  'http_post_expected',
];

function normaliseQueryStatus(raw: unknown): UrlhausQueryStatus {
  if (typeof raw === 'string' && (VALID_STATUSES as readonly string[]).includes(raw)) {
    return raw as UrlhausQueryStatus;
  }
  return 'no_results';
}

interface UrlhausV1Response {
  query_status?: string;
  threat?: string;
  url_status?: string;
  tags?: string[];
  date_added?: string;
  urlhaus_reference?: string;
}
