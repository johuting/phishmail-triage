import type { FetchFn } from './virustotal';

/**
 * PhishTank lookup. Like OpenPhish, the free-tier product is a feed (JSON
 * here) rather than a query API; the lookup is a Set check against the
 * last-downloaded copy.
 *
 * PhishTank requires an API key for the feed URL, so the client is
 * disabled-by-default when PHISHTANK_API_KEY is unset — no fetch ever
 * happens in that case, matching the "ship disabled with clear docs,
 * never stubbed" rule.
 *
 * ARCHITECTURE.md §6.4.
 */

export interface PhishTankFeedEntry {
  phishId: string;
  url: string;
  host: string;
  submissionTime: string | null;
  /** Brand the phish targets, per PhishTank's annotation. */
  target: string | null;
}

export interface PhishTankLookupResult {
  hit: boolean;
  entry: PhishTankFeedEntry | null;
}

export interface PhishTankFeed {
  refresh(): Promise<void>;
  lookup(url: string): Promise<PhishTankLookupResult>;
  lastRefreshedAt(): number | null;
  size(): number;
}

export interface PhishTankFeedOptions {
  /** From PHISHTANK_API_KEY env var. Null/undefined/empty = disabled. */
  apiKey: string | null | undefined;
  fetchFn?: FetchFn;
  now?: () => number;
  /** Override feed URL (default uses the api_key path). */
  feedUrlOverride?: string;
  /** Default: 24 hours. The upstream file refreshes hourly, but hitting it
   *  hourly is needlessly expensive for a portfolio demo. */
  refreshIntervalMs?: number;
}

const DEFAULT_REFRESH_MS = 24 * 60 * 60 * 1000;

export function phishTankFeed(options: PhishTankFeedOptions): PhishTankFeed {
  const {
    apiKey,
    fetchFn = globalThis.fetch,
    now = Date.now,
    feedUrlOverride,
    refreshIntervalMs = DEFAULT_REFRESH_MS,
  } = options;

  const enabled = typeof apiKey === 'string' && apiKey.length > 0;

  const exactMap = new Map<string, PhishTankFeedEntry>();
  const hostMap = new Map<string, PhishTankFeedEntry>();
  let lastRefreshed: number | null = null;

  function feedUrl(): string {
    return (
      feedUrlOverride ??
      `https://data.phishtank.com/data/${encodeURIComponent(apiKey as string)}/online-valid.json`
    );
  }

  async function ensureFresh(): Promise<void> {
    if (!enabled) return;
    if (lastRefreshed !== null && now() - lastRefreshed < refreshIntervalMs) return;
    await doRefresh();
  }

  async function doRefresh(): Promise<void> {
    try {
      const response = await fetchFn(feedUrl(), { method: 'GET' });
      if (!response.ok) return;
      const body = (await response.json()) as PhishTankRawEntry[];
      if (!Array.isArray(body)) return;
      exactMap.clear();
      hostMap.clear();
      for (const row of body) {
        const url = typeof row?.url === 'string' ? row.url.trim().toLowerCase() : null;
        if (!url) continue;
        const host = hostOf(url);
        if (!host) continue;
        const entry: PhishTankFeedEntry = {
          phishId: String(row.phish_id ?? ''),
          url,
          host,
          submissionTime: typeof row.submission_time === 'string' ? row.submission_time : null,
          target: typeof row.target === 'string' ? row.target : null,
        };
        exactMap.set(url, entry);
        if (!hostMap.has(host)) hostMap.set(host, entry);
      }
      lastRefreshed = now();
    } catch {
      // Swallow: keep the existing index, never throw.
    }
  }

  return {
    async refresh(): Promise<void> {
      if (!enabled) return;
      await doRefresh();
    },
    async lookup(url: string): Promise<PhishTankLookupResult> {
      if (!enabled) return { hit: false, entry: null };
      await ensureFresh();
      const normalised = url.trim().toLowerCase();
      const exact = exactMap.get(normalised);
      if (exact) return { hit: true, entry: exact };
      const host = hostOf(normalised);
      const hostHit = host ? (hostMap.get(host) ?? null) : null;
      return { hit: hostHit !== null, entry: hostHit };
    },
    lastRefreshedAt(): number | null {
      return lastRefreshed;
    },
    size(): number {
      return exactMap.size;
    },
  };
}

interface PhishTankRawEntry {
  phish_id?: string | number;
  url?: string;
  submission_time?: string;
  target?: string;
}

function hostOf(raw: string): string | null {
  try {
    return new URL(raw).hostname.toLowerCase();
  } catch {
    return null;
  }
}
