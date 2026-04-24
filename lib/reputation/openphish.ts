import type { FetchFn } from './virustotal';

/**
 * OpenPhish free-tier lookup. OpenPhish publishes a flat text feed of
 * known-phishing URLs at https://openphish.com/feed.txt (one URL per line).
 * There is no query API on the free tier, so the lookup is an in-memory
 * Set check against the most recent download of the feed.
 *
 * The feed refreshes lazily on first lookup whenever the last refresh is
 * older than {@link REFRESH_INTERVAL_MS} (default 1 hour). Explicit
 * `refresh()` is also exposed for the `/health` endpoint and for tests.
 *
 * ARCHITECTURE.md §6.4.
 */

export interface OpenPhishFeed {
  /** Force an immediate refresh from the upstream feed. */
  refresh(): Promise<void>;
  /** True when the feed contains the url (exact match OR same-host match). */
  isKnownPhish(url: string): Promise<boolean>;
  /** Epoch millis of the last successful refresh; null when never refreshed. */
  lastRefreshedAt(): number | null;
  /** Number of URLs currently in the in-memory set. */
  size(): number;
}

export interface OpenPhishFeedOptions {
  /** Defaults to https://openphish.com/feed.txt; override via env. */
  feedUrl?: string;
  /** Override fetch for tests. */
  fetchFn?: FetchFn;
  /** Clock override for tests. */
  now?: () => number;
  /** Seconds between auto-refreshes. Default 3600 (1 hour). */
  refreshIntervalMs?: number;
  /** When true, lookups short-circuit to `false` and never fetch. */
  disabled?: boolean;
}

const DEFAULT_FEED_URL = 'https://openphish.com/feed.txt';
const REFRESH_INTERVAL_MS = 60 * 60 * 1000;

export function openPhishFeed(options: OpenPhishFeedOptions = {}): OpenPhishFeed {
  const {
    feedUrl = DEFAULT_FEED_URL,
    fetchFn = globalThis.fetch,
    now = Date.now,
    refreshIntervalMs = REFRESH_INTERVAL_MS,
    disabled = false,
  } = options;

  // Two parallel indexes: exact URL match and host-only match. An email that
  // points to https://phish.example/login?token=xxx should still hit when the
  // feed lists https://phish.example/login?token=yyy — hence the host index.
  const exactSet = new Set<string>();
  const hostSet = new Set<string>();
  let lastRefreshed: number | null = null;

  async function ensureFresh(): Promise<void> {
    if (disabled) return;
    if (lastRefreshed !== null && now() - lastRefreshed < refreshIntervalMs) return;
    await doRefresh();
  }

  async function doRefresh(): Promise<void> {
    try {
      const response = await fetchFn(feedUrl, { method: 'GET' });
      if (!response.ok) return;
      const text = await response.text();
      exactSet.clear();
      hostSet.clear();
      for (const line of text.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        exactSet.add(trimmed.toLowerCase());
        const host = hostOf(trimmed);
        if (host) hostSet.add(host);
      }
      lastRefreshed = now();
    } catch {
      // Network failure: keep the existing (possibly stale) index; never throw.
    }
  }

  return {
    async refresh(): Promise<void> {
      await doRefresh();
    },
    async isKnownPhish(url: string): Promise<boolean> {
      if (disabled) return false;
      await ensureFresh();
      const normalised = url.trim().toLowerCase();
      if (exactSet.has(normalised)) return true;
      const host = hostOf(normalised);
      return host ? hostSet.has(host) : false;
    },
    lastRefreshedAt(): number | null {
      return lastRefreshed;
    },
    size(): number {
      return exactSet.size;
    },
  };
}

function hostOf(raw: string): string | null {
  try {
    return new URL(raw).hostname.toLowerCase();
  } catch {
    return null;
  }
}
