import { createHash } from 'node:crypto';

import type { SupabaseClient } from '@supabase/supabase-js';

/**
 * Cache interface used by every reputation source (VirusTotal, URLhaus,
 * OpenPhish, PhishTank) to respect free-tier rate limits and to make the
 * triage pipeline idempotent — hitting the same URL twice within the
 * cache window must not consume twice the quota.
 *
 * The cache is keyed by `${source}:${type}:${sha256(value)}` so reputation
 * providers never see the raw URL/hash in a cache key (hashes are already
 * hashes, but for URLs this keeps the key bounded and incidentally acts
 * as one more defence against key-collision leakage).
 *
 * See ARCHITECTURE.md §6.4 and §5 (threat_cache table schema).
 */
export interface ThreatCache {
  get<T>(key: string): Promise<T | null>;
  set<T>(key: string, value: T, ttlSeconds?: number): Promise<void>;
  /** Used by tests and the `/health` endpoint. */
  size(): Promise<number>;
}

export type ThreatSource = 'virustotal' | 'urlhaus' | 'openphish' | 'phishtank' | 'whois';
export type ThreatIndicatorType = 'url' | 'domain' | 'ipv4' | 'sha256' | 'sha1' | 'md5';

/**
 * Build a stable cache key of the form `${source}:${type}:${sha256(value)}`.
 *
 * URL values are lower-cased before hashing so `HTTP://Example.COM/` and
 * `http://example.com/` share a cache slot. Hash-type values are
 * lower-cased too so mixed-case hex does the same.
 */
export function cacheKey(source: ThreatSource, type: ThreatIndicatorType, value: string): string {
  const canonical = value.trim().toLowerCase();
  const hash = createHash('sha256').update(canonical).digest('hex');
  return `${source}:${type}:${hash}`;
}

export const DEFAULT_TTL_SECONDS = 24 * 60 * 60;

// ---------------------------------------------------------------------------
// In-memory cache — for tests and the `npm test` fast path
// ---------------------------------------------------------------------------

interface MemoryEntry<T> {
  value: T;
  expiresAt: number;
}

/**
 * In-memory cache. Process-local, not cluster-safe — do not use in
 * production. The production analyser wires {@link supabaseThreatCache}
 * through the Server Action's Supabase client.
 */
export function memoryCache(now: () => number = Date.now): ThreatCache {
  const store = new Map<string, MemoryEntry<unknown>>();
  return {
    async get<T>(key: string): Promise<T | null> {
      const entry = store.get(key) as MemoryEntry<T> | undefined;
      if (!entry) return null;
      if (entry.expiresAt <= now()) {
        store.delete(key);
        return null;
      }
      return entry.value;
    },
    async set<T>(key: string, value: T, ttlSeconds: number = DEFAULT_TTL_SECONDS): Promise<void> {
      store.set(key, { value, expiresAt: now() + ttlSeconds * 1000 });
    },
    async size(): Promise<number> {
      // Expire lazily.
      const t = now();
      for (const [k, v] of store) if (v.expiresAt <= t) store.delete(k);
      return store.size;
    },
  };
}

// ---------------------------------------------------------------------------
// Supabase-backed cache — production
// ---------------------------------------------------------------------------

interface ThreatCacheRow {
  key: string;
  value: unknown;
  expires_at: string;
}

/**
 * Supabase-backed implementation against the `threat_cache` table created
 * in supabase/migrations/0001_init.sql. This lives under the service-role
 * key only — threat_cache has no public RLS policy by design (it's a
 * rate-limit budget, not user data). The caller is responsible for using
 * a server-only Supabase client.
 *
 * Expired rows are evicted lazily on read and via the
 * `evict_threat_cache()` scheduled function defined in the migration.
 */
export function supabaseThreatCache(client: SupabaseClient): ThreatCache {
  return {
    async get<T>(key: string): Promise<T | null> {
      const { data, error } = await client
        .from('threat_cache')
        .select('value, expires_at')
        .eq('key', key)
        .maybeSingle<Pick<ThreatCacheRow, 'value' | 'expires_at'>>();
      if (error || !data) return null;
      const expiresAt = new Date(data.expires_at).getTime();
      if (Number.isNaN(expiresAt) || expiresAt <= Date.now()) {
        // Fire-and-forget eviction.
        void client.from('threat_cache').delete().eq('key', key);
        return null;
      }
      return data.value as T;
    },
    async set<T>(key: string, value: T, ttlSeconds: number = DEFAULT_TTL_SECONDS): Promise<void> {
      const expiresAt = new Date(Date.now() + ttlSeconds * 1000).toISOString();
      await client
        .from('threat_cache')
        .upsert({ key, value, expires_at: expiresAt }, { onConflict: 'key' });
    },
    async size(): Promise<number> {
      const { count, error } = await client
        .from('threat_cache')
        .select('key', { count: 'exact', head: true })
        .gt('expires_at', new Date().toISOString());
      if (error) return 0;
      return count ?? 0;
    },
  };
}
