import 'server-only';

import type { SupabaseClient } from '@supabase/supabase-js';

/**
 * Atomic per-bucket rate limit. Wraps the check_rate_limit SQL function
 * (supabase/migrations/0003_rate_limit_function.sql) so callers don't
 * have to know about RPC plumbing.
 *
 * Buckets are namespaced by caller type and resource:
 *   - `triage:anon:<ip>` — anonymous /api/triage POSTs
 *   - `triage:user:<uuid>` — authenticated /api/triage POSTs
 *
 * Limits per ARCHITECTURE.md §7.5: 10/hour anonymous, 100/hour
 * authenticated.
 */

export interface RateLimitOptions {
  client: SupabaseClient;
  bucket: string;
  limit: number;
  /** Window length in seconds. Defaults to 1 hour. */
  windowSeconds?: number;
}

export interface RateLimitDecision {
  allowed: boolean;
  count: number;
  retryAfterSeconds: number;
  /** True when the SQL call itself failed; we fail OPEN to avoid an
   *  outage of Supabase taking the whole API down. The caller is
   *  expected to log the error. */
  errored: boolean;
  error: string | null;
}

export async function checkRateLimit(opts: RateLimitOptions): Promise<RateLimitDecision> {
  const { client, bucket, limit } = opts;
  const windowSeconds = opts.windowSeconds ?? 3_600;

  const { data, error } = await client.rpc('check_rate_limit', {
    p_bucket: bucket,
    p_limit: limit,
    p_window_seconds: windowSeconds,
  });

  if (error) {
    return {
      allowed: true,
      count: 0,
      retryAfterSeconds: 0,
      errored: true,
      error: error.message,
    };
  }

  // PostgREST returns the result of a `returns table(...)` function as an
  // array of rows.
  const row = Array.isArray(data) ? data[0] : data;
  if (!row || typeof row !== 'object') {
    return {
      allowed: true,
      count: 0,
      retryAfterSeconds: 0,
      errored: true,
      error: 'rate_limit RPC returned an unexpected shape',
    };
  }

  const r = row as { allowed?: boolean; count?: number; retry_after_seconds?: number };
  return {
    allowed: r.allowed === true,
    count: typeof r.count === 'number' ? r.count : 0,
    retryAfterSeconds: typeof r.retry_after_seconds === 'number' ? r.retry_after_seconds : 0,
    errored: false,
    error: null,
  };
}

export const RATE_LIMITS = {
  ANON_PER_HOUR: 10,
  AUTH_PER_HOUR: 100,
} as const;
