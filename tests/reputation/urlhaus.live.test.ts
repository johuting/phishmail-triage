import { describe, expect, it } from 'vitest';

import { memoryCache } from '@/lib/reputation/cache';
import { urlhausClient } from '@/lib/reputation/urlhaus';

/**
 * Opt-in live URLhaus smoke test.
 *
 * Skipped by default. To run:
 *
 *   URLHAUS_LIVE_TEST=1 npm test -- tests/reputation/urlhaus.live.test.ts
 *
 * URLhaus is a public read-only API with no per-query rate limit for
 * reasonable volumes. This test hits the real endpoint once and asserts
 * the response shape is sane — it does not assert a specific verdict
 * (the feed changes daily). CI runs without this flag so a URLhaus
 * outage cannot break the build.
 *
 * See ARCHITECTURE.md §9.
 */

const LIVE = process.env.URLHAUS_LIVE_TEST === '1';

describe.skipIf(!LIVE)('urlhausClient — live endpoint', () => {
  it('responds with a recognisable queryStatus for an arbitrary URL', async () => {
    const client = urlhausClient({ cache: memoryCache() });
    const result = await client.lookupUrl('http://example.com/');
    expect(['ok', 'no_results', 'invalid_url', 'error', 'timeout']).toContain(result.queryStatus);
    // Structural checks — not asserting a specific verdict.
    expect(result.tags).toBeInstanceOf(Array);
  }, 10_000);
});
