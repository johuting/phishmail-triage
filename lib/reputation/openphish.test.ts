import { describe, expect, it, vi } from 'vitest';

import { openPhishFeed } from './openphish';
import type { FetchFn } from './virustotal';

const SAMPLE_FEED = [
  '# This line is a comment and should be ignored.',
  'https://phish.example/login',
  'https://phish.example/account/verify',
  'http://another-bad.example/payment',
  '',
].join('\n');

function feedResponse(body: string, init: { status?: number } = {}): Response {
  return new Response(body, {
    status: init.status ?? 200,
    headers: { 'content-type': 'text/plain' },
  });
}

describe('openPhishFeed', () => {
  it('hits on an exact URL match after the first lookup triggers a refresh', async () => {
    const fetchFn: FetchFn = vi.fn(async () => feedResponse(SAMPLE_FEED));
    const feed = openPhishFeed({ fetchFn });
    expect(feed.size()).toBe(0);
    const hit = await feed.isKnownPhish('https://phish.example/login');
    expect(hit).toBe(true);
    expect(feed.size()).toBe(3);
    expect(feed.lastRefreshedAt()).not.toBeNull();
  });

  it('hits on a same-host URL even when the path differs', async () => {
    const fetchFn: FetchFn = vi.fn(async () => feedResponse(SAMPLE_FEED));
    const feed = openPhishFeed({ fetchFn });
    const hit = await feed.isKnownPhish('https://phish.example/login?token=deadbeef');
    expect(hit).toBe(true);
  });

  it('does NOT hit when the URL and host are both absent from the feed', async () => {
    const fetchFn: FetchFn = vi.fn(async () => feedResponse(SAMPLE_FEED));
    const feed = openPhishFeed({ fetchFn });
    const hit = await feed.isKnownPhish('https://unrelated.example/page');
    expect(hit).toBe(false);
  });

  it('ignores # comment lines in the feed', async () => {
    const fetchFn: FetchFn = vi.fn(async () => feedResponse(SAMPLE_FEED));
    const feed = openPhishFeed({ fetchFn });
    await feed.isKnownPhish('https://any.example/'); // trigger refresh
    // Only 3 URLs; 1 comment + 1 blank line should be dropped.
    expect(feed.size()).toBe(3);
  });

  it('auto-refreshes after the interval elapses', async () => {
    let t = 1_000_000_000;
    const fetchFn: FetchFn = vi.fn(async () => feedResponse(SAMPLE_FEED));
    const feed = openPhishFeed({ fetchFn, now: () => t, refreshIntervalMs: 60_000 });
    await feed.isKnownPhish('https://any.example/');
    const firstRefreshAt = feed.lastRefreshedAt();
    t += 30_000; // before interval
    await feed.isKnownPhish('https://any.example/');
    expect(feed.lastRefreshedAt()).toBe(firstRefreshAt);
    t += 40_000; // past interval
    await feed.isKnownPhish('https://any.example/');
    expect(feed.lastRefreshedAt()).toBeGreaterThan(firstRefreshAt!);
  });

  it('preserves the existing index and never throws when the upstream fails', async () => {
    const fetchFn: FetchFn = vi
      .fn()
      .mockResolvedValueOnce(feedResponse(SAMPLE_FEED))
      .mockRejectedValueOnce(new Error('ECONNRESET'));
    let t = 1_000_000_000;
    const feed = openPhishFeed({ fetchFn, now: () => t, refreshIntervalMs: 1 });
    await feed.isKnownPhish('https://phish.example/login'); // first refresh ok
    expect(feed.size()).toBe(3);
    t += 1_000_000; // force refresh on next call
    // Expect this NOT to throw even though the second fetch rejects.
    const stillHits = await feed.isKnownPhish('https://phish.example/login');
    expect(stillHits).toBe(true);
    expect(feed.size()).toBe(3);
  });

  it('short-circuits to false when disabled=true', async () => {
    const fetchFn = vi.fn();
    const feed = openPhishFeed({ fetchFn: fetchFn as unknown as FetchFn, disabled: true });
    expect(await feed.isKnownPhish('https://phish.example/login')).toBe(false);
    expect(fetchFn).not.toHaveBeenCalled();
  });
});
