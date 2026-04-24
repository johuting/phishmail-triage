import { describe, expect, it, vi } from 'vitest';

import { phishTankFeed } from './phishtank';
import type { FetchFn } from './virustotal';

const SAMPLE_FEED = [
  {
    phish_id: '9001',
    url: 'https://phish.example/login',
    submission_time: '2026-04-10T12:00:00Z',
    target: 'Microsoft',
  },
  {
    phish_id: '9002',
    url: 'http://another-bad.example/payment',
    submission_time: '2026-04-11T08:30:00Z',
    target: 'PayPal',
  },
];

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('phishTankFeed — disabled (no API key)', () => {
  it('does not fetch and returns hit=false when apiKey is null', async () => {
    const fetchFn = vi.fn();
    const feed = phishTankFeed({ apiKey: null, fetchFn: fetchFn as unknown as FetchFn });
    const result = await feed.lookup('https://phish.example/login');
    expect(result.hit).toBe(false);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it('does not fetch when apiKey is empty string', async () => {
    const fetchFn = vi.fn();
    const feed = phishTankFeed({ apiKey: '', fetchFn: fetchFn as unknown as FetchFn });
    await feed.lookup('https://any.example/');
    expect(fetchFn).not.toHaveBeenCalled();
  });
});

describe('phishTankFeed — happy path', () => {
  it('hits on an exact URL match and returns the annotated entry', async () => {
    const fetchFn: FetchFn = vi.fn(async () => jsonResponse(SAMPLE_FEED));
    const feed = phishTankFeed({ apiKey: 'test-key', fetchFn });
    const result = await feed.lookup('https://phish.example/login');
    expect(result.hit).toBe(true);
    expect(result.entry?.phishId).toBe('9001');
    expect(result.entry?.target).toBe('Microsoft');
    expect(result.entry?.url).toBe('https://phish.example/login');
  });

  it('hits on same-host match even when the path differs', async () => {
    const fetchFn: FetchFn = vi.fn(async () => jsonResponse(SAMPLE_FEED));
    const feed = phishTankFeed({ apiKey: 'test-key', fetchFn });
    const result = await feed.lookup('https://phish.example/login?verify=abc');
    expect(result.hit).toBe(true);
    expect(result.entry?.host).toBe('phish.example');
  });

  it('misses when neither the exact URL nor the host is in the feed', async () => {
    const fetchFn: FetchFn = vi.fn(async () => jsonResponse(SAMPLE_FEED));
    const feed = phishTankFeed({ apiKey: 'test-key', fetchFn });
    const result = await feed.lookup('https://unrelated.example/');
    expect(result.hit).toBe(false);
    expect(result.entry).toBeNull();
  });

  it('encodes the api key in the feed URL path', async () => {
    const fetchFn: FetchFn = vi.fn(async () => jsonResponse(SAMPLE_FEED));
    const feed = phishTankFeed({ apiKey: 'a/b c+d', fetchFn });
    await feed.lookup('https://anything.example/');
    const mock = fetchFn as unknown as ReturnType<typeof vi.fn>;
    const [url] = mock.mock.calls[0] ?? [];
    // Slashes, spaces, and pluses must be percent-encoded in the path.
    expect(url).toMatch(/a%2Fb%20c%2Bd/);
  });
});

describe('phishTankFeed — refresh and resilience', () => {
  it('auto-refreshes after the interval elapses', async () => {
    let t = 1_000_000_000;
    const fetchFn: FetchFn = vi.fn(async () => jsonResponse(SAMPLE_FEED));
    const feed = phishTankFeed({
      apiKey: 'k',
      fetchFn,
      now: () => t,
      refreshIntervalMs: 60_000,
    });
    await feed.lookup('https://phish.example/login');
    const firstRefreshAt = feed.lastRefreshedAt();
    t += 30_000;
    await feed.lookup('https://phish.example/login');
    expect(feed.lastRefreshedAt()).toBe(firstRefreshAt);
    t += 40_000;
    await feed.lookup('https://phish.example/login');
    expect(feed.lastRefreshedAt()).toBeGreaterThan(firstRefreshAt!);
  });

  it('preserves the existing index when a refresh fetch rejects', async () => {
    const fetchFn: FetchFn = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse(SAMPLE_FEED))
      .mockRejectedValueOnce(new Error('ECONNRESET'));
    let t = 1_000_000_000;
    const feed = phishTankFeed({
      apiKey: 'k',
      fetchFn,
      now: () => t,
      refreshIntervalMs: 1,
    });
    await feed.lookup('https://phish.example/login');
    t += 1_000_000;
    const stillHits = await feed.lookup('https://phish.example/login');
    expect(stillHits.hit).toBe(true);
    expect(feed.size()).toBe(2);
  });

  it('drops rows whose URL field is absent or unparseable', async () => {
    const noisy = [
      { phish_id: '1', url: 'https://valid.example/' },
      { phish_id: '2' }, // no url
      { phish_id: '3', url: 'not a url' }, // unparseable
    ];
    const fetchFn: FetchFn = vi.fn(async () => jsonResponse(noisy));
    const feed = phishTankFeed({ apiKey: 'k', fetchFn });
    await feed.lookup('https://valid.example/');
    expect(feed.size()).toBe(1);
  });
});
