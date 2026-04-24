import { describe, expect, it, vi } from 'vitest';

import { memoryCache } from './cache';
import { tokenBucket } from './rate-limiter';
import { urlToV3Identifier, virusTotalClient, type FetchFn } from './virustotal';

function mockResponse(init: { status?: number; body?: unknown } = {}): Response {
  return new Response(init.body === undefined ? null : JSON.stringify(init.body), {
    status: init.status ?? 200,
    headers: { 'content-type': 'application/json' },
  });
}

describe('urlToV3Identifier', () => {
  it('base64url-encodes a URL without padding', () => {
    const id = urlToV3Identifier('https://example.com/');
    // base64url('https://example.com/') = aHR0cHM6Ly9leGFtcGxlLmNvbS8 (no padding)
    expect(id).toBe('aHR0cHM6Ly9leGFtcGxlLmNvbS8');
  });
});

describe('virusTotalClient — disabled (no API key)', () => {
  it('returns disabled=true without calling fetch when apiKey is null', async () => {
    const fetchFn = vi.fn();
    const client = virusTotalClient({ apiKey: null, cache: memoryCache(), fetchFn });
    const result = await client.lookupUrl('https://example.com');
    expect(result.disabled).toBe(true);
    expect(result.malicious).toBe(0);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it('returns disabled=true without calling fetch when apiKey is empty string', async () => {
    const fetchFn = vi.fn();
    const client = virusTotalClient({ apiKey: '', cache: memoryCache(), fetchFn });
    const result = await client.lookupDomain('example.com');
    expect(result.disabled).toBe(true);
    expect(fetchFn).not.toHaveBeenCalled();
  });
});

describe('virusTotalClient — happy path', () => {
  it('parses last_analysis_stats into the VirusTotalVerdict shape', async () => {
    const fetchFn: FetchFn = vi.fn(async () =>
      mockResponse({
        body: {
          data: {
            attributes: {
              last_analysis_stats: { malicious: 12, suspicious: 3, harmless: 45, undetected: 20 },
              last_analysis_date: 1745078400, // 2025-04-19T16:00:00Z
              reputation: -5,
            },
          },
        },
      }),
    );
    const client = virusTotalClient({
      apiKey: 'test-key',
      cache: memoryCache(),
      fetchFn,
      rateLimiter: tokenBucket({ capacity: 4, refillIntervalMs: 15_000 }),
    });
    const result = await client.lookupUrl('https://evil.example/login');
    expect(result.disabled).toBe(false);
    expect(result.malicious).toBe(12);
    expect(result.suspicious).toBe(3);
    expect(result.harmless).toBe(45);
    expect(result.undetected).toBe(20);
    expect(result.reputation).toBe(-5);
    expect(result.lastAnalysisDate).toBe('2025-04-19T16:00:00.000Z');
  });

  it('passes the x-apikey header on every request', async () => {
    const fetchFn: FetchFn = vi.fn(async () =>
      mockResponse({ body: { data: { attributes: { last_analysis_stats: {} } } } }),
    );
    const client = virusTotalClient({
      apiKey: 'secret-key',
      cache: memoryCache(),
      fetchFn,
    });
    await client.lookupDomain('example.com');
    const mock = fetchFn as unknown as ReturnType<typeof vi.fn>;
    const [, init] = mock.mock.calls[0] ?? [];
    const headers = (init as RequestInit | undefined)?.headers as Record<string, string> | undefined;
    expect(headers?.['x-apikey']).toBe('secret-key');
  });
});

describe('virusTotalClient — degraded paths', () => {
  it('returns rateLimited=true when the bucket is empty', async () => {
    const fetchFn: FetchFn = vi.fn(async () =>
      mockResponse({ body: { data: { attributes: { last_analysis_stats: {} } } } }),
    );
    const rateLimiter = tokenBucket({ capacity: 1, refillIntervalMs: 60_000, now: () => 0 });
    const client = virusTotalClient({ apiKey: 'k', cache: memoryCache(), fetchFn, rateLimiter });
    const first = await client.lookupUrl('https://a.example');
    const second = await client.lookupUrl('https://b.example');
    expect(first.rateLimited).toBe(false);
    expect(second.rateLimited).toBe(true);
  });

  it('returns rateLimited=true when the server responds 429', async () => {
    const fetchFn: FetchFn = vi.fn(async () => mockResponse({ status: 429 }));
    const client = virusTotalClient({ apiKey: 'k', cache: memoryCache(), fetchFn });
    const result = await client.lookupDomain('rate-limited.example');
    expect(result.rateLimited).toBe(true);
  });

  it('treats a 404 as "unknown indicator" and caches zeros', async () => {
    const cache = memoryCache();
    const fetchFn: FetchFn = vi.fn(async () => mockResponse({ status: 404 }));
    const client = virusTotalClient({ apiKey: 'k', cache, fetchFn });
    const first = await client.lookupFileHash('a'.repeat(64));
    expect(first.malicious).toBe(0);
    expect(first.rateLimited).toBe(false);
    // Second call does not re-hit fetch — served from cache.
    await client.lookupFileHash('a'.repeat(64));
    expect((fetchFn as unknown as ReturnType<typeof vi.fn>).mock.calls.length).toBe(1);
  });

  it('surfaces non-429 HTTP errors as error strings without crashing', async () => {
    const fetchFn: FetchFn = vi.fn(async () => mockResponse({ status: 503 }));
    const client = virusTotalClient({ apiKey: 'k', cache: memoryCache(), fetchFn });
    const result = await client.lookupUrl('https://server-error.example');
    expect(result.error).toBe('HTTP 503');
  });
});

describe('virusTotalClient — cache integration', () => {
  it('serves a second identical lookup from cache without refetching', async () => {
    const cache = memoryCache();
    const fetchFn: FetchFn = vi.fn(async () =>
      mockResponse({
        body: {
          data: {
            attributes: {
              last_analysis_stats: { malicious: 1, suspicious: 0, harmless: 0, undetected: 0 },
              last_analysis_date: 1700000000,
            },
          },
        },
      }),
    );
    const client = virusTotalClient({ apiKey: 'k', cache, fetchFn });
    await client.lookupUrl('https://same.example/path');
    await client.lookupUrl('https://same.example/path');
    expect((fetchFn as unknown as ReturnType<typeof vi.fn>).mock.calls.length).toBe(1);
  });
});
