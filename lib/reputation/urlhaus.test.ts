import { describe, expect, it, vi } from 'vitest';

import { memoryCache } from './cache';
import { urlhausClient, type UrlhausClient } from './urlhaus';
import type { FetchFn } from './virustotal';

function mockResponse(init: { status?: number; body?: unknown } = {}): Response {
  return new Response(init.body === undefined ? null : JSON.stringify(init.body), {
    status: init.status ?? 200,
    headers: { 'content-type': 'application/json' },
  });
}

function buildClient(fetchFn: FetchFn): { client: UrlhausClient; cache: ReturnType<typeof memoryCache> } {
  const cache = memoryCache();
  const client = urlhausClient({ cache, fetchFn });
  return { client, cache };
}

describe('urlhausClient — happy path', () => {
  it('returns threat + status + tags on a known-bad URL', async () => {
    const fetchFn: FetchFn = vi.fn(async () =>
      mockResponse({
        body: {
          query_status: 'ok',
          threat: 'malware_download',
          url_status: 'online',
          tags: ['Formbook', 'exe'],
          date_added: '2025-04-15 12:34:56 UTC',
          urlhaus_reference: 'https://urlhaus.abuse.ch/url/1234/',
        },
      }),
    );
    const { client } = buildClient(fetchFn);
    const result = await client.lookupUrl('http://evil.example/payload.exe');
    expect(result.queryStatus).toBe('ok');
    expect(result.threat).toBe('malware_download');
    expect(result.urlStatus).toBe('online');
    expect(result.tags).toEqual(['Formbook', 'exe']);
    expect(result.reference).toContain('urlhaus.abuse.ch');
  });

  it('sends the URL as form-encoded body in a POST', async () => {
    const fetchFn: FetchFn = vi.fn(async () =>
      mockResponse({ body: { query_status: 'no_results' } }),
    );
    const { client } = buildClient(fetchFn);
    await client.lookupUrl('https://unknown.example/');
    const mock = fetchFn as unknown as ReturnType<typeof vi.fn>;
    const [, init] = mock.mock.calls[0] ?? [];
    const reqInit = init as RequestInit | undefined;
    expect(reqInit?.method).toBe('POST');
    expect((reqInit?.body as string).startsWith('url=')).toBe(true);
  });
});

describe('urlhausClient — no-results and invalid-url', () => {
  it('surfaces query_status=no_results as such and caches the empty result', async () => {
    const fetchFn: FetchFn = vi.fn(async () =>
      mockResponse({ body: { query_status: 'no_results' } }),
    );
    const { client } = buildClient(fetchFn);
    const first = await client.lookupUrl('https://unknown.example/');
    expect(first.queryStatus).toBe('no_results');
    expect(first.threat).toBeNull();
    expect(first.tags).toEqual([]);

    await client.lookupUrl('https://unknown.example/');
    expect((fetchFn as unknown as ReturnType<typeof vi.fn>).mock.calls.length).toBe(1);
  });

  it('surfaces invalid_url', async () => {
    const fetchFn: FetchFn = vi.fn(async () =>
      mockResponse({ body: { query_status: 'invalid_url' } }),
    );
    const { client } = buildClient(fetchFn);
    const result = await client.lookupUrl('not a url');
    expect(result.queryStatus).toBe('invalid_url');
  });
});

describe('urlhausClient — degraded paths', () => {
  it('returns queryStatus=timeout when the fetch aborts', async () => {
    const fetchFn: FetchFn = (_url, init) =>
      new Promise<Response>((_resolve, reject) => {
        const signal = (init as RequestInit | undefined)?.signal as AbortSignal | undefined;
        signal?.addEventListener('abort', () => {
          const err = new Error('aborted');
          err.name = 'AbortError';
          reject(err);
        });
      });
    const cache = memoryCache();
    const client = urlhausClient({ cache, fetchFn, timeoutMs: 25 });
    const result = await client.lookupUrl('https://slow.example/');
    expect(result.queryStatus).toBe('timeout');
    expect(result.timeout).toBe(true);
  });

  it('returns queryStatus=error on non-2xx responses', async () => {
    const fetchFn: FetchFn = vi.fn(async () => mockResponse({ status: 503 }));
    const { client } = buildClient(fetchFn);
    const result = await client.lookupUrl('https://server-error.example/');
    expect(result.queryStatus).toBe('error');
    expect(result.error).toBe('HTTP 503');
  });

  it('returns queryStatus=disabled and never calls fetch when disabled=true', async () => {
    const fetchFn = vi.fn();
    const cache = memoryCache();
    const client = urlhausClient({
      cache,
      fetchFn: fetchFn as unknown as FetchFn,
      disabled: true,
    });
    const result = await client.lookupUrl('https://anything.example/');
    expect(result.queryStatus).toBe('disabled');
    expect(fetchFn).not.toHaveBeenCalled();
  });
});
