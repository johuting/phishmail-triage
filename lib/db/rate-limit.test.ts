import { describe, expect, it, vi } from 'vitest';

import { checkRateLimit } from './rate-limit';

function fakeClient(rpcImpl: (params: unknown) => unknown) {
  return {
    rpc: vi.fn(async (_fn: string, params: unknown) => rpcImpl(params)),
  };
}

describe('checkRateLimit', () => {
  it('returns allowed=true when the SQL function says count <= limit', async () => {
    const client = fakeClient(() => ({
      data: [{ allowed: true, count: 3, retry_after_seconds: 0 }],
      error: null,
    }));
    const r = await checkRateLimit({
      client: client as unknown as Parameters<typeof checkRateLimit>[0]['client'],
      bucket: 'triage:user:abc',
      limit: 100,
    });
    expect(r.allowed).toBe(true);
    expect(r.count).toBe(3);
    expect(r.retryAfterSeconds).toBe(0);
    expect(r.errored).toBe(false);
  });

  it('returns allowed=false with retry-after when the limit is exceeded', async () => {
    const client = fakeClient(() => ({
      data: [{ allowed: false, count: 11, retry_after_seconds: 1500 }],
      error: null,
    }));
    const r = await checkRateLimit({
      client: client as unknown as Parameters<typeof checkRateLimit>[0]['client'],
      bucket: 'triage:anon:1.2.3.4',
      limit: 10,
    });
    expect(r.allowed).toBe(false);
    expect(r.retryAfterSeconds).toBe(1500);
  });

  it('fails OPEN (allowed=true) when the SQL function errors so a Supabase outage does not DOS the API', async () => {
    const client = fakeClient(() => ({
      data: null,
      error: { message: 'function check_rate_limit does not exist' },
    }));
    const r = await checkRateLimit({
      client: client as unknown as Parameters<typeof checkRateLimit>[0]['client'],
      bucket: 'triage:user:abc',
      limit: 100,
    });
    expect(r.allowed).toBe(true);
    expect(r.errored).toBe(true);
    expect(r.error).toMatch(/function check_rate_limit/);
  });

  it('passes the configured window through to the RPC', async () => {
    const seen: unknown[] = [];
    const client = fakeClient((params) => {
      seen.push(params);
      return { data: [{ allowed: true, count: 1, retry_after_seconds: 0 }], error: null };
    });
    await checkRateLimit({
      client: client as unknown as Parameters<typeof checkRateLimit>[0]['client'],
      bucket: 'b',
      limit: 5,
      windowSeconds: 60,
    });
    expect(seen[0]).toMatchObject({ p_bucket: 'b', p_limit: 5, p_window_seconds: 60 });
  });
});
