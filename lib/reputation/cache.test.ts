import { describe, expect, it } from 'vitest';

import { cacheKey, memoryCache } from './cache';

describe('cacheKey', () => {
  it('produces stable keys regardless of case or surrounding whitespace', () => {
    const a = cacheKey('virustotal', 'url', 'https://Example.COM/path');
    const b = cacheKey('virustotal', 'url', '  https://example.com/path  ');
    expect(a).toBe(b);
  });

  it('partitions by source and type so VT and URLhaus can never collide', () => {
    const vt = cacheKey('virustotal', 'url', 'https://example.com/');
    const uh = cacheKey('urlhaus', 'url', 'https://example.com/');
    const vtDom = cacheKey('virustotal', 'domain', 'example.com');
    expect(vt).not.toBe(uh);
    expect(vt).not.toBe(vtDom);
  });

  it('includes the sha256 of the (lower-cased) value — not the value itself', () => {
    const key = cacheKey('urlhaus', 'sha256', 'DEADBEEF');
    // sha256('deadbeef')
    expect(key).toBe(
      'urlhaus:sha256:2baf1f40105d9501fe319a8ec463fdf4325a2a5df445adf3f572f626253678c9',
    );
  });
});

describe('memoryCache', () => {
  it('returns null for a missing key', async () => {
    const cache = memoryCache();
    expect(await cache.get('missing')).toBeNull();
  });

  it('stores and retrieves a value within the TTL', async () => {
    const cache = memoryCache();
    await cache.set('k1', { verdict: 'pass' }, 60);
    expect(await cache.get('k1')).toEqual({ verdict: 'pass' });
  });

  it('returns null once the entry has expired', async () => {
    let t = 1_000_000_000_000; // fixed start
    const cache = memoryCache(() => t);
    await cache.set('ttl', { a: 1 }, 10); // expires 10s later
    expect(await cache.get('ttl')).toEqual({ a: 1 });
    t += 11_000; // advance 11s
    expect(await cache.get('ttl')).toBeNull();
  });

  it('size reflects only non-expired entries', async () => {
    let t = 2_000_000_000_000;
    const cache = memoryCache(() => t);
    await cache.set('a', 1, 60);
    await cache.set('b', 2, 5);
    expect(await cache.size()).toBe(2);
    t += 10_000;
    expect(await cache.size()).toBe(1);
  });

  it('overwrites a previous value at the same key', async () => {
    const cache = memoryCache();
    await cache.set('k', 'old', 60);
    await cache.set('k', 'new', 60);
    expect(await cache.get('k')).toBe('new');
  });
});
