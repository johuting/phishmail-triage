import { describe, expect, it } from 'vitest';

import { tokenBucket } from './rate-limiter';

describe('tokenBucket', () => {
  it('starts full to capacity', () => {
    const b = tokenBucket({ capacity: 4, refillIntervalMs: 15_000 });
    expect(b.available()).toBe(4);
  });

  it('allows exactly capacity acquires before rate-limiting', () => {
    const t = 1_000_000;
    const b = tokenBucket({ capacity: 4, refillIntervalMs: 15_000, now: () => t });
    expect(b.tryAcquire()).toBe(true);
    expect(b.tryAcquire()).toBe(true);
    expect(b.tryAcquire()).toBe(true);
    expect(b.tryAcquire()).toBe(true);
    expect(b.tryAcquire()).toBe(false);
    expect(b.available()).toBe(0);
  });

  it('refills lazily on the next acquire after the interval passes', () => {
    let t = 1_000_000;
    const b = tokenBucket({ capacity: 4, refillIntervalMs: 15_000, now: () => t });
    for (let i = 0; i < 4; i++) b.tryAcquire();
    expect(b.tryAcquire()).toBe(false);
    t += 15_000; // one refill interval
    expect(b.tryAcquire()).toBe(true);
    expect(b.tryAcquire()).toBe(false); // only one token back
  });

  it('caps at capacity even after long idle periods', () => {
    let t = 1_000_000;
    const b = tokenBucket({ capacity: 4, refillIntervalMs: 15_000, now: () => t });
    for (let i = 0; i < 4; i++) b.tryAcquire();
    t += 10 * 60 * 1000; // ten minutes of idle
    expect(b.available()).toBe(4);
  });

  it('available() reflects the lazily-computed current count', () => {
    let t = 1_000_000;
    const b = tokenBucket({ capacity: 4, refillIntervalMs: 15_000, now: () => t });
    b.tryAcquire();
    b.tryAcquire();
    expect(b.available()).toBe(2);
    t += 30_000; // two refills later
    expect(b.available()).toBe(4);
  });
});
