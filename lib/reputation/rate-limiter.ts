/**
 * Token-bucket rate limiter used to respect third-party free-tier budgets.
 *
 * Non-blocking: `tryAcquire()` returns immediately with a boolean so callers
 * can decide to skip, fall back to cache, or surface a `rate_limited`
 * outcome. Blocking `acquire()` is available for batch pipelines.
 */
export interface RateLimiter {
  /** Attempt to consume one token. Returns true iff a token was available. */
  tryAcquire(): boolean;
  /** Await up to `maxWaitMs` for a token. Returns true iff one was acquired. */
  acquire(maxWaitMs?: number): Promise<boolean>;
  /** How many tokens are currently available (floored). */
  available(): number;
}

export interface TokenBucketOptions {
  /** Bucket capacity. */
  capacity: number;
  /** How often a token is refilled, in milliseconds. */
  refillIntervalMs: number;
  /** Clock override for deterministic tests. */
  now?: () => number;
}

/**
 * Classic token-bucket. Tokens accrue continuously at 1/refillIntervalMs;
 * at most `capacity` tokens sit in the bucket. No background timers — the
 * bucket is topped up lazily at call time, so the limiter is zero-cost
 * when idle and safe to hold module-scope.
 */
export function tokenBucket(options: TokenBucketOptions): RateLimiter {
  const { capacity, refillIntervalMs } = options;
  const now = options.now ?? Date.now;

  let tokens = capacity;
  let lastRefill = now();

  function refill(): void {
    const t = now();
    const elapsed = t - lastRefill;
    if (elapsed <= 0) return;
    const gained = elapsed / refillIntervalMs;
    if (gained >= 1) {
      tokens = Math.min(capacity, tokens + gained);
      lastRefill = t;
    }
  }

  return {
    tryAcquire(): boolean {
      refill();
      if (tokens >= 1) {
        tokens -= 1;
        return true;
      }
      return false;
    },
    async acquire(maxWaitMs = 0): Promise<boolean> {
      if (this.tryAcquire()) return true;
      if (maxWaitMs <= 0) return false;
      const start = now();
      // Poll at 50ms granularity; acceptable for the free-tier pace we limit to.
      while (now() - start < maxWaitMs) {
        await delay(50);
        if (this.tryAcquire()) return true;
      }
      return false;
    },
    available(): number {
      refill();
      return Math.floor(tokens);
    },
  };
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}
