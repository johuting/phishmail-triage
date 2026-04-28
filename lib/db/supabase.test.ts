import { describe, expect, it } from 'vitest';

import { __testing__ } from './supabase';

const { requireEnv } = __testing__;

describe('requireEnv', () => {
  it('returns the requested env vars when all are present', () => {
    process.env.PMT_TEST_FOO = 'foo-value';
    process.env.PMT_TEST_BAR = 'bar-value';
    const out = requireEnv(['PMT_TEST_FOO', 'PMT_TEST_BAR']);
    expect(out).toEqual({ PMT_TEST_FOO: 'foo-value', PMT_TEST_BAR: 'bar-value' });
    delete process.env.PMT_TEST_FOO;
    delete process.env.PMT_TEST_BAR;
  });

  it('throws with a guiding message when a required env var is missing', () => {
    delete process.env.PMT_TEST_MISSING_A;
    delete process.env.PMT_TEST_MISSING_B;
    expect(() => requireEnv(['PMT_TEST_MISSING_A', 'PMT_TEST_MISSING_B'])).toThrow(
      /PMT_TEST_MISSING_A.*PMT_TEST_MISSING_B/,
    );
    expect(() => requireEnv(['PMT_TEST_MISSING_A'])).toThrow(/\.env\.example/);
  });
});
