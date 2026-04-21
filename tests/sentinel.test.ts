import { describe, expect, it } from 'vitest';

import { TOOL_VERSION } from '@/lib/version';

describe('toolchain sentinel', () => {
  it('evaluates arithmetic', () => {
    expect(1 + 1).toBe(2);
  });

  it('imports from lib/ via the @/* path alias', () => {
    expect(typeof TOOL_VERSION).toBe('string');
    expect(TOOL_VERSION.length).toBeGreaterThan(0);
  });
});
