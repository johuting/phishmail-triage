import { describe, expect, it } from 'vitest';

import { clearMitreCatalogueCache, loadMitreCatalogue, validateTechniqueIds } from './mitre';

describe('loadMitreCatalogue', () => {
  it('exposes version, source, and a populated techniques map', () => {
    clearMitreCatalogueCache();
    const c = loadMitreCatalogue();
    expect(c.version).toBe('15.1');
    expect(c.source).toContain('mitre');
    expect(c.techniques.size).toBeGreaterThan(40);
  });

  it('includes the high-value phishing techniques that scoring will apply', () => {
    const c = loadMitreCatalogue();
    expect(c.techniques.has('T1566.001')).toBe(true); // Spearphishing Attachment
    expect(c.techniques.has('T1566.002')).toBe(true); // Spearphishing Link
    expect(c.techniques.has('T1534')).toBe(true); // Internal Spearphishing
    expect(c.techniques.has('T1656')).toBe(true); // Impersonation
    expect(c.techniques.has('T1585.002')).toBe(true); // Email Accounts
  });

  it('does not leak internal meta keys into the techniques map', () => {
    const c = loadMitreCatalogue();
    for (const id of c.techniques.keys()) {
      expect(id).toMatch(/^T\d{4}(\.\d{3})?$/);
    }
  });
});

describe('validateTechniqueIds', () => {
  it('keeps real technique IDs and drops fabricated ones', () => {
    const { valid, dropped } = validateTechniqueIds([
      'T1566.002',
      'T9999.001', // does not exist
      'T1234', // does not exist
      'T1656',
    ]);
    expect(valid.map((t) => t.id)).toEqual(['T1566.002', 'T1656']);
    expect(dropped).toEqual(['T9999.001', 'T1234']);
  });

  it('deduplicates repeated suggestions', () => {
    const { valid } = validateTechniqueIds(['T1566.002', 'T1566.002', 't1566.002']);
    expect(valid).toHaveLength(1);
    expect(valid[0]?.id).toBe('T1566.002');
  });

  it('trims and upper-cases inputs before matching', () => {
    const { valid } = validateTechniqueIds(['  t1566.001 ']);
    expect(valid.map((t) => t.id)).toEqual(['T1566.001']);
  });

  it('returns empty when no suggestions are provided', () => {
    const { valid, dropped } = validateTechniqueIds([]);
    expect(valid).toEqual([]);
    expect(dropped).toEqual([]);
  });

  it('returns the technique name alongside the ID', () => {
    const { valid } = validateTechniqueIds(['T1566.002']);
    expect(valid[0]?.name).toMatch(/Spearphishing Link/i);
  });
});
