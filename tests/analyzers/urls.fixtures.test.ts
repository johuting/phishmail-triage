import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { computeUrlFeatures } from '@/lib/analyzers/url-features';
import { extractUrls } from '@/lib/analyzers/urls';
import { parseEmail } from '@/lib/parsers/parseEmail';

const FIXTURES_DIR = join(__dirname, '..', 'fixtures', 'emails');

describe('URL pipeline — fixture 09 urls_rich', () => {
  it('extracts shortener, Safelinks-unwrapped target, label/href mismatch, and brand-in-subdomain', async () => {
    const raw = readFileSync(join(FIXTURES_DIR, '09_urls_rich.eml'));
    const parsed = await parseEmail(raw);
    const urls = extractUrls(parsed);

    const byHost = new Map(urls.map((u) => [u.host, u]));

    // bit.ly shortener — preserved (HTTP resolution happens later)
    expect(byHost.has('bit.ly')).toBe(true);

    // The Safelinks wrapper must have been unwrapped to the real target.
    const target = urls.find((u) => u.host.endsWith('.attacker.example'));
    expect(target).toBeDefined();
    expect(target!.chain.length).toBeGreaterThan(1); // one unwrap happened
    // The label text on that <a> was a different host (account.microsoft.com)
    // so label mismatch must fire.
    expect(target!.labelMismatch).toBe(true);

    // Tracking params on the unsubscribe link are stripped.
    const mkt = urls.find((u) => u.host === 'marketing.example');
    expect(mkt?.canonical).not.toContain('utm_source');

    // The .zip-TLD link is present.
    expect(urls.some((u) => u.host === 'random-phish.zip')).toBe(true);
  });

  it('computes the right feature flags for the high-value URLs', async () => {
    const raw = readFileSync(join(FIXTURES_DIR, '09_urls_rich.eml'));
    const parsed = await parseEmail(raw);
    const urls = extractUrls(parsed);

    const shortener = urls.find((u) => u.host === 'bit.ly');
    expect(shortener).toBeDefined();
    expect(computeUrlFeatures(shortener!).usesShortener).toBe(true);

    const brandSpoof = urls.find((u) => u.host.endsWith('.attacker.example'));
    expect(brandSpoof).toBeDefined();
    const bsFeatures = computeUrlFeatures(brandSpoof!);
    expect(bsFeatures.brandImpersonation.detected).toBe(true);
    expect(bsFeatures.brandImpersonation.brandName).toBe('Microsoft');
    expect(bsFeatures.credentialHarvestKeywordsInPath).toContain('verify');
    expect(bsFeatures.credentialHarvestKeywordsInPath).toContain('account');
    expect(bsFeatures.redirectorChainLength).toBeGreaterThan(0);

    const zipTld = urls.find((u) => u.host === 'random-phish.zip');
    expect(zipTld).toBeDefined();
    expect(computeUrlFeatures(zipTld!).suspiciousTld).toBe(true);
  });
});
