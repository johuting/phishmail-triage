import { describe, expect, it } from 'vitest';

import { defang, defangDomain, defangIp, normaliseUrl } from './url-normaliser';

describe('normaliseUrl', () => {
  it('lowercases scheme and host, leaves path untouched', () => {
    const u = normaliseUrl('HTTP://WWW.Example.COM/Login?Id=42');
    expect(u.canonical).toBe('http://www.example.com/Login?Id=42');
    expect(u.scheme).toBe('http');
    expect(u.host).toBe('www.example.com');
    expect(u.path).toBe('/Login');
  });

  it('strips UTM and click-id tracking parameters', () => {
    const u = normaliseUrl(
      'https://example.com/path?utm_source=news&utm_campaign=q2&fbclid=xyz&real=keep',
    );
    expect(u.canonical).toBe('https://example.com/path?real=keep');
  });

  it('unwraps Microsoft Safelinks to the inner target', () => {
    const wrapped =
      'https://nam10.safelinks.protection.outlook.com/?url=https%3A%2F%2Fgood.example%2Flogin&data=abc&sdata=xyz';
    const u = normaliseUrl(wrapped);
    expect(u.host).toBe('good.example');
    expect(u.path).toBe('/login');
    expect(u.chain.length).toBeGreaterThan(1);
  });

  it('unwraps Proofpoint URL Defense v2', () => {
    const wrapped =
      'https://urldefense.proofpoint.com/v2/url?u=https-3A__good.example_docs&d=DwIGAg&c=XYZ';
    const u = normaliseUrl(wrapped);
    expect(u.host).toBe('good.example');
  });

  it('unwraps Google AMP', () => {
    const wrapped = 'https://www.google.com/amp/s/good.example/article/123';
    const u = normaliseUrl(wrapped);
    expect(u.host).toBe('good.example');
    expect(u.path).toBe('/article/123');
  });

  it('stops unwrapping after MAX_INLINE_UNWRAPS even on a redirector loop', () => {
    // A Safelinks wrapping a Safelinks wrapping a Safelinks.
    const inner = 'https://inner.example/page';
    const mid = `https://a.safelinks.protection.outlook.com/?url=${encodeURIComponent(inner)}`;
    const outer1 = `https://b.safelinks.protection.outlook.com/?url=${encodeURIComponent(mid)}`;
    const outer2 = `https://c.safelinks.protection.outlook.com/?url=${encodeURIComponent(outer1)}`;
    const u = normaliseUrl(outer2);
    // We should reach the inner URL — three unwraps is exactly the cap.
    expect(u.host).toBe('inner.example');
    expect(u.chain.length).toBeLessThanOrEqual(4); // raw + up to 3 unwraps
  });

  it('returns a usable structure for bare tokens that do not parse as URLs', () => {
    const u = normaliseUrl('not a url at all');
    expect(u.canonical).toBe('not a url at all');
    expect(u.scheme).toBe('');
    expect(u.host).toBe('');
  });

  it('preserves the raw input exactly', () => {
    const raw = 'https://Example.COM/Case-Sensitive-Path';
    const u = normaliseUrl(raw);
    expect(u.raw).toBe(raw);
  });
});

describe('defang', () => {
  it('replaces dots and @ with bracketed forms and rewrites the scheme', () => {
    expect(defang('https://evil.example.com/path')).toBe('hxxps://evil[.]example[.]com/path');
    expect(defang('http://evil.com')).toBe('hxxp://evil[.]com');
    expect(defang('ftp://files.evil.example')).toBe('fxp://files[.]evil[.]example');
  });

  it('rewrites @ for mailto-style defang', () => {
    expect(defang('https://evil.com/?user=a@b.com')).toBe('hxxps://evil[.]com/?user=a[@]b[.]com');
  });
});

describe('defangDomain / defangIp', () => {
  it('defangs bare domains', () => {
    expect(defangDomain('evil.example.com')).toBe('evil[.]example[.]com');
  });
  it('defangs IPv4 literals', () => {
    expect(defangIp('198.51.100.42')).toBe('198[.]51[.]100[.]42');
  });
});
