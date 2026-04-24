import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { parseEmail } from '@/lib/parsers/parseEmail';

import { extractUrls } from './urls';

const CRLF = '\r\n';
const FIXTURES_DIR = join(__dirname, '..', '..', 'tests', 'fixtures', 'emails');

function eml(lines: string[]): string {
  return lines.join(CRLF);
}

describe('extractUrls', () => {
  it('extracts bare URLs from a plaintext body', async () => {
    const raw = eml([
      'From: a@sender.example',
      'To: b@example.com',
      'Subject: links',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      '',
      'Check https://good.example/path?utm_source=x and http://another.example/.',
      '',
    ]);
    const parsed = await parseEmail(raw);
    const urls = extractUrls(parsed);
    const hosts = urls.map((u) => u.host).sort();
    expect(hosts).toEqual(['another.example', 'good.example']);
    // Tracking params stripped.
    const good = urls.find((u) => u.host === 'good.example');
    expect(good?.canonical).not.toContain('utm_source');
    expect(good?.sources).toContain('plaintext');
  });

  it('flags label/href mismatch when <a> text shows a different host', async () => {
    const raw = eml([
      'From: a@sender.example',
      'To: b@example.com',
      'Subject: disguise',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      'MIME-Version: 1.0',
      'Content-Type: text/html; charset=utf-8',
      '',
      '<html><body>',
      '<p>Click <a href="https://evil.example/phish">https://bank.example</a></p>',
      '</body></html>',
      '',
    ]);
    const parsed = await parseEmail(raw);
    const urls = extractUrls(parsed);
    const evil = urls.find((u) => u.host === 'evil.example');
    expect(evil).toBeDefined();
    expect(evil!.labelMismatch).toBe(true);
    expect(evil!.labels).toContain('https://bank.example');
  });

  it('does NOT flag mismatch when the href and the label are the same URL', async () => {
    const raw = eml([
      'From: a@sender.example',
      'To: b@example.com',
      'Subject: same',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      'MIME-Version: 1.0',
      'Content-Type: text/html; charset=utf-8',
      '',
      '<html><body><a href="https://good.example/docs">https://good.example/docs</a></body></html>',
      '',
    ]);
    const parsed = await parseEmail(raw);
    const urls = extractUrls(parsed);
    const good = urls.find((u) => u.host === 'good.example');
    expect(good?.labelMismatch).toBe(false);
  });

  it('does NOT flag mismatch when the label is plain prose like "Click here"', async () => {
    const raw = eml([
      'From: a@sender.example',
      'To: b@example.com',
      'Subject: prose',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      'MIME-Version: 1.0',
      'Content-Type: text/html; charset=utf-8',
      '',
      '<html><body><a href="https://good.example">Click here to verify</a></body></html>',
      '',
    ]);
    const parsed = await parseEmail(raw);
    const urls = extractUrls(parsed);
    const good = urls.find((u) => u.host === 'good.example');
    expect(good?.labelMismatch).toBe(false);
  });

  it('deduplicates the same canonical URL across sources and unions the source list', async () => {
    const raw = eml([
      'From: a@sender.example',
      'To: b@example.com',
      'Subject: dup',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      'MIME-Version: 1.0',
      'Content-Type: multipart/alternative; boundary="B"',
      '',
      '--B',
      'Content-Type: text/plain; charset=utf-8',
      '',
      'Visit https://example.com/page for details.',
      '',
      '--B',
      'Content-Type: text/html; charset=utf-8',
      '',
      '<p>Visit <a href="https://example.com/page">our site</a></p>',
      '',
      '--B--',
      '',
    ]);
    const parsed = await parseEmail(raw);
    const urls = extractUrls(parsed);
    expect(urls).toHaveLength(1);
    const u = urls[0]!;
    expect(u.host).toBe('example.com');
    // visible body extraction prefers HTML, so plaintext may not hit this URL.
    // Either way the HTML-href source must appear.
    expect(u.sources).toContain('html-href');
  });

  it('ignores non-http(s) schemes like mailto:, data:, javascript:', async () => {
    const raw = eml([
      'From: a@sender.example',
      'To: b@example.com',
      'Subject: non-http',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      'MIME-Version: 1.0',
      'Content-Type: text/html; charset=utf-8',
      '',
      '<html><body>',
      '<a href="mailto:user@example.com">Mail us</a>',
      '<a href="javascript:alert(1)">Click</a>',
      '<a href="data:text/html,<h1>X</h1>">Data</a>',
      '<a href="https://legit.example/">Real</a>',
      '</body></html>',
      '',
    ]);
    const parsed = await parseEmail(raw);
    const urls = extractUrls(parsed);
    expect(urls.map((u) => u.host)).toEqual(['legit.example']);
  });

  it('recursively extracts URLs from nested message/rfc822 forwards', async () => {
    const inner = eml([
      'From: victim@target.example',
      'To: carol@example.com',
      'Subject: Inner',
      'Date: Fri, 19 Apr 2026 13:00:00 +0000',
      '',
      'See https://phish.example/login for details.',
      '',
    ]);
    const outer = eml([
      'From: reporter@example.com',
      'To: soc@example.com',
      'Subject: Fwd',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      'MIME-Version: 1.0',
      'Content-Type: multipart/mixed; boundary="X"',
      '',
      '--X',
      'Content-Type: text/plain',
      '',
      'Forwarding this.',
      '',
      '--X',
      'Content-Type: message/rfc822',
      '',
      inner,
      '--X--',
      '',
    ]);
    const parsed = await parseEmail(outer);
    const urls = extractUrls(parsed);
    const phish = urls.find((u) => u.host === 'phish.example');
    expect(phish).toBeDefined();
    expect(phish!.sources).toContain('nested');
  });

  it('extracts the credential-harvest link from the display-name-spoof fixture', async () => {
    const raw = readFileSync(join(FIXTURES_DIR, '07_display_name_spoof.eml'));
    const parsed = await parseEmail(raw);
    const urls = extractUrls(parsed);
    const verify = urls.find((u) => u.host === 'random.ru');
    expect(verify).toBeDefined();
    expect(verify!.path).toBe('/verify');
    expect(verify!.defanged).toMatch(/hxxps:\/\/random\[\.\]ru/);
  });

  it('runs the normaliser so Safelinks is already unwrapped in the output', async () => {
    const wrapped =
      'https://na.safelinks.protection.outlook.com/?url=' +
      encodeURIComponent('https://real.example/login');
    const raw = eml([
      'From: a@sender.example',
      'To: b@example.com',
      'Subject: wrapped',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      '',
      `Click ${wrapped} to continue.`,
      '',
    ]);
    const parsed = await parseEmail(raw);
    const urls = extractUrls(parsed);
    const real = urls.find((u) => u.host === 'real.example');
    expect(real).toBeDefined();
    expect(real!.chain.length).toBeGreaterThan(1);
  });
});
