import { describe, expect, it } from 'vitest';

import { parseEmail } from '@/lib/parsers/parseEmail';

import { evaluateSpf } from './auth';
import { fakeResolver } from './dns';

const CRLF = '\r\n';

function eml(lines: string[]): string {
  return lines.join(CRLF);
}

function baseEmail(opts: {
  returnPath?: string | null;
  fromAddress?: string;
  sendingIp?: string | null;
}): string {
  const { returnPath = 'user@sender.example', fromAddress = 'user@sender.example', sendingIp = '203.0.113.2' } = opts;
  const lines: string[] = [];
  if (returnPath !== null) lines.push(`Return-Path: <${returnPath}>`);
  if (sendingIp !== null) {
    lines.push(
      `Received: from mail.sender.example (mail.sender.example [${sendingIp}])\r\n` +
        '\tby mx.example.com (Postfix) with ESMTPS id ABC;\r\n' +
        '\tFri, 19 Apr 2026 14:00:00 +0000',
    );
  }
  lines.push(`From: <${fromAddress}>`);
  lines.push('To: <soc@example.com>');
  lines.push('Subject: test');
  lines.push('Date: Fri, 19 Apr 2026 14:00:00 +0000');
  lines.push('');
  lines.push('Body.');
  lines.push('');
  return eml(lines);
}

describe('evaluateSpf', () => {
  it('returns pass when the sender IP is explicitly permitted', async () => {
    const parsed = await parseEmail(baseEmail({}));
    const resolver = fakeResolver({
      'sender.example': { TXT: [['v=spf1 ip4:203.0.113.2 -all']] },
    });
    const result = await evaluateSpf(parsed, resolver);
    expect(result.verdict).toBe('pass');
    expect(result.returnPathDomain).toBe('sender.example');
    expect(result.sendingIp).toBe('203.0.113.2');
    expect(result.record).toBe('v=spf1 ip4:203.0.113.2 -all');
  });

  it('returns fail when the sender IP is not permitted and policy is -all', async () => {
    const parsed = await parseEmail(baseEmail({}));
    const resolver = fakeResolver({
      'sender.example': { TXT: [['v=spf1 ip4:192.0.2.1 -all']] },
    });
    const result = await evaluateSpf(parsed, resolver);
    expect(result.verdict).toBe('fail');
  });

  it('returns softfail when the sender IP is not permitted and policy is ~all', async () => {
    const parsed = await parseEmail(baseEmail({}));
    const resolver = fakeResolver({
      'sender.example': { TXT: [['v=spf1 ip4:192.0.2.1 ~all']] },
    });
    const result = await evaluateSpf(parsed, resolver);
    expect(result.verdict).toBe('softfail');
  });

  it('returns none when the sender has no SPF record published', async () => {
    const parsed = await parseEmail(baseEmail({}));
    const resolver = fakeResolver({}); // no records at all
    const result = await evaluateSpf(parsed, resolver);
    expect(result.verdict).toBe('none');
  });

  it('falls back to From domain when Return-Path is absent', async () => {
    const parsed = await parseEmail(baseEmail({ returnPath: null, fromAddress: 'user@fallback.example' }));
    const resolver = fakeResolver({
      'fallback.example': { TXT: [['v=spf1 ip4:203.0.113.2 -all']] },
    });
    const result = await evaluateSpf(parsed, resolver);
    expect(result.verdict).toBe('pass');
    expect(result.returnPathDomain).toBe('fallback.example');
  });

  it('returns none with a reason when no originating IP is in the Received chain', async () => {
    const parsed = await parseEmail(baseEmail({ sendingIp: null }));
    const resolver = fakeResolver({});
    const result = await evaluateSpf(parsed, resolver);
    expect(result.verdict).toBe('none');
    expect(result.reason).toMatch(/originating IP/i);
    expect(result.sendingIp).toBeNull();
  });

  it('returns none with a reason when neither Return-Path nor From is present', async () => {
    const raw = eml([
      'Received: from relay.example.com (relay.example.com [203.0.113.2])',
      '\tby mx.example.com (Postfix) with ESMTPS id ABC;',
      '\tFri, 19 Apr 2026 14:00:00 +0000',
      'To: <soc@example.com>',
      'Subject: headerless',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      '',
      'Body.',
      '',
    ]);
    const parsed = await parseEmail(raw);
    const resolver = fakeResolver({});
    const result = await evaluateSpf(parsed, resolver);
    expect(result.verdict).toBe('none');
    expect(result.reason).toMatch(/Return-Path or From/i);
  });

  it('returns temperror when the resolver raises a non-NXDOMAIN error', async () => {
    const parsed = await parseEmail(baseEmail({}));
    const timeoutResolver: ReturnType<typeof fakeResolver> = async (_host, _type) => {
      const err = new Error('ETIMEOUT');
      (err as NodeJS.ErrnoException).code = 'ETIMEOUT';
      throw err;
    };
    const result = await evaluateSpf(parsed, timeoutResolver);
    expect(result.verdict).toBe('temperror');
    // mailauth wraps the underlying DNS error into its own comment text;
    // we do not depend on the exact string, but the verdict must surface.
    expect(result.reason.length).toBeGreaterThan(0);
  });
});
