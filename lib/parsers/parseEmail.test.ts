import { describe, expect, it } from 'vitest';

import { parseEmail } from './parseEmail';

const CRLF = '\r\n';

function eml(lines: string[]): string {
  return lines.join(CRLF);
}

describe('parseEmail', () => {
  it('parses a well-formed RFC-822 message with one From and one To', async () => {
    const raw = eml([
      'From: "Alice Example" <Alice@Example.COM>',
      'To: Bob <bob@example.org>',
      'Subject: Hello',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      'Message-ID: <abc@example.com>',
      '',
      'Hi Bob.',
      '',
    ]);

    const parsed = await parseEmail(raw);

    expect(parsed.from).not.toBeNull();
    expect(parsed.from).toHaveLength(1);
    expect(parsed.from?.[0]?.address).toBe('alice@example.com');
    expect(parsed.from?.[0]?.domain).toBe('example.com');
    expect(parsed.from?.[0]?.displayName).toBe('Alice Example');
    expect(parsed.fromDomain).toBe('example.com');
    expect(parsed.to[0]?.address).toBe('bob@example.org');
    expect(parsed.subject).toBe('Hello');
    expect(parsed.messageId).toBe('<abc@example.com>');
    expect(parsed.textBody.trim()).toBe('Hi Bob.');
    expect(parsed.flags.missingFrom).toBe(false);
    expect(parsed.flags.multipleFrom).toBe(false);
    expect(parsed.flags.parserDegraded).toBe(false);
  });

  it('flags missing From', async () => {
    const raw = eml([
      'To: bob@example.org',
      'Subject: No sender',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      '',
      'Body.',
      '',
    ]);
    const parsed = await parseEmail(raw);
    expect(parsed.from).toBeNull();
    expect(parsed.fromDomain).toBeNull();
    expect(parsed.flags.missingFrom).toBe(true);
  });

  it('flags multiple From addresses', async () => {
    const raw = eml([
      'From: alice@example.com, eve@example.com',
      'To: bob@example.org',
      'Subject: Two senders',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      '',
      'Body.',
      '',
    ]);
    const parsed = await parseEmail(raw);
    expect(parsed.from).not.toBeNull();
    expect(parsed.from).toHaveLength(2);
    expect(parsed.flags.multipleFrom).toBe(true);
  });

  it('extracts Received chain in header order and parses IP + protocol', async () => {
    const raw = eml([
      'Received: from relay.example.com (relay.example.com [198.51.100.7])',
      '    by mx.receiver.com (Postfix) with ESMTPS id XYZ',
      '    for <bob@receiver.com>; Fri, 19 Apr 2026 14:00:05 +0000',
      'Received: from sender.example.com (sender.example.com [203.0.113.2])',
      '    by relay.example.com (Postfix) with ESMTP id ABC',
      '    for <bob@receiver.com>; Fri, 19 Apr 2026 14:00:00 +0000',
      'From: alice@example.com',
      'To: bob@receiver.com',
      'Subject: hops',
      'Date: Fri, 19 Apr 2026 14:00:10 +0000',
      '',
      'Body.',
      '',
    ]);
    const parsed = await parseEmail(raw);
    expect(parsed.received).toHaveLength(2);
    expect(parsed.received[0]?.fromHost).toBe('relay.example.com');
    expect(parsed.received[0]?.fromIp).toBe('198.51.100.7');
    expect(parsed.received[0]?.byHost).toBe('mx.receiver.com');
    expect(parsed.received[0]?.withProtocol).toBe('ESMTPS');
    expect(parsed.received[1]?.fromIp).toBe('203.0.113.2');
    expect(parsed.received[1]?.withProtocol).toBe('ESMTP');
  });

  it('falls back to earliest Received timestamp when Date is missing', async () => {
    const raw = eml([
      'Received: from relay.example.com (relay.example.com [198.51.100.7])',
      '    by mx.receiver.com with ESMTPS id XYZ;',
      '    Fri, 19 Apr 2026 14:00:05 +0000',
      'Received: from sender.example.com (sender.example.com [203.0.113.2])',
      '    by relay.example.com with ESMTP id ABC;',
      '    Fri, 19 Apr 2026 14:00:00 +0000',
      'From: alice@example.com',
      'To: bob@receiver.com',
      'Subject: no date',
      '',
      'Body.',
      '',
    ]);
    const parsed = await parseEmail(raw);
    expect(parsed.flags.missingDate).toBe(true);
    expect(parsed.date).not.toBeNull();
    expect(parsed.date?.toISOString()).toBe('2026-04-19T14:00:00.000Z');
  });

  it('strips <script> and <style> content when building visibleBody from HTML', async () => {
    const raw = eml([
      'From: alice@example.com',
      'To: bob@example.org',
      'Subject: html',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      'MIME-Version: 1.0',
      'Content-Type: text/html; charset=utf-8',
      '',
      '<html><head><style>.x{color:red}</style></head>',
      '<body><p>Click <a href="https://evil.example">here</a></p>',
      '<script>alert(1)</script></body></html>',
      '',
    ]);
    const parsed = await parseEmail(raw);
    expect(parsed.htmlBody).toContain('<script>');
    expect(parsed.visibleBody).toContain('Click');
    expect(parsed.visibleBody).toContain('here');
    expect(parsed.visibleBody).not.toContain('alert(1)');
    expect(parsed.visibleBody).not.toContain('color:red');
  });

  it('parses Return-Path and strips angle brackets', async () => {
    const raw = eml([
      'Return-Path: <bounces@example.net>',
      'From: alice@example.com',
      'To: bob@example.org',
      'Subject: rp',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      '',
      'Body.',
      '',
    ]);
    const parsed = await parseEmail(raw);
    expect(parsed.returnPath).toBe('bounces@example.net');
    expect(parsed.returnPathDomain).toBe('example.net');
  });

  it('recursively parses a nested message/rfc822 forward', async () => {
    const inner = eml([
      'From: victim@target.example',
      'To: support@target.example',
      'Subject: Please click the link',
      'Date: Fri, 19 Apr 2026 13:00:00 +0000',
      '',
      'Inner body.',
      '',
    ]);
    const outer = eml([
      'From: forwarder@example.com',
      'To: soc@example.com',
      'Subject: Fwd: Please click the link',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      'MIME-Version: 1.0',
      'Content-Type: multipart/mixed; boundary="XXX"',
      '',
      '--XXX',
      'Content-Type: text/plain',
      '',
      'Forwarding this to the SOC.',
      '',
      '--XXX',
      'Content-Type: message/rfc822',
      'Content-Disposition: attachment; filename="original.eml"',
      '',
      inner,
      '--XXX--',
      '',
    ]);

    const parsed = await parseEmail(outer);

    expect(parsed.nestedForwards).toHaveLength(1);
    const child = parsed.nestedForwards[0];
    expect(child).toBeDefined();
    expect(child!.subject).toBe('Please click the link');
    expect(child!.from?.[0]?.address).toBe('victim@target.example');
    expect(child!.textBody.trim()).toBe('Inner body.');
    expect(parsed.flags.nestingDepthExceeded).toBe(false);
  });

  it('normalises CRLF and strips BOM on the raw field', async () => {
    const lfOnly =
      '\uFEFFFrom: alice@example.com\nTo: bob@example.org\nSubject: bom\nDate: Fri, 19 Apr 2026 14:00:00 +0000\n\nBody.\n';
    const parsed = await parseEmail(lfOnly);
    expect(parsed.raw.charCodeAt(0)).not.toBe(0xfeff);
    expect(parsed.raw.includes('\r\n')).toBe(true);
    expect(parsed.raw.includes('\n\n')).toBe(false);
  });
});
