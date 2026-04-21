import { generateKeyPairSync } from 'node:crypto';

import { dkimSign } from 'mailauth/lib/dkim/sign';
import { describe, expect, it } from 'vitest';

import { parseEmail } from '@/lib/parsers/parseEmail';

import { verifyDkim } from './auth';
import { fakeResolver } from './dns';

const CRLF = '\r\n';

function eml(lines: string[]): string {
  return lines.join(CRLF);
}

function baseMessage(fromDomain = 'good.example'): string {
  return eml([
    `From: Example <user@${fromDomain}>`,
    'To: <soc@example.com>',
    `Subject: DKIM test ${fromDomain}`,
    'Date: Fri, 19 Apr 2026 14:00:00 +0000',
    `Message-ID: <msg-${fromDomain}@example>`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    '',
    'Hello from the DKIM test corpus.',
    '',
  ]);
}

function pemToDnsKey(publicKeyPem: string): string {
  return publicKeyPem
    .replace(/-----BEGIN PUBLIC KEY-----/g, '')
    .replace(/-----END PUBLIC KEY-----/g, '')
    .replace(/\s+/g, '');
}

async function signMessage(raw: string, opts: { domain: string; selector: string; privateKey: string }) {
  const result = await dkimSign(raw, {
    // mailauth's dkimSign only emits signatures when the options are wrapped
    // in signatureData[] — the top-level form runs the pipeline but produces
    // no DKIM-Signature bytes. This is obscure enough that the test helper
    // encapsulates it so nothing elsewhere has to remember.
    signingDomain: opts.domain,
    selector: opts.selector,
    privateKey: opts.privateKey,
    algorithm: 'rsa-sha256',
    canonicalization: 'relaxed/relaxed',
    signatureData: [
      {
        signingDomain: opts.domain,
        selector: opts.selector,
        privateKey: opts.privateKey,
        algorithm: 'rsa-sha256',
        canonicalization: 'relaxed/relaxed',
      },
    ],
  });
  if (result.errors?.length) throw new Error(result.errors.map((e) => e.message).join(', '));
  return (result.signatures as string) + raw;
}

describe('verifyDkim', () => {
  it('returns verdict=none when the message carries no DKIM-Signature', async () => {
    const parsed = await parseEmail(baseMessage());
    const resolver = fakeResolver({});
    const result = await verifyDkim(parsed, resolver);
    expect(result.verdict).toBe('none');
    expect(result.signatures).toHaveLength(0);
  });

  it('verifies a signature round-trip against a fake public key and reports aligned=true', async () => {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    const signed = await signMessage(baseMessage('good.example'), {
      domain: 'good.example',
      selector: 'test',
      privateKey,
    });

    const resolver = fakeResolver({
      'test._domainkey.good.example': {
        TXT: [[`v=DKIM1; k=rsa; p=${pemToDnsKey(publicKey)}`]],
      },
    });

    const parsed = await parseEmail(signed);
    const result = await verifyDkim(parsed, resolver);

    expect(result.verdict).toBe('pass');
    expect(result.signatures).toHaveLength(1);
    const sig = result.signatures[0];
    expect(sig).toBeDefined();
    expect(sig!.signingDomain).toBe('good.example');
    expect(sig!.selector).toBe('test');
    expect(sig!.status).toBe('pass');
    expect(sig!.alignedWithFrom).toBe(true);
  });

  it('returns verdict=fail when the signature is present but the public key is missing from DNS', async () => {
    const { privateKey } = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    const signed = await signMessage(baseMessage('orphan.example'), {
      domain: 'orphan.example',
      selector: 'test',
      privateKey,
    });

    const resolver = fakeResolver({}); // no record for test._domainkey.orphan.example
    const parsed = await parseEmail(signed);
    const result = await verifyDkim(parsed, resolver);

    expect(result.verdict).toBe('fail');
    expect(result.signatures.length).toBeGreaterThan(0);
    const sig = result.signatures[0];
    expect(sig!.signingDomain).toBe('orphan.example');
    expect(['fail', 'permerror', 'temperror', 'neutral']).toContain(sig!.status);
  });

  it('returns verdict=fail when the signed body is tampered with in transit', async () => {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    const signed = await signMessage(baseMessage('tampered.example'), {
      domain: 'tampered.example',
      selector: 'test',
      privateKey,
    });
    const tampered = signed.replace('Hello from the DKIM test corpus.', 'Totally different body.');

    const resolver = fakeResolver({
      'test._domainkey.tampered.example': {
        TXT: [[`v=DKIM1; k=rsa; p=${pemToDnsKey(publicKey)}`]],
      },
    });

    const parsed = await parseEmail(tampered);
    const result = await verifyDkim(parsed, resolver);

    expect(result.verdict).toBe('fail');
    const sig = result.signatures[0];
    expect(sig).toBeDefined();
    // mailauth reports a tampered body hash as status=neutral with comment
    // "body hash did not verify" rather than status=fail. Either verdict
    // means "signature could not be trusted" and our top-level DkimResult
    // surfaces it as verdict=fail, which is what scoring cares about.
    expect(['fail', 'neutral']).toContain(sig!.status);
    expect(sig!.reason).toMatch(/body hash/i);
  });
});
