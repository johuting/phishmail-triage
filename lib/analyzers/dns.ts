import dns from 'node:dns/promises';

/**
 * DNS resolver signature compatible with `dns.promises.resolve`.
 *
 * Every analyser that performs DNS lookups (SPF, DKIM, DMARC) accepts an
 * injected resolver. The production path uses {@link nodeResolver}; tests
 * use {@link fakeResolver} backed by a static record map so nothing
 * touches live DNS.
 */
/**
 * Matches mailauth's `DNSResolver` shape so our resolver plugs directly
 * into `spf()`, `dkimVerify()`, and `dmarc()`. Records come back either
 * as `string[][]` (TXT) or `string[]` (A/AAAA/MX exchange).
 */
export type DnsResolveFn = (
  hostname: string,
  rrtype: string,
) => Promise<string[][] | string[]>;

/**
 * The default production resolver: Node's built-in `dns.promises.resolve`.
 * Pure delegation — no caching layer here; cache layers live in
 * `lib/reputation/cache.ts` for the reputation sources, and DNS-level
 * caching is handled by the OS resolver.
 */
export function nodeResolver(): DnsResolveFn {
  // `dns.resolve` is heavily overloaded; narrow to the two record shapes
  // that SPF/DKIM/DMARC actually consume (TXT → string[][], others →
  // string[]).
  return (hostname, rrtype) =>
    dns.resolve(hostname, rrtype) as Promise<string[][] | string[]>;
}

/**
 * Records structured as `{ 'example.com': { TXT: [['spf1 ...']], MX: [...] } }`.
 *
 * A missing entry resolves to an `ENOTFOUND` error matching Node's DNS
 * behaviour, so upstream code that handles NXDOMAIN naturally keeps working
 * under the fake.
 */
export type FakeDnsRecords = Record<
  string,
  Partial<Record<string, string[][] | string[]>>
>;

export function fakeResolver(records: FakeDnsRecords): DnsResolveFn {
  return async (hostname, rrtype) => {
    const host = hostname.toLowerCase();
    const type = rrtype.toUpperCase();
    const entry = records[host]?.[type];
    if (entry === undefined) {
      const err = new Error(`ENOTFOUND ${hostname} ${type}`);
      (err as NodeJS.ErrnoException).code = 'ENOTFOUND';
      throw err;
    }
    return entry;
  };
}
