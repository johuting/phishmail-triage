import 'server-only';

import dns from 'node:dns/promises';

import Anthropic from '@anthropic-ai/sdk';

import { nodeResolver, type DnsResolveFn } from '@/lib/analyzers/dns';
import { whoiserLookup, type WhoisLookupFn } from '@/lib/analyzers/url-features';
import { memoryCache, type ThreatCache } from '@/lib/reputation/cache';
import { openPhishFeed, type OpenPhishFeed } from '@/lib/reputation/openphish';
import { phishTankFeed, type PhishTankFeed } from '@/lib/reputation/phishtank';
import { urlhausClient, type UrlhausClient } from '@/lib/reputation/urlhaus';
import { virusTotalClient, type VirusTotalClient } from '@/lib/reputation/virustotal';

import type { AnthropicLike } from './claude';

/**
 * Construct the full set of production dependencies for runTriage().
 * Reads environment, wires real clients with real network access. Tests
 * never call this — they pass their own deps directly to runTriage().
 */
export interface ProductionDeps {
  dnsResolver: DnsResolveFn;
  vtClient: VirusTotalClient;
  urlhausClient: UrlhausClient;
  openPhish: OpenPhishFeed;
  phishTank: PhishTankFeed;
  whoisLookup?: WhoisLookupFn;
  anthropic: AnthropicLike;
}

let cached: ProductionDeps | null = null;
let cachedKey: string | null = null;

/**
 * Returns a memoised set of production deps. Re-keyed on the relevant env
 * vars so a `next dev` restart with new keys picks up the new keys
 * without a full process bounce.
 */
export function wireProductionDeps(): ProductionDeps {
  const envKey = [
    process.env.ANTHROPIC_API_KEY ?? '',
    process.env.VT_API_KEY ?? '',
    process.env.PHISHTANK_API_KEY ?? '',
    process.env.URLHAUS_ENDPOINT ?? '',
    process.env.OPENPHISH_FEED_URL ?? '',
  ].join('|');
  if (cached && cachedKey === envKey) return cached;

  const cache: ThreatCache = memoryCache();

  const vtClient = virusTotalClient({
    apiKey: process.env.VT_API_KEY ?? null,
    cache,
    fetchFn: globalThis.fetch.bind(globalThis),
  });
  const uhClient = urlhausClient({
    cache,
    fetchFn: globalThis.fetch.bind(globalThis),
    endpoint: process.env.URLHAUS_ENDPOINT,
  });
  const openPhish = openPhishFeed({
    fetchFn: globalThis.fetch.bind(globalThis),
    feedUrl: process.env.OPENPHISH_FEED_URL,
  });
  const phishTank = phishTankFeed({
    apiKey: process.env.PHISHTANK_API_KEY ?? null,
    fetchFn: globalThis.fetch.bind(globalThis),
  });

  const anthropic: AnthropicLike = process.env.ANTHROPIC_API_KEY
    ? (new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY }) as unknown as AnthropicLike)
    : disabledAnthropic();

  const wiredWhois: WhoisLookupFn = (domain) => whoiserLookup(domain);

  const deps: ProductionDeps = {
    dnsResolver: nodeResolver(),
    vtClient,
    urlhausClient: uhClient,
    openPhish,
    phishTank,
    whoisLookup: wiredWhois,
    anthropic,
  };
  cached = deps;
  cachedKey = envKey;
  return deps;
}

/**
 * When ANTHROPIC_API_KEY is absent, runTriage still has to receive an
 * AnthropicLike. Returning an always-failing client lets the pipeline's
 * existing retry/fallback path produce the templated `llmFailure: true`
 * assessment cleanly, instead of crashing.
 */
function disabledAnthropic(): AnthropicLike {
  return {
    messages: {
      create: async () => {
        throw new Error('ANTHROPIC_API_KEY is not configured.');
      },
    },
  };
}

// dns import retained so the bundler keeps the polyfill in scope; resolver
// instances close over node:dns/promises directly.
void dns;
