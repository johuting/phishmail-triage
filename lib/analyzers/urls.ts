import LinkifyIt from 'linkify-it';
import { parse as parseHtml, type HTMLElement, type Node } from 'node-html-parser';

import type { ParsedEmail } from '@/lib/types/email';
import { normaliseUrl, type NormalisedUrl } from '@/lib/utils/url-normaliser';

/**
 * Where in the parsed email a URL was found. Used by the scoring layer:
 * a URL that only appears in `html-href` but is visually disguised by a
 * different `html-text` label is a stronger phishing signal than the
 * same URL in a plain-text body.
 */
export type UrlSource = 'plaintext' | 'html-href' | 'html-text' | 'nested';

export interface ExtractedUrl extends NormalisedUrl {
  /** All sources where this canonical URL was found within the parsed tree. */
  sources: UrlSource[];
  /** Display labels observed when the URL appeared as an <a> href. */
  labels: string[];
  /**
   * True when any observed label itself parses as a URL with a different host
   * from this url's canonical host. Classic visual-deception signal.
   */
  labelMismatch: boolean;
}

const linkify = new LinkifyIt();

/**
 * Extract and normalise every URL found in the parsed email: plaintext body,
 * HTML body (href and visible text separately, so we can detect label/href
 * mismatch), and every nested forwarded message recursively.
 *
 * Output is deduplicated by canonical URL. Each row's `sources` field lists
 * every location the URL appeared in; `labels` accumulates all visible
 * anchor texts; `labelMismatch` trips on any observation.
 *
 * No network: inline redirector-unwrap happens in url-normaliser; generic
 * shortener resolution (bit.ly et al.) lives in the HTTP-bearing helper
 * `followShorteners()` further below.
 */
export function extractUrls(parsed: ParsedEmail): ExtractedUrl[] {
  const accumulator = new Map<string, ExtractedUrl>();
  collectFromParsed(parsed, accumulator, 0);
  return [...accumulator.values()];
}

const MAX_NESTING = 3;

function collectFromParsed(
  parsed: ParsedEmail,
  acc: Map<string, ExtractedUrl>,
  depth: number,
): void {
  collectPlaintextUrls(parsed.textBody, acc, depth === 0 ? 'plaintext' : 'nested');
  if (parsed.htmlBody) collectHtmlUrls(parsed.htmlBody, acc, depth === 0 ? 'html-href' : 'nested');

  if (depth + 1 >= MAX_NESTING) return;
  for (const child of parsed.nestedForwards) {
    collectFromParsed(child, acc, depth + 1);
  }
}

function collectPlaintextUrls(text: string, acc: Map<string, ExtractedUrl>, source: UrlSource): void {
  if (!text) return;
  const matches = linkify.match(text);
  if (!matches) return;
  for (const m of matches) {
    const scheme = schemeOf(m.url);
    if (!isAnalysableScheme(scheme)) continue;
    accumulate(acc, m.url, source, null);
  }
}

function collectHtmlUrls(html: string, acc: Map<string, ExtractedUrl>, hrefSource: UrlSource): void {
  const root = parseHtml(html, { comment: false });
  stripInvisible(root);

  // Walk anchors: capture href + inner text.
  const anchors = root.querySelectorAll('a');
  for (const a of anchors) {
    const href = a.getAttribute('href')?.trim();
    if (!href) continue;
    const scheme = schemeOf(href);
    if (!isAnalysableScheme(scheme)) continue;
    const label = normaliseLabel(a.textContent);
    accumulate(acc, href, hrefSource, label);
  }

  // Walk every text node for bare URLs (plaintext inside HTML).
  const textContent = root.textContent;
  const matches = linkify.match(textContent);
  if (matches) {
    for (const m of matches) {
      const scheme = schemeOf(m.url);
      if (!isAnalysableScheme(scheme)) continue;
      accumulate(acc, m.url, hrefSource === 'nested' ? 'nested' : 'html-text', null);
    }
  }
}

function accumulate(
  acc: Map<string, ExtractedUrl>,
  raw: string,
  source: UrlSource,
  label: string | null,
): void {
  const normalised = normaliseUrl(raw);
  const key = normalised.canonical.toLowerCase();
  const existing = acc.get(key);
  if (existing) {
    if (!existing.sources.includes(source)) existing.sources.push(source);
    if (label && !existing.labels.includes(label)) existing.labels.push(label);
    if (label && !existing.labelMismatch) {
      existing.labelMismatch = labelDiffersFromHost(label, existing.host);
    }
    // Preserve the longest redirect chain observed across all occurrences:
    // a bare plaintext URL hits with chain=[bare] while the same URL
    // appearing Safelinks-wrapped in HTML hits with chain=[wrapped, bare],
    // and the scoring layer needs the unwrap count.
    if (normalised.chain.length > existing.chain.length) existing.chain = normalised.chain;
    return;
  }
  const labels = label ? [label] : [];
  acc.set(key, {
    ...normalised,
    sources: [source],
    labels,
    labelMismatch: label ? labelDiffersFromHost(label, normalised.host) : false,
  });
}

function labelDiffersFromHost(label: string, canonicalHost: string): boolean {
  const labelUrl = safeParseUrl(label);
  if (labelUrl) {
    return labelUrl.hostname.toLowerCase() !== canonicalHost.toLowerCase();
  }
  // The label is not itself a URL. A plain label like "Click here" is fine.
  // But a label that LOOKS like a domain (contains dots, no spaces) and
  // differs from the canonical host is still a mismatch signal.
  const trimmed = label.trim();
  if (/^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/i.test(trimmed)) {
    return trimmed.toLowerCase() !== canonicalHost.toLowerCase();
  }
  return false;
}

function normaliseLabel(label: string): string {
  return label.replace(/\s+/g, ' ').trim();
}

function stripInvisible(node: Node): void {
  if (!isHtmlElement(node)) return;
  const tag = node.tagName?.toLowerCase();
  if (tag === 'script' || tag === 'style' || tag === 'noscript' || tag === 'head') {
    node.remove();
    return;
  }
  for (const child of [...node.childNodes]) stripInvisible(child);
}

function isHtmlElement(node: Node): node is HTMLElement {
  return (node as HTMLElement).tagName !== undefined;
}

function schemeOf(raw: string): string {
  const m = /^([a-z][a-z0-9+.-]*):/i.exec(raw.trim());
  return m?.[1]?.toLowerCase() ?? '';
}

function isAnalysableScheme(scheme: string): boolean {
  return scheme === 'http' || scheme === 'https' || scheme === '';
}

function safeParseUrl(s: string): URL | null {
  try {
    return new URL(s.trim());
  } catch {
    return null;
  }
}
