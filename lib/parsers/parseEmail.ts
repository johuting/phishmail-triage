import { simpleParser, type AddressObject, type ParsedMail } from 'mailparser';
import { parse as parseHtml, type HTMLElement, type Node } from 'node-html-parser';

import {
  MAX_NESTING_DEPTH,
  type Address,
  type ParsedAttachment,
  type ParsedEmail,
  type ParsedEmailFlags,
  type ReceivedHop,
} from '@/lib/types/email';

/**
 * Parse an RFC-822 message into a {@link ParsedEmail}. Wraps mailparser's
 * simpleParser and adds:
 *
 *  - CRLF + BOM normalisation on the raw source (DKIM verifies against the
 *    exact on-the-wire bytes).
 *  - Lower-cased address normalisation.
 *  - Received chain extraction in header order.
 *  - Recursive `message/rfc822` nested-forward parsing, capped at depth 3.
 *  - Flags for common edge cases (missing From, multiple From, missing Date,
 *    malformed MIME, nested-depth overflow).
 *
 * See docs/ARCHITECTURE.md §6.2.
 */
export async function parseEmail(raw: string | Buffer): Promise<ParsedEmail> {
  return parseEmailInternal(raw, 0);
}

async function parseEmailInternal(raw: string | Buffer, depth: number): Promise<ParsedEmail> {
  const normalised = normaliseSource(raw);
  const baseFlags: ParsedEmailFlags = {
    missingFrom: false,
    multipleFrom: false,
    missingDate: false,
    parserDegraded: false,
    nestingDepthExceeded: false,
  };

  let parsed: ParsedMail;
  try {
    parsed = await simpleParser(normalised, { skipHtmlToText: false });
  } catch (err) {
    console.warn('[parseEmail] simpleParser failed, falling back to regex:', (err as Error).message);
    return buildDegradedEmail(normalised, { ...baseFlags, parserDegraded: true });
  }

  const from = toAddresses(parsed.from);
  const to = toAddresses(parsed.to) ?? [];
  const cc = toAddresses(parsed.cc) ?? [];
  const bcc = toAddresses(parsed.bcc) ?? [];
  const replyTo = toAddresses(parsed.replyTo) ?? [];

  const returnPathRaw = firstHeader(parsed, 'return-path');
  const returnPath = returnPathRaw ? stripAngleBrackets(returnPathRaw).toLowerCase() || null : null;
  const returnPathDomain = returnPath ? domainOf(returnPath) : null;

  const received = extractReceivedChain(parsed);

  const dateHeader = firstHeader(parsed, 'date');
  const earliestReceivedTimestamp = received[received.length - 1]?.timestamp ?? null;
  const missingDate = !dateHeader;
  const resolvedDate = parsed.date ?? earliestReceivedTimestamp ?? null;

  const htmlBody = typeof parsed.html === 'string' ? parsed.html : null;
  const textBody = parsed.text ?? '';
  const visibleBody = extractVisibleBody(htmlBody, textBody);

  const { attachments, nestedAttachmentBuffers } = splitAttachments(parsed);
  const { nestedForwards, nestingDepthExceeded } = await parseNestedForwards(
    nestedAttachmentBuffers,
    depth,
  );

  const flags: ParsedEmailFlags = {
    ...baseFlags,
    missingFrom: from === null,
    multipleFrom: from !== null && from.length > 1,
    missingDate,
    nestingDepthExceeded,
  };

  return {
    messageId: parsed.messageId ?? null,
    date: resolvedDate,
    subject: parsed.subject ?? '',
    from,
    fromDomain: from && from.length > 0 ? (from[0]?.domain ?? null) : null,
    to,
    cc,
    bcc,
    replyTo,
    returnPath,
    returnPathDomain,
    received,
    textBody,
    htmlBody,
    visibleBody,
    attachments,
    nestedForwards,
    raw: normalised,
    flags,
  };
}

// ---------------------------------------------------------------------------
// Normalisation
// ---------------------------------------------------------------------------

function normaliseSource(raw: string | Buffer): string {
  let s = typeof raw === 'string' ? raw : raw.toString('utf8');
  if (s.charCodeAt(0) === 0xfeff) s = s.slice(1);
  s = s.replace(/\r\n?/g, '\n').replace(/\n/g, '\r\n');
  return s;
}

// ---------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------

type MaybeAddressField = AddressObject | AddressObject[] | undefined;

function toAddresses(field: MaybeAddressField): Address[] | null {
  if (field === undefined) return null;
  const list = Array.isArray(field) ? field : [field];
  const out: Address[] = [];
  for (const entry of list) {
    collectAddresses(entry, out);
  }
  return out.length > 0 ? out : null;
}

function collectAddresses(obj: AddressObject, out: Address[]): void {
  for (const v of obj.value) {
    if (v.group && Array.isArray(v.group)) {
      for (const nested of v.group) {
        collectAddresses(nested as unknown as AddressObject, out);
      }
      continue;
    }
    const raw = v.address ?? '';
    const address = raw.toLowerCase().trim();
    out.push({
      displayName: v.name ? v.name.trim() : null,
      address,
      domain: domainOf(address),
      raw: raw,
    });
  }
}

function domainOf(address: string): string {
  const at = address.lastIndexOf('@');
  if (at === -1 || at === address.length - 1) return '';
  return address.slice(at + 1).toLowerCase();
}

// ---------------------------------------------------------------------------
// Received chain
// ---------------------------------------------------------------------------

function extractReceivedChain(parsed: ParsedMail): ReceivedHop[] {
  const lines = parsed.headerLines.filter((h) => h.key === 'received');
  return lines.map((line) => parseReceivedLine(stripHeaderName(line.line)));
}

function parseReceivedLine(raw: string): ReceivedHop {
  const unfolded = raw.replace(/\r\n\s+/g, ' ').replace(/\s+/g, ' ').trim();

  const fromHost = /^from\s+([^\s(;]+)/i.exec(unfolded)?.[1] ?? null;
  const fromIpMatch =
    /from[^()]*\(\s*(?:[^[\]()]*\[)?([0-9a-fA-F:.]+)\]?\s*\)/i.exec(unfolded) ??
    /\[([0-9a-fA-F:.]+)\]/.exec(unfolded);
  const fromIp = fromIpMatch?.[1] ?? null;
  const byHost = /\bby\s+([^\s(;]+)/i.exec(unfolded)?.[1] ?? null;
  const withProtocol = /\bwith\s+([A-Z0-9]+)/i.exec(unfolded)?.[1]?.toUpperCase() ?? null;

  const semi = unfolded.lastIndexOf(';');
  let timestamp: Date | null = null;
  if (semi !== -1) {
    const tsStr = unfolded.slice(semi + 1).trim();
    const parsedDate = new Date(tsStr);
    timestamp = Number.isNaN(parsedDate.getTime()) ? null : parsedDate;
  }

  return { raw: unfolded, fromHost, fromIp, byHost, withProtocol, timestamp };
}

function stripHeaderName(line: string): string {
  const colon = line.indexOf(':');
  return colon === -1 ? line : line.slice(colon + 1).trim();
}

function firstHeader(parsed: ParsedMail, name: string): string | null {
  const lower = name.toLowerCase();
  const line = parsed.headerLines.find((h) => h.key === lower);
  return line ? stripHeaderName(line.line) : null;
}

function stripAngleBrackets(value: string): string {
  return value.replace(/^<|>$/g, '').trim();
}

// ---------------------------------------------------------------------------
// Bodies
// ---------------------------------------------------------------------------

function extractVisibleBody(html: string | null, text: string): string {
  if (html) {
    const visible = htmlToVisibleText(html);
    if (visible.length > 0) return visible;
  }
  return collapseWhitespace(text);
}

function htmlToVisibleText(html: string): string {
  const root = parseHtml(html, { comment: false, voidTag: { closingSlash: true, tags: [] } });
  stripInvisible(root);
  return collapseWhitespace(root.textContent);
}

function stripInvisible(node: Node): void {
  if (isHtmlElement(node)) {
    const tag = node.tagName?.toLowerCase();
    if (tag === 'script' || tag === 'style' || tag === 'noscript' || tag === 'head') {
      node.remove();
      return;
    }
    for (const child of [...node.childNodes]) stripInvisible(child);
  }
}

function isHtmlElement(node: Node): node is HTMLElement {
  return (node as HTMLElement).tagName !== undefined;
}

function collapseWhitespace(s: string): string {
  return s.replace(/\s+/g, ' ').trim();
}

// ---------------------------------------------------------------------------
// Attachments and nested forwards
// ---------------------------------------------------------------------------

interface SplitResult {
  attachments: ParsedAttachment[];
  nestedAttachmentBuffers: Buffer[];
}

function splitAttachments(parsed: ParsedMail): SplitResult {
  const attachments: ParsedAttachment[] = [];
  const nestedAttachmentBuffers: Buffer[] = [];

  for (const a of parsed.attachments ?? []) {
    const contentType = (a.contentType ?? 'application/octet-stream').toLowerCase();
    if (contentType === 'message/rfc822') {
      const buf = Buffer.isBuffer(a.content)
        ? a.content
        : Buffer.from(a.content as unknown as ArrayBufferLike);
      nestedAttachmentBuffers.push(buf);
      continue;
    }
    attachments.push({
      filename: a.filename ?? null,
      contentType,
      contentDisposition: a.contentDisposition ?? null,
      size: a.size ?? 0,
      content: Buffer.isBuffer(a.content)
        ? a.content
        : Buffer.from(a.content as unknown as ArrayBufferLike),
    });
  }

  return { attachments, nestedAttachmentBuffers };
}

async function parseNestedForwards(
  buffers: Buffer[],
  depth: number,
): Promise<{ nestedForwards: ParsedEmail[]; nestingDepthExceeded: boolean }> {
  if (buffers.length === 0) return { nestedForwards: [], nestingDepthExceeded: false };
  if (depth + 1 >= MAX_NESTING_DEPTH) {
    return { nestedForwards: [], nestingDepthExceeded: true };
  }
  const parsed = await Promise.all(buffers.map((b) => parseEmailInternal(b, depth + 1)));
  return { nestedForwards: parsed, nestingDepthExceeded: false };
}

// ---------------------------------------------------------------------------
// Degraded-parse fallback
// ---------------------------------------------------------------------------

function buildDegradedEmail(source: string, flags: ParsedEmailFlags): ParsedEmail {
  const fromLine = /^From:\s*(.+)$/im.exec(source)?.[1]?.trim() ?? null;
  const subjectLine = /^Subject:\s*(.+)$/im.exec(source)?.[1]?.trim() ?? '';
  const bodyStart = source.indexOf('\r\n\r\n');
  const body = bodyStart === -1 ? '' : source.slice(bodyStart + 4);

  const from = fromLine ? parseAddressFromString(fromLine) : null;

  return {
    messageId: null,
    date: null,
    subject: subjectLine,
    from: from ? [from] : null,
    fromDomain: from?.domain ?? null,
    to: [],
    cc: [],
    bcc: [],
    replyTo: [],
    returnPath: null,
    returnPathDomain: null,
    received: [],
    textBody: body,
    htmlBody: null,
    visibleBody: collapseWhitespace(body),
    attachments: [],
    nestedForwards: [],
    raw: source,
    flags: {
      ...flags,
      missingFrom: from === null,
      multipleFrom: false,
    },
  };
}

function parseAddressFromString(raw: string): Address | null {
  const angle = /<([^>]+)>/.exec(raw);
  const address = (angle?.[1] ?? raw).toLowerCase().trim();
  if (!address.includes('@')) return null;
  const displayName = angle ? raw.slice(0, angle.index).trim().replace(/^"|"$/g, '') : null;
  return {
    displayName: displayName && displayName.length > 0 ? displayName : null,
    address,
    domain: domainOf(address),
    raw,
  };
}
