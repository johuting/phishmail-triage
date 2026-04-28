import type { ReactNode } from 'react';

/**
 * Tiny opinionated Markdown renderer for the in-app documentation pages.
 *
 * Scope is intentionally narrow — only the subset our committed .md
 * files use:
 *   - headings (#, ##, ###, ####)
 *   - paragraphs
 *   - unordered lists (-, *)
 *   - ordered lists (1. 2. ...)
 *   - fenced code blocks (```)
 *   - inline `code`
 *   - inline **bold** and *italic*
 *   - inline links [text](url)
 *
 * No HTML pass-through. No `dangerouslySetInnerHTML`. No `react-markdown`
 * dep. Keeps the bundle small and removes one source of XSS-by-misuse.
 */
export function Markdown({ source }: { source: string }) {
  const blocks = parseBlocks(source);
  return <div className="prose-like space-y-4 text-sm leading-relaxed text-slate-800">{blocks}</div>;
}

function parseBlocks(md: string): ReactNode[] {
  const lines = md.split(/\r?\n/);
  const out: ReactNode[] = [];
  let i = 0;
  let key = 0;
  while (i < lines.length) {
    const line = lines[i] ?? '';

    if (line.trim().length === 0) {
      i++;
      continue;
    }

    // Fenced code block.
    if (line.startsWith('```')) {
      const closeIdx = lines.findIndex((l, idx) => idx > i && l.startsWith('```'));
      const end = closeIdx === -1 ? lines.length : closeIdx;
      const code = lines.slice(i + 1, end).join('\n');
      out.push(
        <pre
          key={key++}
          className="overflow-x-auto rounded border border-slate-200 bg-slate-50 p-3 font-mono text-xs"
        >
          <code>{code}</code>
        </pre>,
      );
      i = end + 1;
      continue;
    }

    // Headings.
    const headingMatch = /^(#{1,4})\s+(.+)$/.exec(line);
    if (headingMatch) {
      const level = headingMatch[1]!.length;
      const text = headingMatch[2]!;
      out.push(renderHeading(level, text, key++));
      i++;
      continue;
    }

    // Unordered list.
    if (/^[-*]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^[-*]\s+/.test(lines[i] ?? '')) {
        items.push((lines[i] ?? '').replace(/^[-*]\s+/, ''));
        i++;
      }
      out.push(
        <ul key={key++} className="list-disc space-y-1 pl-5">
          {items.map((it, idx) => (
            <li key={idx}>{renderInline(it)}</li>
          ))}
        </ul>,
      );
      continue;
    }

    // Ordered list.
    if (/^\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\d+\.\s+/.test(lines[i] ?? '')) {
        items.push((lines[i] ?? '').replace(/^\d+\.\s+/, ''));
        i++;
      }
      out.push(
        <ol key={key++} className="list-decimal space-y-1 pl-5">
          {items.map((it, idx) => (
            <li key={idx}>{renderInline(it)}</li>
          ))}
        </ol>,
      );
      continue;
    }

    // Paragraph: gather contiguous non-blank lines that aren't another block.
    const paraLines: string[] = [line];
    i++;
    while (i < lines.length) {
      const next = lines[i] ?? '';
      if (
        next.trim().length === 0 ||
        next.startsWith('```') ||
        /^#{1,4}\s+/.test(next) ||
        /^[-*]\s+/.test(next) ||
        /^\d+\.\s+/.test(next)
      ) {
        break;
      }
      paraLines.push(next);
      i++;
    }
    out.push(
      <p key={key++}>{renderInline(paraLines.join(' '))}</p>,
    );
  }
  return out;
}

function renderHeading(level: number, text: string, k: number): ReactNode {
  const inline = renderInline(text);
  const cls =
    level === 1
      ? 'mt-6 text-2xl font-semibold tracking-tight'
      : level === 2
        ? 'mt-6 text-xl font-semibold tracking-tight'
        : level === 3
          ? 'mt-4 text-base font-semibold uppercase tracking-wider text-slate-600'
          : 'mt-3 text-sm font-semibold text-slate-700';
  switch (level) {
    case 1:
      return (
        <h1 key={k} className={cls}>
          {inline}
        </h1>
      );
    case 2:
      return (
        <h2 key={k} className={cls}>
          {inline}
        </h2>
      );
    case 3:
      return (
        <h3 key={k} className={cls}>
          {inline}
        </h3>
      );
    default:
      return (
        <h4 key={k} className={cls}>
          {inline}
        </h4>
      );
  }
}

/**
 * Inline renderer: handles `code`, **bold**, *italic*, and [links](url).
 * Order matters — code first so its contents aren't subject to any
 * other transformation (avoids accidentally bolding `**` inside code).
 */
function renderInline(text: string): ReactNode {
  const nodes: ReactNode[] = [];
  let cursor = 0;
  let key = 0;

  // Token regex: code | link | bold | italic
  const re = /(`[^`]+`)|(\[[^\]]+\]\([^)]+\))|(\*\*[^*]+\*\*)|(\*[^*]+\*)/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(text)) !== null) {
    if (match.index > cursor) {
      nodes.push(text.slice(cursor, match.index));
    }
    const token = match[0];
    if (token.startsWith('`')) {
      nodes.push(
        <code key={key++} className="rounded bg-slate-100 px-1 font-mono text-xs">
          {token.slice(1, -1)}
        </code>,
      );
    } else if (token.startsWith('[')) {
      const link = /\[([^\]]+)\]\(([^)]+)\)/.exec(token);
      if (link) {
        nodes.push(
          <a
            key={key++}
            href={link[2]}
            className="underline"
            target={link[2]?.startsWith('http') ? '_blank' : undefined}
            rel={link[2]?.startsWith('http') ? 'noreferrer' : undefined}
          >
            {link[1]}
          </a>,
        );
      } else {
        nodes.push(token);
      }
    } else if (token.startsWith('**')) {
      nodes.push(
        <strong key={key++}>{token.slice(2, -2)}</strong>,
      );
    } else if (token.startsWith('*')) {
      nodes.push(
        <em key={key++}>{token.slice(1, -1)}</em>,
      );
    }
    cursor = match.index + token.length;
  }
  if (cursor < text.length) nodes.push(text.slice(cursor));
  return nodes.length === 0 ? text : nodes;
}
