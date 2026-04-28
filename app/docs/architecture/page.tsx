import { readFileSync } from 'node:fs';
import path from 'node:path';

import { Markdown } from '@/components/Markdown';

export const dynamic = 'force-static';

export const metadata = {
  title: 'Architecture · phishmail-triage',
  description:
    'Source-of-truth design document for the phishing triage pipeline: principles, technology rationale, processing pipeline, scoring, security considerations.',
};

export default function ArchitecturePage() {
  const md = readFileSync(path.join(process.cwd(), 'docs', 'ARCHITECTURE.md'), 'utf8');
  return <Markdown source={md} />;
}
