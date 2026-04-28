import { readFileSync } from 'node:fs';
import path from 'node:path';

import { Markdown } from '@/components/Markdown';

export const dynamic = 'force-static';

export const metadata = {
  title: 'Limitations · phishmail-triage',
  description:
    'What this tool deliberately does not do. The honesty page — listed because claiming capabilities we do not have is the fastest way to lose reviewer credibility.',
};

export default function LimitationsPage() {
  const md = readFileSync(path.join(process.cwd(), 'LIMITATIONS.md'), 'utf8');
  return <Markdown source={md} />;
}
