import { cookies } from 'next/headers';

import { serverComponentClient } from '@/lib/db/supabase';

import { AnalyzeForm } from './AnalyzeForm';
import { analyzeAction } from './actions';

interface AnalyzePageProps {
  searchParams: { error?: string };
}

export const dynamic = 'force-dynamic';

export default async function AnalyzePage({ searchParams }: AnalyzePageProps) {
  // /analyze itself is publicly viewable so a hiring manager can read the
  // intro copy without signing in. The Server Action gates submissions —
  // anonymous submitters land on /login first and bounce back here.
  let signedIn = false;
  try {
    const sb = serverComponentClient(
      cookies() as unknown as Parameters<typeof serverComponentClient>[0],
    );
    const {
      data: { user },
    } = await sb.auth.getUser();
    signedIn = Boolean(user);
  } catch {
    // Supabase not configured — surface this in the form.
  }

  return (
    <div className="space-y-6">
      <header className="space-y-2">
        <h1 className="text-2xl font-semibold tracking-tight">Analyse a reported email</h1>
        <p className="text-sm text-slate-600 max-w-2xl">
          Upload a <code className="font-mono">.eml</code> file (5&nbsp;MB max) or paste the
          message source. The pipeline parses the message, verifies SPF / DKIM / DMARC,
          extracts and scores URLs, hashes attachments, and produces a defensible verdict
          with IOCs, a STAR-format case summary, and a Sentinel KQL hunt query. Only the
          analysis result is shown — the original message body is never echoed.
        </p>
      </header>

      {searchParams.error && (
        <div
          role="alert"
          className="rounded border border-red-300 bg-red-50 p-4 text-sm text-red-900"
        >
          <strong>Submission failed:</strong> {decodeURIComponent(searchParams.error)}
        </div>
      )}

      {!signedIn && (
        <div className="rounded border border-amber-300 bg-amber-50 p-4 text-sm text-amber-900">
          <strong>You&rsquo;re not signed in.</strong> Submitting the form will redirect you
          to <a className="underline" href="/login?next=/analyze">sign in</a> first; you&rsquo;ll
          land back here once the magic link returns.
        </div>
      )}

      <AnalyzeForm action={analyzeAction} />

      <footer className="text-xs text-slate-500 max-w-2xl">
        See <a className="underline" href="/limitations">limitations</a> for what the pipeline
        explicitly does <em>not</em> do.
      </footer>
    </div>
  );
}
