import { cookies } from 'next/headers';
import { notFound } from 'next/navigation';

import { serverComponentClient } from '@/lib/db/supabase';
import type { TriageReport, TriageVerdict } from '@/lib/types/report';

import { CopyButton } from './CopyButton';
import { RawFindingsAccordion } from './RawFindingsAccordion';

interface ReportPageProps {
  params: { id: string };
}

export const dynamic = 'force-dynamic';

const VERDICT_TONE: Record<TriageVerdict, string> = {
  benign: 'border-emerald-300 bg-emerald-50 text-emerald-900',
  'benign-with-caveats': 'border-amber-300 bg-amber-50 text-amber-900',
  suspicious: 'border-amber-400 bg-amber-100 text-amber-900',
  phishing: 'border-red-400 bg-red-100 text-red-900',
  malicious: 'border-red-600 bg-red-200 text-red-950',
};

export default async function ReportPage({ params }: ReportPageProps) {
  const sb = serverComponentClient(
    cookies() as unknown as Parameters<typeof serverComponentClient>[0],
  );

  const { data, error } = await sb
    .from('cases')
    .select('id, report_json, created_at')
    .eq('id', params.id)
    .maybeSingle();

  if (error || !data || !data.report_json) notFound();
  const report = data.report_json as TriageReport;

  return (
    <div className="space-y-8">
      <header className="flex flex-wrap items-baseline justify-between gap-4">
        <div>
          <p className="font-mono text-xs uppercase tracking-wider text-slate-500">
            Case {report.caseId}
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight">Triage report</h1>
        </div>
        <p className="font-mono text-xs text-slate-500">
          {new Date(report.generatedAt).toISOString()} · tool {report.toolVersion} · prompt{' '}
          {report.promptVersion.slice(0, 12)}…
        </p>
      </header>

      <section
        className={`rounded border p-6 ${VERDICT_TONE[report.verdict]}`}
        aria-label="Verdict"
      >
        <p className="font-mono text-xs uppercase tracking-wider opacity-70">Verdict</p>
        <p className="mt-1 text-3xl font-semibold tracking-tight">{report.verdict}</p>
        <div className="mt-3 flex gap-6 text-sm">
          <p>
            <span className="font-mono text-xs uppercase opacity-70">Risk score</span>
            <br />
            <span className="text-2xl font-semibold">{report.riskScore}</span>
            <span className="text-xs opacity-70">/100</span>
          </p>
          <p>
            <span className="font-mono text-xs uppercase opacity-70">Confidence</span>
            <br />
            <span className="text-2xl font-semibold">{report.confidence.toFixed(2)}</span>
          </p>
        </div>
      </section>

      <section aria-label="Summary">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-500">
          Case summary
        </h2>
        <p className="mt-2 text-sm leading-relaxed text-slate-800">{report.summary}</p>
      </section>

      <section aria-label="Recommended actions">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-500">
          Recommended actions
        </h2>
        <ol className="mt-2 list-decimal space-y-1 pl-5 text-sm text-slate-800">
          {report.recommendedActions.map((a, i) => (
            <li key={i}>{a}</li>
          ))}
        </ol>
      </section>

      <section aria-label="Indicators of compromise">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-500">
          Indicators of compromise (defanged)
        </h2>
        <IndicatorTable label="URLs" rows={report.indicators.urls} />
        <IndicatorTable label="Domains" rows={report.indicators.domains} />
        <IndicatorTable label="IPs" rows={report.indicators.ips} />
        <IndicatorTable label="Hashes" rows={report.indicators.hashes} />
        <IndicatorTable label="Emails" rows={report.indicators.emails} />
      </section>

      <section aria-label="MITRE ATT&CK techniques">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-500">
          MITRE ATT&amp;CK
        </h2>
        {report.mitreTechniques.length === 0 ? (
          <p className="mt-2 text-sm text-slate-600">None resolved.</p>
        ) : (
          <ul className="mt-2 space-y-1 text-sm">
            {report.mitreTechniques.map((id) => (
              <li key={id} className="font-mono">
                <a
                  className="underline"
                  href={`https://attack.mitre.org/techniques/${id.replace('.', '/')}/`}
                  target="_blank"
                  rel="noreferrer"
                >
                  {id}
                </a>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section aria-label="Hunt queries">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-500">
          Hunt queries
        </h2>
        <div className="mt-2 space-y-4">
          <div>
            <div className="flex items-baseline justify-between">
              <h3 className="text-sm font-medium">Microsoft Sentinel (KQL)</h3>
              <CopyButton text={report.huntQueries.sentinelKql} label="Copy KQL" />
            </div>
            <pre className="mt-1 overflow-x-auto rounded border border-slate-200 bg-slate-50 p-3 font-mono text-xs leading-relaxed">
              <code>{report.huntQueries.sentinelKql}</code>
            </pre>
          </div>
          <div>
            <div className="flex items-baseline justify-between">
              <h3 className="text-sm font-medium">Defender XDR (KQL)</h3>
              <CopyButton text={report.huntQueries.defenderKql} label="Copy KQL" />
            </div>
            <pre className="mt-1 overflow-x-auto rounded border border-slate-200 bg-slate-50 p-3 font-mono text-xs leading-relaxed">
              <code>{report.huntQueries.defenderKql}</code>
            </pre>
          </div>
        </div>
      </section>

      <RawFindingsAccordion report={report} />

      <footer className="border-t border-slate-200 pt-4">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-500">
          Disclaimers
        </h2>
        <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-slate-600">
          {report.disclaimers.map((d, i) => (
            <li key={i}>{d}</li>
          ))}
        </ul>
      </footer>
    </div>
  );
}

interface IndicatorTableProps {
  label: string;
  rows: TriageReport['indicators']['urls'];
}

function IndicatorTable({ label, rows }: IndicatorTableProps) {
  if (rows.length === 0) return null;
  return (
    <div className="mt-3">
      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-600">{label}</h3>
      <table className="mt-1 w-full table-fixed border-collapse text-xs">
        <thead>
          <tr className="text-left text-slate-500">
            <th className="w-16 py-1 pr-2">Type</th>
            <th className="py-1 pr-2">Defanged</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i} className="border-t border-slate-100 align-top">
              <td className="py-1 pr-2 font-mono text-slate-500">{r.type}</td>
              <td className="py-1 pr-2 font-mono text-slate-800 break-all">{r.defanged}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
