'use client';

import { useState } from 'react';

import type { TriageReport } from '@/lib/types/report';

interface RawFindingsAccordionProps {
  report: TriageReport;
}

export function RawFindingsAccordion({ report }: RawFindingsAccordionProps) {
  return (
    <section aria-label="Raw findings">
      <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-500">
        Raw findings
      </h2>
      <p className="mt-1 text-xs text-slate-500">
        Every contribution that fired in scoring. Click a section to expand.
      </p>
      <div className="mt-3 space-y-2">
        <Panel title={`Authentication (${report.rawFindings.score.capped.auth} pts)`}>
          <pre className="overflow-x-auto rounded border border-slate-200 bg-slate-50 p-3 font-mono text-xs">
            {JSON.stringify(report.rawFindings.auth, null, 2)}
          </pre>
        </Panel>

        <Panel title={`URL reputation (${report.rawFindings.urlReputation.length} URL(s))`}>
          <pre className="overflow-x-auto rounded border border-slate-200 bg-slate-50 p-3 font-mono text-xs">
            {JSON.stringify(report.rawFindings.urlReputation, null, 2)}
          </pre>
        </Panel>

        <Panel title={`Attachments (${report.rawFindings.attachments.length})`}>
          {report.rawFindings.attachments.length === 0 ? (
            <p className="text-xs text-slate-500">No attachments analysed.</p>
          ) : (
            <pre className="overflow-x-auto rounded border border-slate-200 bg-slate-50 p-3 font-mono text-xs">
              {JSON.stringify(report.rawFindings.attachments, null, 2)}
            </pre>
          )}
        </Panel>

        <Panel
          title={`LLM assessment (${report.rawFindings.llm.model}${
            report.rawFindings.llm.llmFailure ? ' — failed, templated fallback' : ''
          })`}
        >
          <pre className="overflow-x-auto rounded border border-slate-200 bg-slate-50 p-3 font-mono text-xs">
            {JSON.stringify(report.rawFindings.llm, null, 2)}
          </pre>
        </Panel>

        <Panel title={`Score breakdown (${report.rawFindings.score.total}/100)`}>
          <table className="w-full table-auto border-collapse text-xs">
            <thead>
              <tr className="text-left text-slate-500">
                <th className="py-1 pr-2">Category</th>
                <th className="py-1 pr-2">Feature</th>
                <th className="py-1 pr-2">Pts</th>
                <th className="py-1 pr-2">Detail</th>
              </tr>
            </thead>
            <tbody>
              {report.rawFindings.score.contributions.map((c, i) => (
                <tr key={i} className="border-t border-slate-100 align-top">
                  <td className="py-1 pr-2 font-mono text-slate-500">{c.category}</td>
                  <td className="py-1 pr-2 font-mono">{c.feature}</td>
                  <td className="py-1 pr-2 text-right font-mono">{c.points}</td>
                  <td className="py-1 pr-2 text-slate-700">{c.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      </div>
    </section>
  );
}

interface PanelProps {
  title: string;
  children: React.ReactNode;
}

function Panel({ title, children }: PanelProps) {
  const [open, setOpen] = useState(false);
  return (
    <div className="rounded border border-slate-200">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center justify-between px-3 py-2 text-left text-sm font-medium hover:bg-slate-50"
        aria-expanded={open}
      >
        <span>{title}</span>
        <span className="font-mono text-xs text-slate-400">{open ? '−' : '+'}</span>
      </button>
      {open && <div className="border-t border-slate-200 p-3">{children}</div>}
    </div>
  );
}
