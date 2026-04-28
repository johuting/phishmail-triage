'use client';

import { useState, type FormEvent } from 'react';

interface AnalyzeFormProps {
  action: (formData: FormData) => Promise<void>;
}

export function AnalyzeForm({ action }: AnalyzeFormProps) {
  const [submitting, setSubmitting] = useState(false);
  const [hasFile, setHasFile] = useState(false);
  const [pasteLength, setPasteLength] = useState(0);

  async function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setSubmitting(true);
    try {
      const formData = new FormData(e.currentTarget);
      await action(formData);
    } finally {
      // Server Action redirects on success, so this only runs on validation
      // errors that re-render the page; React's transition handling will
      // unmount this if the redirect takes effect first.
      setSubmitting(false);
    }
  }

  const canSubmit = !submitting && (hasFile || pasteLength > 0);

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      <fieldset className="space-y-2">
        <legend className="text-sm font-medium text-slate-700">
          Option A &mdash; upload a <code className="font-mono">.eml</code> file
        </legend>
        <input
          type="file"
          name="emlFile"
          accept=".eml,message/rfc822"
          onChange={(e) => setHasFile((e.target.files?.length ?? 0) > 0)}
          disabled={submitting}
          className="block w-full text-sm file:mr-4 file:rounded file:border file:border-slate-300 file:bg-slate-50 file:px-3 file:py-2 file:text-slate-900 hover:file:bg-slate-100 disabled:opacity-50"
        />
      </fieldset>

      <div className="text-center text-xs text-slate-500">— or —</div>

      <fieldset className="space-y-2">
        <legend className="text-sm font-medium text-slate-700">
          Option B &mdash; paste the message source
        </legend>
        <textarea
          name="emlText"
          rows={12}
          spellCheck={false}
          onChange={(e) => setPasteLength(e.target.value.length)}
          disabled={submitting}
          className="block w-full rounded border border-slate-300 px-3 py-2 font-mono text-xs focus:border-slate-900 focus:outline-none disabled:bg-slate-50"
          placeholder="Return-Path: ...&#10;Received: ...&#10;From: ...&#10;Subject: ..."
        />
        <p className="text-xs text-slate-500">
          From Outlook: <em>File → Save As → .eml</em>, or <em>View source</em> and paste.
          From Gmail: <em>Show original</em> → copy the full text.
        </p>
      </fieldset>

      <div className="flex items-center gap-3">
        <button
          type="submit"
          disabled={!canSubmit}
          className="inline-flex items-center rounded border border-slate-900 bg-slate-900 px-4 py-2 text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {submitting ? 'Analysing…' : 'Analyse'}
        </button>
        <span className="text-xs text-slate-500">
          Analysis usually completes in 2&ndash;5 seconds.
        </span>
      </div>
    </form>
  );
}
