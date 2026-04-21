export default function HomePage() {
  return (
    <div className="space-y-6">
      <section>
        <h1 className="text-3xl font-semibold tracking-tight">
          Phishing email triage for small security teams.
        </h1>
        <p className="mt-3 text-slate-600 max-w-2xl">
          Upload a user-reported <code className="font-mono">.eml</code>, get a defensible
          verdict in under a minute: risk score, IOCs, MITRE ATT&amp;CK mapping, a
          STAR-format case summary, and a Sentinel KQL hunt query. The LLM reasons over
          structured features the deterministic pipeline has already extracted — it
          cannot alone escalate a case to <span className="font-mono">phishing</span>.
        </p>
      </section>

      <section className="flex gap-3">
        <a
          href="/analyze"
          className="inline-flex items-center rounded border border-slate-900 bg-slate-900 px-4 py-2 text-white hover:bg-slate-800"
        >
          Analyse an email
        </a>
        <a
          href="/docs/architecture"
          className="inline-flex items-center rounded border border-slate-300 px-4 py-2 hover:bg-slate-50"
        >
          Read the architecture
        </a>
      </section>

      <section className="rounded border border-amber-300 bg-amber-50 p-4 text-sm text-amber-900">
        <strong>Development preview.</strong> This is a v0.1.0-alpha build. Rate limits
        apply. See <a className="underline" href="/limitations">limitations</a>.
      </section>
    </div>
  );
}
