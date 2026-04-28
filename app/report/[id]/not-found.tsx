export default function ReportNotFound() {
  return (
    <div className="max-w-xl space-y-3">
      <h1 className="text-2xl font-semibold tracking-tight">Case not found</h1>
      <p className="text-sm text-slate-600">
        The case ID is unknown, the report payload was never persisted, or your account
        does not have access to it. Row-level security keeps cases scoped to the
        organisation that submitted them.
      </p>
      <p className="text-sm">
        <a className="underline" href="/analyze">
          ← Back to /analyze
        </a>
      </p>
    </div>
  );
}
