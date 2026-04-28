/**
 * v0.1 placeholder. Middleware (../../middleware.ts) ensures only
 * authenticated users reach this page; we use the gate now so the route
 * doesn't accidentally leak when the v0.2 case-list view ships.
 */
export default function DashboardPage() {
  return (
    <div className="max-w-2xl space-y-4">
      <h1 className="text-2xl font-semibold tracking-tight">Dashboard</h1>
      <p className="text-sm text-slate-600">
        Your case list ships in v0.2. For now, submit a message via{' '}
        <a className="underline" href="/analyze">
          /analyze
        </a>{' '}
        and you&rsquo;ll be redirected to the report page.
      </p>
    </div>
  );
}
