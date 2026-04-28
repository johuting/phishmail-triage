import { redirect } from 'next/navigation';
import { cookies } from 'next/headers';

import { serverComponentClient } from '@/lib/db/supabase';

import { LoginForm } from './LoginForm';

interface LoginPageProps {
  searchParams: { next?: string; error?: string; sent?: string };
}

export default async function LoginPage({ searchParams }: LoginPageProps) {
  // Redirect already-signed-in users straight to where they were headed
  // (or to /analyze as a sensible default).
  try {
    const sb = serverComponentClient(cookies() as unknown as Parameters<typeof serverComponentClient>[0]);
    const {
      data: { user },
    } = await sb.auth.getUser();
    if (user) redirect(searchParams.next || '/analyze');
  } catch {
    // Supabase not configured — render the form with a banner.
  }

  return (
    <div className="max-w-md">
      <h1 className="text-2xl font-semibold tracking-tight">Sign in</h1>
      <p className="mt-2 text-sm text-slate-600">
        We&rsquo;ll email you a magic link. Click it to sign in — no password required.
        Sessions are scoped to your organisation; you only see your own cases.
      </p>

      {searchParams.error === 'supabase-not-configured' && (
        <div className="mt-4 rounded border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
          <strong>Supabase is not configured.</strong> See{' '}
          <a className="underline" href="https://github.com/johuting/phishmail-triage/blob/main/SETUP.md">
            SETUP.md
          </a>{' '}
          to wire up the environment variables. Until then, magic-link sign-in is unavailable.
        </div>
      )}

      {searchParams.sent === '1' ? (
        <div className="mt-4 rounded border border-emerald-300 bg-emerald-50 p-3 text-sm text-emerald-900">
          <strong>Check your inbox.</strong> We&rsquo;ve sent a sign-in link to your address.
          The link expires in 60 minutes. You can close this tab.
        </div>
      ) : (
        <LoginForm next={searchParams.next ?? '/analyze'} />
      )}
    </div>
  );
}
