'use client';

import { useState, type FormEvent } from 'react';

import { browserClient } from '@/lib/db/supabase.browser';

interface LoginFormProps {
  next: string;
}

export function LoginForm({ next }: LoginFormProps) {
  const [email, setEmail] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const sb = browserClient();
      const redirectTo = `${window.location.origin}/auth/callback?next=${encodeURIComponent(next)}`;
      const { error: signInError } = await sb.auth.signInWithOtp({
        email,
        options: { emailRedirectTo: redirectTo, shouldCreateUser: true },
      });
      if (signInError) {
        setError(signInError.message);
        return;
      }
      window.location.href = `/login?sent=1&next=${encodeURIComponent(next)}`;
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form onSubmit={handleSubmit} className="mt-6 space-y-3">
      <label className="block text-sm font-medium text-slate-700">
        Email address
        <input
          type="email"
          required
          autoComplete="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          disabled={submitting}
          className="mt-1 block w-full rounded border border-slate-300 px-3 py-2 font-mono text-sm focus:border-slate-900 focus:outline-none disabled:bg-slate-50"
          placeholder="you@example.com"
        />
      </label>
      <button
        type="submit"
        disabled={submitting || email.length === 0}
        className="inline-flex items-center rounded border border-slate-900 bg-slate-900 px-4 py-2 text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
      >
        {submitting ? 'Sending…' : 'Send magic link'}
      </button>
      {error && (
        <div className="rounded border border-red-300 bg-red-50 p-3 text-sm text-red-900">
          {error}
        </div>
      )}
    </form>
  );
}
