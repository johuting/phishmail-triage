import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'phishmail-triage',
  description:
    'Automated phishing email triage — .eml in, defensible verdict + IOCs + MITRE mapping + Sentinel KQL out.',
  robots: { index: false, follow: false }, // demo site; keep off search engines until v0.2
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-white text-slate-900 antialiased">
        <header className="border-b border-slate-200">
          <div className="mx-auto max-w-5xl px-4 py-4 flex items-center justify-between">
            <a href="/" className="font-semibold tracking-tight">
              phishmail-triage
            </a>
            <nav className="text-sm text-slate-600 space-x-4">
              <a href="/analyze" className="hover:text-slate-900">
                Analyse
              </a>
              <a href="/docs/architecture" className="hover:text-slate-900">
                Architecture
              </a>
              <a
                href="https://github.com/johuting/phishmail-triage"
                className="hover:text-slate-900"
                rel="noopener"
              >
                Source
              </a>
            </nav>
          </div>
        </header>
        <main className="mx-auto max-w-5xl px-4 py-10">{children}</main>
        <footer className="border-t border-slate-200 mt-16">
          <div className="mx-auto max-w-5xl px-4 py-6 text-xs text-slate-500">
            Built by <a href="https://tokscore.com" className="underline">Marvellous Ojo · ToksCore Labs</a>.
            Not production-hardened — see <a href="/limitations" className="underline">limitations</a>.
          </div>
        </footer>
      </body>
    </html>
  );
}
