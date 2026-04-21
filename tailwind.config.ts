import type { Config } from 'tailwindcss';

const config: Config = {
  content: ['./app/**/*.{ts,tsx}', './components/**/*.{ts,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        // Intentionally boring — reviewer should read "analyst dashboard", not SaaS landing page.
        sans: ['system-ui', '-apple-system', 'Segoe UI', 'Roboto', 'sans-serif'],
        mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'monospace'],
      },
      colors: {
        verdict: {
          benign: '#166534',
          'benign-caveat': '#854d0e',
          suspicious: '#b45309',
          phishing: '#b91c1c',
          malicious: '#7f1d1d',
        },
      },
    },
  },
  plugins: [],
};

export default config;
