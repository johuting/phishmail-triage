import { defineConfig } from 'vitest/config';
import path from 'node:path';

export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    include: ['tests/**/*.test.ts', 'lib/**/*.test.ts'],
    exclude: ['tests/e2e/**', 'node_modules', '.next'],
    coverage: {
      reporter: ['text', 'html'],
      include: ['lib/**/*.ts'],
      exclude: ['**/*.test.ts', '**/types/**'],
    },
  },
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './'),
      // 'server-only' is a Next.js build-time guard that throws when
      // imported from a Client Component. Under Vitest there is no such
      // distinction, so we alias it to an empty module so server-side
      // modules can still be unit-tested.
      'server-only': path.resolve(__dirname, 'tests/shims/server-only.ts'),
    },
  },
});
