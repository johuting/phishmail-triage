// Test-only shim. The real `server-only` package throws on import from any
// non-Server-Component context; under Vitest that distinction does not
// exist, so we substitute an empty module via a vitest.config.ts alias.
//
// Production builds resolve the real package as usual.
export {};
