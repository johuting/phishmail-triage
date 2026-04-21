/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  experimental: {
    serverActions: {
      // Max 5 MB uploads, matching ARCHITECTURE.md §6.1 ingestion rules.
      bodySizeLimit: '5mb',
    },
  },
  // We intentionally require Node runtime (not Edge) because mailparser and
  // mailauth use Node-native Buffer and crypto APIs.
  serverRuntimeConfig: {
    runtime: 'nodejs',
  },
  webpack: (config) => {
    // Avoid bundling native modules that are only used server-side.
    config.externals = [...(config.externals ?? []), 'mailparser', 'mailauth'];
    return config;
  },
};

export default nextConfig;
