/** @type {import('next').NextConfig} */
const nextConfig = {
  // Static export: the production image serves plain files with nginx.
  output: "export",
  trailingSlash: true,
  images: { unoptimized: true },
  reactStrictMode: true,
  poweredByHeader: false,
};

export default nextConfig;
