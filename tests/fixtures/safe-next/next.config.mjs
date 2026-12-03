const nextConfig = {
  async headers() {
    return [{ source: "/(.*)", headers: [
      { key: "Content-Security-Policy", value: "default-src 'self'; frame-ancestors 'none'" },
      { key: "Strict-Transport-Security", value: "max-age=63072000" },
    ] }];
  },
};
export default nextConfig;
