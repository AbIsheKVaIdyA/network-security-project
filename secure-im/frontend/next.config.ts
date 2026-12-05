import type { NextConfig } from "next";

const bridgePort = Number(process.env.SECURE_IM_BRIDGE_PORT ?? "8765");
if (!Number.isInteger(bridgePort) || bridgePort < 1 || bridgePort > 65535) {
  throw new Error("SECURE_IM_BRIDGE_PORT must be between 1 and 65535");
}

const nextConfig: NextConfig = {
  async rewrites() {
    return [
      {
        source: "/api/:path*",
        destination: `http://127.0.0.1:${bridgePort}/api/:path*`,
      },
    ];
  },
};

export default nextConfig;
