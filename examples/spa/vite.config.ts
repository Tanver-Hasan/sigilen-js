import { fileURLToPath, URL } from "node:url";
import { defineConfig, loadEnv } from "vite";

const root = fileURLToPath(new URL("../..", import.meta.url));
const here = fileURLToPath(new URL(".", import.meta.url));

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, here, "VITE_");
  const issuer = env.VITE_VERIFYX_ISSUER;
  return {
    resolve: {
      alias: {
        "@verifyx/auth": fileURLToPath(new URL("../../src/index.ts", import.meta.url)),
      },
    },
    server: {
      port: 5173,
      strictPort: true,
      fs: { allow: [root] },
      // Discovery and the token endpoint do not allow this page's origin.
      // The browser calls the dev server; the dev server calls the tenant.
      ...(issuer !== undefined && issuer.length > 0
        ? {
            proxy: {
              "/tenant-proxy": {
                target: issuer,
                changeOrigin: true,
                secure: true,
                rewrite: (path: string) => path.replace(/^\/tenant-proxy/, "") || "/",
              },
            },
          }
        : {}),
    },
  };
});
