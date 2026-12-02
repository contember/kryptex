import type { OutgoingHttpHeader, OutgoingHttpHeaders } from "node:http";
import { cloudflare } from "@cloudflare/vite-plugin";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

/** Vite's dev client needs an inline React Refresh preamble and inline `<style>` elements. */
function developmentPolicy(policy: string): string {
  return policy
    .split("; ")
    .map((directive) => directive.startsWith("script-src ") || directive.startsWith("style-src ") ? `${directive} 'unsafe-inline'` : directive)
    .join("; ");
}

function withDevelopmentPolicy(headers: OutgoingHttpHeaders | OutgoingHttpHeader[] | undefined): OutgoingHttpHeaders | OutgoingHttpHeader[] | undefined {
  if (headers === undefined || Array.isArray(headers)) return headers;
  const policy = headers["content-security-policy"];
  return typeof policy === "string" ? { ...headers, "content-security-policy": developmentPolicy(policy) } : headers;
}

/**
 * In `vite dev` the Worker serves every page with its production CSP, which blocks Vite's dev client. This relaxes
 * that policy on the dev server only; `vite build` and the deployed Worker never run it.
 */
function developmentContentSecurityPolicy(): Plugin {
  return {
    apply: "serve",
    configureServer(server) {
      server.middlewares.use((_request, response, next) => {
        const writeHead = response.writeHead.bind(response);
        response.writeHead = (statusCode: number, messageOrHeaders?: string | OutgoingHttpHeaders | OutgoingHttpHeader[], headers?: OutgoingHttpHeaders | OutgoingHttpHeader[]) =>
          typeof messageOrHeaders === "string"
            ? writeHead(statusCode, messageOrHeaders, withDevelopmentPolicy(headers))
            : writeHead(statusCode, withDevelopmentPolicy(messageOrHeaders));
        next();
      });
    },
    name: "kryptex:development-content-security-policy"
  };
}

export default defineConfig({
  plugins: [
    developmentContentSecurityPolicy(),
    react(),
    cloudflare({
      configPath: "../worker/wrangler.jsonc",
      inspectorPort: false,
      persistState: true
    })
  ]
});
