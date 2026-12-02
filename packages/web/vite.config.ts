import { randomBytes } from "node:crypto";
import type { OutgoingHttpHeader, OutgoingHttpHeaders } from "node:http";
import { cloudflare } from "@cloudflare/vite-plugin";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

/**
 * Vite's dev client needs its inline React Refresh preamble and injected `<style>` elements, which Vite tags with this
 * nonce, and an HMR websocket on the page's own origin. Any other inline code stays blocked, as in production.
 */
function developmentPolicy(policy: string, nonce: string): string {
  return policy
    .split("; ")
    .map((directive) => {
      if (directive.startsWith("script-src ") || directive.startsWith("style-src ")) return `${directive} 'nonce-${nonce}'`;
      if (directive.startsWith("connect-src ") && !directive.split(" ").includes("'self'")) return `${directive} 'self'`;
      return directive;
    })
    .join("; ");
}

function withDevelopmentPolicy(headers: OutgoingHttpHeaders | OutgoingHttpHeader[] | undefined, nonce: string): OutgoingHttpHeaders | OutgoingHttpHeader[] | undefined {
  if (headers === undefined || Array.isArray(headers)) return headers;
  const policy = headers["content-security-policy"];
  return typeof policy === "string" ? { ...headers, "content-security-policy": developmentPolicy(policy, nonce) } : headers;
}

/**
 * In `vite dev` the Worker serves every page with its production CSP, which blocks Vite's dev client. Only the
 * `configureServer` hook changes that policy, so `vite build`, `vite preview` and the deployed Worker keep it intact.
 */
function developmentContentSecurityPolicy(): Plugin {
  const nonce = randomBytes(18).toString("base64");
  return {
    apply: "serve",
    config: () => ({ html: { cspNonce: nonce } }),
    configureServer(server) {
      server.middlewares.use((_request, response, next) => {
        const writeHead = response.writeHead.bind(response);
        response.writeHead = (statusCode: number, messageOrHeaders?: string | OutgoingHttpHeaders | OutgoingHttpHeader[], headers?: OutgoingHttpHeaders | OutgoingHttpHeader[]) =>
          messageOrHeaders === undefined || typeof messageOrHeaders === "string"
            ? writeHead(statusCode, messageOrHeaders, withDevelopmentPolicy(headers, nonce))
            : writeHead(statusCode, withDevelopmentPolicy(messageOrHeaders, nonce));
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
