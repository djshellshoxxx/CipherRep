#!/usr/bin/env node
/**
 * Local zero-dependency static server for CipherRep Reference Studio.
 * Binds strictly to 127.0.0.1, enforces strict CSP & security headers,
 * serves the Rust/WASM SDK via an exact allowlist,
 * and rejects path traversal attempts.
 */

import http from "node:http";
import { realpathSync } from "node:fs";
import { readFile, stat } from "node:fs/promises";
import { dirname, extname, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const APP_ROOT = realpathSync(resolve(dirname(fileURLToPath(import.meta.url))));
const BRANDING_ROOT = realpathSync(resolve(APP_ROOT, "branding"));
const SRC_ROOT = realpathSync(resolve(APP_ROOT, "src"));
const REPO_ROOT = realpathSync(resolve(APP_ROOT, "..", ".."));
const SDK_PUBLIC_ROUTES = new Set([
  "/sdk/wasm-ts/src/index.mjs",
  "/sdk/wasm-ts/src/transport.mjs",
  "/sdk/wasm-ts/pkg/cipherrep_wasm.js",
  "/sdk/wasm-ts/pkg/cipherrep_wasm_bg.wasm",
]);

export const META_CSP =
  "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; form-action 'none'; base-uri 'none';";

export const STRICT_CSP =
  "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none';";

const MIME_TYPES = Object.freeze({
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".svg": "image/svg+xml; charset=utf-8",
  ".wasm": "application/wasm",
});

function resolveAllowlistedTarget(rel) {
  if (rel === "index.html") {
    return { allowedRoot: APP_ROOT, allowedExts: [".html"] };
  }
  if (rel === "styles.css") {
    return { allowedRoot: APP_ROOT, allowedExts: [".css"] };
  }
  if (rel.startsWith("branding/")) {
    return { allowedRoot: BRANDING_ROOT, allowedExts: [".svg", ".css"] };
  }
  if (rel.startsWith("src/")) {
    return { allowedRoot: SRC_ROOT, allowedExts: [".mjs", ".js"] };
  }
  return null;
}

function setSecurityHeaders(res) {
  res.setHeader("Content-Security-Policy", STRICT_CSP);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader("Cache-Control", "no-store");
}

function sendError(res, statusCode, message) {
  setSecurityHeaders(res);
  res.writeHead(statusCode, { "Content-Type": "text/plain; charset=utf-8" });
  res.end(message);
}

async function serveFile(res, method, filePath) {
  const info = await stat(filePath);
  if (!info.isFile()) {
    sendError(res, 404, "Not Found");
    return;
  }
  const data = await readFile(filePath);
  const mime = MIME_TYPES[extname(filePath)] || "application/octet-stream";
  setSecurityHeaders(res);
  res.writeHead(200, { "Content-Type": mime, "Content-Length": data.byteLength });
  if (method === "HEAD") {
    res.end();
  } else {
    res.end(data);
  }
}

export function createStudioServer() {
  return http.createServer(async (req, res) => {
    const method = req.method || "GET";
    if (method !== "GET" && method !== "HEAD") {
      sendError(res, 405, "Method Not Allowed");
      return;
    }

    const rawTarget = (req.url || "/").split("?")[0].split("#")[0];
    if (
      rawTarget.includes("\0") ||
      rawTarget.includes("\\") ||
      /(?:^|\/)\.\.(?:\/|$)/.test(rawTarget) ||
      /%2e%2e/i.test(rawTarget)
    ) {
      sendError(res, 403, "Forbidden: path traversal rejected");
      return;
    }

    let decoded;
    try {
      decoded = decodeURIComponent(rawTarget);
    } catch {
      sendError(res, 400, "Bad Request");
      return;
    }

    if (decoded.includes("\0") || decoded.includes("\\") || decoded.includes("..") || !decoded.startsWith("/")) {
      sendError(res, 403, "Forbidden: path traversal rejected");
      return;
    }

    if (decoded === "/favicon.ico") {
      setSecurityHeaders(res);
      res.writeHead(204);
      res.end();
      return;
    }

    // Serve only the public SDK wrapper and the files it loads at runtime.
    if (decoded === "/sdk" || decoded.startsWith("/sdk/")) {
      if (!SDK_PUBLIC_ROUTES.has(decoded)) {
        sendError(res, 403, "Forbidden");
        return;
      }
      try {
        const sdkPath = resolve(REPO_ROOT, decoded.slice(1));
        const canonicalSdk = realpathSync(sdkPath);
        if (canonicalSdk !== sdkPath) {
          sendError(res, 403, "Forbidden");
          return;
        }
        await serveFile(res, method, canonicalSdk);
      } catch {
        sendError(res, 404, "Not Found");
      }
      return;
    }

    const rel = decoded === "/" ? "index.html" : decoded.slice(1);
    const segments = rel.split("/");
    if (segments.some((seg) => seg.length === 0 || seg === "." || seg === ".." || seg.startsWith("."))) {
      sendError(res, 403, "Forbidden");
      return;
    }

    const targetSpec = resolveAllowlistedTarget(rel);
    if (!targetSpec || !targetSpec.allowedExts.includes(extname(rel))) {
      sendError(res, 403, "Forbidden");
      return;
    }

    const candidate = resolve(APP_ROOT, rel);
    if (!candidate.startsWith(targetSpec.allowedRoot + sep)) {
      sendError(res, 403, "Forbidden");
      return;
    }

    let canonical;
    try {
      canonical = realpathSync(candidate);
    } catch {
      sendError(res, 404, "Not Found");
      return;
    }

    if (!canonical.startsWith(APP_ROOT + sep) || !canonical.startsWith(targetSpec.allowedRoot + sep)) {
      sendError(res, 403, "Forbidden");
      return;
    }

    try {
      await serveFile(res, method, canonical);
    } catch {
      sendError(res, 404, "Not Found");
    }
  });
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const port = Number(process.env.PORT || 4173);
  const server = createStudioServer();
  server.listen(port, "127.0.0.1", () => {
    const addr = server.address();
    console.log(`CipherRep Reference Studio (MOCK) listening on http://127.0.0.1:${addr.port}/`);
  });
}
