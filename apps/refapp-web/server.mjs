#!/usr/bin/env node
/**
 * Local zero-dependency static server for CipherRep Reference Studio.
 * Binds strictly to 127.0.0.1, enforces strict CSP & security headers,
 * and rejects path traversal attempts.
 */

import http from "node:http";
import { readFile, stat } from "node:fs/promises";
import { dirname, extname, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const APP_ROOT = resolve(dirname(fileURLToPath(import.meta.url)));

export const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none';";

const MIME_TYPES = Object.freeze({
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".svg": "image/svg+xml; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
});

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

    if (decoded.includes("\0") || decoded.includes("\\") || decoded.includes("..")) {
      sendError(res, 403, "Forbidden: path traversal rejected");
      return;
    }

    const rel = decoded === "/" ? "index.html" : decoded.replace(/^\/+/, "");
    const candidate = resolve(APP_ROOT, rel);
    if (candidate !== APP_ROOT && !candidate.startsWith(APP_ROOT + sep)) {
      sendError(res, 403, "Forbidden");
      return;
    }

    // Do not serve server/tests internals directly over HTTP unless explicitly needed;
    // keep static assets limited to web app files.
    try {
      const info = await stat(candidate);
      if (!info.isFile()) {
        sendError(res, 404, "Not Found");
        return;
      }
      const data = await readFile(candidate);
      const mime = MIME_TYPES[extname(candidate)] || "application/octet-stream";
      setSecurityHeaders(res);
      res.writeHead(200, { "Content-Type": mime, "Content-Length": data.byteLength });
      if (method === "HEAD") {
        res.end();
      } else {
        res.end(data);
      }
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
