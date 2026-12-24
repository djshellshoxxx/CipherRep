#!/usr/bin/env node
/**
 * Local zero-dependency static server for CipherRep Reference Studio.
 * Binds strictly to 127.0.0.1, enforces strict CSP & security headers,
 * serves the Rust/WASM SDK via an exact allowlist,
 * and rejects path traversal attempts.
 */

import http from "node:http";
import { realpathSync } from "node:fs";
import { lstat, readdir, readFile, realpath, stat } from "node:fs/promises";
import { dirname, extname, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const APP_ROOT = realpathSync(resolve(dirname(fileURLToPath(import.meta.url))));
const BRANDING_ROOT = realpathSync(resolve(APP_ROOT, "branding"));
const SRC_ROOT = realpathSync(resolve(APP_ROOT, "src"));
const REPO_ROOT = realpathSync(resolve(APP_ROOT, "..", ".."));
const FIXTURES_ROOT = realpathSync(resolve(REPO_ROOT, "tests", "fixtures"));
const SCHEMA_DIR = resolve(FIXTURES_ROOT, "schema");
const FIXTURE_PROFILE_RE = /^[a-z0-9-]+$/;
const FIXTURE_FILE_RE = /^[a-z0-9._-]+\.json$/;
const SDK_PUBLIC_ROUTES = new Set([
  "/sdk/wasm-ts/src/index.mjs",
  "/sdk/wasm-ts/src/transport.mjs",
  "/sdk/wasm-ts/pkg/cipherrep_wasm.js",
  "/sdk/wasm-ts/pkg/cipherrep_wasm_bg.wasm",
]);

let catalogCache = null;
let catalogInFlight = null;

export function invalidateFixturesCache() {
  catalogCache = null;
  catalogInFlight = null;
}

function isUnderSchemaDir(canonicalPath) {
  return canonicalPath === SCHEMA_DIR || canonicalPath.startsWith(SCHEMA_DIR + sep);
}

export const META_CSP =
  "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; form-action 'none'; base-uri 'none';";

export const STRICT_CSP =
  "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none';";

const MIME_TYPES = Object.freeze({
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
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

function sendJson(res, method, statusCode, payload) {
  const data = Buffer.from(JSON.stringify(payload), "utf8");
  setSecurityHeaders(res);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": data.byteLength,
  });
  if (method === "HEAD") {
    res.end();
  } else {
    res.end(data);
  }
}

async function buildFixturesCatalog() {
  const rootEntries = await readdir(FIXTURES_ROOT, { withFileTypes: true });
  const fixtures = [];
  for (const dirEntry of rootEntries) {
    if (
      dirEntry.isSymbolicLink() ||
      dirEntry.name === "schema" ||
      dirEntry.name.startsWith(".") ||
      !FIXTURE_PROFILE_RE.test(dirEntry.name)
    ) {
      continue;
    }
    const dirCandidate = resolve(FIXTURES_ROOT, dirEntry.name);
    let canonicalDir;
    try {
      const dirLinkInfo = await lstat(dirCandidate);
      if (dirLinkInfo.isSymbolicLink()) continue;
      canonicalDir = await realpath(dirCandidate);
      if (
        canonicalDir !== dirCandidate ||
        !canonicalDir.startsWith(FIXTURES_ROOT + sep) ||
        isUnderSchemaDir(canonicalDir)
      ) {
        continue;
      }
      if (!(await stat(canonicalDir)).isDirectory()) {
        continue;
      }
    } catch {
      continue;
    }
    const fileEntries = await readdir(canonicalDir, { withFileTypes: true });
    for (const fileEntry of fileEntries) {
      if (
        fileEntry.isSymbolicLink() ||
        fileEntry.name.startsWith(".") ||
        fileEntry.name.includes("..") ||
        !FIXTURE_FILE_RE.test(fileEntry.name)
      ) {
        continue;
      }
      const fileCandidate = resolve(canonicalDir, fileEntry.name);
      let canonicalFile;
      try {
        const fileLinkInfo = await lstat(fileCandidate);
        if (fileLinkInfo.isSymbolicLink()) continue;
        canonicalFile = await realpath(fileCandidate);
        if (
          canonicalFile !== fileCandidate ||
          !canonicalFile.startsWith(canonicalDir + sep) ||
          isUnderSchemaDir(canonicalFile)
        ) {
          continue;
        }
        if (!(await stat(canonicalFile)).isFile()) {
          continue;
        }
      } catch {
        continue;
      }
      let parsed;
      try {
        const raw = await readFile(canonicalFile, "utf8");
        parsed = JSON.parse(raw);
      } catch {
        continue;
      }
      const id =
        typeof parsed?.fixture_id === "string" && parsed.fixture_id.length > 0
          ? parsed.fixture_id
          : fileEntry.name.slice(0, -5);
      const profile =
        typeof parsed?.profile === "string" && parsed.profile.length > 0
          ? parsed.profile
          : dirEntry.name;
      fixtures.push({
        id,
        profile,
        path: `${dirEntry.name}/${fileEntry.name}`,
      });
    }
  }
  fixtures.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const profiles = Array.from(new Set(fixtures.map((f) => f.profile))).sort((a, b) =>
    a < b ? -1 : a > b ? 1 : 0
  );
  return { count: fixtures.length, profiles, fixtures };
}

async function listFixturesCatalog() {
  const rootStat = await stat(FIXTURES_ROOT);
  const mtimeMs = rootStat.mtimeMs;
  if (catalogCache && catalogCache.mtimeMs === mtimeMs) {
    return catalogCache.catalog;
  }
  if (!catalogInFlight) {
    catalogInFlight = buildFixturesCatalog()
      .then((catalog) => {
        catalogCache = { mtimeMs, catalog };
        return catalog;
      })
      .finally(() => {
        catalogInFlight = null;
      });
  }
  return catalogInFlight;
}

async function serveFixtureFile(res, method, rest) {
  const segments = rest.split("/");
  if (segments.length !== 2) {
    sendError(res, 403, "Forbidden");
    return;
  }
  const [profileDir, filename] = segments;
  if (
    profileDir === "schema" ||
    profileDir.startsWith(".") ||
    !FIXTURE_PROFILE_RE.test(profileDir) ||
    filename.startsWith(".") ||
    filename.includes("..") ||
    !FIXTURE_FILE_RE.test(filename)
  ) {
    sendError(res, 403, "Forbidden");
    return;
  }

  const dirCandidate = resolve(FIXTURES_ROOT, profileDir);
  if (!dirCandidate.startsWith(FIXTURES_ROOT + sep)) {
    sendError(res, 403, "Forbidden");
    return;
  }
  let dirLinkInfo;
  try {
    dirLinkInfo = await lstat(dirCandidate);
  } catch (err) {
    if (err && err.code === "ENOENT") {
      sendError(res, 404, "Not Found");
    } else {
      sendError(res, 403, "Forbidden");
    }
    return;
  }
  if (dirLinkInfo.isSymbolicLink()) {
    sendError(res, 403, "Forbidden");
    return;
  }
  let canonicalDir;
  try {
    canonicalDir = await realpath(dirCandidate);
  } catch (err) {
    if (err && err.code === "ENOENT") {
      sendError(res, 404, "Not Found");
    } else {
      sendError(res, 403, "Forbidden");
    }
    return;
  }
  if (
    canonicalDir !== dirCandidate ||
    !canonicalDir.startsWith(FIXTURES_ROOT + sep) ||
    isUnderSchemaDir(canonicalDir) ||
    !(await stat(canonicalDir)).isDirectory()
  ) {
    sendError(res, 403, "Forbidden");
    return;
  }

  const fileCandidate = resolve(canonicalDir, filename);
  if (!fileCandidate.startsWith(canonicalDir + sep)) {
    sendError(res, 403, "Forbidden");
    return;
  }
  let fileLinkInfo;
  try {
    fileLinkInfo = await lstat(fileCandidate);
  } catch (err) {
    if (err && err.code === "ENOENT") {
      sendError(res, 404, "Not Found");
    } else {
      sendError(res, 403, "Forbidden");
    }
    return;
  }
  if (fileLinkInfo.isSymbolicLink()) {
    sendError(res, 403, "Forbidden");
    return;
  }
  let canonicalFile;
  try {
    canonicalFile = await realpath(fileCandidate);
  } catch (err) {
    if (err && err.code === "ENOENT") {
      sendError(res, 404, "Not Found");
    } else {
      sendError(res, 403, "Forbidden");
    }
    return;
  }
  if (
    canonicalFile !== fileCandidate ||
    !canonicalFile.startsWith(FIXTURES_ROOT + sep) ||
    !canonicalFile.startsWith(canonicalDir + sep) ||
    isUnderSchemaDir(canonicalFile)
  ) {
    sendError(res, 403, "Forbidden");
    return;
  }

  await serveFile(res, method, canonicalFile);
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

    if (decoded === "/api/fixtures") {
      try {
        const catalog = await listFixturesCatalog();
        sendJson(res, method, 200, catalog);
      } catch {
        sendError(res, 500, "Internal Server Error");
      }
      return;
    }

    if (decoded.startsWith("/api/fixture/")) {
      try {
        await serveFixtureFile(res, method, decoded.slice("/api/fixture/".length));
      } catch {
        sendError(res, 404, "Not Found");
      }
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
