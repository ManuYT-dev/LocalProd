"use strict";

const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");

const PORT = Number.parseInt(process.env.PORT || "3000", 10);
const STATIC_ROOT = "/srv/static";
const MEDIA_ROOT = "/srv/media";
const SAFE_FILENAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const STATIC_FALLBACK = Buffer.from("localprod-node-static-asset\n", "utf8");

function resolveMediaDir() {
  if (fs.existsSync(MEDIA_ROOT) && fs.statSync(MEDIA_ROOT).isDirectory()) {
    return MEDIA_ROOT;
  }
  const fallback = "/tmp/media";
  fs.mkdirSync(fallback, { recursive: true });
  return fallback;
}

function forwardedProto(req) {
  const raw = String(req.headers["x-forwarded-proto"] || "http");
  return raw.split(",", 1)[0].trim().toLowerCase() || "http";
}

function sendJson(res, statusCode, payload, extraHeaders) {
  const body = Buffer.from(JSON.stringify(payload) + "\n", "utf8");
  const headers = Object.assign(
    {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Length": String(body.length),
    },
    extraHeaders || {}
  );
  res.writeHead(statusCode, headers);
  res.end(body);
}

const server = http.createServer((req, res) => {
  const parsed = new URL(req.url || "/", "http://127.0.0.1");
  const route = parsed.pathname;
  const proto = forwardedProto(req);

  if (req.method === "GET" && route === "/") {
    return sendJson(res, 200, {
      service: "localprod-demo-node",
      framework: "node",
      status: "ok",
      x_forwarded_proto: proto,
    });
  }

  if (req.method === "GET" && route === "/health") {
    return sendJson(res, 200, { status: "ok" });
  }

  if (req.method === "GET" && route === "/headers") {
    const headerMap = {};
    for (const [key, val] of Object.entries(req.headers)) {
      headerMap[key.toLowerCase()] = Array.isArray(val) ? val.join(", ") : String(val || "");
    }
    return sendJson(res, 200, { headers: headerMap, x_forwarded_proto: proto });
  }

  if (req.method === "GET" && route === "/set-cookie") {
    const isHttps = proto === "https";
    const parts = ["session=localprod-demo", "Path=/", "HttpOnly", "SameSite=Lax"];
    if (isHttps) {
      parts.push("Secure");
    }
    return sendJson(
      res,
      200,
      { cookie_set: true, secure: isHttps },
      { "Set-Cookie": parts.join("; ") }
    );
  }

  if (req.method === "GET" && route === "/static/app.txt") {
    const assetPath = path.join(STATIC_ROOT, "app.txt");
    const data = fs.existsSync(assetPath) ? fs.readFileSync(assetPath) : STATIC_FALLBACK;
    res.writeHead(200, {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "public, max-age=3600",
      "Content-Length": String(data.length),
    });
    res.end(data);
    return;
  }

  if (req.method === "GET" && route.startsWith("/media/")) {
    const rawName = decodeURIComponent(route.slice("/media/".length));
    if (!SAFE_FILENAME_RE.test(rawName)) {
      return sendJson(res, 400, { error: "invalid_filename" });
    }
    const candidate = path.join(resolveMediaDir(), rawName);
    if (!fs.existsSync(candidate)) {
      return sendJson(res, 404, { error: "not_found", filename: rawName });
    }
    const data = fs.readFileSync(candidate);
    res.writeHead(200, {
      "Content-Type": "application/octet-stream",
      "Content-Length": String(data.length),
    });
    res.end(data);
    return;
  }

  if (req.method === "POST" && route === "/upload") {
    const rawName = String(
      parsed.searchParams.get("name") || req.headers["x-upload-filename"] || "upload.bin"
    ).trim();
    if (!SAFE_FILENAME_RE.test(rawName)) {
      req.resume();
      return sendJson(res, 400, { error: "invalid_filename" });
    }
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      const target = path.join(resolveMediaDir(), rawName);
      fs.writeFileSync(target, body);
      sendJson(res, 201, { status: "uploaded", filename: rawName, bytes: body.length });
    });
    return;
  }

  return sendJson(res, 404, { error: "not_found", path: route });
});

function shutdown(sig) {
  process.stdout.write(`[demo-node] received ${sig}; draining connections...\n`);
  const timer = setTimeout(() => process.exit(0), 9000);
  timer.unref();
  server.close(() => {
    clearTimeout(timer);
    process.exit(0);
  });
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));

server.listen(PORT, "0.0.0.0", () => {
  process.stdout.write(`[demo-node] listening on 0.0.0.0:${PORT}\n`);
});
