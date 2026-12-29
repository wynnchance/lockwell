import { createReadStream, existsSync, statSync } from "node:fs";
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from "node:http";
import { dirname, extname, join, normalize, sep } from "node:path";
import { fileURLToPath } from "node:url";
import {
  DOCUMENT_SECURITY_HEADERS,
  MAX_BODY_BYTES,
  handleApi,
  registrationPolicy,
  type RegistrationPolicy,
} from "./api.js";
import { SqliteStore } from "./sqliteStore.js";

const __dirname = dirname(fileURLToPath(import.meta.url));

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".map": "application/json; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
};

export interface CreateServerOptions {
  dbPath: string;
  pepper?: string;
  serveStatic?: boolean;
  registration?: RegistrationPolicy;
}

class BodyTooLargeError extends Error {}

async function readBody(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buffer.byteLength;
    if (total > MAX_BODY_BYTES) {
      throw new BodyTooLargeError();
    }
    chunks.push(buffer);
  }
  return Buffer.concat(chunks);
}

const DEV_PEPPER = "lockwell-dev-pepper";

function resolvePepper(explicit: string | undefined): string {
  const pepper = explicit ?? process.env.LOCKWELL_PEPPER;
  if (pepper) {
    return pepper;
  }
  if (process.env.NODE_ENV === "production") {
    throw new Error(
      "LOCKWELL_PEPPER is not set. Set it to a long random secret before starting Lockwell in production.",
    );
  }
  return DEV_PEPPER;
}

function toRequest(req: IncomingMessage, body: Buffer): Request {
  const host = req.headers.host ?? "127.0.0.1";
  const url = `http://${host}${req.url ?? "/"}`;
  const headers = new Headers();
  for (const [key, value] of Object.entries(req.headers)) {
    if (typeof value === "string") {
      headers.set(key, value);
    } else if (Array.isArray(value)) {
      headers.set(key, value.join(", "));
    }
  }
  const method = req.method ?? "GET";
  return new Request(url, {
    method,
    headers,
    body: method === "GET" || method === "HEAD" ? undefined : body,
  });
}

async function writeResponse(res: ServerResponse, response: Response): Promise<void> {
  res.statusCode = response.status;
  response.headers.forEach((value, key) => {
    res.setHeader(key, value);
  });
  const buffer = Buffer.from(await response.arrayBuffer());
  res.end(buffer);
}

function safeStaticPath(distDir: string, urlPath: string): string | null {
  let decoded: string;
  try {
    decoded = decodeURIComponent(urlPath.split("?")[0] ?? "/");
  } catch {
    return null;
  }
  const relative = decoded === "/" ? "/index.html" : decoded;
  const resolved = normalize(join(distDir, relative));
  if (resolved !== distDir && !resolved.startsWith(distDir + sep)) {
    return null;
  }
  return resolved;
}

export function createServer(options: CreateServerOptions) {
  const pepper = resolvePepper(options.pepper);
  // Local development stays open. A production server is closed unless an invite code or
  // LOCKWELL_OPEN_REGISTRATION=1 says otherwise.
  const registration =
    options.registration ??
    registrationPolicy(
      {
        inviteCode: process.env.LOCKWELL_INVITE_CODE,
        openRegistration: process.env.LOCKWELL_OPEN_REGISTRATION,
      },
      process.env.NODE_ENV === "production" ? "closed" : "open",
    );
  const store = new SqliteStore(options.dbPath);
  const distDir = join(__dirname, "..", "dist");

  const server = createHttpServer(async (req, res) => {
    try {
      const urlPath = req.url ?? "/";
      if (urlPath.startsWith("/api/")) {
        let body: Buffer;
        try {
          if (Number(req.headers["content-length"] ?? "0") > MAX_BODY_BYTES) {
            throw new BodyTooLargeError();
          }
          body = await readBody(req);
        } catch (error) {
          if (error instanceof BodyTooLargeError) {
            res.statusCode = 413;
            res.setHeader("Content-Type", "application/json; charset=utf-8");
            res.setHeader("Connection", "close");
            res.end(JSON.stringify({ error: "Request is too large" }));
            return;
          }
          throw error;
        }
        const request = toRequest(req, body);
        const response = await handleApi(request, {
          store,
          pepper,
          registration,
          clientIp: req.socket.remoteAddress ?? "unknown",
        });
        await writeResponse(res, response);
        return;
      }

      if (options.serveStatic && existsSync(distDir)) {
        const filePath = safeStaticPath(distDir, urlPath);
        const candidate =
          filePath && existsSync(filePath) && statSync(filePath).isFile()
            ? filePath
            : join(distDir, "index.html");
        if (existsSync(candidate)) {
          res.statusCode = 200;
          res.setHeader("Content-Type", MIME[extname(candidate)] ?? "application/octet-stream");
          for (const [name, value] of Object.entries(DOCUMENT_SECURITY_HEADERS)) {
            res.setHeader(name, value);
          }
          createReadStream(candidate).pipe(res);
          return;
        }
      }

      res.statusCode = 404;
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.end(JSON.stringify({ error: "Not found" }));
    } catch {
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.end(JSON.stringify({ error: "Internal server error" }));
    }
  });

  return {
    app: server,
    db: store,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
        store.close();
      }),
  };
}

export function startServer(): void {
  const port = Number(process.env.PORT ?? (process.env.NODE_ENV === "production" ? 8080 : 8787));
  const dbPath = process.env.LOCKWELL_DB ?? join(__dirname, "..", "data", "lockwell.sqlite");
  const serveStatic =
    process.env.NODE_ENV === "production" || process.env.LOCKWELL_SERVE_STATIC === "1";
  const { app } = createServer({ dbPath, serveStatic });
  app.listen(port, "0.0.0.0", () => {
    console.log(`Lockwell listening on http://127.0.0.1:${port}`);
  });
}

const isDirectRun = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isDirectRun) {
  startServer();
}
