import { createServer } from "../server/index.ts";
import type { AddressInfo } from "node:net";

export async function withServer<T>(
  run: (baseUrl: string) => Promise<T>,
): Promise<T> {
  const { app, db } = createServer({ dbPath: ":memory:", pepper: "test-pepper" });
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((resolve) => server.once("listening", () => resolve()));
  const address = server.address() as AddressInfo;
  try {
    return await run(`http://127.0.0.1:${address.port}`);
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    });
    db.close();
  }
}

export async function jsonFetch(
  baseUrl: string,
  path: string,
  options: RequestInit & { token?: string } = {},
) {
  const headers = new Headers(options.headers);
  headers.set("Accept", "application/json");
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (options.token) {
    headers.set("Authorization", `Bearer ${options.token}`);
  }
  const response = await fetch(`${baseUrl}${path}`, { ...options, headers });
  const payload = await response.json();
  return { response, payload };
}
