import { handleApi, registrationPolicy } from "../server/api.js";
import { D1Store, type D1Like } from "../server/d1Store.js";

export interface Env {
  DB: D1Like;
  ASSETS: { fetch: (request: Request) => Promise<Response> };
  LOCKWELL_PEPPER?: string;
  LOCKWELL_INVITE_CODE?: string;
  LOCKWELL_OPEN_REGISTRATION?: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) {
      if (!env.LOCKWELL_PEPPER) {
        return new Response(JSON.stringify({ error: "LOCKWELL_PEPPER is not configured" }), {
          status: 500,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        });
      }
      return handleApi(request, {
        store: new D1Store(env.DB),
        pepper: env.LOCKWELL_PEPPER,
        registration: registrationPolicy(
          {
            inviteCode: env.LOCKWELL_INVITE_CODE,
            openRegistration: env.LOCKWELL_OPEN_REGISTRATION,
          },
          "closed",
        ),
        clientIp: request.headers.get("CF-Connecting-IP") ?? "unknown",
      });
    }
    return env.ASSETS.fetch(request);
  },
};
