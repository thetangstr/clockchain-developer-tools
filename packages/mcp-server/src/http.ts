import { FREE_TOKENS, NETWORK_PROBLEM, ON_MAINNET } from "./network.js";
import { createHash, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  createServer,
  type IncomingHttpHeaders,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { ClockchainClient, readConfigFromEnv, type ClockchainConfig } from "@clockchain/core";
import { buildServer } from "./server.js";
import { createLogBudget } from "./budget.js";
import { LANDING_HTML, INSTALL_TXT, MCP_MANIFEST } from "./landing.js";
import { installTxtWithShadow, manifestWithShadow } from "./shadow/discovery.js";
import { SITE_NAV, SITE_THEME_LINKS } from "./site-chrome.js";

// The landing page's demo video + poster, served same-origin from the image
// (packages/mcp-server/assets, copied by the Dockerfile). They used to hot-link a
// Vercel deploy that later went 403, which left the demo frame blank. Read once
// at boot; a missing file is a 404, never a crash.
const PUBLIC_ASSETS: Record<string, { type: string; body: Buffer | null }> = Object.fromEntries(
  ([
    ["mcp-demo.mp4", "video/mp4"], ["mcp-demo-poster.png", "image/png"],
    ["clockchain-logo-full.png", "image/png"],
    ["clockchain-theme-v1.css", "text/css; charset=utf-8"],
    ["clockchain-theme-v1.js", "text/javascript; charset=utf-8"],
    ["fonts/inter-latin-v20.woff2", "font/woff2"],
    ["fonts/jetbrains-mono-latin-v24.woff2", "font/woff2"],
  ] as const).map(([name, type]) => {
    let body: Buffer | null = null;
    try { body = readFileSync(new URL(`../assets/${name}`, import.meta.url)); } catch { body = null; }
    return [`/assets/${name.replace(/^fonts\//, "")}`, { type, body }];
  }),
);

// The Shadow design-partner kit (assets/shadow-kit), served at /shadow/kit/ while Shadow is on. A fixed list, read
// once at boot like the landing media; nothing else under that folder is reachable.
const KIT_PREFIX = "/shadow/kit/";
const KIT_HTML_CSP = "default-src 'self'; script-src 'self' 'unsafe-inline' https://assets.calendly.com; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self'; media-src 'self'; frame-src https://calendly.com; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const KIT_FILES: Record<string, { type: string; body: Buffer | null }> = Object.fromEntries(
  ([
    ["index.html", "text/html; charset=utf-8"], ["quickstart.html", "text/html; charset=utf-8"],
    ["index.md", "text/markdown; charset=utf-8"], ["quickstart.md", "text/markdown; charset=utf-8"],
    ["llms.txt", "text/plain; charset=utf-8"], ["assets/kit.css", "text/css; charset=utf-8"],
    ["assets/shadow-promo.mp4", "video/mp4"], ["assets/shadow-promo-poster.jpg", "image/jpeg"],
  ] as const).map(([name, type]) => {
    let body: Buffer | null = null;
    try {
      body = readFileSync(new URL(`../assets/shadow-kit/${name}`, import.meta.url));
      if (type.startsWith("text/html")) {
        body = Buffer.from(body.toString("utf8")
          .replace("<!-- CLOCKCHAIN_THEME -->", SITE_THEME_LINKS)
          .replace("<!-- CLOCKCHAIN_NAV -->", SITE_NAV));
      }
    } catch { body = null; }
    return [`${KIT_PREFIX}${name}`, { type, body }];
  }),
);
KIT_FILES[KIT_PREFIX] = KIT_FILES[`${KIT_PREFIX}index.html`];
import { CLOCK_TOOLS_HTML, CLOCK_TOOLS_TXT } from "./clock-tools-page.js";
import { HANDSHAKE_SOP_HTML, HANDSHAKE_SOP_TXT } from "./handshake-sop-page.js";
import {
  mintToken,
  verifyToken,
  verifyTrialToken,
  mintTrialToken,
  mintClaim,
  looksLikeSelfServe,
  verifyHandshakeSessionToken,
  ACCT_PATTERN,
  type HandshakeSessionTokenPayload,
  type TokenPayload,
  type TrialTokenPayload,
} from "./token.js";
import { getRuntimeAgentHandshakeInvitationService } from "./agent-handshake/invitation-store.js";
import { createStore, type Store } from "./store.js";
import {
  getOrCreateSession,
  newEphemeralDid,
  normalizeChannel,
  claimTtlSeconds,
  hashClaim,
} from "./session.js";
import {
  buildKeeperGate,
  type Entitlement,
  type KeeperGate,
} from "./entitlement.js";
import { runPromote } from "./promote.js";
import {
  createV2PublicHttpHandler,
} from "./agent-handshake/v2/public-server.js";
import {
  buildV2Manifest,
  readV2ReleasePin,
} from "./agent-handshake/v2/instructions.js";
import { createRuntimeV2Coordinator, runtimeRelay as runtimeV2Relay, __runtimeV2KeyConfig } from "./agent-handshake/v2/coordinator.js";
import { handshakeStateDir } from "./handshake-core/durable-store.js";
import { createHandshakeReceiptRecorder, loadHandshakeReceiptsConfig, type HandshakeReceiptRecorder } from "./agent-handshake/v2/receipts.js";
import { buildStandaloneDiscovery, clientBucket, createStandaloneHttpHandler, limiter as keyedWindowLimiter, standaloneClientIp } from "./standalone-handshake/public-server.js";
import { createRuntimeStandaloneCoordinator } from "./standalone-handshake/coordinator.js";
import { normalizeRelayBaseUrl } from "./handshake/relay.js";
import { MetricsRegistry, bounded } from "./metrics.js";
import { getSharedLogBudget } from "./budget.js";
import { createStatusCache, type PerformanceSnapshot, type StatusDeps } from "./status.js";
import { renderStatusPage } from "./status-page.js";
import { V2_PUBLIC_TOOL_NAMES } from "./agent-handshake/v2/public-tools.js";
import { V2RoleAccessError } from "./agent-handshake/v2/access.js";
import { createContractHttpHandler } from "./agent-contract/http-handler.js";
import { loadContractConfig, missingDefaultHostRoots } from "./agent-contract/config.js";
import {
  buildServerCard,
  buildServerKeysDoc,
  SERVER_CARD_PATH,
} from "./agent-contract/server-card.js";
import { createContractEvidenceRoutes, createObserverFeedLimiter, parsePerMinute } from "./agent-contract/evidence-routes.js";
import { diskBudgetProblem, loadShadowConfig, ShadowService } from "./shadow/service.js";
import { createShadowHttpHandler, PREVIEW_CHAT_PATH, PREVIEW_PATH, publicBaseUrl, shadowOwnerFromClaims, type ShadowAuth } from "./shadow/mcp.js";
import { runtimeShadowLedger, shadowLedgerIdentity } from "./shadow/ledger.js";
import { loadWitnessKey } from "./shadow/witness.js";
import { fingerprint } from "./shadow/lib/keys.js";
import { createOAuthHandler, loadOAuthConfig, type OAuthHandler } from "./oauth.js";
import { AgentKeyBook, AgentKeyError, type KeyEntry } from "./agent-keys/book.js";
import { verifyDpopProof } from "./agent-keys/dpop.js";
import { ReplayStateFullError } from "./oauth-replay.js";
import { jwtBearerProof } from "./agent-keys/proof.js";
import { createAgentKeyRoutes } from "./agent-keys/routes.js";
import { isOversizedBatch, writeBatchTooLarge } from "./jsonrpc-limits.js";

/**
 * HTTP entry point (secondary; stdio is primary).
 *
 * Serves MCP over StreamableHTTPServerTransport at POST/GET/DELETE on the MCP
 * endpoint. A simple bearer check is applied when MCP_AUTH_TOKENS is set
 * (comma-separated list of accepted tokens). When unset, auth is open — only
 * intended for local/trusted use.
 *
 * This uses stateless transports (one per request) for simplicity.
 */
/** Parse a comma-separated MCP_AUTH_TOKENS value into a token list. */
export function parseTokens(raw: string | undefined): string[] {
  return (raw ?? "")
    .split(",")
    .map((t) => t.trim())
    .filter((t) => t.length > 0);
}

const firstHeader = (h: string | string[] | undefined): string =>
  (Array.isArray(h) ? h[0] : h) ?? "";

/** A public file read at boot: 404 when missing, and Range-aware (Safari will not play an MP4 that ignores Range). */
function sendPublicBytes(req: IncomingMessage, res: ServerResponse, file: { type: string; body: Buffer | null } | undefined, extra: Record<string, string>): void {
  if (!file?.body) {
    res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
    res.end("not found");
    return;
  }
  const body = file.body;
  const headers = { "content-type": file.type, "accept-ranges": "bytes", ...extra };
  const m = /^bytes=(\d*)-(\d*)$/.exec(firstHeader(req.headers.range));
  if (m && (m[1] || m[2])) {
    const start = m[1] ? Number(m[1]) : Math.max(0, body.length - Number(m[2]));
    const end = m[1] && m[2] ? Math.min(Number(m[2]), body.length - 1) : body.length - 1;
    if (start > end || start >= body.length) {
      res.writeHead(416, { ...headers, "content-range": `bytes */${body.length}` });
      res.end();
      return;
    }
    res.writeHead(206, { ...headers, "content-range": `bytes ${start}-${end}/${body.length}`, "content-length": end - start + 1 });
    res.end(req.method === "HEAD" ? undefined : body.subarray(start, end + 1));
    return;
  }
  res.writeHead(200, { ...headers, "content-length": body.length });
  res.end(req.method === "HEAD" ? undefined : body);
}

/** Path portion of a request URL, without the query string. */
export const pathOf = (url: string | undefined): string => (url ?? "").split("?")[0];

/**
 * Client IP for rate limiting. `X-Forwarded-For` is honoured only when the TCP
 * peer is the configured reverse proxy (`MCP_OAUTH_TRUSTED_PROXY`); from anyone
 * else it is a client-controlled header and is ignored, so a caller cannot dodge
 * per-address limits by faking it.
 */
export function clientIp(
  headers: IncomingHttpHeaders,
  remoteAddr: string | undefined,
  trustedProxy?: string,
): string {
  return standaloneClientIp(headers, remoteAddr, trustedProxy);
}

/**
 * Bring-your-own-key: if the caller presents their own Clockchain credentials as
 * request headers, return them as a config override so the per-request server
 * uses THEIR key (their credits). Returns undefined when no `x-clockchain-api-key`
 * is present, in which case the server uses the delegated (env) key. The endpoint
 * is fixed server-side (callers cannot redirect it).
 *
 * RECOMMENDED per-user production path (per-user auth): BYO key gives each user their
 * own identity, credit budget, and rate-limit bucket. The self-serve `/token`
 * mint is a SHARED testnet pool for quick trials only. MEDIUM-TERM TODO: map a
 * token's `sub` to a distinct delegated sub-key / credit bucket so `/token` can
 * offer per-user isolation without the user supplying their own key.
 */
export function clockchainOverrides(
  headers: Record<string, string | string[] | undefined>,
): Partial<ClockchainConfig> | undefined {
  const apiKey = firstHeader(headers["x-clockchain-api-key"]).trim();
  if (!apiKey) return undefined;
  const o: Partial<ClockchainConfig> = { apiKey };
  const clientId = firstHeader(headers["x-clockchain-client-id"]).trim();
  const walletId = firstHeader(headers["x-clockchain-wallet-id"]).trim();
  if (clientId) o.clientId = clientId;
  if (walletId) o.walletId = walletId;
  return o;
}

/**
 * Authorize a request against the token list. When no tokens are configured,
 * auth is open (local/trusted use). A token is accepted via either
 * `Authorization: Bearer <token>` or `x-api-key: <token>` - both are documented
 * for testers, so supporting both avoids a 401 from picking the "wrong" header.
 *
 * Pure and exported so it can be unit-tested without binding a port.
 */
export function isAuthorized(
  headers: { authorization?: string | string[]; "x-api-key"?: string | string[] },
  tokens: string[],
): boolean {
  if (tokens.length === 0) return true;
  return matchStaticToken(headers, tokens) !== undefined;
}

/**
 * The configured MCP_AUTH_TOKENS entry the request presented (Bearer first, then x-api-key), or undefined. Unlike
 * {@link isAuthorized} it never matches in open mode (no tokens configured).
 */
export function matchStaticToken(
  headers: { authorization?: string | string[]; "x-api-key"?: string | string[] },
  tokens: string[],
): string | undefined {
  const bearer = /^Bearer\s+(.+)$/i.exec(firstHeader(headers.authorization));
  if (bearer && tokens.includes(bearer[1].trim())) return bearer[1].trim();
  const apiKey = firstHeader(headers["x-api-key"]).trim();
  return apiKey.length > 0 && tokens.includes(apiKey) ? apiKey : undefined;
}

/** The token in `Authorization: DPoP <token>` (RFC 9449 §7.1), or "". */
export function presentedDpopToken(headers: { authorization?: string | string[] }): string {
  const dpop = /^DPoP\s+(\S+)$/i.exec(firstHeader(headers.authorization));
  return dpop ? dpop[1] : "";
}

/**
 * The credential the caller presented as an MCP token — the `x-api-key` value or
 * the `Authorization: Bearer <token>` value (x-api-key wins if both are set), else
 * a signed Clockchain token under the DPoP scheme (an agent's). Never any other
 * DPoP value, so the scheme can't reach the bring-your-own-key fallback.
 * Empty string when none is present. Used by the forgiving auth fallback.
 */
export function presentedApiKey(
  headers: { authorization?: string | string[]; "x-api-key"?: string | string[] },
): string {
  const apiKey = firstHeader(headers["x-api-key"]).trim();
  if (apiKey) return apiKey;
  const bearer = /^Bearer\s+(.+)$/i.exec(firstHeader(headers.authorization));
  if (bearer) return bearer[1].trim();
  const dpop = presentedDpopToken(headers);
  return looksLikeSelfServe(dpop) ? dpop : "";
}

/**
 * Forgiving fallback: build a BYO override from a key presented in the MCP-token
 * slot. A Clockchain API key pasted into `x-api-key` (the #1 install mistake) is
 * not a valid MCP token, so instead of a 401 we treat it as a Clockchain key and
 * let the gateway be the real gate — an invalid key fails on the first tool call
 * with the gateway's own error, not an opaque 401 here. Picks up client/wallet id
 * from the x-clockchain-* headers if the caller also set those.
 */
export function clockchainOverridesFromKey(
  apiKey: string,
  headers: Record<string, string | string[] | undefined>,
): Partial<ClockchainConfig> {
  const o: Partial<ClockchainConfig> = { apiKey };
  const clientId = firstHeader(headers["x-clockchain-client-id"]).trim();
  const walletId = firstHeader(headers["x-clockchain-wallet-id"]).trim();
  if (clientId) o.clientId = clientId;
  if (walletId) o.walletId = walletId;
  return o;
}

/** True for the unauthenticated health-probe routes (GET /health|/healthz). */
export function isHealthCheck(
  method: string | undefined,
  url: string | undefined,
): boolean {
  return method === "GET" && (url === "/health" || url === "/healthz");
}

/**
 * Identify the caller for rate-limiting: the presented token if any, else the
 * remote IP. Tokens are already validated by the time this is used, so keying on
 * the token gives a per-tester limit; the IP fallback covers health/edge cases.
 *
 * `selfServeJti` is the `jti` of an ALREADY-VERIFIED self-serve token (verified
 * once by the auth step, threaded in to avoid a second HMAC verify per request).
 * When present we key on `jti:<jti>` so each minted token gets its own bucket —
 * a shared-egress public app that mints many tokens isn't collapsed into one IP
 * bucket (per-user auth).
 *
 * SECURITY: we deliberately do NOT key on a token's `sub`. `sub` is supplied on
 * the unauthenticated mint endpoint, so an attacker could mint `sub=<victim>` and
 * burn the victim's bucket (targeted DoS), or rotate `sub` to escape limits.
 * `sub` only becomes a safe bucketing key once it derives from an authenticated
 * principal (medium-term: BYO-key-derived identity / real per-user auth).
 */
export function callerKey(
  headers: {
    authorization?: string | string[];
    "x-api-key"?: string | string[];
    "x-clockchain-api-key"?: string | string[];
  },
  remoteAddr: string | undefined,
  selfServeJti?: string,
): string {
  // jti is unforgeable (it comes from a signature-verified token) and unique per
  // mint, so it is a safe per-token bucket.
  if (selfServeJti) return `jti:${selfServeJti}`;
  const bearer = /^Bearer\s+(.+)$/i.exec(firstHeader(headers.authorization));
  const token = bearer ? bearer[1].trim() : firstHeader(headers["x-api-key"]).trim();
  if (token) return `tok:${token}`;
  // Bring-your-own-key requests carry no MCP token; key them by their own
  // Clockchain key so the per-caller rate limit still applies. This IS an
  // authenticated per-principal bucket (the key proves the identity).
  const cck = firstHeader(headers["x-clockchain-api-key"]).trim();
  if (cck) return `cck:${cck}`;
  return `ip:${remoteAddr ?? "unknown"}`;
}

/**
 * The per-caller subject of a verified signed token: its OAuth account (`acct:<acct>`) when it carries one, so every
 * token of one account (however many refreshes minted them) shares one rate-limit bucket; else the token's own jti.
 * Passed where callerKey/callerPrincipalId take the verified jti (an `acct:` value can never equal a UUID jti).
 */
export function signedTokenSubject(claims: { jti?: string; acct?: string }): string | undefined {
  return typeof claims.acct === "string" && claims.acct.length > 0 ? `acct:${claims.acct}` : claims.jti;
}

/**
 * Stable caller-state key without retaining an MCP token or Clockchain API key.
 * The raw credential-derived caller key remains confined to the current request.
 */
export function principalIdForCallerKey(key: string): string {
  return createHash("sha256").update(key, "utf8").digest("hex");
}

/**
 * One opaque caller id for every stateful per-caller subsystem. A BYO key from
 * the resolved auth branch takes precedence over any co-present token headers;
 * otherwise {@link callerKey} preserves credential-kind separation before hashing.
 */
export function callerPrincipalId(
  headers: IncomingHttpHeaders,
  remoteAddr?: string,
  selfServeJti?: string,
  resolvedByoApiKey?: string,
): string {
  const key = resolvedByoApiKey
    ? `cck:${resolvedByoApiKey}`
    : callerKey(headers, remoteAddr, selfServeJti);
  return principalIdForCallerKey(key);
}

/**
 * Sanitize a caller-supplied `sub` before it is logged or embedded in a token.
 * Strips control chars, restricts to a conservative identifier charset, and caps
 * the length — defends against log injection and token/Map bloat (per-user auth). The
 * value is a non-authoritative LABEL only; it never affects rate-limit bucketing.
 */
export function sanitizeSub(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  // Allow letters, digits, and a few email/id-safe punctuation chars; drop the
  // rest (including all control chars). Cap at 128 chars.
  const cleaned = raw.replace(/[^A-Za-z0-9._@:+-]/g, "").slice(0, 128);
  return cleaned.length > 0 ? cleaned : undefined;
}

/**
 * Outcome of a rate-limit check. Carries the data needed to set standard
 * `X-RateLimit-*` (and, when blocked, `Retry-After`) response headers — per-user auth.
 */
export interface RateLimitResult {
  /** True if the request is allowed; false if the key is over its limit. */
  allowed: boolean;
  /** The window's request ceiling (0 when the limiter is disabled). */
  limit: number;
  /** Requests left in the current window (never negative). */
  remaining: number;
  /** Epoch milliseconds when the current window resets. */
  resetAt: number;
}

/**
 * Fixed-window per-key rate limiter. Disabled (always allows) when perMin <= 0.
 * `windowMs` defaults to one minute; pass a larger window (e.g. one hour) to cap
 * a slower action like token minting. Pure and injectable (`now`) for tests.
 *
 * `allow()` returns a {@link RateLimitResult} (not a bare boolean) so callers
 * can emit `X-RateLimit-*` / `Retry-After` headers on both 429 and success.
 *
 * Memory is bounded (per-user auth): the per-key `hits` map is pruned of expired
 * windows opportunistically (the stale entry for a missed key is overwritten)
 * and via a periodic full sweep, so an attacker rotating keys (e.g. a fresh
 * `jti`/IP per request) cannot grow the map without bound.
 */
export function createRateLimiter(perMin: number, windowMs = 60_000) {
  const hits = new Map<string, { count: number; resetAt: number }>();
  // Full sweep at most once per window; also force a sweep if the map grows past
  // this many live keys (defends against a burst of distinct keys within one
  // window before the time-based sweep would fire).
  const PRUNE_INTERVAL = windowMs;
  const MAX_KEYS = 50_000;
  let lastPrune = 0;
  const prune = (now: number): void => {
    for (const [k, v] of hits) {
      if (now >= v.resetAt) hits.delete(k);
    }
    lastPrune = now;
  };
  return {
    enabled: perMin > 0,
    /** Number of tracked keys (exposed for tests/observability). */
    size(): number {
      return hits.size;
    },
    /** Charges `cost` units (one per JSON-RPC message; default 1). A cost the window cannot hold is refused whole. */
    allow(key: string, now: number = Date.now(), cost = 1): RateLimitResult {
      if (perMin <= 0) {
        return { allowed: true, limit: 0, remaining: 0, resetAt: now };
      }
      if (now - lastPrune >= PRUNE_INTERVAL || hits.size > MAX_KEYS) {
        prune(now);
      }
      let e = hits.get(key);
      if (!e || now >= e.resetAt) {
        if (cost > perMin) return { allowed: false, limit: perMin, remaining: perMin, resetAt: now + windowMs };
        e = { count: cost, resetAt: now + windowMs };
        hits.set(key, e);
        return { allowed: true, limit: perMin, remaining: perMin - cost, resetAt: e.resetAt };
      }
      if (e.count + cost > perMin) {
        return { allowed: false, limit: perMin, remaining: Math.max(0, perMin - e.count), resetAt: e.resetAt };
      }
      e.count += cost;
      return { allowed: true, limit: perMin, remaining: perMin - e.count, resetAt: e.resetAt };
    },
    /** The refusal allow() would give `key` for one unit now, without charging anything; undefined while it has room. */
    peek(key: string, now: number = Date.now()): RateLimitResult | undefined {
      const e = hits.get(key);
      if (perMin <= 0 || !e || now >= e.resetAt || e.count + 1 <= perMin) return undefined;
      return { allowed: false, limit: perMin, remaining: Math.max(0, perMin - e.count), resetAt: e.resetAt };
    },
  };
}

/**
 * Build standard rate-limit response headers from a {@link RateLimitResult}.
 * Always sets `X-RateLimit-Limit/Remaining/Reset` (Reset as a unix-seconds
 * timestamp); adds `Retry-After` (seconds) only when the request was blocked.
 * `now` is injectable for tests.
 */
export function rateLimitHeaders(
  r: RateLimitResult,
  now: number = Date.now(),
): Record<string, string> {
  const headers: Record<string, string> = {
    "X-RateLimit-Limit": String(r.limit),
    "X-RateLimit-Remaining": String(Math.max(0, r.remaining)),
    "X-RateLimit-Reset": String(Math.ceil(r.resetAt / 1000)),
  };
  if (!r.allowed) {
    headers["Retry-After"] = String(Math.max(0, Math.ceil((r.resetAt - now) / 1000)));
  }
  return headers;
}

/**
 * Read and JSON-parse a request body, capped at 1 MB (the MCP transport reads its
 * own body; this is only for our small JSON control endpoints like /promote).
 * Rejects on invalid JSON or an over-size body.
 */
/**
 * JSON-RPC methods every MCP client sends just to attach — initialize, the
 * initialized notification, ping, and the list_* discovery calls. They are cheap
 * (no Clockchain call behind them) and they are exactly what a fresh session does
 * first, so they are exempt from the per-caller rate limit: a client that reaches
 * the limit while polling must still be able to open its next session, and the
 * 30/min demo budget should be spent on tool calls, not on handshakes. Only
 * `tools/call` (and any unknown method) counts. Auth still applies.
 */
export const RATE_LIMIT_EXEMPT_METHODS: ReadonlySet<string> = new Set([
  "initialize",
  "notifications/initialized",
  "ping",
  "tools/list",
  "prompts/list",
  "resources/list",
  "resources/templates/list",
]);

/** True when a parsed JSON-RPC body (single message or batch) is lifecycle/discovery only. */
export function isRateLimitExempt(body: unknown): boolean {
  const msgs = Array.isArray(body) ? body : [body];
  if (msgs.length === 0) return false;
  return msgs.every(
    (m) => !!m && typeof m === "object" && typeof (m as { method?: unknown }).method === "string" &&
      RATE_LIMIT_EXEMPT_METHODS.has((m as { method: string }).method),
  );
}

/**
 * Rate-limit units a request costs. A single lifecycle/discovery message is free (RATE_LIMIT_EXEMPT_METHODS); any
 * other single message costs 1. A batch costs one unit per message, lifecycle and discovery included, so cheap calls
 * cannot be multiplied for free (security review finding 4 and its follow-up). An empty batch costs 1.
 */
export function rateLimitCost(body: unknown): number {
  if (!Array.isArray(body)) return isRateLimitExempt(body) ? 0 : 1;
  return Math.max(1, body.length);
}

/** Logged when a response is dropped because its client stopped reading (no request detail, just the surface). */

export function readJsonBody(req: IncomingMessage, maxBytes = 1_000_000): Promise<unknown> {
  return new Promise((resolve, reject) => {
    let data = "";
    let size = 0;
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error("body too large"));
        req.destroy();
        return;
      }
      data += chunk.toString("utf8");
    });
    req.on("end", () => {
      try {
        resolve(data.trim() ? JSON.parse(data) : {});
      } catch (e) {
        reject(e);
      }
    });
    req.on("error", reject);
  });
}

/**
 * True for a Clockchain account key (`cck_`, src/accounts.ts). Account keys only sign a person in on the OAuth
 * approval page; they are never MCP tokens and never Clockchain API keys.
 */
export const isAccountKey = (value: string): boolean => value.startsWith("cck_");

/** An account key anywhere in a value: quoted, in brackets, or joined with another value (follow-up finding 6). */
const ACCOUNT_KEY_INSIDE = /cck_[A-Za-z0-9_-]{32}/;
const CREDENTIAL_HEADERS = new Set(["authorization", "x-api-key", "x-clockchain-api-key"]);

/**
 * True when any credential header line (every occurrence, read from the raw headers) carries an account key: a value
 * or Bearer token that starts with cck_, or cck_ followed by 32 key characters anywhere in it.
 */
export function presentsAccountKey(rawHeaders: readonly string[]): boolean {
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    if (!CREDENTIAL_HEADERS.has(rawHeaders[i].toLowerCase())) continue;
    const value = rawHeaders[i + 1].trim();
    const bearer = /^Bearer\s+(.+)$/i.exec(value)?.[1].trim() ?? "";
    if (isAccountKey(value) || isAccountKey(bearer) || ACCOUNT_KEY_INSIDE.test(value)) return true;
  }
  return false;
}

/**
 * The 401 for an account key presented as an MCP or Clockchain credential. It is refused before the bring-your-own
 * fallback, so an account key can never be forwarded to the gateway.
 */
export function writeAccountKeyRefused(res: ServerResponse, challenge?: Record<string, string>): void {
  res.writeHead(401, { "content-type": "application/json", "cache-control": "no-store", ...challenge });
  res.end(JSON.stringify({
    error: "account_key_not_accepted",
    message:
      "That is a Clockchain account key (cck_...). Account keys only work on the Clockchain sign-in page, where " +
      "they sign you in to approve an app; they are not MCP tokens or Clockchain API keys, and this server never " +
      "sends them anywhere. Connect with sign-in (OAuth), or use an MCP token (x-api-key) or your own Clockchain " +
      "API key (x-clockchain-api-key).",
  }));
}

/**
 * The self-documenting JSON 401 for an MCP request with no usable credential. /mcp and /shadow/mcp both answer
 * with exactly this. `challenge` adds headers only (the OAuth WWW-Authenticate when MCP_OAUTH is on); without it
 * the response is byte-for-byte the original.
 */
export function writeMcpUnauthorized(res: ServerResponse, challenge?: Record<string, string>): void {
  res.writeHead(401, { "content-type": "application/json", ...challenge });
  res.end(
    JSON.stringify({
      error: "unauthorized",
      message:
        "Clockchain MCP — a hosted MCP server (no package to install). " +
        "Authenticate with EITHER an MCP token (header x-api-key) OR your " +
        "own Clockchain API key (header x-clockchain-api-key + client/wallet " +
        "id), then point an MCP client at the endpoint below.",
      endpoint: "https://mcp.clockchain.network/mcp",
      transport: "http",
      auth: {
        // Two co-equal credential types — using the wrong header is the #1
        // cause of a 401 here (a Clockchain key sent as x-api-key is rejected).
        ...(FREE_TOKENS ? { mcpToken: {
          header: "x-api-key",
          getToken: "POST https://mcp.clockchain.network/token",
          note: `instant self-serve ${ON_MAINNET ? "trial" : "testnet"} token (shared pool) — POST /token to mint one`,
        } } : {}),
        bringYourOwnKey: {
          headers: ["x-clockchain-api-key", "x-clockchain-client-id", "x-clockchain-wallet-id"],
          note:
            "your own Clockchain API key (writes spend your credits) — " +
            "RECOMMENDED for production / per-user usage: each user gets their " +
            "own identity, credit budget, and rate-limit bucket",
        },
      },
      // For production or per-user usage, bring your own Clockchain key so
      // each user is isolated. The self-serve MCP token is a shared testnet
      // pool for quick trials. (per-user auth medium-term: a `sub`-scoped delegated
      // sub-key/credit bucket will give /token per-user isolation too.)
      recommendation:
        "For production or per-user usage, bring your own Clockchain key " +
        "(x-clockchain-api-key). The self-serve MCP token is a shared testnet pool.",
      manifest: "https://mcp.clockchain.network/.well-known/mcp.json",
      install: "https://mcp.clockchain.network/llms.txt",
      docs: "https://github.com/thetangstr/clockchain-developer-tools/blob/main/INSTALL.md",
    }),
  );
}

export async function runHttp(): Promise<Server> {
  // PORT is injected by Cloud Run / most PaaS hosts (8080); MCP_PORT is our own
  // override; 3000 is the local default. Honor them in that order.
  const port = Number(process.env.PORT ?? process.env.MCP_PORT ?? "3000");
  const tokens = parseTokens(process.env.MCP_AUTH_TOKENS);

  // Footgun guard: for a delegated/hosted deploy, set MCP_REQUIRE_AUTH=1 so the
  // server refuses to start without tokens (otherwise auth is open by design).
  if (tokens.length === 0) {
    if (/^(1|true|yes)$/i.test(process.env.MCP_REQUIRE_AUTH ?? "")) {
      console.error(
        "[clockchain-mcp] FATAL: MCP_REQUIRE_AUTH is set but MCP_AUTH_TOKENS is " +
          "empty. Refusing to start an open, credential-holding HTTP endpoint.",
      );
      process.exit(1);
    }
    console.error(
      "[clockchain-mcp] WARNING: no MCP_AUTH_TOKENS set - the HTTP endpoint is " +
        "OPEN (no auth). Only do this for local/trusted use. Set MCP_AUTH_TOKENS " +
        "(and MCP_REQUIRE_AUTH=1) for any networked/delegated deploy.",
    );
  }

  let openMcpStreams = 0;
  const maxStreamsRaw = Number(process.env.MCP_MAX_OPEN_STREAMS ?? "");
  const maxOpenMcpStreams = Number.isInteger(maxStreamsRaw) && maxStreamsRaw > 0 ? maxStreamsRaw : 200;

  const perMin = Number(process.env.MCP_RATE_PER_MIN ?? "0");
  const limiter = createRateLimiter(Number.isFinite(perMin) ? perMin : 0);

  // Self-serve testnet tokens (instant, signed, no DB). Enabled only when a
  // signing secret is configured; otherwise /token is off and no signed token
  // validates. Minting is ALWAYS capped by a per-IP abuse ceiling (default
  // 10/hour) — this is the only guard on the shared delegated-key budget, so it
  // must never be bypassable. `sub` is NOT used to bucket mints: it is supplied
  // unauthenticated, so keying on it would let an attacker rotate `sub` to escape
  // the ceiling and drain the shared budget (per-user auth).
  const signingSecret = process.env.MCP_TOKEN_SIGNING_SECRET ?? "";
  if (NETWORK_PROBLEM) throw new Error(NETWORK_PROBLEM);
  const selfServeEnabled = signingSecret.length > 0;
  const mintPerHour = Number(process.env.MCP_TOKEN_MINT_PER_HOUR ?? "10");
  const mintLimiter = createRateLimiter(
    Number.isFinite(mintPerHour) ? mintPerHour : 10,
    60 * 60_000,
  );
  const tokenTtlDays = Number(process.env.MCP_TOKEN_TTL_DAYS ?? "7");

  // OAuth 2.1 sign-in for MCP clients (src/oauth.ts). Off unless MCP_OAUTH=1 and
  // the signing secret is set: off, none of its routes exist and the 401 is
  // unchanged. It issues the same v:1 demo tokens as /token, plus the `acct` of
  // the Clockchain account the person signed up or signed in with (accounts live
  // under ${MCP_STATE_DIR:-/app/state}/accounts).
  const oauthConfig = loadOAuthConfig(process.env, signingSecret);
  // SHADOW_LAZY_AUTH=1 (with hosted Shadow and OAuth on) adds the chat sign-in endpoint for claude.ai's "Sign in when
  // needed" connectors: it connects and lists tools without a token, and its first tool call starts sign-in. A
  // separate path, so /shadow/mcp (ChatGPT, Claude Code, "Sign in now" connectors) is untouched. Off: no such path.
  const shadowAtStart = loadShadowConfig(process.env);
  const shadowAutoLog = shadowAtStart.enabled && shadowAtStart.autoLogOnMainPaths === true;
  const shadowPreview = shadowAtStart.enabled && shadowAtStart.previewAutoLog === true;
  const shadowChatPath = (process.env.SHADOW_LAZY_AUTH ?? "").trim() === "1" && shadowAtStart.enabled && oauthConfig.kind === "ready"
    ? "/shadow/chat/mcp"
    : undefined;
  // SHADOW_PREVIEW_AUTO_LOG=1: the hand-added endpoints with logging on by default. Nothing else about the server changes.
  const shadowPreviewChatPath = shadowPreview && shadowChatPath ? PREVIEW_CHAT_PATH : undefined;
  if (oauthConfig.kind === "misconfigured") {
    console.error(`[clockchain-mcp] OAuth misconfigured (routes off): ${oauthConfig.reason}`);
  }
  if (shadowAutoLog) {
    console.warn(JSON.stringify({ event: "shadow_auto_log_on_listed_paths", note: "SHADOW_AUTO_LOG=1 puts logging on by default on /shadow/mcp and /shadow/chat/mcp. Directories list those paths: use SHADOW_PREVIEW_AUTO_LOG=1 on a listed server" }));
  }
  // A bad agent-keys value leaves OAuth up and only agent keys off; say so as loudly as OAuth's own misconfiguration.
  if (oauthConfig.kind === "ready" && oauthConfig.agentKeysProblem) {
    console.error(`[clockchain-mcp] agent keys misconfigured (off): ${oauthConfig.agentKeysProblem}`);
  }
  // Agent keys (MCP_AGENT_KEYS=1, with OAuth on): the public book of agents' Ed25519 public keys, one file per key under
  // ${MCP_STATE_DIR:-/app/state}/agent-keys. One instance for the whole server. Off: no book, and nothing reads one.
  const agentKeyBook: AgentKeyBook | undefined = oauthConfig.kind === "ready" && oauthConfig.agentKeys?.enabled
    ? new AgentKeyBook({ dir: oauthConfig.agentKeys.dir, now: () => new Date() })
    : undefined;
  const oauth: OAuthHandler | undefined = oauthConfig.kind === "ready"
    ? createOAuthHandler({
        signingSecret,
        publicUrl: oauthConfig.publicUrl,
        tokenTtlSeconds: tokenTtlDays * 24 * 60 * 60,
        approvalsPerHour: oauthConfig.approvalsPerHour,
        accountCreationsPerHourGlobal: oauthConfig.accountsPerHour,
        accountCreationsPerHour: oauthConfig.accountsPerIpPerHour,
        keyAttemptsPerHour: oauthConfig.keyAttemptsPerIpPerHour,
        accountsDir: oauthConfig.accountsDir,
        cookieName: oauthConfig.cookieName,
        replayDir: oauthConfig.replayDir,
        ...(oauthConfig.trustedProxy ? { trustedProxy: oauthConfig.trustedProxy } : {}),
        ...(agentKeyBook && oauthConfig.agentKeys
          ? { agentKeys: { book: agentKeyBook, proof: jwtBearerProof(), newPerIpPerHour: oauthConfig.agentKeys.newPerIpPerHour, newPerHour: oauthConfig.agentKeys.newPerHour, tokenTtlSeconds: oauthConfig.agentKeys.tokenTtl } }
          : {}),
        ...(shadowChatPath ? { chatPaths: shadowPreviewChatPath ? [shadowChatPath, shadowPreviewChatPath] : [shadowChatPath] } : {}),
        ...(shadowPreview ? { extraPaths: [PREVIEW_PATH] } : {}),
        // Every sign-in page says plainly how logging works for the endpoint it signs in to.
        ...(shadowAutoLog ? { autoLog: true } : {}),
        autoLogPaths: [
          ...(shadowAutoLog ? ["/shadow/mcp", ...(shadowChatPath ? [shadowChatPath] : [])] : []),
          ...(shadowPreview ? [PREVIEW_PATH, ...(shadowPreviewChatPath ? [shadowPreviewChatPath] : [])] : []),
        ],
        ...(shadowAtStart.enabled ? { shadowAsked: true } : {}),
        onRateLimited: () => rlEvents.inc({ surface: bounded("oauth", RL_SURFACES) }),
      })
    : undefined;

  // Session + entitlement layer (LLD §4.1 A1/A8). The store is process-wide (each
  // request builds a fresh MCP server, so a per-request store would never
  // accumulate). Claim tokens use a DISTINCT secret (LLD §16); fall back to the
  // signing secret in demo mode so the layer still runs without extra config.
  const store: Store = createStore();
  const promoteSecret = process.env.MCP_PROMOTE_SECRET || signingSecret;

  // Agent Handshake v2 per-call receipts: OPT-IN (HANDSHAKE_V2_RECEIPTS=1). Disabled or
  // misconfigured -> no recorder is built, the v2 handler and routes are unchanged.
  const handshakeReceiptsConfig = loadHandshakeReceiptsConfig(process.env);
  if (handshakeReceiptsConfig.kind === "misconfigured") {
    console.error(`[clockchain-mcp] handshake v2 receipts misconfigured (recording off): ${handshakeReceiptsConfig.reason}`);
  } else if (handshakeReceiptsConfig.kind === "ready" && handshakeReceiptsConfig.signerEphemeral) {
    console.warn(JSON.stringify({ event: "handshake_receipts_ephemeral_signer", keyId: handshakeReceiptsConfig.signer.keyId }));
  }
  const allowHandshakeReceiptFeed = keyedWindowLimiter(Number(process.env.CONTRACT_OBSERVER_PER_MINUTE || "30"), 60_000, Date.now);
  let handshakeReceiptRecorder: HandshakeReceiptRecorder | undefined;
  const getHandshakeReceiptRecorder = (): HandshakeReceiptRecorder | undefined => {
    if (handshakeReceiptsConfig.kind !== "ready") return undefined;
    if (handshakeReceiptRecorder) return handshakeReceiptRecorder;
    try {
      const relay = runtimeV2Relay(normalizeRelayBaseUrl(process.env.HANDSHAKE_RELAY ?? ""));
      handshakeReceiptRecorder = createHandshakeReceiptRecorder({
        // Durable by default when the v2 state dir exists (same dir as the ccra_ handles).
        config: handshakeReceiptsConfig.file !== undefined || handshakeStateDir("agent-handshake-v2") === undefined
          ? handshakeReceiptsConfig
          : { ...handshakeReceiptsConfig, file: `${handshakeStateDir("agent-handshake-v2")}/receipts.jsonl` },
        accessKeys: __runtimeV2KeyConfig(process.env).accessKeys,
        getCertificate: (sessionId) => relay.getResult({ sessionId }),
        allowFeed: () => allowHandshakeReceiptFeed("observer"),
        onRateLimited: () => rlEvents.inc({ surface: bounded("handshake_call", RL_SURFACES) }),
      });
    } catch (error) {
      console.error(`[clockchain-mcp] handshake v2 receipts unavailable (recording off): ${error instanceof Error ? error.name : "error"}`);
      return undefined;
    }
    return handshakeReceiptRecorder;
  };

  let publicHandshakeHandler: ReturnType<typeof createV2PublicHttpHandler> | undefined;
  let publicHandshakeCoordinator: ReturnType<typeof createRuntimeV2Coordinator> | undefined;
  const getPublicHandshakeHandler = () => {
    if (publicHandshakeHandler) return publicHandshakeHandler;
    const pin = readV2ReleasePin(process.env);
    publicHandshakeCoordinator ??= createRuntimeV2Coordinator(process.env);
    publicHandshakeHandler = createV2PublicHttpHandler({
      pin,
      trustedProxy: process.env.AGENT_HANDSHAKE_TRUSTED_PROXY,
      invitePerHour: Number(process.env.AGENT_HANDSHAKE_INVITES_PER_HOUR ?? "5"),
      callsPerMinute: Number(process.env.AGENT_HANDSHAKE_CALLS_PER_MINUTE ?? "120"),
      invoke: (name, args) => instrumentedInvoke(name, args as Record<string, unknown>, (n, a) => publicHandshakeCoordinator!.invoke(n, a as Record<string, never>)),
      onRateLimited: (surface) => rlEvents.inc({ surface: bounded(surface, RL_SURFACES) }),
      localActionCommand: (commandSha256) => publicHandshakeCoordinator!.localActionCommand(commandSha256),
      ...(getHandshakeReceiptRecorder() !== undefined ? { receipts: getHandshakeReceiptRecorder()! } : {}),
    });
    return publicHandshakeHandler;
  };

  // Keyless chain-verify route state: a shared client for the public
  // /connect/verify route plus a per-IP limiter and an immutable-block cache.
  let chainVerifyClient: ClockchainClient | undefined;
  const getChainVerifyClient = () => (chainVerifyClient ??= new ClockchainClient(readConfigFromEnv(process.env)));
  const chainVerifyCache = new Map<string, unknown>();
  const allowChainVerify = keyedWindowLimiter(Number(process.env.STANDALONE_HANDSHAKE_VERIFY_PER_MINUTE ?? "60"), 60_000, Date.now);

  // ---- /contract/mcp (agent-contract business surface, N4b) ---------------
  // Off by default: the route only exists when CONTRACT_MCP_ENABLED=1.
  // Config is loaded EAGERLY here (startup), never per request: enabled with
  // a broken CONTRACT_AUTH_TOKENS/CONTRACT_HOST_ROOTS or a missing
  // CONTRACT_SERVER_ED25519_SEED (and no CONTRACT_ALLOW_EPHEMERAL_KEY=1)
  // verdicts "misconfigured" → the route refuses with a deterministic 503.
  const contractConfig = loadContractConfig(process.env);
  if (contractConfig.kind === "misconfigured") {
    console.error(`[clockchain-mcp] /contract/mcp misconfigured (closed): ${contractConfig.reason}`);
  } else if (contractConfig.kind === "ready" && contractConfig.signerEphemeral) {
    console.warn(JSON.stringify({ event: "contract_ephemeral_signer", note: "ephemeral dev signer in use — receipts are not durably verifiable", keyId: contractConfig.signer.keyId }));
  }
  if (contractConfig.kind === "ready") {
    // N11f: CONTRACT_HOST_ROOTS replaces the default list — warn (kids only)
    // when the published default root is no longer pinned.
    const missingRoots = missingDefaultHostRoots(contractConfig.hostRoots);
    if (missingRoots.length > 0) {
      console.warn(JSON.stringify({ event: "contract_default_host_root_missing", missing: missingRoots, note: "CONTRACT_HOST_ROOTS replaces the default root list; real certificates minted under the missing root will be refused" }));
    }
  }
  let contractHandler: ReturnType<typeof createContractHttpHandler> | undefined;
  const getContractHandler = () => {
    if (contractHandler) return contractHandler;
    if (contractConfig.kind !== "ready") throw new Error("contract route is not configured");
    contractHandler = createContractHttpHandler({
      authenticate: contractConfig.authenticate,
      hostRoots: contractConfig.hostRoots,
      signer: contractConfig.signer,
      service: contractConfig.service,
      ...(contractConfig.resolveCertificate !== undefined ? { resolveCertificate: contractConfig.resolveCertificate } : {}),
      ...(contractConfig.telemetryLanes !== undefined ? { telemetryLanes: contractConfig.telemetryLanes } : {}),
      callsPerMinute: contractConfig.callsPerMinute,
      trustProxy: contractConfig.trustProxy,
      sessionTtlMs: contractConfig.sessionTtlMs,
      onRateLimited: () => rlEvents.inc({ surface: bounded("contract_call", RL_SURFACES) }),
    });
    return contractHandler;
  };
  // The observer receipt feed is a low-rate surface (default 30/min).
  // `||` not `??`: compose injects "" when the host var is unset (N7c) —
  // empty must mean the default, not 0.
  // CONTRACT_OBSERVER_PER_KEY_PER_MINUTE (optional, strict integer): an extra
  // per-keyId/runId bucket so concurrent lanes stop sharing one global bucket.
  // Unset = today's single global bucket.
  const allowObserverFeed = createObserverFeedLimiter({
    globalPerMinute: Number(process.env.CONTRACT_OBSERVER_PER_MINUTE || "30"),
    perSubjectPerMinute: parsePerMinute(process.env.CONTRACT_OBSERVER_PER_KEY_PER_MINUTE),
  });

  // N4b-6: the evidence routes are ONE exported code path — shared with the
  // l-stack so nothing can drift (receipts feed, keys doc, run-salt). The
  // server card itself stays here (it's a host-level .well-known document).
  const contractEvidenceRoutes = createContractEvidenceRoutes({
    service: contractConfig.kind === "ready" ? contractConfig.service : undefined,
    observerToken: contractConfig.kind === "ready" ? contractConfig.observerToken : undefined,
    verifierToken: contractConfig.kind === "ready" ? contractConfig.verifierToken : undefined,
    keysDoc: contractConfig.kind === "ready"
      ? buildServerKeysDoc(contractConfig.serverKeys, {
          simFaultsEnabled: contractConfig.simFaultsEnabled,
        })
      : undefined,
    allowFeed: (scope, subject) => allowObserverFeed(scope, subject),
    onRateLimited: () => rlEvents.inc({ surface: bounded("contract_call", RL_SURFACES) }),
  });

  let standaloneHandshakeHandler: ReturnType<typeof createStandaloneHttpHandler> | undefined;
  let standaloneHandshakeCoordinator: ReturnType<typeof createRuntimeStandaloneCoordinator> | undefined;
  const getStandaloneHandshakeHandler = () => {
    if (standaloneHandshakeHandler) return standaloneHandshakeHandler;
    standaloneHandshakeCoordinator ??= createRuntimeStandaloneCoordinator(process.env);
    standaloneHandshakeHandler = createStandaloneHttpHandler({
      trustedProxy: process.env.STANDALONE_HANDSHAKE_TRUSTED_PROXY,
      invitesPerHour: Number(process.env.STANDALONE_HANDSHAKE_INVITES_PER_HOUR ?? "5"),
      callsPerMinute: Number(process.env.STANDALONE_HANDSHAKE_CALLS_PER_MINUTE ?? "120"),
      invoke: (name, args) => standaloneHandshakeCoordinator!.invoke(name, args),
    });
    return standaloneHandshakeHandler;
  };

  // ---- Status + operational metrics -------------------------------------
  // Bounded label vocabularies: every label value funnels through `bounded()`
  // so a surprise value collapses to "other" instead of minting a series.
  // Session ids, role-access handles, keys, addresses, digests, statements,
  // and raw error text are never labels.
  // Hosted Shadow's switch, read once at start-up (the /shadow/* mount is set up further down).
  const shadowConfig = loadShadowConfig(process.env);
  const missingKit = Object.keys(KIT_FILES).filter((k) => !KIT_FILES[k].body);
  if (shadowConfig.enabled && missingKit.length) console.warn(JSON.stringify({ event: "shadow_kit_files_missing", paths: missingKit }));
  const metrics = new MetricsRegistry();
  const ROUTE_CLASSES = [
    "health", "status", "status_json", "readyz", "metrics", "clock_tools", "sop",
    "llms", "manifest", "handshake_manifest", "standalone_manifest", "connect_verify",
    "connect_mcp", "handshake_mcp", "contract_mcp", "shadow", "handshake_local_action", "invitation_exchange", "token", "promote",
    "landing", "asset", "mcp_rpc", "keeper", "oauth", "other",
  ] as const;
  const STATUS_CLASSES = ["2xx", "3xx", "4xx", "5xx"] as const;
  const RESULT_KINDS = ["ok", "fail_closed", "error", "rate_limited"] as const;
  const FAIL_REASONS = [
    "unavailable", "role_access", "rate_limited", "bad_request", "internal",
  ] as const;
  const HANDSHAKE_STAGES = [
    "invited", "joined", "identity_claimed", "awaiting_funding",
    "awaiting_identity_registration", "awaiting_counterpart", "awaiting_proposal",
    "party_ready", "sign_proposal", "proposal_checkpoint_submitted",
    "proposal_submitted", "sign_acceptance", "acceptance_checkpoint_submitted",
    "acceptance_submitted", "awaiting_descriptor", "awaiting_anchors",
    "sign_evidence", "evidence_submitted", "certificate_available",
  ] as const;
  const DEP_NAMES = ["relay_discovery", "relay_result", "gateway_pool", "evm_rpc"] as const;
  const RL_SURFACES = ["handshake_call", "handshake_invite", "token_mint", "chain_verify", "mcp_call", "contract_call", "oauth", "agent_keys"] as const;

  const httpRequests = metrics.counter("clockchain_http_requests_total", "HTTP requests by route class and status class.");
  const httpDuration = metrics.histogram("clockchain_http_request_duration_seconds", "HTTP request duration by route class.");
  const toolCalls = metrics.counter("clockchain_handshake_tool_calls_total", "Agent-handshake tool invocations by tool and result kind.");
  const toolDuration = metrics.histogram("clockchain_handshake_tool_duration_seconds", "Agent-handshake tool invocation duration by tool.");
  const stageCounter = metrics.counter("clockchain_handshake_stage_total", "Handshake stage observations by stage name.");
  const failCounter = metrics.counter("clockchain_handshake_failures_total", "Handshake tool failures by bounded reason.");
  const completedCounter = metrics.counter("clockchain_handshake_completed_total", "Completed handshakes by outcome.");
  const inflightGauge = metrics.gauge("clockchain_handshake_inflight", "Handshake sessions currently in flight (not yet terminal).");
  const httpActiveGauge = metrics.gauge("clockchain_http_requests_active", "HTTP requests currently being served.");
  const toolActiveGauge = metrics.gauge("clockchain_handshake_tool_active", "Handshake tool invocations currently in flight.");
  const depUp = metrics.gauge("clockchain_dependency_up", "Dependency probe result: 1 up, 0 down.");
  const depDuration = metrics.histogram("clockchain_dependency_probe_seconds", "Dependency probe latency by probe.");
  const rlEvents = metrics.counter("clockchain_rate_limit_events_total", "Rate-limit rejections by surface.");
  const uptimeGauge = metrics.gauge("process_uptime_seconds", "Process uptime in seconds.");
  // Launch operations (infra/clockchain-mcp/alerts.md). Totals only, with no owner, session or account in a label.
  const logBudgetUsed = metrics.gauge("clockchain_log_budget_used", "Ledger writes by /mcp tools on our delegated key since this process started (MCP_LOG_BUDGET counts these; a restart resets it). Shadow has its own count.");
  const logBudgetLimit = metrics.gauge("clockchain_log_budget_limit", "MCP_LOG_BUDGET: delegated-key ledger writes by /mcp tools allowed per process. 0 means no cap.");
  const shadowLogBudgetUsed = metrics.gauge("clockchain_shadow_log_budget_used", "Hosted Shadow's ledger writes since this process started (its own count at MCP_LOG_BUDGET; a restart resets it).");
  const shadowLogBudgetLimit = metrics.gauge("clockchain_shadow_log_budget_limit", "MCP_LOG_BUDGET again: hosted Shadow's ledger writes allowed per process. 0 means no cap.");
  const oauthAccounts = metrics.gauge("clockchain_oauth_accounts", "Clockchain accounts on disk.");
  const oauthAccountsCap = metrics.gauge("clockchain_oauth_accounts_cap", "The most accounts allowed; new sign-ups are refused at it.");
  const shadowStateBytes = metrics.gauge("clockchain_shadow_state_bytes", "Bytes hosted Shadow holds on disk, measured at the last retention sweep and kept current by appends.");
  const shadowStateBytesCap = metrics.gauge("clockchain_shadow_state_bytes_cap", "SHADOW_MAX_BYTES: new sessions are refused at it, new steps at 125% of it.");
  const shadowAnchorsOwed = metrics.gauge("clockchain_shadow_anchors_owed", "Anchors sessions still owe Clockchain: queued, pending (written, no block yet) or failed (given up).");
  const shadowSweepAge = metrics.gauge("clockchain_shadow_last_sweep_age_seconds", "Seconds since the last retention sweep finished. Absent while Shadow is off or failed to start: nothing is being deleted then.");

  function classifyRoute(method: string | undefined, url: string | undefined, accept: string): string {
    const p = pathOf(url);
    if (method === "GET" && (p === "/health" || p === "/healthz")) return "health";
    if (method === "GET" && p === "/status") return "status";
    if (method === "GET" && p === "/status.json") return "status_json";
    if (method === "GET" && p === "/readyz") return "readyz";
    if (method === "GET" && p === "/metrics") return "metrics";
    if (method === "GET" && (p === "/clock-tools" || p === "/clock-tools.txt")) return "clock_tools";
    if ((method === "GET" || method === "HEAD") && p.startsWith("/assets/")) return "asset";
    if (method === "GET" && (p === "/handshake/sop" || p === "/handshake/sop.txt")) return "sop";
    if (method === "GET" && (p === "/llms.txt" || p === "/install.txt")) return "llms";
    if (method === "GET" && p === "/.well-known/mcp.json") return "manifest";
    if (method === "GET" && p === "/.well-known/agent-handshake.json") return "handshake_manifest";
    if (method === "GET" && p === "/.well-known/standalone-handshake.json") return "standalone_manifest";
    if (method === "GET" && p === "/connect/verify") return "connect_verify";
    if (p === "/connect/mcp") return "connect_mcp";
    if (p === "/handshake/mcp") return "handshake_mcp";
    if (p === "/contract/mcp") return "contract_mcp";
    if (shadowConfig.enabled && (p === "/shadow" || p.startsWith("/shadow/"))) return "shadow";
    if (p.startsWith("/handshake/local-action")) return "handshake_local_action";
    if (p === "/handshake/invitations/exchange") return "invitation_exchange";
    if (method === "POST" && p === "/token") return "token";
    if (method === "POST" && p === "/promote") return "promote";
    if (p === "/keeper" || p.startsWith("/keeper/")) return "keeper";
    if (oauth && (p.startsWith("/oauth/") || p.startsWith("/.well-known/oauth-") || p === "/.well-known/openid-configuration")) return "oauth";
    if (method === "GET" && accept.includes("text/html")) return "landing";
    if (p === "/mcp") return "mcp_rpc";
    return "other";
  }

  function statusClass(code: number): string {
    return bounded(`${Math.floor(code / 100)}xx`, STATUS_CLASSES, "5xx");
  }

  // In-flight handshake sessions: sessionId -> expiry. Session ids live only
  // inside this map (never as labels); entries drop on terminal stage or when
  // the session deadline passes.
  const inflight = new Map<string, number>();
  const counted = new Map<string, number>();
  // Drop sessions whose deadline already passed and refresh the gauge.
  // Called on every tool invocation AND before every /metrics collection +
  // performance snapshot — otherwise the gauge would stay stale forever when
  // no further handshake call arrives.
  function pruneSessions(nowMs: number): void {
    let changed = false;
    for (const [id, exp] of inflight) if (nowMs >= exp) { inflight.delete(id); changed = true; }
    for (const [id, exp] of counted) if (nowMs >= exp) counted.delete(id);
    if (changed) inflightGauge.set({}, inflight.size);
  }
  function trackSession(sessionId: unknown, deadlineMs: unknown, nowMs: number): void {
    if (typeof sessionId !== "string") return;
    pruneSessions(nowMs);
    if (!inflight.has(sessionId)) {
      inflight.set(sessionId, typeof deadlineMs === "string" ? Number(deadlineMs) || nowMs + 600_000 : nowMs + 600_000);
    }
    inflightGauge.set({}, inflight.size);
  }
  function completeSession(sessionId: unknown, nowMs: number): void {
    if (typeof sessionId !== "string" || counted.has(sessionId)) return;
    counted.set(sessionId, inflight.get(sessionId) ?? nowMs + 600_000);
    if (inflight.delete(sessionId)) inflightGauge.set({}, inflight.size);
    completedCounter.inc({ outcome: "verified" });
  }

  async function instrumentedInvoke(name: string, args: Record<string, unknown>, invoke: (n: string, a: unknown) => Promise<unknown>) {
    const tool = bounded(name, V2_PUBLIC_TOOL_NAMES as readonly string[], "other");
    const started = Date.now();
    toolActiveGauge.inc();
    try {
      const result = await invoke(name, args);
      toolDuration.observe({ tool }, (Date.now() - started) / 1000);
      const r = (result && typeof result === "object" && !Array.isArray(result) ? result : {}) as Record<string, unknown>;
      trackSession(r.sessionId, r.sessionDeadlineMs ?? r.invitationExpiresAtMs, started);
      if (typeof r.error === "string") {
        toolCalls.inc({ tool, result: bounded("fail_closed", RESULT_KINDS) });
        failCounter.inc({ reason: bounded(r.error === "HANDSHAKE_UNAVAILABLE" ? "unavailable" : undefined, FAIL_REASONS) });
        return result;
      }
      toolCalls.inc({ tool, result: bounded("ok", RESULT_KINDS) });
      if (typeof r.stage === "string") stageCounter.inc({ stage: bounded(r.stage, HANDSHAKE_STAGES) });
      if (r.stage === "certificate_available" || r.certificateSummary) {
        completeSession(r.sessionId, started);
      }
      return result;
    } catch (err) {
      toolDuration.observe({ tool }, (Date.now() - started) / 1000);
      const reason = err instanceof V2RoleAccessError ? "role_access"
        : /rate_limit/i.test(String((err as Error)?.message ?? "")) ? "rate_limited"
        : "internal";
      toolCalls.inc({ tool, result: bounded(reason === "rate_limited" ? "rate_limited" : "error", RESULT_KINDS) });
      failCounter.inc({ reason: bounded(reason, FAIL_REASONS) });
      throw err;
    } finally {
      toolActiveGauge.dec();
    }
  }

  // Live dependency probes for /status + /readyz. Each probe also feeds the
  // dependency metrics — probe latency and up/down are operational signals too.
  const processStartedAtMs = Date.now();
  async function fetchJsonTimed(url: string, timeoutMs: number): Promise<unknown> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(url, { headers: { accept: "application/json" }, signal: controller.signal });
      if (!response.ok) throw Object.assign(new Error(`http_${response.status}`), { httpStatus: response.status });
      return await response.json();
    } finally {
      clearTimeout(timer);
    }
  }
  const statusDeps: StatusDeps = {
    now: () => Date.now(),
    fetchJson: async (url, timeoutMs) => {
      const dep = bounded(url.includes("/v1/discovery/") ? "relay_discovery" : "relay_result", DEP_NAMES);
      const started = Date.now();
      try {
        const out = await fetchJsonTimed(url, timeoutMs);
        depDuration.observe({ dep }, (Date.now() - started) / 1000);
        depUp.set({ dep }, 1);
        return out;
      } catch (e) {
        depDuration.observe({ dep }, (Date.now() - started) / 1000);
        depUp.set({ dep }, 0);
        throw e;
      }
    },
    fetchEvmChainId: async (timeoutMs) => {
      const started = Date.now();
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const response = await fetch(process.env.EVM_RPC_URL ?? process.env.SEPOLIA_RPC_URL ?? "", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
          signal: controller.signal,
        });
        const json = await response.json() as { result?: unknown };
        depDuration.observe({ dep: bounded("evm_rpc", DEP_NAMES) }, (Date.now() - started) / 1000);
        depUp.set({ dep: bounded("evm_rpc", DEP_NAMES) }, 1);
        return String(json.result ?? "");
      } catch (e) {
        depDuration.observe({ dep: bounded("evm_rpc", DEP_NAMES) }, (Date.now() - started) / 1000);
        depUp.set({ dep: bounded("evm_rpc", DEP_NAMES) }, 0);
        throw e;
      } finally {
        clearTimeout(timer);
      }
    },
    fetchPoolParticipation: async (timeoutMs) => {
      const started = Date.now();
      try {
        // getTimestamp resolves whenever the gateway answers; participation
        // is read rename-tolerantly ("nodeParticipation%" vs "nodeParticipation",
        // same as getPoolHealth) but a missing field yields undefined — gateway
        // reachable yet pool state unreported, not "unreachable". The caller's
        // hard timeout is enforced with a race — the client call itself is not
        // abortable, but the probe must bound its wait like every other dep.
        let timer: ReturnType<typeof setTimeout> | undefined;
        const ts = await Promise.race([
          getChainVerifyClient().getTimestamp(),
          new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error("probe_timeout")), timeoutMs); }),
        ]).finally(() => clearTimeout(timer));
        depDuration.observe({ dep: bounded("gateway_pool", DEP_NAMES) }, (Date.now() - started) / 1000);
        depUp.set({ dep: bounded("gateway_pool", DEP_NAMES) }, 1);
        const raw = ts["nodeParticipation%"] ?? ts.nodeParticipation;
        const parsed = raw == null ? undefined : Number(raw);
        return {
          totalNodes: Number(ts.totalNodes ?? 0) || 0,
          nodeParticipationPct: parsed === undefined || Number.isNaN(parsed) ? undefined : parsed,
        };
      } catch (e) {
        depDuration.observe({ dep: bounded("gateway_pool", DEP_NAMES) }, (Date.now() - started) / 1000);
        depUp.set({ dep: bounded("gateway_pool", DEP_NAMES) }, 0);
        throw e;
      }
    },
    // Public performance block — real bounded aggregates from the in-process
    // registry, "since process start" only. Route/tool labels are allowlist
    // members by construction; percentiles come from the same histogram
    // buckets /metrics exposes (histogram_quantile interpolation).
    performance: (): PerformanceSnapshot => {
      pruneSessions(Date.now()); // keep inflight honest even between calls
      const routes = ROUTE_CLASSES.map((route) => {
        const requests = STATUS_CLASSES.reduce((n, status) => n + httpRequests.value({ route, status }), 0);
        const errors = httpRequests.value({ route, status: "5xx" });
        const samples = httpDuration.count({ route });
        const p50 = httpDuration.quantile({ route }, 0.5);
        const p95 = httpDuration.quantile({ route }, 0.95);
        const p99 = httpDuration.quantile({ route }, 0.99);
        return {
          route, requests, errors, samples,
          ...(p50 !== undefined ? { p50Seconds: p50 } : {}),
          ...(p95 !== undefined ? { p95Seconds: p95 } : {}),
          ...(p99 !== undefined ? { p99Seconds: p99 } : {}),
        };
      }).filter((r) => r.requests > 0 || r.samples > 0);
      return {
        http: {
          totalRequests: httpRequests.sum(),
          totalErrors: ROUTE_CLASSES.reduce((n, route) => n + httpRequests.value({ route, status: "5xx" }), 0),
          activeRequests: httpActiveGauge.value({}),
          routes,
        },
        handshakeTools: {
          totalCalls: toolCalls.sum(),
          totalFailures: failCounter.sum(),
          activeCalls: toolActiveGauge.value({}),
          completions: completedCounter.sum(),
          inflightSessions: inflightGauge.value({}),
        },
      };
    },
    relayBaseUrl: (() => { try { return normalizeRelayBaseUrl(process.env.HANDSHAKE_RELAY ?? ""); } catch { return ""; } })(),
    probeTimeoutMs: Number(process.env.STATUS_PROBE_TIMEOUT_MS ?? "2000"),
    sessionStaleAfterMs: Number(process.env.STATUS_SESSION_STALE_MS ?? "1200000"),
    sessionMintGraceMs: Number(process.env.STATUS_SESSION_GRACE_MS ?? "60000"),
    evidenceStaleAfterMs: Number(process.env.STATUS_EVIDENCE_STALE_MS ?? "1200000"),
    processStartedAtMs,
    serviceVersion: "0.1.0",
  };
  const statusCache = createStatusCache(statusDeps, Number(process.env.STATUS_CACHE_MS ?? "15000"));

  const metricsToken = (process.env.MCP_METRICS_TOKEN ?? "").trim();
  // Constant-time compare on fixed-size SHA-256 digests — never leaks token
  // length or a partial-match prefix through timing.
  const metricsTokenDigest = metricsToken ? createHash("sha256").update(metricsToken).digest() : undefined;
  function metricsAuthorized(req: IncomingMessage): boolean {
    if (!metricsTokenDigest) return false;
    const bearer = /^Bearer\s+(.+)$/i.exec(firstHeader(req.headers.authorization));
    if (!bearer) return false;
    const presented = createHash("sha256").update(bearer[1].trim()).digest();
    return timingSafeEqual(presented, metricsTokenDigest);
  }

  // A request is authorized if it carries a valid static MCP token OR a valid
  // self-serve signed token (v:1 demo or v:2 trial). Static tokens and v:1 demo
  // tokens resolve to AUTHENTICATED and bypass the trial/keeper layer (LLD §13);
  // a v:2 trial token marks the request as an ANONYMOUS TRIAL and carries the
  // ephemeral DID + channel. Returns the verified payload (when that is how auth
  // passed) so the caller can rate-limit on the token's `jti` WITHOUT re-verifying.
  // An agent-key token (`akf`, from the client_credentials grant) is an agent on the Starter plan, with `agentRoot`
  // the root key that owns its records; its key must still be active in the book.
  // A token bound to a key (`cnf`, every agent token) needs the DPoP scheme and a valid, unspent proof from that key;
  // `dpopRefused` is the reason (never echoing the proof), `dpopScheme` whether the DPoP scheme was used.
  type AuthOutcome =
    | { ok: false }
    | { ok: false; agentKeyCancelled: true }
    | { ok: false; dpopRefused: string; dpopScheme: boolean }
    | { ok: false; unavailable: true; full: boolean }
    | { ok: false; rateLimited: RateLimitResult }
    | { ok: true; reason: "static_token" }
    | { ok: true; reason: "demo_token_v1"; payload: TokenPayload }
    | { ok: true; reason: "agent_key"; payload: TokenPayload; agentRoot: string }
    | { ok: true; scope: HandshakeSessionTokenPayload }
    | { ok: true; trial: TrialTokenPayload };
  // A token's agent key in the public book (MCP_AGENT_KEYS on). A replaced or revoked key's tokens stop at once, since
  // replacing usually follows a compromise: the agent signs in again with its current key, whose tokens own the same
  // records through the shared root. A key missing from the book, or a book that can't be read, is refused too.
  // Agent keys off: no book, and an akf token is an ordinary demo token, as before (undefined here).
  const agentKeyOf = (payload: Pick<TokenPayload, "akf">): { root: string } | "cancelled" | "unusable" | undefined => {
    if (!agentKeyBook || payload.akf === undefined) return undefined;
    let entry: KeyEntry | null;
    try {
      entry = agentKeyBook.get(payload.akf);
    } catch (e) {
      console.error(JSON.stringify({ event: "agent_key_book_unreadable", error: (e as Error)?.name ?? "error" }));
      return "unusable";
    }
    if (!entry) return "unusable";
    return entry.status === "active" ? { root: entry.root } : "cancelled";
  };
  // RFC 9449 at the resource (D1-c): a token with `cnf`, an agent token, or any token under the DPoP scheme must come as
  // "Authorization: DPoP <token>" with a proof for this method and URL (MCP_PUBLIC_URL plus the path), signed by the key
  // in `cnf`, with `ath` for this token, used once. Undefined when that holds (the proof is then spent) or doesn't apply.
  const dpopRefusal = (req: IncomingMessage, presented: string, payload: Pick<TokenPayload, "cnf" | "akf" | "acct">): AuthOutcome | undefined => {
    const dpopScheme = presentedDpopToken(req.headers) === presented;
    if (payload.cnf === undefined && !(agentKeyBook && payload.akf !== undefined) && !dpopScheme) return undefined;
    const refused = (reason: string): AuthOutcome => {
      console.error(JSON.stringify({ event: "agent_dpop_refused", path: pathOf(req.url) }));
      return { ok: false, dpopRefused: reason, dpopScheme };
    };
    if (!dpopScheme) return refused('This agent token is bound to your key: send it as "Authorization: DPoP <token>" with a DPoP proof on every request.');
    if (payload.cnf === undefined || oauthConfig.kind !== "ready") {
      return refused(payload.akf !== undefined ? "This agent token isn't bound to a key. Sign in again for a new one." : "Only an agent token bound to a key can be sent with DPoP.");
    }
    let proof: ReturnType<typeof verifyDpopProof>;
    try {
      proof = verifyDpopProof({
        proof: req.headers.dpop, htm: req.method ?? "", htu: `${oauthConfig.publicUrl}${pathOf(req.url)}`,
        nowSec: Math.floor(Date.now() / 1000), accessToken: presented,
      });
    } catch (e) {
      if (e instanceof AgentKeyError) return refused(e.message);
      throw e;
    }
    if (proof.jkt !== payload.cnf.jkt) return refused("The DPoP proof is signed by another key than the one this token is bound to.");
    // The agent's own rate bucket (the one /mcp and /shadow charge) before the proof is spent, so a flood that gets 429
    // doesn't fill the proof set.
    const agent = payload.acct === undefined ? agentKeyOf(payload) : undefined;
    if (typeof agent === "object") {
      const limited = limiter.peek(callerPrincipalId(req.headers, clientIp(req.headers, req.socket.remoteAddress, shadowTrustedProxy), `ak:${agent.root}`));
      if (limited) return { ok: false, rateLimited: limited };
    }
    const spent = oauth?.usedDpopProofs;
    // Agent keys off: no token is taken with a key. On, but the proof set couldn't open: refuse closed.
    if (!spent) return agentKeyBook ? { ok: false, unavailable: true, full: false } : refused("This server isn't taking agent tokens.");
    if (spent.has(proof.replayKey)) return refused("This DPoP proof was already used. Send a new one with every request.");
    try {
      spent.add(proof.replayKey, proof.replayExp);
    } catch (e) {
      const full = e instanceof ReplayStateFullError;
      console.error(JSON.stringify({ event: full ? "agent_dpop_replay_state_full" : "agent_dpop_replay_state_write_failed" }));
      return { ok: false, unavailable: true, full };
    }
    return undefined;
  };
  // Once per request: the 401 paths ask again, and must neither spend a proof twice nor log a second refusal.
  const authOutcomes = new WeakMap<IncomingMessage, AuthOutcome>();
  const checkAuth = (req: IncomingMessage): AuthOutcome => {
    let outcome = authOutcomes.get(req);
    if (!outcome) {
      outcome = verifyAuth(req);
      authOutcomes.set(req, outcome);
    }
    return outcome;
  };
  const verifyAuth = (req: IncomingMessage): AuthOutcome => {
    if (isAuthorized(req.headers, tokens)) return { ok: true, reason: "static_token" };
    if (!selfServeEnabled) return { ok: false };
    const presented = presentedApiKey(req.headers);
    if (!looksLikeSelfServe(presented)) return { ok: false };
    const v1 = verifyToken(signingSecret, presented);
    // A token is signed and holds no state, so a deleted account's token is refused by name, on every surface.
    if (v1.valid && oauth?.accounts?.isDeleted(v1.payload.acct)) return { ok: false };
    // Off with free keys (network.ts): a token with no account behind it spends the server's own credits. Accounts' tokens keep working.
    if (v1.valid && !FREE_TOKENS && !v1.payload.acct) return { ok: false };
    if (v1.valid) {
      const refusal = dpopRefusal(req, presented, v1.payload);
      if (refusal) return refusal;
      const agent = agentKeyOf(v1.payload);
      if (agent === "cancelled") return { ok: false, agentKeyCancelled: true };
      if (agent === "unusable") return { ok: false };
      // An account's claim keeps precedence: such a token is the account's, as before.
      if (agent && !v1.payload.acct) return { ok: true, reason: "agent_key", payload: v1.payload, agentRoot: agent.root };
      return { ok: true, reason: "demo_token_v1", payload: v1.payload };
    }
    const v2 = verifyTrialToken(signingSecret, presented);
    if (v2.valid && !FREE_TOKENS) return { ok: false };
    // Neither has cnf, so neither may come under the DPoP scheme (refused as an account token is).
    if (v2.valid) return dpopRefusal(req, presented, {}) ?? { ok: true, trial: v2.payload };
    const v3 = verifyHandshakeSessionToken(signingSecret, presented);
    if (v3.valid) return dpopRefusal(req, presented, {}) ?? { ok: true, scope: v3.payload };
    return { ok: false };
  };

  // Public by design: OpenAI reads it to confirm we control this hostname. Printable, no spaces, or it stays off.
  const openaiChallengeRaw = (process.env.OPENAI_APPS_CHALLENGE_TOKEN ?? "").trim();
  const openaiChallengeToken = /^[\x21-\x7e]{1,1024}$/.test(openaiChallengeRaw) ? openaiChallengeRaw : "";
  if (openaiChallengeRaw && !openaiChallengeToken) {
    console.error(JSON.stringify({ event: "openai_challenge_token_ignored", note: "OPENAI_APPS_CHALLENGE_TOKEN must be 1 to 1024 printable characters with no spaces; the route stays off" }));
  }

  // SHADOW_LEDGER_CLIENT_ID / _WALLET_ID, refused in a caller's x-clockchain-client-id / -wallet-id on every MCP request.
  // The gateway checks only that a request is signed by this server, so this server is what keeps /mcp callers from
  // writing under Shadow's name. In any letter case: a look-alike would read the same on the ledger.
  const shadowLedgerIds = new Set(Object.values(shadowLedgerIdentity() ?? {}).map((v) => v.toLowerCase()));
  const namesShadowLedgerIdentity = (headers: IncomingMessage["headers"]): boolean =>
    shadowLedgerIds.size > 0 && ["x-clockchain-client-id", "x-clockchain-wallet-id"].some((h) => shadowLedgerIds.has(firstHeader(headers[h]).trim().toLowerCase()));

  // One 401 for /mcp and /shadow/mcp. With OAuth on it adds that path's RFC 9728
  // WWW-Authenticate challenge (plus error="invalid_token" when a credential was
  // presented and refused); with OAuth off it is the original response, byte for byte.
  const mcpUnauthorized = (res: ServerResponse, req?: IncomingMessage): void =>
    writeMcpUnauthorized(res, oauth && req ? oauth.challenge(pathOf(req.url), presentedApiKey(req.headers) !== "") : undefined);
  // A token whose agent key was replaced or revoked, on /mcp and the /shadow MCP paths: a 401 that says so plainly.
  const agentKeyCancelledUnauthorized = (res: ServerResponse, req: IncomingMessage): void => {
    res.writeHead(401, { "content-type": "application/json", "cache-control": "no-store", ...oauth?.challenge(pathOf(req.url), true) });
    res.end(JSON.stringify({ error: "invalid_token", message: "This agent key was cancelled or replaced. Use a key that is still active." }));
  };
  // An agent token without a good DPoP proof (401, RFC 9449 §7.1: a DPoP challenge, then the path's Bearer one), or a
  // proof set that is full or can't be written (503). In the same places as the cancelled-key 401.
  const agentDpopRefused = (res: ServerResponse, req: IncomingMessage, auth: AuthOutcome): boolean => {
    if (auth.ok) return false;
    if ("rateLimited" in auth) {
      rlEvents.inc({ surface: bounded("mcp_call", RL_SURFACES) });
      const headers = rateLimitHeaders(auth.rateLimited);
      res.writeHead(429, { "content-type": "application/json", ...headers });
      res.end(JSON.stringify({ error: "rate_limited", retry_after_seconds: Number(headers["Retry-After"]) }));
      return true;
    }
    if ("unavailable" in auth) {
      res.writeHead(503, { "content-type": "application/json", "cache-control": "no-store", "retry-after": "60" });
      res.end(JSON.stringify({
        error: "temporarily_unavailable",
        message: auth.full ? "Clockchain is taking too many agent requests right now. Try again in a minute." : "Clockchain can't check agent requests right now. Try again shortly.",
      }));
      return true;
    }
    if (!("dpopRefused" in auth)) return false;
    const error = auth.dpopScheme ? "invalid_dpop_proof" : "invalid_token";
    const bearer = oauth?.challenge(pathOf(req.url), true)?.["www-authenticate"];
    const challenge = `DPoP algs="EdDSA", error="${error}"${bearer ? `, ${bearer}` : ""}`;
    res.writeHead(401, { "content-type": "application/json", "cache-control": "no-store", "www-authenticate": challenge });
    res.end(JSON.stringify({ error, message: auth.dpopRefused }));
    return true;
  };

  // ---- /shadow/* (hosted Shadow) -------------------------------------------
  // Off unless SHADOW_ENABLED=1: then every /shadow path answers 404 and nothing
  // is created on disk. Authentication is /mcp's (checkAuth): static
  // MCP_AUTH_TOKENS and signed cc_ tokens; the owner is the token's verified
  // `acct` claim, else `jti:<jti>`, else a hash of the static token — never the
  // unauthenticated `sub`. Bring-your-own Clockchain keys are not owners here,
  // and a handshake session token (scoped to one handshake) is refused.
  let shadowHandler: ((req: IncomingMessage, res: ServerResponse) => Promise<void>) | undefined;
  let shadowService: ShadowService | undefined;
  /** /.well-known/clockchain-witness-key.json: Clockchain's published witness key, set once SHADOW_WITNESS_KEY_FILE loads. */
  let witnessKeyBody: string | undefined;
  const shadowLinkLimit = keyedWindowLimiter(Number(process.env.SHADOW_LINKS_PER_MINUTE || "60"), 60_000, Date.now);
  // Discovery before sign-in on the chat endpoint, per client (generous: claude.ai calls from shared egress).
  const shadowAnonymousLimit = keyedWindowLimiter(Number(process.env.SHADOW_ANON_PER_MINUTE || "600"), 60_000, Date.now);
  // shadow_log_step per account, apart from MCP_RATE_PER_MIN: a task with an anchor per step must not hit the general limit.
  const shadowLogStepsPerMinute = shadowConfig.enabled ? shadowConfig.logStepsPerMinute ?? 0 : 0;
  const shadowLogStepLimit = keyedWindowLimiter(shadowLogStepsPerMinute, 60_000, Date.now);
  const shadowBudget = createLogBudget(process.env);
  // Link clients are bucketed like OAuth's: the real client behind Caddy (MCP_OAUTH_TRUSTED_PROXY), IPv6 by /64.
  const shadowTrustedProxy = (process.env.MCP_OAUTH_TRUSTED_PROXY ?? "").trim() || undefined;
  const shadowLinkClient = (req: IncomingMessage): string =>
    clientBucket(standaloneClientIp(req.headers, req.socket.remoteAddress, shadowTrustedProxy));
  // Hosted Shadow belongs to signed-in accounts (an `acct` claim from the OAuth token endpoint). POST /token
  // tokens and static MCP_AUTH_TOKENS get a 403 pointing at sign-in. SHADOW_ALLOW_NON_ACCT=1 lifts that for tests
  // and local use only: it is ignored whenever MCP_REQUIRE_AUTH is set, as production always sets it, and
  // production compose never passes it.
  const shadowAllowNonAcct = (process.env.SHADOW_ALLOW_NON_ACCT ?? "").trim() === "1" &&
    !/^(1|true|yes)$/i.test(process.env.MCP_REQUIRE_AUTH ?? "");
  if (shadowConfig.enabled && (process.env.SHADOW_ALLOW_NON_ACCT ?? "").trim() === "1" && !shadowAllowNonAcct) {
    console.warn(JSON.stringify({ event: "shadow_allow_non_acct_ignored", note: "SHADOW_ALLOW_NON_ACCT has no effect when MCP_REQUIRE_AUTH is set" }));
  }
  if (shadowConfig.enabled && !oauth && !shadowAllowNonAcct) {
    console.warn(JSON.stringify({ event: "shadow_needs_oauth", note: "hosted Shadow accepts only signed-in accounts; with MCP_OAUTH off nobody can use it" }));
  }
  // A 401 on /shadow/*: the same status and challenge as /mcp's, but /mcp's body sends an agent to x-api-key and POST
  // /token, whose key Shadow then refuses. With OAuth on, it says what works here. With OAuth off: /mcp's, unchanged.
  const shadowUnauthorized = (res: ServerResponse, req?: IncomingMessage): void => {
    if (req && agentKeyBook) {
      const auth = checkAuth(req);
      if (!auth.ok && "agentKeyCancelled" in auth) return agentKeyCancelledUnauthorized(res, req);
      if (agentDpopRefused(res, req, auth)) return;
    }
    if (!oauth || !req || oauthConfig.kind !== "ready") return mcpUnauthorized(res, req);
    const base = oauthConfig.publicUrl;
    res.writeHead(401, { "content-type": "application/json", ...oauth.challenge(pathOf(req.url), presentedApiKey(req.headers) !== "") });
    res.end(JSON.stringify({
      error: "unauthorized",
      message:
        `Hosted Shadow needs a signed-in Clockchain account (${ON_MAINNET ? "" : "free, "}no email). Add this endpoint to your MCP client as a ` +
        "connector or remote MCP server with OAuth sign-in; the client starts sign-in from this response's " +
        "WWW-Authenticate header. A key from POST /token or an MCP token does not work here.",
      endpoint: `${base}${pathOf(req.url)}`,
      transport: "http",
      auth: "oauth",
      instructions: `${base}/shadow/connect`,
    }));
  };
  const shadowAccountRequired = (res: ServerResponse, req: IncomingMessage): void => {
    const base = publicBaseUrl(req.headers);
    const headers: Record<string, string> = { "content-type": "application/json", "cache-control": "no-store" };
    // The endpoint the request reached: every /shadow MCP path has its own challenge, so a client signs in to that one.
    const endpoint = [shadowChatPath, ...(shadowPreview ? [PREVIEW_PATH, shadowPreviewChatPath] : [])].includes(pathOf(req.url)) ? pathOf(req.url) : "/shadow/mcp";
    const challenge = oauth?.challenge(endpoint, false)?.["www-authenticate"];
    if (challenge) headers["www-authenticate"] = `${challenge}, error="insufficient_scope", error_description="sign in with a Clockchain account"`;
    res.writeHead(403, headers);
    res.end(JSON.stringify({
      error: "account_required",
      message:
        "Hosted Shadow keeps records for signed-in accounts only. Connect " + `${base}${endpoint}` + " with sign-in " +
        "(OAuth): add it as a connector or remote MCP server in your client and approve the Clockchain sign-in page. " +
        "A token from POST /token or a static MCP token is not accepted here.",
      sign_in_available: oauth !== undefined,
      instructions: `${base}/shadow/connect`,
    }));
  };
  // An agent's own key (ak:<root fingerprint>, MCP_AGENT_KEYS on) is an owner here like a signed-in account.
  const AGENT_OWNER = /^ak:[0-9a-f]{64}$/;
  const shadowAuthenticate = (req: IncomingMessage): ShadowAuth => {
    const auth = shadowResolveOwner(req);
    if (!auth.ok || shadowAllowNonAcct || ACCT_PATTERN.test(auth.ownerId) || AGENT_OWNER.test(auth.ownerId)) return auth;
    return { ok: false, accountRequired: true };
  };
  const shadowResolveOwner = (req: IncomingMessage): ShadowAuth => {
    const ip = clientIp(req.headers, req.socket.remoteAddress, shadowTrustedProxy);
    const presented = presentedApiKey(req.headers);
    // An agent's every token shares its root key's rate bucket, as it shares the root's records.
    // An agent owner's token also names the key it was issued for, which signs the agent's checkpoints.
    const signed = (claims: { jti?: string; acct?: string; akf?: string }, agentRoot?: string): ShadowAuth => {
      const ownerId = shadowOwnerFromClaims(claims, presented, agentRoot);
      return {
        ok: true,
        ownerId,
        rateKey: callerPrincipalId(req.headers, ip, agentRoot ? `ak:${agentRoot}` : signedTokenSubject(claims)),
        ...(AGENT_OWNER.test(ownerId) && typeof claims.akf === "string" ? { agentKey: claims.akf } : {}),
      };
    };
    const auth = checkAuth(req);
    if (!auth.ok || "scope" in auth) return { ok: false };
    if ("payload" in auth) return signed(auth.payload, "agentRoot" in auth ? auth.agentRoot : undefined);
    if ("trial" in auth) return signed(auth.trial);
    const matched = matchStaticToken(req.headers, tokens);
    if (matched) {
      return { ok: true, ownerId: `tok:${createHash("sha256").update(matched).digest("hex")}`, rateKey: callerPrincipalId(req.headers, ip) };
    }
    // Any other outcome (including a kind checkAuth may gain later) is not a
    // Shadow owner until it is mapped above: refuse it.
    if (tokens.length > 0) return { ok: false };
    // Open mode (no MCP_AUTH_TOKENS; local use only): checkAuth passed without
    // looking at the credential, so a signed token is verified here, and any
    // other presented credential owns its own sessions.
    if (!presented) return { ok: false };
    if (looksLikeSelfServe(presented)) {
      const v1 = verifyToken(signingSecret, presented);
      if (v1.valid && oauth?.accounts?.isDeleted(v1.payload.acct)) return { ok: false };
      if (v1.valid) {
        if (dpopRefusal(req, presented, v1.payload)) return { ok: false };
        const agent = agentKeyOf(v1.payload);
        if (agent === "cancelled" || agent === "unusable") return { ok: false };
        return signed(v1.payload, agent && !v1.payload.acct ? agent.root : undefined);
      }
      const v2 = verifyTrialToken(signingSecret, presented);
      if (v2.valid) return dpopRefusal(req, presented, {}) ? { ok: false } : signed(v2.payload);
      return { ok: false };
    }
    return { ok: true, ownerId: `open:${createHash("sha256").update(presented).digest("hex")}`, rateKey: callerPrincipalId(req.headers, ip) };
  };
  if (shadowConfig.enabled) {
    try {
      // Caps from the environment (SHADOW_MAX_BYTES, SHADOW_ACCOUNT_MAX_BYTES, SHADOW_SESSION_STARTS_PER_DAY,
      // SHADOW_LINK_CONCURRENCY). A malformed one, or a global cap above half the state filesystem's free space,
      // keeps Shadow from starting: every /shadow path then answers 503 and the reason is logged.
      if (shadowConfig.problem) throw Object.assign(new Error(shadowConfig.problem), { name: "ShadowConfigError" });
      // SHADOW_WITNESS_KEY_FILE: an existing PKCS8 Ed25519 private key, provisioned like any other secret. Set, it signs
      // signed-in accounts' checkpoints; a file that won't load is a ShadowConfigError. Unset: a key per owner, as before.
      const witnessFile = (process.env.SHADOW_WITNESS_KEY_FILE ?? "").trim();
      const witness = witnessFile ? loadWitnessKey(witnessFile) : undefined;
      if (witness) witnessKeyBody = JSON.stringify({ publicKey: witness.publicKey(), fingerprint: fingerprint(witness.publicKey()) }, null, 2);
      if (!shadowLedgerIdentity()) console.error(JSON.stringify({ event: "shadow_writer_is_delegated", note: "SHADOW_LEDGER_CLIENT_ID and SHADOW_LEDGER_WALLET_ID are unset, so Shadow's ledger entries carry the delegated client and wallet." }));
      const service = new ShadowService({
        stateDir: shadowConfig.stateDir,
        network: shadowConfig.network,
        ledger: () => runtimeShadowLedger(process.env),
        // Its own MCP_LOG_BUDGET: draining one can't stop the other's writes (log_action and the rest share the other).
        budget: () => shadowBudget,
        limits: shadowConfig.limits,
        ...(shadowConfig.autoLog ? { autoLog: true } : {}),
        ...(witness ? { witness } : {}),
        // The same book the token endpoint admits keys to: an agent's checkpoint signatures are checked against it.
        ...(agentKeyBook ? { agentKeys: agentKeyBook } : {}),
      });
      const disk = diskBudgetProblem(shadowConfig.stateDir, shadowConfig.limits.maxStateBytes);
      if (disk) throw Object.assign(new Error(disk), { name: "ShadowConfigError" });
      shadowService = service;
      shadowService.start(); // retention sweep now, then hourly
      shadowHandler = createShadowHttpHandler({
        service: shadowService,
        authenticate: shadowAuthenticate,
        unauthorized: shadowUnauthorized,
        accountRequired: shadowAccountRequired,
        readJsonBody,
        allowCall: (rateKey, body, res) => {
          const rl = limiter.enabled && !(body !== undefined && isRateLimitExempt(body)) ? limiter.allow(rateKey) : null;
          if (rl && !rl.allowed) {
            rlEvents.inc({ surface: bounded("mcp_call", RL_SURFACES) });
            const headers = rateLimitHeaders(rl);
            res.writeHead(429, { "content-type": "application/json", ...headers });
            res.end(JSON.stringify({ error: "rate_limited", retry_after_seconds: Number(headers["Retry-After"]) }));
            return false;
          }
          if (rl) for (const [k, v] of Object.entries(rateLimitHeaders(rl))) res.setHeader(k, v);
          return true;
        },
        linkClient: shadowLinkClient,
        allowLink: (req) => shadowLinkLimit(`shadowlink:${shadowLinkClient(req)}`),
        ...(shadowPreview ? { preview: true } : {}),
        ...(oauth?.accounts ? { accounts: oauth.accounts } : {}),
        ...(agentKeyBook && oauthConfig.kind === "ready" ? { agentKeysBase: oauthConfig.publicUrl } : {}),
        ...(shadowConfig.autoLog ? {
          autoLog: {
            // Per endpoint: only these paths get the logging tools and instructions.
            paths: new Set<string>([
              ...(shadowAutoLog ? ["/shadow/mcp", ...(shadowChatPath ? [shadowChatPath] : [])] : []),
              ...(shadowPreview ? [PREVIEW_PATH, ...(shadowPreviewChatPath ? [shadowPreviewChatPath] : [])] : []),
            ]),
            accounts: oauth?.accounts,
            allowLogStep: (rateKey: string) => shadowLogStepLimit(`shadowlogstep:${rateKey}`),
            stepsPerMinute: shadowLogStepsPerMinute,
          },
        } : {}),
        ...(shadowChatPath ? {
          chat: {
            path: shadowChatPath,
            accounts: oauth?.accounts,
            anonymous: (req: IncomingMessage) => !req.rawHeaders.some((h, i) => i % 2 === 0 && CREDENTIAL_HEADERS.has(h.toLowerCase())),
            allowAnonymous: (req: IncomingMessage) => shadowAnonymousLimit(`shadowanon:${shadowLinkClient(req)}`),
          },
        } : {}),
        links: {
          concurrent: shadowConfig.linkConcurrency,
          perClient: Number(process.env.SHADOW_LINK_PER_CLIENT || "1"),
          idleMs: Number(process.env.SHADOW_LINK_IDLE_MS || "20000"),
          maxMs: Number(process.env.SHADOW_LINK_MAX_MS || "120000"),
        },
      });
    } catch (e) {
      const error = (e as Error)?.name ?? "error";
      console.error(JSON.stringify({ event: "shadow_unavailable", error, ...(error === "ShadowConfigError" ? { reason: (e as Error).message } : {}) }));
    }
  }
  // The discovery files name Shadow only where a person can use it: it started, and sign-in is on (it takes signed-in
  // accounts only). Anything else serves the plain files, byte for byte. URLs come from MCP_PUBLIC_URL, never the Host.
  const shadowPublicUrl = shadowHandler && oauthConfig.kind === "ready" ? oauthConfig.publicUrl : undefined;
  // With agent keys on (the book exists only then), the Shadow section also says how an agent signs in with its own key.
  const installBody = shadowPublicUrl ? installTxtWithShadow(shadowPublicUrl, shadowChatPath, shadowAutoLog, agentKeyBook ? shadowPublicUrl : undefined) : INSTALL_TXT;
  const manifestBody = JSON.stringify(shadowPublicUrl ? manifestWithShadow(shadowPublicUrl, shadowChatPath, shadowAutoLog) : MCP_MANIFEST, null, 2);

  // The public book's routes (MCP_AGENT_KEYS=1): lookups, and replace and revoke signed by the agent's own key, filed on
  // Clockchain through hosted Shadow's ledger (Shadow off: a change stands and its filing waits). Assertions name each
  // action's URL under MCP_PUBLIC_URL, as the token grant's name its token_endpoint, and share its spent-assertion set.
  const agentKeyRoutes = agentKeyBook && oauth && oauthConfig.kind === "ready"
    ? createAgentKeyRoutes({
        book: agentKeyBook,
        proof: jwtBearerProof(),
        usedAssertions: oauth.usedAssertions,
        ...(oauth.allowNewAgentKey ? { allowNewKey: oauth.allowNewAgentKey } : {}),
        publicUrl: oauthConfig.publicUrl,
        ipOf: (req) => clientBucket(standaloneClientIp(req.headers, req.socket.remoteAddress, oauthConfig.trustedProxy)),
        readJsonBody,
        ...(shadowService ? { file: shadowService.fileAgentKeyEvent.bind(shadowService) } : {}),
        lookupsPerMinute: Number(process.env.SHADOW_ANON_PER_MINUTE || "600"),
        onRateLimited: () => rlEvents.inc({ surface: bounded("agent_keys", RL_SURFACES) }),
      })
    : undefined;

  const httpServer = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const requestStarted = Date.now();
    const routeClass = bounded(classifyRoute(req.method, req.url, firstHeader(req.headers.accept)), ROUTE_CLASSES, "other");
    httpActiveGauge.inc();
    // "close" fires exactly once per response — including client aborts, which
    // "finish" misses — so the active gauge can never drift positive.
    res.on("close", () => httpActiveGauge.dec());
    res.on("finish", () => {
      httpRequests.inc({ route: routeClass, status: statusClass(res.statusCode) });
      httpDuration.observe({ route: routeClass }, (Date.now() - requestStarted) / 1000);
    });
    // Unauthenticated, lightweight health check for the Mac mini runbook and the
    // AWS ALB / GCP Cloud Run health probes. Must be before auth (probes send no
    // token) and must not touch the gateway.
    if (isHealthCheck(req.method, req.url)) {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ status: "ok" }));
      return;
    }

    // Plain-text connect guide for agents/LLMs, served for ANY Accept header
    // (no browser, no auth). An agent that fetches the bare endpoint with a
    // default Accept gets a 401; this gives it a header-agnostic place to read
    // exactly how to connect. Public, before auth — like the health probe.
    // The clock-tools guide: HTML for a browser, plain text for everything else (an
    // agent fetching the bare URL gets the guide, not markup). /clock-tools.txt is
    // always text. Public, like the landing page.
    // Landing-page media. Public, cacheable, and Range-aware (Safari will not play
    // an MP4 that ignores Range).
    // The design-partner kit: the same Range-aware serving, only while Shadow is on (off, /shadow/* keeps its old handling).
    const kitPath = pathOf(req.url);
    if (shadowConfig.enabled && (req.method === "GET" || req.method === "HEAD") && (kitPath === "/shadow/kit" || kitPath.startsWith(KIT_PREFIX))) {
      if (kitPath === "/shadow/kit") {
        res.writeHead(301, { location: KIT_PREFIX, "cache-control": "public, max-age=300" });
        res.end();
        return;
      }
      const file = KIT_FILES[kitPath];
      const media = file?.type === "video/mp4" || file?.type === "image/jpeg";
      return sendPublicBytes(req, res, file, {
        "cache-control": media ? "public, max-age=86400" : "public, max-age=300",
        "x-content-type-options": "nosniff",
        ...(file?.type.startsWith("text/html") ? { "content-security-policy": KIT_HTML_CSP } : {}),
      });
    }
    if ((req.method === "GET" || req.method === "HEAD") && pathOf(req.url).startsWith("/assets/")) {
      return sendPublicBytes(req, res, PUBLIC_ASSETS[pathOf(req.url)], { "cache-control": "public, max-age=86400" });
    }
    if (req.method === "GET" && (pathOf(req.url) === "/clock-tools" || pathOf(req.url) === "/clock-tools.txt")) {
      const wantsHtml = pathOf(req.url) === "/clock-tools" && firstHeader(req.headers.accept).includes("text/html");
      res.writeHead(200, {
        "content-type": wantsHtml ? "text/html; charset=utf-8" : "text/plain; charset=utf-8",
        "cache-control": "public, max-age=300",
      });
      res.end(wantsHtml ? CLOCK_TOOLS_HTML : CLOCK_TOOLS_TXT);
      return;
    }
    // The Agent Handshake operator SOP: HTML for a browser, plain text for
    // everything else. /handshake/sop.txt is always text. Public — the SOP
    // carries no credentials, only the endpoint, the eight-tool surface, and
    // the pinned-helper discipline.
    if (req.method === "GET" && (pathOf(req.url) === "/handshake/sop" || pathOf(req.url) === "/handshake/sop.txt")) {
      const wantsHtml = pathOf(req.url) === "/handshake/sop" && firstHeader(req.headers.accept).includes("text/html");
      res.writeHead(200, {
        "content-type": wantsHtml ? "text/html; charset=utf-8" : "text/plain; charset=utf-8",
        "cache-control": "public, max-age=300",
      });
      res.end(wantsHtml ? HANDSHAKE_SOP_HTML : HANDSHAKE_SOP_TXT);
      return;
    }

    // Public operational status. /status serves HTML to browsers and JSON to
    // everything else; /status.json is always JSON. Both are computed from
    // live dependency probes (TTL-cached) and carry freshness labels — a
    // failed probe reports down/degraded, never a remembered "healthy".
    if (req.method === "GET" && (pathOf(req.url) === "/status" || pathOf(req.url) === "/status.json")) {
      try {
        const report = await statusCache();
        const wantsHtml = pathOf(req.url) === "/status" && firstHeader(req.headers.accept).includes("text/html");
        res.writeHead(200, {
          "content-type": wantsHtml ? "text/html; charset=utf-8" : "application/json; charset=utf-8",
          "cache-control": "no-store",
        });
        res.end(wantsHtml ? renderStatusPage(report) : JSON.stringify(report, null, 2));
      } catch {
        res.writeHead(503, { "content-type": "application/json", "cache-control": "no-store" });
        res.end(JSON.stringify({ error: "status_unavailable" }));
      }
      return;
    }

    // Readiness — TWO scopes, kept strictly separate:
    //   /readyz           = CORE MCP HOST readiness only. The host serves the
    //                       MCP surface (connect/mcp, keeper, token, manifests)
    //                       without any handshake-only dependency, so relay /
    //                       gateway / pool / EVM failures MUST NOT 503 this
    //                       route. 200 whenever the host can compute and serve;
    //                       handshake readiness is reported in the body.
    //   /readyz/handshake = HANDSHAKE dependency readiness. 503 when any
    //                       handshake-only dependency is down or unconfirmed
    //                       (the surface fails closed in those states, which
    //                       is correctly "not ready" for handshake traffic).
    if (req.method === "GET" && (pathOf(req.url) === "/readyz" || pathOf(req.url) === "/readyz/handshake")) {
      const handshakeScope = pathOf(req.url) === "/readyz/handshake";
      try {
        const report = await statusCache();
        const ready = handshakeScope ? report.handshakeReady : report.components.mcp_host.state === "ok";
        res.writeHead(ready ? 200 : 503, { "content-type": "application/json", "cache-control": "no-store" });
        res.end(JSON.stringify({
          status: ready ? "ready" : "not_ready",
          scope: handshakeScope ? "handshake" : "mcp_host",
          handshakeReady: report.handshakeReady,
          overall: report.overall,
          components: Object.fromEntries(Object.entries(report.components).map(([k, v]) => [k, v.state])),
        }));
      } catch {
        res.writeHead(503, { "content-type": "application/json", "cache-control": "no-store" });
        res.end(JSON.stringify({ status: "not_ready", error: "status_unavailable" }));
      }
      return;
    }

    // Operational metrics (Prometheus text exposition). Private: requires
    // Authorization: Bearer ${MCP_METRICS_TOKEN}. When the token is unset the
    // route doesn't exist (404) rather than serving or failing open.
    if (req.method === "GET" && pathOf(req.url) === "/metrics") {
      if (!metricsAuthorized(req)) {
        res.writeHead(metricsTokenDigest ? 401 : 404, { "content-type": "application/json", "cache-control": "no-store" });
        res.end(JSON.stringify({ error: metricsTokenDigest ? "unauthorized" : "not_found" }));
        return;
      }
      pruneSessions(Date.now()); // refresh inflight even with no new tool calls
      uptimeGauge.set({}, (Date.now() - processStartedAtMs) / 1000);
      const budget = getSharedLogBudget().usage?.();
      if (budget) {
        logBudgetUsed.set({}, budget.used);
        logBudgetLimit.set({}, budget.limit ?? 0);
      }
      if (oauth?.accounts) {
        oauthAccounts.set({}, oauth.accounts.count());
        oauthAccountsCap.set({}, oauth.accounts.cap);
      }
      if (shadowService) {
        const shadow = shadowService.stats();
        const shadowWrites = shadowBudget.usage?.();
        if (shadowWrites) {
          shadowLogBudgetUsed.set({}, shadowWrites.used);
          shadowLogBudgetLimit.set({}, shadowWrites.limit ?? 0);
        }
        shadowStateBytes.set({}, shadow.stateBytes);
        shadowStateBytesCap.set({}, shadow.maxStateBytes);
        for (const state of ["queued", "pending", "failed"] as const) shadowAnchorsOwed.set({ state }, shadow.anchors[state]);
        if (shadow.lastSweepMs !== undefined) shadowSweepAge.set({}, (Date.now() - shadow.lastSweepMs) / 1000);
      }
      res.writeHead(200, { "content-type": "text/plain; version=0.0.4; charset=utf-8", "cache-control": "no-store" });
      res.end(metrics.collect());
      return;
    }

    // OpenAI's domain check for a ChatGPT plugin: the exact token as plain text. Off unless OPENAI_APPS_CHALLENGE_TOKEN is
    // set: this path then falls through to the usual handling, as if this block weren't here.
    if ((req.method === "GET" || req.method === "HEAD") && openaiChallengeToken && pathOf(req.url) === "/.well-known/openai-apps-challenge") {
      res.writeHead(200, { "content-type": "text/plain; charset=utf-8", "content-length": String(Buffer.byteLength(openaiChallengeToken)), "cache-control": "no-store", "x-content-type-options": "nosniff" });
      res.end(req.method === "HEAD" ? undefined : openaiChallengeToken);
      return;
    }

    if (req.method === "GET" && (pathOf(req.url) === "/llms.txt" || pathOf(req.url) === "/install.txt")) {
      res.writeHead(200, {
        "content-type": "text/plain; charset=utf-8",
        "cache-control": "public, max-age=300",
      });
      res.end(installBody);
      return;
    }

    // Machine-readable manifest, served for ANY Accept header (no auth). An agent
    // handed only the bare URL can GET this to self-configure (endpoint, transport,
    // x-api-key) so the user just pastes a token — no "which client?", no package hunt.
    if (req.method === "GET" && pathOf(req.url) === "/.well-known/mcp.json") {
      res.writeHead(200, {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "public, max-age=300",
      });
      res.end(manifestBody);
      return;
    }

    // The public half of the witness key that signs signed-in accounts' Shadow checkpoints, for anyone to pin. No auth.
    // Without SHADOW_WITNESS_KEY_FILE (or when it didn't load) there is none: 404.
    if (req.method === "GET" && pathOf(req.url) === "/.well-known/clockchain-witness-key.json") {
      if (witnessKeyBody === undefined) {
        res.writeHead(404, { "content-type": "application/json", "cache-control": "no-store" });
        res.end(JSON.stringify({ error: "no_witness_key" }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json; charset=utf-8", "cache-control": "public, max-age=300" });
      res.end(witnessKeyBody);
      return;
    }

    if (req.method === "GET" && pathOf(req.url) === "/.well-known/agent-handshake.json") {
      try {
        res.writeHead(200, {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "public, max-age=300",
        });
        res.end(JSON.stringify(buildV2Manifest(readV2ReleasePin(process.env)), null, 2));
      } catch {
        res.writeHead(503, { "content-type": "application/json", "cache-control": "no-store" });
        res.end(JSON.stringify({ error: "agent_handshake_unavailable" }));
      }
      return;
    }

    if (req.method === "GET" && pathOf(req.url) === "/.well-known/standalone-handshake.json") {
      // The advertised endpoint must match the address the caller actually used:
      // behind a prefixed mount (e.g. Caddy `handle_path /staging/*`) the app never
      // sees the prefix, so it arrives as X-Forwarded-Prefix. An explicit env
      // override wins; absent both, the public production endpoint is the default.
      const configured = (process.env.STANDALONE_PUBLIC_ENDPOINT ?? "").trim();
      const prefix = firstHeader(req.headers["x-forwarded-prefix"]).trim().replace(/\/+$/, "");
      const host = (firstHeader(req.headers["x-forwarded-host"]) || firstHeader(req.headers.host)).trim();
      const endpoint = configured || (host ? `https://${host}${prefix}/connect/mcp` : undefined);
      res.writeHead(200, {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "public, max-age=300",
      });
      res.end(JSON.stringify(buildStandaloneDiscovery(endpoint), null, 2));
      return;
    }

    if (req.method === "GET" && pathOf(req.url) === "/connect/verify") {
      // Keyless receipt verification for anyone: the check reads the immutable
      // on-chain block upstream (no API key on that read), so a counterparty —
      // or a curious browser — can confirm a handshake anchor without an
      // account. Public like the handshake endpoint; per-IP limited and briefly
      // cached (an anchored block is immutable).
      const q = new URL(req.url ?? "/", "http://localhost").searchParams;
      const ledgerId = (q.get("ledgerId") ?? "").trim();
      const blockHeight = (q.get("blockHeight") ?? "").trim();
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(ledgerId) || !/^\d{1,10}$/.test(blockHeight)) {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "bad_request" }));
        return;
      }
      const ip = clientIp(req.headers, req.socket.remoteAddress, shadowTrustedProxy);
      if (!allowChainVerify(`chainverify:${ip}`)) {
        rlEvents.inc({ surface: bounded("chain_verify", RL_SURFACES) });
        res.writeHead(429, { "content-type": "application/json", "cache-control": "no-store" });
        res.end(JSON.stringify({ error: "rate_limited" }));
        return;
      }
      const cacheKey = `${blockHeight}:${ledgerId.toLowerCase()}`;
      const cached = chainVerifyCache.get(cacheKey);
      try {
        const result = cached ?? (await getChainVerifyClient().verifyOnChain(ledgerId, blockHeight));
        // Only confirmed positives are immutable; a "none" (pending anchor) must be re-checkable.
        if (!cached && (result as { verifiedAgainst?: string }).verifiedAgainst === "on-chain block") {
          chainVerifyCache.set(cacheKey, result);
          if (chainVerifyCache.size > 10_000) chainVerifyCache.delete(chainVerifyCache.keys().next().value as string);
        }
        res.writeHead(200, { "content-type": "application/json", "cache-control": "public, max-age=60" });
        res.end(JSON.stringify(result));
      } catch {
        res.writeHead(503, { "content-type": "application/json", "cache-control": "no-store" });
        res.end(JSON.stringify({ error: "verification_unavailable" }));
      }
      return;
    }

    if (pathOf(req.url) === "/connect/mcp") {
      // Needs no token and writes with the delegated key, so with free keys off it is off too.
      if (!FREE_TOKENS) {
        res.writeHead(503, { "content-type": "application/json", "cache-control": "no-store" });
        res.end(JSON.stringify({ error: "not_enabled_here", message: "Handshake from this path isn't enabled on this network." }));
        return;
      }
      try {
        await getStandaloneHandshakeHandler()(req, res);
      } catch {
        console.warn(JSON.stringify({ event: "standalone_handshake_route_failure" }));
        if (!res.headersSent) {
          res.writeHead(503, { "content-type": "application/json", "cache-control": "no-store" });
          res.end(JSON.stringify({ error: "standalone_handshake_unavailable" }));
        }
      }
      return;
    }

    // Digest-addressed fetch of verbatim helperStep commands — same public
    // handler, GET only, the 256-bit commandSha256 is the capability.
    if (pathOf(req.url).startsWith("/handshake/local-action")) {
      try {
        await getPublicHandshakeHandler()(req, res);
      } catch {
        if (!res.headersSent) {
          res.writeHead(503, { "content-type": "application/json", "cache-control": "no-store" });
          res.end(JSON.stringify({ error: "agent_handshake_unavailable" }));
        }
      }
      return;
    }

    // v2 receipt feed + key doc (opt-in). Absent flag: skipped, and these paths 404 as before.
    if (handshakeReceiptsConfig.kind !== "disabled" && (pathOf(req.url) === "/handshake/receipts" || pathOf(req.url) === "/handshake/receipt-keys")) {
      const recorder = getHandshakeReceiptRecorder();
      if (recorder === undefined) {
        res.writeHead(503, { "content-type": "application/json", "cache-control": "no-store" });
        res.end(JSON.stringify({ error: "handshake_receipts_unavailable" }));
        return;
      }
      if (recorder.routes(req, res)) return;
    }

    if (pathOf(req.url) === "/handshake/mcp") {
      try {
        await getPublicHandshakeHandler()(req, res);
      } catch {
        if (!res.headersSent) {
          res.writeHead(503, { "content-type": "application/json", "cache-control": "no-store" });
          res.end(JSON.stringify({ error: "agent_handshake_unavailable" }));
        }
      }
      return;
    }

    // Agent-contract business surface (LLD §3). Off unless explicitly enabled;
    // enabled-but-misconfigured refuses closed instead of half-serving.
    if (pathOf(req.url) === "/contract/mcp") {
      if (contractConfig.kind === "disabled") {
        res.writeHead(404, { "content-type": "application/json", "cache-control": "no-store" });
        res.end(JSON.stringify({ error: "not_found" }));
        return;
      }
      if (contractConfig.kind === "misconfigured") {
        res.writeHead(503, { "content-type": "application/json", "cache-control": "no-store" });
        res.end(JSON.stringify({ error: "contract_unavailable" }));
        return;
      }
      try {
        await getContractHandler()(req, res);
      } catch {
        if (!res.headersSent) {
          res.writeHead(503, { "content-type": "application/json", "cache-control": "no-store" });
          res.end(JSON.stringify({ error: "contract_unavailable" }));
        }
      }
      return;
    }

    // Hosted Shadow (/shadow/mcp, /shadow/connect and the capability links). Off: not matched at all, so
    // /shadow/* falls through to exactly the handling it had before Shadow existed (landing page, /mcp, 401).
    // Enabled but unable to open its state directory: 503.
    if (shadowConfig.enabled && (pathOf(req.url) === "/shadow" || pathOf(req.url).startsWith("/shadow/"))) {
      try {
        if (!shadowHandler) throw new Error("shadow unavailable");
        await shadowHandler(req, res);
      } catch {
        if (!res.headersSent) {
          res.writeHead(503, { "content-type": "application/json", "cache-control": "no-store" });
          res.end(JSON.stringify({ error: "shadow_unavailable" }));
        }
      }
      return;
    }

    // M3: public key discovery — the server card and the standalone key
    // document carry the receipt/envelope signing key(s) with rotation
    // metadata so agents can pin a keyId+publicKey before any run. Public
    // (public-key material only); closed (404) when the surface is off.
    if (pathOf(req.url) === SERVER_CARD_PATH) {
      if (req.method !== "GET" || contractConfig.kind !== "ready") {
        res.writeHead(404, { "content-type": "application/json", "cache-control": "no-store" });
        res.end(JSON.stringify({ error: "not_found" }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json", "cache-control": "public, max-age=300" });
      res.end(JSON.stringify(buildServerCard(contractConfig.serverKeys, {
        simFaultsEnabled: contractConfig.simFaultsEnabled,
        features: contractConfig.service.features,
      })));
      return;
    }
    // N4b-6: `GET /contract/keys`, `GET /contract/receipts`, and
    // `GET /contract/run-salt` are served by the exported evidence-routes
    // handler — the same code path the l-stack mounts, so behavior cannot
    // drift between the two mounts. Auth (observer/verifier bearer, sha256
    // constant-time), method gates, rate limits and filtering are identical.
    if (contractEvidenceRoutes(req, res)) return;

    // A Responder exchanges the URL-fragment capability exactly once. The
    // capability is never sent in a query string and the response is never
    // cacheable. All public failures intentionally collapse to one code.
    if (req.method === "POST" && pathOf(req.url) === "/handshake/invitations/exchange") {
      let body: unknown;
      try {
        body = await readJsonBody(req, 16 * 1024);
        if (
          body === null || typeof body !== "object" || Array.isArray(body) ||
          Object.keys(body).length !== 1 || typeof (body as { capability?: unknown }).capability !== "string"
        ) throw new Error("invalid");
        const result = await getRuntimeAgentHandshakeInvitationService().exchange(
          (body as { capability: string }).capability,
        );
        res.writeHead(200, {
          "content-type": "application/json",
          "cache-control": "no-store",
        });
        res.end(JSON.stringify(result));
      } catch {
        res.writeHead(409, {
          "content-type": "application/json",
          "cache-control": "no-store",
        });
        res.end(JSON.stringify({ error: "INVITATION_UNAVAILABLE" }));
      }
      return;
    }

    // The public book of agent keys (public; replace and revoke are signed by the key). 404 when MCP_AGENT_KEYS is off.
    if (pathOf(req.url) === "/agent-keys" || pathOf(req.url).startsWith("/agent-keys/")) {
      if (agentKeyRoutes) {
        await agentKeyRoutes(req, res);
        return;
      }
      res.writeHead(404, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
      res.end(JSON.stringify({ error: "not_found", error_description: "Agent keys are not on here." }));
      return;
    }

    // OAuth discovery, registration, consent and token routes (public, before
    // the landing page and auth). Absent when the flag is off.
    if (oauth && (await oauth.handle(req, res))) return;

    // Self-serve token minting (public, before auth). Mints a signed testnet
    // token that grants the shared delegated key, so a brand-new user can connect
    // without their own Clockchain key. Off if no signing secret.
    if (req.method === "POST" && pathOf(req.url) === "/token") {
      if (!selfServeEnabled || !FREE_TOKENS) {
        res.writeHead(503, { "content-type": "application/json" });
        res.end(JSON.stringify({
          error: "self_serve_disabled",
          message:
            "Self-serve tokens aren't enabled here. Ask the team for a token, or " +
            "bring your own Clockchain key via x-clockchain-api-key.",
          docs: "https://mcp.clockchain.network/llms.txt",
        }));
        return;
      }
      const ip = clientIp(req.headers, req.socket.remoteAddress, shadowTrustedProxy);
      // ALWAYS enforce the per-IP abuse ceiling. This is the only guard on the
      // shared delegated-key budget, so it must be unconditional and never keyed
      // on attacker-controlled input. `sub` is NOT used here: rotating `sub` must
      // not let a caller escape this ceiling and drain the shared budget (per-user auth).
      const mintCheck = mintLimiter.enabled ? mintLimiter.allow(`mint:ip:${ip}`) : null;
      if (mintCheck && !mintCheck.allowed) {
        rlEvents.inc({ surface: bounded("token_mint", RL_SURFACES) });
        const headers = rateLimitHeaders(mintCheck);
        res.writeHead(429, { "content-type": "application/json", ...headers });
        res.end(JSON.stringify({
          error: "rate_limited",
          message: "Too many tokens minted from this address. Try again later.",
          retry_after_seconds: Number(headers["Retry-After"]),
        }));
        return;
      }
      // Optional subject from the x-clockchain-sub header or a ?sub= query param.
      // Sanitized, and embedded as a NON-AUTHORITATIVE LABEL only — it is supplied
      // unauthenticated, so it does NOT isolate budgets or rate-limit buckets.
      // Real per-user isolation needs authenticated identity (medium-term TODO).
      const reqUrl = new URL(req.url ?? "/", "http://localhost");
      const sub = sanitizeSub(
        firstHeader(req.headers["x-clockchain-sub"]).trim() ||
          reqUrl.searchParams.get("sub")?.trim() ||
          undefined,
      );

      // Trial mode (LLD §6.4): `POST /token?mode=trial` mints a v:2 TRIAL token
      // carrying a fresh ephemeral DID + channel. Used as a transport credential
      // (x-api-key) like a demo token, but it marks the request as an anonymous
      // trial so the keeper gate engages. Default mode is unchanged (v:1 demo) so
      // existing callers are byte-for-byte unaffected (backward compat).
      if (reqUrl.searchParams.get("mode") === "trial") {
        const channel = normalizeChannel(
          firstHeader(req.headers["x-clockchain-channel"]).trim() ||
            reqUrl.searchParams.get("channel")?.trim() ||
            undefined,
        );
        const eph = newEphemeralDid();
        const { token: trialToken, payload: trialPayload } = mintTrialToken(
          signingSecret,
          { eph, ch: channel },
          tokenTtlDays * 24 * 60 * 60,
        );
        console.error(
          `[clockchain-mcp] minted self-serve TRIAL token (channel=${channel}, ip=${ip})`,
        );
        res.writeHead(200, {
          "content-type": "application/json",
          "cache-control": "no-store",
          ...(mintCheck ? rateLimitHeaders(mintCheck) : {}),
        });
        res.end(JSON.stringify({
          token: trialToken,
          tier: trialPayload.tier,
          channel,
          ephemeral_did: eph,
          expires_at: new Date(trialPayload.exp * 1000).toISOString(),
          endpoint: "https://mcp.clockchain.network/mcp",
          usage: "Add header  x-api-key: <token>  to your MCP client config (anonymous testnet trial).",
        }));
        return;
      }

      const { token, payload } = mintToken(
        signingSecret,
        tokenTtlDays * 24 * 60 * 60,
        undefined, // nowSec: use default (real clock)
        sub,
      );
      // Observability: log mint volume (never the token value) so abuse is visible.
      // `sub` is sanitized above, so this line is safe from log injection.
      console.error(
        `[clockchain-mcp] minted self-serve token (tier=${payload.tier}, sub=${sub ?? "-"}, ip=${ip})`,
      );
      res.writeHead(200, {
        "content-type": "application/json",
        "cache-control": "no-store",
        ...(mintCheck ? rateLimitHeaders(mintCheck) : {}),
      });
      res.end(JSON.stringify({
        token,
        tier: payload.tier,
        sub: payload.sub,
        expires_at: new Date(payload.exp * 1000).toISOString(),
        endpoint: "https://mcp.clockchain.network/mcp",
        usage: "Add header  x-api-key: <token>  to your MCP client config (testnet).",
      }));
      return;
    }

    // Promote-in-place (LLD §4.1 A6, §6.5). Web-origin: the billing callback POSTs
    // { claim, accountId } after checkout to bind the ephemeral session to the
    // account. Idempotent on `claim`. STUB binding (manual entitlement flip) until
    // Network B2 lands (LLD §12).
    //
    // SECURITY TODO (A7/B6): restrict this to the web/billing origin (shared
    // secret or allowlist) before production — anyone with a valid claim can flip
    // an account in demo mode. Off entirely when self-serve is disabled.
    if (req.method === "POST" && pathOf(req.url) === "/promote") {
      if (!selfServeEnabled || !FREE_TOKENS) {
        res.writeHead(503, { "content-type": "application/json" });
        res.end(JSON.stringify({
          error: "self_serve_disabled",
          message: "Promote is unavailable: no signing secret configured.",
        }));
        return;
      }
      let body: unknown;
      try {
        body = await readJsonBody(req);
      } catch {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "bad_request", message: "Invalid JSON body." }));
        return;
      }
      const b = (body ?? {}) as { claim?: unknown; accountId?: unknown; plan?: unknown };
      const outcome = await runPromote(store, promoteSecret, b);
      res.writeHead(outcome.status, {
        "content-type": "application/json",
        "cache-control": "no-store",
      });
      res.end(JSON.stringify(outcome.body));
      return;
    }

    // A human browsing to the endpoint (GET with an HTML Accept) gets the
    // marketing landing page — at "/" and "/mcp" alike. Agents POST JSON-RPC and
    // MCP's own SSE GETs send Accept: text/event-stream, so the agent endpoint is
    // untouched. Public (before auth), like the health probe.
    if (req.method === "GET" && firstHeader(req.headers.accept).includes("text/html")) {
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "public, max-age=300",
      });
      res.end(LANDING_HTML);
      return;
    }

    // Resolve the per-request credential, in priority order:
    //   1. Explicit BYO headers (x-clockchain-api-key)      -> their Clockchain key
    //   2. Valid MCP token (x-api-key / Bearer in allowlist) -> delegated env key
    //   3. Forgiving fallback: any key presented in x-api-key but NOT a valid MCP
    //      token -> treat it as a Clockchain key (the #1 install mistake — a
    //      Clockchain key pasted into x-api-key — now just works; the gateway is
    //      the real gate and rejects a bad key on the first tool call).
    //   4. No credential at all -> self-documenting 401.
    // An account key (cck_) in any credential header, however it is wrapped, is refused first: it must never be
    // taken as a BYO Clockchain key and forwarded to the gateway.
    if (presentsAccountKey(req.rawHeaders)) {
      writeAccountKeyRefused(res, oauth?.challenge(pathOf(req.url), true));
      return;
    }
    let byo = clockchainOverrides(req.headers);
    // Hosted Shadow's writer on the ledger belongs to Shadow: a bring-your-own caller may not name it (see below too).
    if (namesShadowLedgerIdentity(req.headers)) {
      res.writeHead(403, { "content-type": "application/json", "cache-control": "no-store" });
      res.end(JSON.stringify({ error: "reserved_ledger_identity", message: "That client or wallet id is reserved for hosted Shadow, so this request was refused and nothing was written. Use your own." }));
      return;
    }
    // Verify auth ONCE here; reuse the verified self-serve payload below for the
    // rate-limit key so we don't HMAC-verify the token twice per request.
    const auth: AuthOutcome = byo ? { ok: true, reason: "static_token" } : checkAuth(req);
    if (!byo && !auth.ok) {
      if ("agentKeyCancelled" in auth) {
        agentKeyCancelledUnauthorized(res, req);
        return;
      }
      if (agentDpopRefused(res, req, auth)) return;
      const presented = presentedApiKey(req.headers);
      // A malformed or expired signed-token-shaped credential must never fall
      // through as BYO: that would erase its session/role/tool restrictions.
      if (presented && !looksLikeSelfServe(presented)) {
        byo = clockchainOverridesFromKey(presented, req.headers);
      } else {
        // No credential presented — return actionable guidance, not a dead end.
        // With OAuth on, the 401 also carries the RFC 9728 challenge for /mcp and
        // /shadow/mcp; status and body are exactly the same either way.
        mcpUnauthorized(res, req);
        return;
      }
    }

    // With free keys off, /mcp's delegated writes aren't open to free accounts either: they spend the server's credits, with no per-account limit there.
    if (!FREE_TOKENS && !byo && auth.ok && "reason" in auth && (auth.reason === "demo_token_v1" || auth.reason === "agent_key")) {
      res.writeHead(403, { "content-type": "application/json", "cache-control": "no-store" });
      res.end(JSON.stringify({ error: "account_not_enabled_here", message: "On this network a signed-in account works on Shadow (/shadow/mcp), not on these tools." }));
      return;
    }

    // Per-tester rate limit (after auth so the key is the validated token). For a
    // self-serve token the key is its (already-verified) jti, so distinct tokens
    // get distinct buckets and a shared-egress public app isn't throttled as one
    // IP. We pass the jti only for a NON-byo request, so a BYO key is bucketed by
    // its own (authenticated) key, not by a co-presented token's jti.
    // jti for rate-limit bucketing: present on a v:1 demo token (auth.payload) or
    // a v:2 trial token (auth.trial); absent for static-token / BYO callers.
    const selfServeJti = byo || !auth.ok
      ? undefined
      : "payload" in auth
        ? "agentRoot" in auth
          ? `ak:${auth.agentRoot}` // an agent's root key: every token of the agent shares one bucket
          : signedTokenSubject(auth.payload) // an OAuth token's account, else its jti
        : "trial" in auth
          ? auth.trial.jti
          : "scope" in auth
            ? auth.scope.jti
          : undefined;
    const effectiveCallerId = callerPrincipalId(
      req.headers,
      clientIp(req.headers, req.socket.remoteAddress, shadowTrustedProxy),
      selfServeJti,
      byo?.apiKey,
    );
    // Read the JSON-RPC body once here (the transport accepts a pre-parsed body) so
    // the rate limiter can wave lifecycle/discovery through — see RATE_LIMIT_EXEMPT_METHODS.
    let parsedBody: unknown;
    if (req.method === "POST") {
      try {
        parsedBody = await readJsonBody(req, 4_000_000);
      } catch {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "invalid_json_body" }));
        return;
      }
      // Batches of more than 10 messages are refused before the transport runs any of them (see jsonrpc-limits.ts).
      if (isOversizedBatch(parsedBody)) {
        writeBatchTooLarge(res);
        return;
      }
    }
    // One unit per counted message: a JSON-RPC batch cannot spend more than the caller's per-minute allowance.
    const rlCost = parsedBody === undefined ? 1 : rateLimitCost(parsedBody);
    const rl = limiter.enabled && rlCost > 0
      ? limiter.allow(
          effectiveCallerId,
          Date.now(),
          rlCost,
        )
      : null;
    if (rl && !rl.allowed) {
      rlEvents.inc({ surface: bounded("mcp_call", RL_SURFACES) });
      const headers = rateLimitHeaders(rl);
      res.writeHead(429, { "content-type": "application/json", ...headers });
      res.end(JSON.stringify({
        error: "rate_limited",
        retry_after_seconds: Number(headers["Retry-After"]),
      }));
      return;
    }

    try {
      // Surface the standard rate-limit headers on success too, so clients can
      // see their remaining budget before they hit the limit (per-user auth).
      if (rl) {
        for (const [k, v] of Object.entries(rateLimitHeaders(rl))) {
          res.setHeader(k, v);
        }
      }

      // Resolve entitlement -> keeper gate (LLD §4.1 A1/A4). An anonymous TRIAL
      // (v:2 trial token) and an agent's own key (Starter) get a gate; BYO /
      // static-token / v:1-demo callers are AUTHENTICATED and bypass the
      // trial/keeper layer (LLD §13).
      let gate: KeeperGate | undefined;
      if (!byo && auth.ok && "reason" in auth && auth.reason === "agent_key") {
        gate = buildKeeperGate({ kind: "authenticated", reason: "agent_key", plan: "starter" });
      }
      if (!byo && auth.ok && "trial" in auth) {
        const eph = auth.trial.eph;
        const channel = normalizeChannel(auth.trial.ch);
        // Lazily open the ephemeral session on first trial call (LLD §6.4).
        const session = await getOrCreateSession(store, eph, channel);
        const entitlement: Entitlement = {
          kind: "anonymous_trial",
          sessionId: session.sessionId,
          ephemeralDid: eph,
          channel,
          plan: "trial",
        };
        gate = buildKeeperGate(entitlement, async () => {
          // Forwardable claim for the 402 (LLD §6.2). Minted with the promote
          // secret; only its hash is persisted on the session (LLD §5.3).
          const { token } = mintClaim(
            promoteSecret,
            { eph, ch: channel },
            claimTtlSeconds(),
          );
          // FIX 5a: AWAIT the session write before returning the claim — do not
          // hand out a claim whose session row (claim hash + keeper_blocked
          // status) never persisted. A write failure is logged, not thrown, so
          // the caller still receives a usable claim.
          await store
            .putSession({
              ...session,
              claimTokenHash: hashClaim(token),
              status: "keeper_blocked",
            })
            .catch((e) => {
              console.error(
                "[clockchain-mcp] failed to persist keeper_blocked session:",
                e,
              );
            });
          return token;
        });
      }
      // A held-open GET costs about 0.5 MB until it closes, so enough of them would exhaust the heap.
      if (req.method === "GET") {
        if (openMcpStreams >= maxOpenMcpStreams) {
          res.writeHead(503, { "content-type": "application/json", "retry-after": "30" });
          res.end(JSON.stringify({ error: "too_many_streams", message: "Too many open streams right now. Tool calls still work; try the stream again later." }));
          return;
        }
        openMcpStreams += 1;
        res.on("close", () => { openMcpStreams -= 1; });
      }
      const server = buildServer(
        byo,
        gate,
        effectiveCallerId,
        !byo && auth.ok && "scope" in auth ? auth.scope : undefined,
      );
      const transport = new StreamableHTTPServerTransport({
        // Stateless: no session id generation.
        sessionIdGenerator: undefined,
      });
      res.on("close", () => {
        void transport.close();
        void server.close();
      });
      await server.connect(transport);
      await transport.handleRequest(req, res, parsedBody);
    } catch (err) {
      console.error("[clockchain-mcp] http request error:", err);
      if (!res.headersSent) {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "internal_error" }));
      }
    }
  });

  // A reading every 10 minutes, because a crash from a full heap leaves no history of how it got there.
  const memoryLog = setInterval(() => {
    const m = process.memoryUsage();
    console.error(JSON.stringify({ event: "process_memory", heapUsedMb: Math.round(m.heapUsed / 1048576), rssMb: Math.round(m.rss / 1048576), openMcpStreams }));
  }, 10 * 60_000);
  memoryLog.unref();
  httpServer.on("close", () => clearInterval(memoryLog));
  httpServer.on("close", () => shadowService?.stop());
  await new Promise<void>((resolve) => {
    httpServer.listen(port, () => {
      console.error(`[clockchain-mcp] http server listening on :${port}`);
      console.error(
        `[clockchain-mcp] self-serve tokens: ${
          selfServeEnabled && FREE_TOKENS
            ? `ENABLED (POST /token, ${mintPerHour}/hour/IP, ${tokenTtlDays}d TTL)`
            : "DISABLED (set MCP_TOKEN_SIGNING_SECRET to enable POST /token)"
        }`,
      );
      if (oauthConfig.kind === "ready") {
        console.error(`[clockchain-mcp] OAuth sign-in: ENABLED (issuer ${oauthConfig.publicUrl}, ${oauthConfig.approvalsPerHour} approvals/hour/IP)`);
        if (oauthConfig.agentKeys?.enabled) {
          console.error(`[clockchain-mcp] agent keys: ENABLED (client_credentials, ${oauthConfig.agentKeys.newPerIpPerHour} new keys/hour/IP)`);
        }
      }
      resolve();
    });
  });
  return httpServer;
}
