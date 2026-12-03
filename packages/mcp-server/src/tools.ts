import {
  ApiError,
  AuthError,
  ClockchainClient,
  computeHash,
  InsufficientCreditsError,
  parseClockTime,
  PoolDegradedError,
  RateLimitError,
  resolveAgent,
  tsaAttest,
  tsaCheckpoint,
  tsaIssue,
  tsaSettle,
  tsaStatus,
  type AgentReceipt,
  type AnchorStatus,
  type ClockchainConfig,
  type ComplianceFormat,
  type ContractParams,
  type EvidencePackage,
  type PoolHealth,
  type ScheduleApproval,
  READ_ONLY_KEY_MESSAGE,
} from "@clockchain/core";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { BudgetExceededError, getSharedLogBudget, unlimitedLogBudget } from "./budget.js";
import { createRuntimeHandshakeCoordinator } from "./handshake/coordinator.js";
import { createRuntimeAgentHandshakeCoordinator } from "./agent-handshake/coordinator.js";
import { agentHandshakeStatementDigest } from "./agent-handshake/protocol.js";
import { getRuntimeAgentHandshakeInvitationService } from "./agent-handshake/invitation-store.js";
import type { HandshakeSessionTokenPayload } from "./token.js";
import { idempotent } from "./idempotency.js";
import type { KeeperGate } from "./entitlement.js";
import { assertToolClassified, BYO_READ_TOOLS } from "./entitlement.js";
import type { Keeper, Trigger } from "@clockchain/keeper";
import { getRuntimeKeeper, keeperOwnerWebhookSecret, keeperWebhooksEnabled } from "./keeper-runtime.js";
import { ACTION_TYPE_CHOICES, checkDeclared, INTENT_TYPE_CHOICES, type Declared } from "./shadow/intent.js";

// ---- log_action step labels (envelope v1) -----------------------------------------
// log_action takes the same optional labels as a Shadow step: `action_type` and `intent_type` (checked by
// shadow/intent.ts: known values or x-<org>.<name>, secret-looking values refused). The labels are never sent to the
// gateway as text. Instead the anchored assetHash commits to them together with the content:
//
//   anchored assetHash = hex(SHA-256(UTF-8(canonical_json)))     hashType "SHA-256"
//   canonical_json     = JSON.stringify of, in exactly this key order, with no whitespace:
//     with content:     {"v":1,"content_sha256":<hex SHA-256 of content>,"action_type":..,"intent_type":..}
//     with asset_hash:  {"v":1,"asset_hash":<lowercase hex>,"hash_type":<hash_type, default "SHA-256">,"action_type":..,"intent_type":..}
//   An absent label is left out (its key is omitted, never null).
//
// The response returns the envelope, its canonical JSON and the anchored hash, so anyone holding the content (or the
// inner hash) and the labels can recompute and check the ledger entry. Without labels nothing changes: the content's
// own SHA-256 (or the caller's asset_hash and hash_type) is anchored exactly as before and no envelope is returned.
export const LOG_LABEL_ENVELOPE_VERSION = 1;

export type LogLabelEnvelope =
  | { v: 1; content_sha256: string; action_type?: string; intent_type?: string }
  | { v: 1; asset_hash: string; hash_type: string; action_type?: string; intent_type?: string };

/** The v1 envelope for labelled log_action content or a pre-computed hash. Key order is fixed; see above. */
export function logLabelEnvelope(
  inner: { contentSha256: string } | { assetHash: string; hashType: string },
  labels: Declared,
): { envelope: LogLabelEnvelope; canonical_json: string; anchored_hash: string } {
  const tail = {
    ...(labels.actionType ? { action_type: labels.actionType } : {}),
    ...(labels.intentType ? { intent_type: labels.intentType } : {}),
  };
  const envelope: LogLabelEnvelope = "contentSha256" in inner
    ? { v: LOG_LABEL_ENVELOPE_VERSION, content_sha256: inner.contentSha256, ...tail }
    : { v: LOG_LABEL_ENVELOPE_VERSION, asset_hash: inner.assetHash.toLowerCase(), hash_type: inner.hashType, ...tail };
  const canonical_json = JSON.stringify(envelope);
  return { envelope, canonical_json, anchored_hash: computeHash(canonical_json) };
}

/** The hash names an asset_hash's hash_type may take with labels, keyed as log_action folds them (case and punctuation dropped). */
const HASH_NAMES: Record<string, string> = { SHA256: "SHA-256", SHA1: "SHA-1", SHA224: "SHA-224", SHA384: "SHA-384", SHA512: "SHA-512", MD5: "MD5" };
const LOG_LABEL_NOTE =
  "Labels are hashed with the content, not written to Clockchain as text. They are bound to the record, not secret: anyone who has the content can test which labels were used.";

/** Shared schema fragment: optional idempotency key for write tools. */
const idempotencyKeySchema = z
  .string()
  .optional()
  .describe(
    "Optional: a retry with the same key returns the original result instead of re-anchoring (no duplicate credit/record).",
  );

/** Standard MCP success payload from a JSON-serializable result. */
function ok(result: unknown) {
  return {
    content: [
      { type: "text" as const, text: JSON.stringify(result, null, 2) },
    ],
  };
}

/** Shared schema fragment: opt in to writing while the node pool is degraded. */
const allowDegradedSchema = z
  .boolean()
  .optional()
  .describe(
    "Optional: proceed even if the node pool is degraded (0% participation). " +
      "Default false — a degraded pool refuses the write so it is never reported " +
      "as anchored when it may not be.",
  );

// ---- Free-form JSON object arguments -----------------------------------------------
// Some agent runtimes rewrite a bare `{type:"object"}` argument schema to `properties: {}`
// (Hermes does this to every MCP tool schema) and some models then take that literally and
// emit `{}` (Amazon Nova does) — so a receipt, document or inputs object silently arrives
// EMPTY. Publishing the argument as `object | JSON-encoded string` keeps the object branch
// intact in those clients (verified against Bedrock Nova 2 Lite) and lets clients that can
// only pass strings pass a string. Handlers normalize with asJsonObject().
const jsonObjectSchema = (desc: string) =>
  z
    .union([z.record(z.string(), z.unknown()), z.string()])
    .describe(`${desc} Pass the JSON object itself, or the same object JSON-encoded as a string.`);

/** Normalize a jsonObjectSchema value (object, or JSON string) to a plain object. */
function asJsonObject(value: unknown, what: string): Record<string, unknown> {
  let v = value;
  if (typeof v === "string") {
    try {
      v = JSON.parse(v);
    } catch {
      throw new Error(
        `${what} must be a JSON object (or that object JSON-encoded as a string); ` +
          "got a string that is not valid JSON.",
      );
    }
  }
  if (!v || typeof v !== "object" || Array.isArray(v)) {
    throw new Error(`${what} must be a JSON object; got ${v === null ? "null" : Array.isArray(v) ? "an array" : typeof v}.`);
  }
  return v as Record<string, unknown>;
}

/**
 * Reject a receipt/package that is not the full object a prior tool returned. An empty or
 * partial object used to crash deep inside verification with a bare TypeError; the message
 * now says exactly what to pass, so an agent can recover in one retry.
 */
function requireFullObject(
  obj: Record<string, unknown>,
  what: string,
  keys: readonly string[],
  from: string,
): void {
  const missing = keys.filter((k) => !(k in obj));
  if (missing.length === 0) return;
  const got = Object.keys(obj);
  throw new Error(
    `${what} is missing ${missing.join(", ")} — pass the ENTIRE object returned by ` +
      `${from}, unmodified (got ${got.length ? "keys: " + got.join(", ") : "an empty object"}).`,
  );
}
const RECEIPT_KEYS = ["agentId", "action", "eventHash", "payload", "anchor"] as const;
const PACKAGE_KEYS = ["packageId", "pkgHash", "record"] as const;

const handshakeRoleSchema = z
  .enum(["payer", "requestor"])
  .describe("Public handshake role. Must be exactly payer or requestor.");

type HandshakeRole = z.infer<typeof handshakeRoleSchema>;

const handshakeInvitationIdSchema = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/)
  .optional()
  .describe("Optional exact relay session invitation. Omit only to join current discovery.");

const handshakeBusinessTermsSchema = z
  .object({
    amount: z.object({
      currency: z.literal("USD"),
      value: z.string().regex(/^(?:0|[1-9][0-9]{0,15})$/),
    }).strict(),
    invoiceReference: z.string().min(1).max(128).regex(/^[ -~]+$/).refine((value) => value.trim() === value),
    purpose: z.string().min(1).max(128).regex(/^[ -~]+$/).refine((value) => value.trim() === value),
    validForMinutes: z.number().int().min(30).max(240).optional(),
  })
  .strict()
  .optional()
  .describe("Optional invoice authorization terms independently supplied by this party.");

type HandshakeBusinessTerms = z.infer<typeof handshakeBusinessTermsSchema>;

const signingEncodingSchema = z
  .enum(["hex", "gzip-base64url"])
  .optional()
  .default("hex")
  .describe("Optional signing payload encoding. Defaults to hex; gzip-base64url returns a shorter compressed payload.");

type SigningEncoding = z.infer<typeof signingEncodingSchema>;

const handshakeWaitMsSchema = z
  .number()
  .int()
  .min(0)
  .max(15000)
  .optional()
  .default(0)
  .describe("Optional bounded wait in ms for counterpart_transition only. Defaults to 0.");

type HandshakeWaitMs = z.infer<typeof handshakeWaitMsSchema>;

export interface HandshakeCoordinator {
  status(sessionId?: string): Promise<unknown>;
  join(role: HandshakeRole, invitationId?: string, terms?: HandshakeBusinessTerms): Promise<unknown>;
  next(sessionId: string, role: HandshakeRole, signingEncoding?: SigningEncoding, waitMs?: HandshakeWaitMs): Promise<unknown>;
  submit(sessionId: string, role: HandshakeRole, signatureHex: string): Promise<unknown>;
  getCertificate(sessionId: string): Promise<unknown>;
}

const agentHandshakeRoleSchema = z
  .enum(["initiator", "responder"])
  .describe("Generic stakeholder role. Must be exactly initiator or responder.");

type AgentHandshakeRole = z.infer<typeof agentHandshakeRoleSchema>;

const agentHandshakeTermsSchema = z.object({
  reference: z.string().min(1).max(128).regex(/^[ -~]+$/).refine((value) => value.trim() === value),
  statement: z.string().min(1).max(256).regex(/^[ -~]+$/).refine((value) => value.trim() === value),
  validForMinutes: z.number().int().min(1).max(60),
}).strict();

type AgentHandshakeTerms = z.infer<typeof agentHandshakeTermsSchema>;

export interface AgentHandshakeCoordinator {
  status(sessionId?: string): Promise<unknown>;
  join(role: AgentHandshakeRole, invitationId: string | undefined, terms: AgentHandshakeTerms): Promise<unknown>;
  next(sessionId: string, role: AgentHandshakeRole, signingEncoding?: SigningEncoding): Promise<unknown>;
  submit(sessionId: string, role: AgentHandshakeRole, signatureHex: string): Promise<unknown>;
  getCertificate(sessionId: string): Promise<unknown>;
}

export interface AgentHandshakeInvitationService {
  invite(terms: AgentHandshakeTerms): Promise<unknown>;
}

/**
 * Success payload for a WRITE that is honest about anchoring (truthful anchoring). Derives
 * the anchor status (from an explicit `status`, else from blockHeight) and, when
 * the write is NOT anchored, attaches an explicit PENDING note instead of an
 * unqualified success — so a caller never treats a pending write as confirmed.
 */
const ANCHOR_STATUSES = new Set<AnchorStatus>([
  "anchored",
  "pending",
  "degraded",
]);

function okWrite(result: object): Record<string, unknown> {
  const r = result as {
    status?: string;
    anchorStatus?: AnchorStatus;
    blockHeight?: string | null;
    anchor?: { status?: AnchorStatus; blockHeight?: string | null };
  };
  const existingStatusIsAnchor =
    typeof r.status === "string" && ANCHOR_STATUSES.has(r.status as AnchorStatus);
  const blockHeight = r.blockHeight ?? r.anchor?.blockHeight ?? null;
  // Resolve the anchor status from, in order: an explicit anchorStatus (identity
  // writes), a nested anchor.status (TSA receipts), a top-level `status` that is
  // itself an AnchorStatus (log writes), else derive from blockHeight.
  const anchorStatus: AnchorStatus =
    r.anchorStatus ??
    r.anchor?.status ??
    (existingStatusIsAnchor ? (r.status as AnchorStatus) : undefined) ??
    (blockHeight != null ? "anchored" : "pending");

  const payload: Record<string, unknown> = { ...(result as Record<string, unknown>) };
  // Surface the anchor status at the top level WITHOUT clobbering a meaningful
  // lifecycle `status` (identity writes use "active"/"revoked"/"delegated"): set
  // top-level `status` only when it is absent or already an AnchorStatus;
  // otherwise keep the lifecycle value and surface anchor honesty via
  // `anchorStatus`.
  if (r.status === undefined || existingStatusIsAnchor) {
    payload.status = anchorStatus;
  } else {
    payload.anchorStatus = anchorStatus;
  }
  if (anchorStatus !== "anchored") {
    payload.warning =
      "PENDING — not yet anchored; poll get_log_entry/complete_attestation " +
      "until blockHeight is populated before treating this as confirmed.";
  }
  return payload;
}

/**
 * Pool-health guard (truthful anchoring): refuse a write when the node pool is degraded
 * (0% participation), since the write may report success without anchoring.
 * `allowDegraded` is the explicit caller opt-in to proceed anyway. Best-effort:
 * if pool health cannot be read, we fail OPEN (allow the write) rather than
 * block on a transient time-endpoint hiccup.
 */
export async function ensurePoolHealthy(
  client: Pick<ClockchainClient, "getPoolHealth">,
  allowDegraded: boolean | undefined,
): Promise<PoolHealth | null> {
  let health: PoolHealth | null = null;
  try {
    health = await client.getPoolHealth();
  } catch {
    return null; // can't determine health -> don't block the write (fail open)
  }
  if (!allowDegraded && health.degraded) {
    throw new PoolDegradedError(
      "Node pool is degraded (0% participation): this write may not anchor, so " +
        "it is refused rather than reported as success. Retry when participation " +
        "recovers, or pass allow_degraded: true to proceed anyway.",
    );
  }
  // Returned so a caller (e.g. attest_action) can thread it through and avoid a
  // second getPoolHealth round-trip.
  return health;
}

/**
 * Ledger references under `shadow:` belong to hosted Shadow (`shadow:v1:<sessionId>`, written with the delegated key).
 * Its verifier counts every ledger record under a session's reference as part of that session, so a record written
 * there through /mcp, which uses the same delegated key, would make an honest session fail verification. Likewise
 * `standalone-handshake-v1:` belongs to the Standalone Handshake (`standalone-handshake-v1:<sessionId>:<kind>`): it
 * reuses a same-hash record there and refuses forever on a different-hash one, so a record pre-written there through
 * /mcp would hijack or brick that session's anchors. Every /mcp write is refused when its final reference, after any
 * `did` is folded in, starts with either prefix (any case).
 */
const RESERVED_REFERENCE = /^\s*(?:shadow|standalone-handshake-v1):/i;

export class ReservedReferenceError extends Error {
  constructor() {
    super(
      'References starting with "shadow:" are reserved for hosted Shadow records, and references starting with ' +
        '"standalone-handshake-v1:" for Standalone Handshake records, so this write was refused and nothing was anchored. ' +
        "Choose an asset_reference_id (or did / agent_id) that does not make the reference start with either prefix.",
    );
    this.name = "ReservedReferenceError";
  }
}

/** Throws {@link ReservedReferenceError} for a reference hosted Shadow or the Standalone Handshake owns. */
export function refuseReservedReference(reference: string): void {
  if (RESERVED_REFERENCE.test(reference.replace(/[\p{Cf}\p{Mn}\u115f\u1160\u2800\u3164\uffa0]/gu, ""))) throw new ReservedReferenceError();
}

/**
 * Makes `client.log` refuse reserved references, so every write that goes through this client is covered: the
 * tools below (log_action, attest_action, stopwatch, mint/revoke/delegate identity, the TSA tools) and the handshake
 * coordinators the tools drive. Those other paths build references with fixed prefixes, so today only log_action and
 * attest_action can reach one; this is the backstop if that ever changes.
 */
export function guardReservedReferences<T extends Pick<ClockchainClient, "log">>(client: T): T {
  const log = client.log.bind(client);
  // Async, so a refusal is a rejected promise like any other write failure (callers may chain .catch()).
  client.log = (async (entry: Parameters<ClockchainClient["log"]>[0]) => {
    refuseReservedReference(entry.assetReferenceId);
    return log(entry);
  }) as T["log"];
  return client;
}

/** Map a thrown error to an actionable MCP error payload. */
function fail(err: unknown) {
  let message: string;
  if (err instanceof RateLimitError) {
    // Surface the upstream gateway's Retry-After hint when it gave one (per-user auth)
    // so the agent backs off for the right duration instead of guessing.
    message =
      "Rate limit exceeded. Wait and retry; the server does not retry automatically." +
      (typeof err.retryAfter === "number"
        ? ` Retry after ~${err.retryAfter}s (gateway Retry-After).`
        : "");
  } else if (err instanceof InsufficientCreditsError) {
    message =
      "Insufficient logging credits (No enough tokens to facilitate this logging). " +
      "Top up the wallet/account before logging again.";
  } else if (err instanceof AuthError) {
    message =
      "Authentication failed. Check CLOCKCHAIN_API_KEY (x-api-key) is set and valid.";
  } else if (err instanceof BudgetExceededError) {
    message = err.message;
  } else if (err instanceof PoolDegradedError) {
    message = err.message;
  } else if (err instanceof ApiError) {
    message = `Clockchain API error (${err.status}): ${err.message}`;
  } else {
    message = err instanceof Error ? err.message : String(err);
  }
  return {
    isError: true as const,
    content: [{ type: "text" as const, text: message }],
  };
}

/**
 * Per-call observability: one stderr line per tool call with status + duration.
 * stdout stays clean for the MCP protocol. Disable with MCP_LOG=off.
 */
function trace(name: string, status: "ok" | "error", startMs: number): void {
  if (process.env.MCP_LOG === "off") return;
  console.error(
    `[clockchain-mcp] tool=${name} status=${status} ms=${Date.now() - startMs}`,
  );
}

/**
 * Run a tool's work function with uniform timing, tracing, and error mapping.
 * Centralizing this keeps every handler a one-liner and guarantees consistent
 * ok()/fail() behavior. Handler arg types are unaffected (still inferred from
 * each tool's inputSchema), so schema<->handler type-checking is preserved.
 */
async function run(name: string, work: () => Promise<unknown>) {
  const start = Date.now();
  try {
    const result = ok(await work());
    trace(name, "ok", start);
    return result;
  } catch (err) {
    trace(name, "error", start);
    return fail(err);
  }
}

/**
 * Register all Clockchain tools on the given MCP server, grouped into the five
 * lane-A modules: Time, Logging, Agent Identity, Scheduler, Audit.
 *
 * Scheduling wraps the live /api/contract/* surface (NOT the 404'd /schedule)
 * and stays non-custodial: create_schedule forwards a caller-supplied signature
 * + nonce; the server never holds a key.
 *
 * `opts.surface` controls which tools are registered:
 *   - "full" (default): all 42 tools — the full testnet surface.
 *   - "product": only `get_time` — the production-safe slice (CLO-99).
 *
 * `get_time` is always registered regardless of surface. Full behavior is
 * byte-for-byte identical when surface is absent or "full".
 */
export function registerTools(
  server: McpServer,
  config: ClockchainConfig,
  opts: {
    delegated?: boolean;
    /** A caller's own key on the owned gateway: only BYO_READ_TOOLS run (see server.ts). */
    byoReadOnly?: boolean;
    surface?: "full" | "product";
    gate?: KeeperGate;
    principalId?: string;
    handshakeCoordinator?: HandshakeCoordinator;
    agentHandshakeCoordinator?: AgentHandshakeCoordinator;
    agentHandshakeInvitationService?: AgentHandshakeInvitationService;
    agentHandshakeScope?: HandshakeSessionTokenPayload;
    /** Verified-time timer/alarm data plane. Defaults to the process-wide runtime; tests inject a fake. */
    keeper?: Keeper;
    /** Whether webhook delivery is configured (defaults to KEEPER_WEBHOOK_SECRET presence). */
    keeperWebhooks?: boolean;
    /** Per-owner webhook verification secret (defaults to the runtime derivation). */
    keeperWebhookSecretFor?: (owner: string) => string | null;
  } = {},
): void {
  // Fail-closed classification guard (CLO-48 review FIX 2). We intercept
  // registerTool ONCE so that EVERY tool registered below is asserted to appear
  // in the known classification map (free ∪ keeper). If a future tool is added
  // without classifying it, this throws at startup/boot — a hard failure rather
  // than a silent paywall bypass (an unclassified keeper tool would otherwise
  // default to non-keeper and run free). Runs regardless of surface/gate.
  //
  // Keeper gate (LLD §6.2). We ALSO wrap each handler with the gate check —
  // zero churn at the ~31 registration call sites below. When the caller is
  // authenticated (no gate), this is a no-op pass-through. A blocked keeper tool
  // returns the gate's structured `402 account_required` tool error and never
  // invokes the real handler.
  const gate = opts.gate;
  const agentHandshakeScope = opts.agentHandshakeScope;
  {
    const orig = server.registerTool.bind(server) as (
      name: string,
      meta: unknown,
      handler: (...args: unknown[]) => unknown,
    ) => unknown;
    (server as unknown as { registerTool: typeof orig }).registerTool = (
      name,
      meta,
      handler,
    ) => {
      assertToolClassified(name);
      return orig(name, meta, async (...args: unknown[]) => {
        if (opts.byoReadOnly && !BYO_READ_TOOLS.has(name)) {
          return {
            isError: true as const,
            content: [{ type: "text" as const, text: JSON.stringify({ error: "BYO_WRITE_REFUSED", message: READ_ONLY_KEY_MESSAGE }) }],
          };
        }
        if (agentHandshakeScope) {
          const input = (args[0] ?? {}) as Record<string, unknown>;
          let allowed = agentHandshakeScope.tools.includes(name);
          if (allowed && typeof input.sessionId === "string") {
            allowed = input.sessionId === agentHandshakeScope.invitationId;
          }
          if (allowed && typeof input.role === "string") {
            allowed = input.role === agentHandshakeScope.role;
          }
          if (allowed && name === "agent_handshake_join") {
            try {
              allowed = input.invitationId === agentHandshakeScope.invitationId &&
                agentHandshakeStatementDigest(input.terms) === agentHandshakeScope.statementDigest;
            } catch {
              allowed = false;
            }
          }
          if (!allowed) {
            return {
              isError: true as const,
              content: [{ type: "text" as const, text: JSON.stringify({ error: "HANDSHAKE_SCOPE_DENIED" }) }],
            };
          }
        }
        if (gate) {
          const blocked = await gate.check(name);
          if (blocked) return blocked;
        }
        return handler(...args);
      });
    };
  }

  const client = guardReservedReferences(new ClockchainClient(config));
  // Budget (MCP_LOG_BUDGET) caps writes that spend OUR delegated key's credits.
  // Delegated requests share the process-wide cap; bring-your-own-key requests
  // (opts.delegated === false) spend the caller's own credits, so we don't cap
  // them. Disabled when MCP_LOG_BUDGET is unset -> identical to v1.
  const budget = opts.delegated === false ? unlimitedLogBudget() : getSharedLogBudget();
  let runtimeHandshakeCoordinator: HandshakeCoordinator | undefined;
  let runtimeAgentHandshakeCoordinator: AgentHandshakeCoordinator | undefined;
  let runtimeAgentHandshakeInvitationService: AgentHandshakeInvitationService | undefined;
  const handshakeCoordinator = (): HandshakeCoordinator => {
    if (opts.handshakeCoordinator) return opts.handshakeCoordinator;
    runtimeHandshakeCoordinator ??= createRuntimeHandshakeCoordinator({
      budget,
      clockchain: client,
      principal: opts.principalId ?? "stdio",
    });
    return runtimeHandshakeCoordinator;
  };
  const agentHandshakeCoordinator = (): AgentHandshakeCoordinator => {
    if (opts.agentHandshakeCoordinator) return opts.agentHandshakeCoordinator;
    runtimeAgentHandshakeCoordinator ??= createRuntimeAgentHandshakeCoordinator({
      clockchain: client,
      principal: opts.principalId ?? "stdio",
    });
    return runtimeAgentHandshakeCoordinator;
  };
  const agentHandshakeInvitationService = (): AgentHandshakeInvitationService => {
    if (opts.agentHandshakeInvitationService) return opts.agentHandshakeInvitationService;
    runtimeAgentHandshakeInvitationService ??= getRuntimeAgentHandshakeInvitationService();
    return runtimeAgentHandshakeInvitationService;
  };

  // ===== TIME MCP =====
  // get_time is registered on every surface (product and full).

  server.registerTool(
    "get_time",
    {
      title: "Get Clockchain time",
      description:
        "Get the latest consented block time and height from the Clockchain network.",
      inputSchema: {},
    },
    async () => run("get_time", () => client.getTime()),
  );

  // Product surface: only get_time is production-ready (CLO-99). Return here so
  // the remaining 30 testnet/beta tools are never exposed on the product slice.
  // Full surface (default): fall through and register all tools as before.
  if ((opts.surface ?? "full") === "product") return;

  server.registerTool(
    "get_timestamp",
    {
      title: "Get consensus timestamp detail",
      description:
        "Get detailed consensus timestamp info (Marzullo time, votes, node participation).",
      inputSchema: {},
    },
    async () => run("get_timestamp", () => client.getTimestamp()),
  );

  server.registerTool(
    "get_block",
    {
      title: "Get block",
      description:
        'Get a block by height. Use "latest" for the most recent block.',
      inputSchema: {
        height: z
          .union([z.string(), z.number()])
          .describe('Block height, or "latest".'),
      },
    },
    async ({ height }) => run("get_block", () => client.getBlock(height)),
  );

  server.registerTool(
    "get_validation",
    {
      title: "Get validation block",
      description:
        "Get validation data (votes, trust %, participation) for a block height. " +
        "Not all blocks have validation data.",
      inputSchema: {
        height: z
          .union([z.string(), z.number()])
          .describe("Block height to fetch validation data for."),
      },
    },
    async ({ height }) =>
      run("get_validation", () => client.getValidationBlock(height)),
  );

  // ===== LOGGING MCP =====

  server.registerTool(
    "log_action",
    {
      title: "Log an action to the ledger",
      description:
        "Anchor content to the Clockchain ledger. Pass `content` (the server " +
        "SHA-256-hashes it — the content is hashed, never stored) OR a pre-computed " +
        "`asset_hash`. Returns a ledgerId; blockHeight is null (pending) until the " +
        "leader writes the block ~0.6s later. Optional `action_type` and `intent_type` " +
        "label the action; " + LOG_LABEL_NOTE + " With labels, the response's " +
        "label_envelope shows how the anchored hash was built.",
      inputSchema: {
        content: z
          .string()
          .optional()
          .describe("Raw content to notarize; the server SHA-256-hashes it (hashed, never stored). Provide this OR asset_hash."),
        asset_hash: z
          .string()
          .regex(
            /^[0-9a-fA-F]+$/,
            "asset_hash must be a hex string (e.g. a SHA-256 digest).",
          )
          .optional()
          .describe("Pre-computed hex hash (64 hex chars for SHA-256). Provide this OR content."),
        asset_reference_id: z
          .string()
          .describe("Stable reference id for the asset (exact-match on search)."),
        hash_type: z
          .string()
          .optional()
          .describe('Hash algorithm. Default "SHA-256" (MUST be hyphenated).'),
        version_number: z
          .number()
          .optional()
          .describe("Version number. Default 1."),
        additional_info: z
          .string()
          .optional()
          .describe(
            "Plain text only. The gateway strips punctuation/JSON server-side; " +
              "do NOT store structured metadata here.",
          ),
        did: z
          .string()
          .optional()
          .describe("Optional DID; if provided it is included in the reference id."),
        wait: z
          .boolean()
          .optional()
          .describe(
            "If true, poll until the entry is confirmed on-chain (blockHeight " +
              "populated) or wait_ms elapses, and return the confirmed record. " +
              "Default false (returns immediately with blockHeight null/pending).",
          ),
        wait_ms: z
          .number()
          .int()
          .positive()
          .optional()
          .describe("Max time to wait for confirmation, in ms. Default 15000. Only used when wait=true."),
        action_type: z
          .string()
          .optional()
          .describe(`Optional. What kind of act this is, as you report it: ${ACTION_TYPE_CHOICES}. ${LOG_LABEL_NOTE}`),
        intent_type: z
          .string()
          .optional()
          .describe(`Optional. What this act is for, as you report it: ${INTENT_TYPE_CHOICES}. ${LOG_LABEL_NOTE}`),
        idempotency_key: idempotencyKeySchema,
        allow_degraded: allowDegradedSchema,
      },
    },
    async ({
      content,
      asset_hash,
      asset_reference_id,
      hash_type,
      version_number,
      additional_info,
      did,
      wait,
      wait_ms,
      action_type,
      intent_type,
      idempotency_key,
      allow_degraded,
    }) =>
      run("log_action", () => idempotent(idempotency_key, async () => {
        // Check the optional labels first: a bad one is refused before any read, write or budget use.
        let labels: Declared;
        try {
          labels = checkDeclared({ action_type, intent_type });
        } catch (e) {
          // Shadow's wording ends "send the step again"; here it is this call that is sent again.
          if (e instanceof Error) e.message = e.message.replace(/then send the step again\.$/, "then call log_action again.");
          throw e;
        }
        const labelled = Boolean(labels.actionType || labels.intentType);
        // The reference exactly as it will be stored (did folded in): never under a reserved prefix (`shadow:`, `standalone-handshake-v1:`).
        refuseReservedReference(did ? `${did}:${asset_reference_id}` : asset_reference_id);
        // Truthful anchoring: refuse the write up front if the pool is degraded (unless opted in).
        await ensurePoolHealthy(client, allow_degraded);
        // Enforce the optional per-process write cap before spending a credit.
        budget.check();
        // Derive the asset hash: prefer hashing `content` server-side (agent-friendly —
        // an LLM can't compute SHA-256, and the content is hashed, never stored), else
        // accept a pre-computed `asset_hash` (validated against its digest length).
        let assetHash: string;
        let effectiveHashType = hash_type;
        let labelledHashType = "SHA-256";
        if (content != null && content !== "") {
          assetHash = computeHash(content);
          effectiveHashType = "SHA-256";
        } else if (asset_hash) {
          const hashAlg = (hash_type ?? "SHA-256").toUpperCase().replace(/[^A-Z0-9]/g, "");
          const HASH_HEX_LEN: Record<string, number> = { SHA256: 64, SHA1: 40, SHA224: 56, SHA384: 96, SHA512: 128, MD5: 32 };
          const need = HASH_HEX_LEN[hashAlg];
          if (need && asset_hash.length !== need) {
            throw new Error(
              `asset_hash is ${asset_hash.length} hex chars but ${hash_type ?? "SHA-256"} digests are ${need}. Pass the real ${hash_type ?? "SHA-256"} hex digest.`,
            );
          }
          assetHash = asset_hash;
          // With labels, hash_type goes into the envelope, so it must be one known name, written one way.
          if (labelled) {
            const name = HASH_NAMES[hashAlg];
            if (!name) throw new Error(`With action_type or intent_type, hash_type must be one of ${Object.values(HASH_NAMES).join(", ")}.`);
            labelledHashType = name;
          }
        } else {
          throw new Error("Provide either `content` (the server hashes it) or a pre-computed `asset_hash`.");
        }
        // With labels, anchor the v1 envelope's hash instead (see logLabelEnvelope); the labels themselves stay off
        // the ledger: additional_info and the reference id are exactly what the caller passed.
        const sealed = labelled
          ? logLabelEnvelope(
              content != null && content !== ""
                ? { contentSha256: assetHash }
                : { assetHash, hashType: labelledHashType },
              labels,
            )
          : undefined;
        if (sealed) {
          assetHash = sealed.anchored_hash;
          effectiveHashType = "SHA-256";
        }
        // If a DID is provided, fold it into the reference id so the anchor is
        // attributable to the agent identity. (additionalInfo is plain-text-only
        // and sanitized server-side, so identity must not be stored there.)
        const assetReferenceId = did
          ? `${did}:${asset_reference_id}`
          : asset_reference_id;
        const result = await client.log({
          assetHash,
          assetReferenceId,
          hashType: effectiveHashType,
          versionNumber: version_number,
          additionalInfo: additional_info,
        });
        // Only count successful writes (a failed write spends no credit).
        budget.record();
        if (wait) {
          // Poll the ledger until blockHeight populates (confirmed) or timeout.
          // On timeout this returns the last (still-pending) record rather than
          // throwing, so the caller always gets the ledgerId back.
          const confirmed = await client.waitForConfirmation(
            result.ledgerId,
            wait_ms ?? 15000,
          );
          return sealed ? { ...okWrite(confirmed), label_envelope: sealed } : okWrite(confirmed);
        }
        return sealed ? { ...okWrite(result), label_envelope: sealed } : okWrite(result);
      })),
  );

  server.registerTool(
    "search_actions",
    {
      title: "Search ledger by reference id",
      description:
        "Find ledger records by exact assetReferenceId (no prefix search).",
      inputSchema: {
        asset_reference_id: z
          .string()
          .describe("Exact assetReferenceId to search for."),
      },
    },
    async ({ asset_reference_id }) =>
      run("search_actions", () => client.searchAsset(asset_reference_id)),
  );

  server.registerTool(
    "get_log_entry",
    {
      title: "Get ledger entry",
      description: "Fetch a single ledger record by its ledgerId.",
      inputSchema: {
        ledger_id: z.string().describe("The ledgerId to fetch."),
      },
    },
    async ({ ledger_id }) =>
      run("get_log_entry", () => client.getLedgerEntry(ledger_id)),
  );

  server.registerTool(
    "verify_asset",
    {
      title: "Verify an asset against the ledger",
      description:
        "Fetch a ledger record and compare a current hash to the anchored hash.",
      inputSchema: {
        ledger_id: z.string().describe("The ledgerId to verify against."),
        current_hash: z
          .string()
          .describe("The current hash of the asset to compare."),
      },
    },
    async ({ ledger_id, current_hash }) =>
      run("verify_asset", async () => {
        const record = await client.getLedgerEntry(ledger_id);
        return {
          match: record.assetHash === current_hash,
          ledgerId: record.ledgerId,
          blockHeight: record.blockHeight,
          anchoredHash: record.assetHash,
          currentHash: current_hash,
          assetReferenceId: record.assetReferenceId,
        };
      }),
  );

  // ----- Verified-time tools: stopwatch -----
  //
  // A tamper-evident ELAPSED time: two independently anchored markers, elapsed
  // computed from the ledger's own timestamps and re-verifiable from the two
  // immutable blocks. Same conventions as @clockchain/clock-sdk's stopwatch
  // (reference ids `stopwatch:<label>:start|stop`, hashed preimage), kept
  // inline because the container image ships only core + mcp-server. The
  // server holds no state between calls: stop re-reads the start marker by
  // ledgerId, so a caller cannot hand in a fabricated start time.

  const stopwatchWaitMsSchema = z
    .number()
    .int()
    .positive()
    .optional()
    .describe("Max time to wait for the marker's block, in ms. Default 30000.");

  /** Shape a ledger record into a stopwatch marker (both timestamps parsed to epoch ms). */
  function stopwatchMarker(record: {
    ledgerId: string;
    blockHeight: string | null;
    createdTimestamp: string;
    assetHash: string;
    assetReferenceId: string;
  }) {
    return {
      ledgerId: record.ledgerId,
      blockHeight: record.blockHeight,
      createdTimestamp: record.createdTimestamp,
      epochMs: parseClockTime(record.createdTimestamp),
      assetHash: record.assetHash,
      assetReferenceId: record.assetReferenceId,
    };
  }

  /** Anchor one marker (start|stop) and wait for its block. Spends one log credit. */
  async function anchorStopwatchMarker(
    label: string,
    kind: "start" | "stop",
    waitMs: number | undefined,
    allowDegraded: boolean | undefined,
  ) {
    await ensurePoolHealthy(client, allowDegraded);
    budget.check();
    const created = await client.log({
      assetHash: computeHash(`stopwatch-${kind}:${label}:${Date.now()}`),
      assetReferenceId: `stopwatch:${label}:${kind}`,
      additionalInfo: `stopwatch ${kind}`,
    });
    budget.record();
    const confirmed = await client.waitForConfirmation(created.ledgerId, waitMs ?? 30000);
    return stopwatchMarker(confirmed);
  }

  server.registerTool(
    "stopwatch_start",
    {
      title: "Start a verified stopwatch",
      description:
        "Anchor a stopwatch START marker on Clockchain and wait for its block. " +
        "Returns the marker; pass its `ledgerId` to stopwatch_stop as `start_ledger_id`. " +
        "Elapsed time is later measured between the two markers' consensus " +
        "timestamps, not your local clock. Write — spends one log credit.",
      inputSchema: {
        label: z
          .string()
          .min(1)
          .max(128)
          .describe("What is being timed (plain text; becomes part of the reference id `stopwatch:<label>:start`)."),
        wait_ms: stopwatchWaitMsSchema,
        idempotency_key: idempotencyKeySchema,
        allow_degraded: allowDegradedSchema,
      },
    },
    async ({ label, wait_ms, idempotency_key, allow_degraded }) =>
      run("stopwatch_start", () => idempotent(idempotency_key, async () => {
        const start = await anchorStopwatchMarker(label, "start", wait_ms, allow_degraded);
        return okWrite({
          label,
          blockHeight: start.blockHeight,
          start,
          next: "Call stopwatch_stop with { label, start_ledger_id: start.ledgerId } to close the measurement.",
        });
      })),
  );

  server.registerTool(
    "stopwatch_stop",
    {
      title: "Stop a verified stopwatch",
      description:
        "Anchor a stopwatch STOP marker, re-read the START marker from the ledger by " +
        "its ledgerId, and return the measurement: both markers plus `elapsedMs` = " +
        "stop.createdTimestamp − start.createdTimestamp (consensus-recorded, not the " +
        "caller's clock). `status` is \"anchored\" only when BOTH markers have a block. " +
        "Write — spends one log credit.",
      inputSchema: {
        label: z
          .string()
          .min(1)
          .max(128)
          .describe("The same label passed to stopwatch_start."),
        start_ledger_id: z
          .string()
          .describe("The `start.ledgerId` returned by stopwatch_start."),
        wait_ms: stopwatchWaitMsSchema,
        idempotency_key: idempotencyKeySchema,
        allow_degraded: allowDegradedSchema,
      },
    },
    async ({ label, start_ledger_id, wait_ms, idempotency_key, allow_degraded }) =>
      run("stopwatch_stop", () => idempotent(idempotency_key, async () => {
        // The start marker comes from the ledger, never from the caller.
        const startRecord = await client.getLedgerEntry(start_ledger_id);
        const expectedRef = `stopwatch:${label}:start`;
        if (startRecord.assetReferenceId !== expectedRef) {
          throw new ApiError(
            `start_ledger_id ${start_ledger_id} is "${startRecord.assetReferenceId}", not the start marker "${expectedRef}" — pass the ledgerId returned by stopwatch_start for this label.`,
            400,
          );
        }
        const start = stopwatchMarker(startRecord);
        const stop = await anchorStopwatchMarker(label, "stop", wait_ms, allow_degraded);
        const elapsedMs = stop.epochMs - start.epochMs;
        const bothAnchored = start.blockHeight != null && stop.blockHeight != null;
        return okWrite({
          label,
          // okWrite derives the anchor status from this: anchored only if both
          // markers landed a block (a stop that confirmed on top of a pending
          // start is still not a verifiable measurement).
          blockHeight: bothAnchored ? stop.blockHeight : null,
          elapsedMs: Number.isFinite(elapsedMs) ? elapsedMs : null,
          start,
          stop,
          verify: {
            how: "stopwatch_verify { start_ledger_id, stop_ledger_id } — recomputes elapsed from the two immutable block times, keyless.",
            start: { ledgerId: start.ledgerId, blockHeight: start.blockHeight },
            stop: { ledgerId: stop.ledgerId, blockHeight: stop.blockHeight },
          },
        });
      })),
  );

  server.registerTool(
    "stopwatch_verify",
    {
      title: "Verify a stopwatch measurement keylessly",
      description:
        "Counterparty check for a stopwatch measurement: verify BOTH markers against " +
        "the immutable on-chain blocks (no api key) and recompute the elapsed time " +
        "from the two block times (`elapsedOnChainMs`). Also reports the ledger's " +
        "recorded elapsed (`elapsedRecordedMs`, advisory cache) so the two can be " +
        "compared. Read-only; testnet.",
      inputSchema: {
        start_ledger_id: z.string().describe("The start marker's ledgerId."),
        stop_ledger_id: z.string().describe("The stop marker's ledgerId."),
        start_block_height: z
          .union([z.string(), z.number()])
          .optional()
          .describe("The start marker's blockHeight when known (skips the advisory cache lookup)."),
        stop_block_height: z
          .union([z.string(), z.number()])
          .optional()
          .describe("The stop marker's blockHeight when known."),
      },
    },
    async ({ start_ledger_id, stop_ledger_id, start_block_height, stop_block_height }) =>
      run("stopwatch_verify", async () => {
        const [startChain, stopChain] = await Promise.all([
          client.verifyOnChain(start_ledger_id, start_block_height),
          client.verifyOnChain(stop_ledger_id, stop_block_height),
        ]);
        const onChain = (v: { verifiedAgainst: string }) => v.verifiedAgainst === "on-chain block";
        // Block times: the immutable consensus time of each anchoring block.
        const blockTimeOf = async (height?: string) =>
          height == null ? null : await client.getBlock(height).then((b) => b.blockTime ?? null).catch(() => null);
        const [startBlockTime, stopBlockTime] = await Promise.all([
          blockTimeOf(startChain.blockHeight),
          blockTimeOf(stopChain.blockHeight),
        ]);
        const startMs = parseClockTime(startBlockTime);
        const stopMs = parseClockTime(stopBlockTime);
        const elapsedOnChainMs =
          Number.isFinite(startMs) && Number.isFinite(stopMs) ? stopMs - startMs : null;
        // Advisory: the ledger records' own createdTimestamps (rewritable cache).
        const [startRec, stopRec] = await Promise.all([
          client.getLedgerEntry(start_ledger_id).catch(() => null),
          client.getLedgerEntry(stop_ledger_id).catch(() => null),
        ]);
        const recStart = parseClockTime(startRec?.createdTimestamp);
        const recStop = parseClockTime(stopRec?.createdTimestamp);
        const elapsedRecordedMs =
          Number.isFinite(recStart) && Number.isFinite(recStop) ? recStop - recStart : null;
        const ordered =
          startChain.blockHeight != null &&
          stopChain.blockHeight != null &&
          Number(stopChain.blockHeight) >= Number(startChain.blockHeight);
        const verified = onChain(startChain) && onChain(stopChain) && ordered && elapsedOnChainMs != null && elapsedOnChainMs >= 0;
        return {
          verified,
          keyless: true,
          elapsedOnChainMs,
          elapsedRecordedMs,
          start: { ...startChain, blockTime: startBlockTime },
          stop: { ...stopChain, blockTime: stopBlockTime },
          note: verified
            ? "Both markers resolve to immutable on-chain blocks in causal order; elapsedOnChainMs is the difference of the two block times."
            : "Not verified: a marker is missing from its block, the blocks are out of order, or a block time could not be read. Do not treat elapsedRecordedMs as proof.",
        };
      }),
  );

  // ----- Verified-time tools: timer + alarm (hosted keeper) -----
  //
  // Server-side one-shots on Clockchain-disciplined time that fire while the
  // caller is offline; each fire is anchored as a keyless-verifiable receipt.
  // Control plane here; the dispatch loop is keeper-runtime.ts. Owner scoping
  // uses the transport-resolved caller identity (never a client-supplied value).
  // Delivery: poll (timer_status) always; a Standard-Webhooks POST only when the
  // deployment has webhook delivery configured — server-side POSTs to arbitrary
  // URLs are the abuse surface, so they stay off until the allow-list is in place.

  const keeperOf = (): Keeper => opts.keeper ?? getRuntimeKeeper();
  const webhooksOn = opts.keeperWebhooks ?? keeperWebhooksEnabled();
  const ownerSecretFor = opts.keeperWebhookSecretFor ?? ((o: string) => keeperOwnerWebhookSecret(o));
  const owner = opts.principalId ?? "stdio";
  const MIN_DELAY_MS = 1_000;
  const MAX_HORIZON_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
  const MIN_INTERVAL_MS = 60_000; // an interval fire spends a credit each time

  const fireOf = (t: Trigger) =>
    t.fires.map((f) => ({
      fireId: f.fireId,
      scheduledForMs: f.scheduledForMs,
      scheduledForIso: new Date(f.scheduledForMs).toISOString(),
      firedAtMs: f.firedAtMs,
      firedAtIso: new Date(f.firedAtMs).toISOString(),
      firedAtUncertaintyMs: f.firedAtUncertaintyMs,
      delivery: f.delivery,
      anchor: {
        status: f.anchor.status,
        ledgerId: f.anchor.ledgerId,
        blockHeight: f.anchor.blockHeight,
        eventHash: f.anchor.eventHash,
      },
      // The persisted Agent Attested Receipt (null until the anchor write succeeds):
      // pass anchor.ledgerId + blockHeight to verify_cross_party for the keyless check.
      receipt: f.anchor.receipt ?? null,
    }));
  const triggerView = (t: Trigger) => ({
    id: t.id,
    label: t.label ?? null,
    status: t.status,
    mode: t.mode,
    intervalMs: t.intervalMs ?? null,
    fireAtMs: t.fireAtMs,
    fireAtIso: new Date(t.fireAtMs).toISOString(),
    delivery: t.target ? "webhook" : "poll",
    target: t.target,
    lastError: t.lastError,
    fires: fireOf(t),
  });
  const armed = (t: Trigger, kind: "timer" | "alarm") => ({
    id: t.id,
    kind,
    status: t.status,
    fireAtMs: t.fireAtMs,
    fireAtIso: new Date(t.fireAtMs).toISOString(),
    mode: t.mode,
    delivery: t.target ? "webhook" : "poll",
    ...(t.target
      ? {
          // Shown once per registration; derived per owner so the server secret stays private.
          webhookSecret: ownerSecretFor(t.sub),
          webhookVerify:
            "Verify each POST's `webhook-signature` (Standard Webhooks: HMAC-SHA256 over `${webhook-id}.${webhook-timestamp}.${body}`) with webhookSecret; `webhook-id` is the fire id and is reused on retries.",
        }
      : {}),
    next: t.target
      ? "Armed. Fires on verified time even if you disconnect; the fire is POSTed to your webhook (signed) and anchored. Poll timer_status { id } for the receipt."
      : `Armed. Fires on verified time even if you disconnect. Poll timer_status { id: "${t.id}" } after ${new Date(t.fireAtMs).toISOString()}; the fire's receipt (ledgerId + blockHeight) verifies keylessly with verify_cross_party.`,
  });
  const webhookSchema = z
    .string()
    .url()
    .optional()
    .describe(
      "Optional HTTPS URL to POST when it fires (Standard-Webhooks signed). Omit to poll with timer_status instead." +
        (webhooksOn ? "" : " Webhook delivery is not enabled on this deployment; omit it."),
    );
  const requireWebhooksOn = (url: string | undefined) => {
    if (url && !webhooksOn) {
      throw new ApiError(
        "Webhook delivery is not enabled on this deployment. Omit webhook_url and poll timer_status { id } instead.",
        400,
      );
    }
  };
  const parseFireAt = (v: string | number): number => {
    const ms = typeof v === "number" ? v : Date.parse(v);
    if (!Number.isFinite(ms)) throw new ApiError(`fire_at "${v}" is not epoch milliseconds or ISO-8601.`, 400);
    return ms;
  };
  const checkHorizon = (fireAtMs: number, nowMs: number) => {
    if (fireAtMs - nowMs > MAX_HORIZON_MS) {
      throw new ApiError(`fire time is more than 30 days out (${new Date(fireAtMs).toISOString()}); the hosted keeper holds triggers for at most 30 days.`, 400);
    }
  };

  server.registerTool(
    "timer_set",
    {
      title: "Set a verified timer",
      description:
        "Start a one-shot timer of `delay_ms` on Clockchain consensus time. The hosted keeper " +
        "fires it even if you disconnect, never early, and anchors the fire as a keyless-verifiable " +
        "receipt. Returns the timer id; poll timer_status { id } for the fire and its receipt. " +
        "Testnet; each fire spends one log credit.",
      inputSchema: {
        delay_ms: z
          .number()
          .int()
          .min(MIN_DELAY_MS)
          .max(MAX_HORIZON_MS)
          .describe("Duration until it fires, in ms (1 s .. 30 days)."),
        label: z.string().max(128).optional().describe("What this timer is for (plain text)."),
        payload: z.unknown().optional().describe("Optional JSON hashed into the anchor (and delivered if a webhook is set)."),
        webhook_url: webhookSchema,
      },
    },
    async ({ delay_ms, label, payload, webhook_url }) =>
      run("timer_set", async () => {
        requireWebhooksOn(webhook_url);
        const k = keeperOf();
        const now = k.now(); // disciplined consensus time, not the host clock
        const t = await k.schedule({
          sub: owner,
          fireAtMs: now + delay_ms,
          target: webhook_url ?? null,
          label,
          payload,
        });
        return { ...armed(t, "timer"), armedAtMs: now, armedAtIso: new Date(now).toISOString(), delayMs: delay_ms };
      }),
  );

  server.registerTool(
    "alarm_set",
    {
      title: "Set a verified alarm",
      description:
        "Fire at an absolute time `fire_at` (epoch ms or ISO-8601) on Clockchain consensus time. " +
        "The hosted keeper fires it even if you disconnect, never early, and anchors the fire as a " +
        "keyless-verifiable receipt. `every_ms` makes it recurring (re-arms after each anchored " +
        "fire; cancel to stop). Returns the alarm id; poll timer_status { id }. Testnet; each fire " +
        "spends one log credit.",
      inputSchema: {
        fire_at: z.union([z.string(), z.number()]).describe("When to fire: epoch milliseconds or an ISO-8601 timestamp (UTC)."),
        every_ms: z
          .number()
          .int()
          .min(MIN_INTERVAL_MS)
          .optional()
          .describe("Optional: re-fire every this many ms (minimum 60000). Each fire spends a credit."),
        label: z.string().max(128).optional().describe("What this alarm is for (plain text)."),
        payload: z.unknown().optional().describe("Optional JSON hashed into the anchor (and delivered if a webhook is set)."),
        webhook_url: webhookSchema,
      },
    },
    async ({ fire_at, every_ms, label, payload, webhook_url }) =>
      run("alarm_set", async () => {
        requireWebhooksOn(webhook_url);
        const k = keeperOf();
        const now = k.now();
        const fireAtMs = parseFireAt(fire_at);
        checkHorizon(fireAtMs, now);
        const t = await k.schedule({
          sub: owner,
          fireAtMs,
          target: webhook_url ?? null,
          label,
          payload,
          mode: every_ms ? "interval" : "once",
          intervalMs: every_ms,
        });
        const late = fireAtMs < now;
        return {
          ...armed(t, "alarm"),
          armedAtMs: now,
          armedAtIso: new Date(now).toISOString(),
          ...(late
            ? { warning: `fire_at is already in the past on consensus time (${new Date(now).toISOString()}); it fires on the next tick, once, and the receipt records the original target.` }
            : {}),
        };
      }),
  );

  server.registerTool(
    "timer_status",
    {
      title: "Read a timer or alarm",
      description:
        "Status of one of your timers/alarms: scheduled | firing | done | cancelled | dead, its " +
        "fire time, and every fire with its anchor (ledgerId, blockHeight) and receipt. A fire is " +
        "'done' only once anchored. Read-only.",
      inputSchema: { id: z.string().describe("The id returned by timer_set / alarm_set.") },
    },
    async ({ id }) =>
      run("timer_status", async () => {
        const t = await keeperOf().get(id, owner);
        if (!t) throw new ApiError(`No timer/alarm "${id}" for this caller.`, 404);
        return triggerView(t);
      }),
  );

  server.registerTool(
    "timer_cancel",
    {
      title: "Cancel a timer or alarm",
      description: "Cancel one of your timers/alarms so it no longer fires. Idempotent on an already-finished one.",
      inputSchema: { id: z.string().describe("The id returned by timer_set / alarm_set.") },
    },
    async ({ id }) =>
      run("timer_cancel", async () => {
        const t = await keeperOf().cancel(id, owner);
        if (!t) throw new ApiError(`No timer/alarm "${id}" for this caller.`, 404);
        return { id: t.id, status: t.status, cancelled: t.status === "cancelled" };
      }),
  );

  server.registerTool(
    "timer_list",
    {
      title: "List your timers and alarms",
      description: "Every timer/alarm registered by this caller, soonest first, with status and fires. Read-only.",
      inputSchema: {},
    },
    async () =>
      run("timer_list", async () => {
        const all = await keeperOf().list(owner);
        return { count: all.length, triggers: all.map(triggerView) };
      }),
  );

  // ===== AGENT IDENTITY MCP =====
  // Read/attestation surface: ERC-8004 resolve + agent-attested receipts. The
  // hash-anchored identity writes (mint/revoke/delegate/history) are below.

  server.registerTool(
    "resolve_agent",
    {
      title: "Resolve an ERC-8004 agent identity",
      description:
        "Resolve an agent identity via ERC-8004 (read-only). Returns status " +
        '"unknown" if resolution is not configured.',
      inputSchema: {
        agent_id: z.string().describe("The agent id to resolve."),
      },
    },
    async ({ agent_id }) =>
      run("resolve_agent", () => resolveAgent(config, agent_id)),
  );

  server.registerTool(
    "attest_action",
    {
      title: "Attest an autonomous agent action (Agent Attested Receipt)",
      description:
        "Fingerprint an agent action (SHA-256 of agent_id + action + inputs + " +
        "outputs), anchor it on-chain, and return a verifiable Agent Attested " +
        "Receipt (event hash, on-chain anchor, consensus timestamp). This is a " +
        "write; it spends a log credit. For scale, set wait=false to SUBMIT " +
        "without blocking (returns a pending receipt immediately) and poll with " +
        "complete_attestation.",
      inputSchema: {
        agent_id: z.string().describe("Who acted (ERC-8004 agentId or an agent label)."),
        action: z.string().describe('What they did, e.g. "execute_trade".'),
        inputs: jsonObjectSchema("The exact decision inputs.").optional(),
        outputs: jsonObjectSchema("The exact decision outputs.").optional(),
        wait: z
          .boolean()
          .optional()
          .describe(
            "Wait for on-chain confirmation. Default true. Set false to submit " +
              "without blocking and poll with complete_attestation.",
          ),
        wait_ms: z.number().int().positive().optional().describe("Max wait, ms. Default 15000."),
        idempotency_key: idempotencyKeySchema,
        allow_degraded: allowDegradedSchema,
      },
    },
    async ({ agent_id, action, inputs, outputs, wait, wait_ms, idempotency_key, allow_degraded }) =>
      run("attest_action", () => idempotent(idempotency_key, async () => {
        // attestAction stores `${agent_id}:${action}:<ms>`: refuse it before any network call if that is reserved.
        refuseReservedReference(`${agent_id}:${action}:`);
        // Guard + reuse: thread the health the guard already fetched into
        // attestAction so it doesn't fetch /getTime twice.
        const poolHealth = await ensurePoolHealthy(client, allow_degraded);
        budget.check();
        const receipt = await client.attestAction(
          {
            agentId: agent_id,
            action,
            inputs: inputs === undefined ? undefined : asJsonObject(inputs, "inputs"),
            outputs: outputs === undefined ? undefined : asJsonObject(outputs, "outputs"),
            wait,
            waitMs: wait_ms,
          },
          poolHealth,
        );
        budget.record();
        // Truthful anchoring: the receipt's top-level status already reflects anchoring
        // (confirmed:false -> "pending"/"degraded"); echo a PENDING warning so an
        // un-anchored attestation is never read as an unqualified success.
        if (receipt.status !== "anchored") {
          return {
            ...receipt,
            warning:
              "PENDING — not yet anchored; poll complete_attestation until " +
              "anchor.confirmed is true before treating this receipt as confirmed.",
          };
        }
        return receipt;
      })),
  );

  server.registerTool(
    "verify_receipt",
    {
      title: "Verify an Agent Attested Receipt",
      description:
        "Independently re-verify a receipt: recompute the event hash from the " +
        "receipt's own payload and confirm it matches the hash anchored in the " +
        "IMMUTABLE on-chain block (keyless GET /searchAssetFromChain, keyed by the " +
        "receipt's own blockHeight) — NOT the rewritable record cache, so a " +
        "tampered cache cannot redirect the check. Falls back to the cache only " +
        "when not yet anchored on-chain (see verifiedAgainst). Pass the full " +
        "receipt object returned by attest_action.",
      inputSchema: {
        receipt: jsonObjectSchema("The full receipt object from attest_action, unmodified."),
      },
    },
    async ({ receipt }) =>
      run("verify_receipt", () => {
        const r = asJsonObject(receipt, "receipt");
        requireFullObject(r, "receipt", RECEIPT_KEYS, "attest_action");
        return client.verifyReceipt(r as unknown as AgentReceipt);
      }),
  );

  server.registerTool(
    "complete_attestation",
    {
      title: "Complete a pending Agent Attested Receipt (submit → poll)",
      description:
        "The poll half of the non-blocking attest path. Run attest_action with " +
        "wait=false to SUBMIT — it returns a pending receipt immediately " +
        "(anchor.confirmed=false, blockHeight null) without holding the connection " +
        "for the ~15s block wait. Then call this to POLL: it re-checks the ledger " +
        "and, once the block has landed, returns the COMPLETED receipt (blockHeight, " +
        "consensus time, validation filled in, anchor.confirmed=true). If the block " +
        "has not landed yet it returns the still-pending receipt — call again. " +
        "Read-only; spends no log credit.",
      inputSchema: {
        receipt: jsonObjectSchema(
          "The full (possibly pending) receipt object from attest_action, unmodified.",
        ),
      },
    },
    async ({ receipt }) =>
      run("complete_attestation", async () => {
        const r = asJsonObject(receipt, "receipt");
        requireFullObject(r, "receipt", RECEIPT_KEYS, "attest_action");
        const completed = await client.completeReceipt(r as unknown as AgentReceipt);
        // Truthful anchoring: a still-pending re-poll must keep saying so — never let the
        // poll path quietly look like success.
        if (completed.status !== "anchored") {
          return {
            ...completed,
            warning:
              "PENDING — not yet anchored; call complete_attestation again until " +
              "anchor.confirmed is true before treating this receipt as confirmed.",
          };
        }
        return completed;
      }),
  );

  // ===== SCHEDULER MCP =====
  // Wraps the live /api/contract/* surface. Testnet; non-custodial (the caller
  // signs — the server NEVER holds a key); create_schedule deploys a
  // time-triggered contract, which is a value-moving write.

  server.registerTool(
    "get_contract_types",
    {
      title: "List schedulable contract types",
      description:
        "List the ERC contract types the scheduler can deploy (e.g. ERC-20, " +
        "ERC-721). Testnet. Read-only; moves no value.",
      inputSchema: {},
    },
    async () => run("get_contract_types", () => client.getContractTypes()),
  );

  server.registerTool(
    "estimate_schedule",
    {
      title: "Estimate a scheduled contract deploy (propose)",
      description:
        "Propose step of propose-then-approve: price a time-triggered contract " +
        "deploy and return the exact params to sign. Testnet; non-custodial (the " +
        "caller signs, the server never holds a key). Required params include " +
        "blockchain, contractType, contractName, and scheduledTimestamp (epoch " +
        "seconds), plus per-ERC fields (symbol/supply/…). Moves no value.",
      inputSchema: {
        params: z
          .record(z.string(), z.union([z.string(), z.number()]))
          .describe(
            "Contract params (forwarded as query params): blockchain, " +
              "contractType, contractName, scheduledTimestamp, plus per-ERC fields.",
          ),
      },
    },
    async ({ params }) =>
      run("estimate_schedule", () =>
        client.estimateContract(params as ContractParams),
      ),
  );

  server.registerTool(
    "create_schedule",
    {
      title: "Create a scheduled contract deploy (approve)",
      description:
        "Approve step of propose-then-approve: deploy a time-triggered contract. " +
        "Accepts the params from estimate_schedule PLUS the gas numbers from the " +
        "chosen estimate, an INTEGER nonce, and a caller-supplied wallet " +
        "signature. The signature is a NON-CUSTODIAL EVM wallet signature " +
        "(personal_sign pattern) — the caller signs client-side and the server " +
        "NEVER holds a private key. The exact signed-message format and any " +
        "testnet enforcement are unconfirmed; NEVER fabricate a signature. " +
        "Testnet. This is a value-moving write.",
      inputSchema: {
        params: z
          .record(z.string(), z.union([z.string(), z.number()]))
          .describe("The same params priced by estimate_schedule."),
        gas_fees: z.number().describe("gasFees from the chosen estimate."),
        min_gas_fees: z.number().optional().describe("minGasFees from the chosen estimate."),
        max_gas_fees: z.number().optional().describe("maxGasFees from the chosen estimate."),
        total_payable_price: z.number().describe("totalPayablePrice from the chosen estimate."),
        total_payable_price_unit: z
          .string()
          .optional()
          .describe('Price unit, e.g. "ETH".'),
        nonce: z
          .number()
          .int()
          .describe("INTEGER nonce (per Swagger; NOT a string)."),
        signature: z
          .string()
          .describe(
            "Caller-produced EVM wallet signature (personal_sign pattern). " +
              "Non-custodial; never fabricated.",
          ),
        deadline: z.number().int().optional().describe("Deadline (epoch int)."),
        trust_percentage: z.number().int().optional().describe("trustPercentage (int)."),
      },
    },
    async ({
      params,
      gas_fees,
      min_gas_fees,
      max_gas_fees,
      total_payable_price,
      total_payable_price_unit,
      nonce,
      signature,
      deadline,
      trust_percentage,
    }) =>
      run("create_schedule", () => {
        const approval: ScheduleApproval = {
          gasFees: gas_fees,
          minGasFees: min_gas_fees,
          maxGasFees: max_gas_fees,
          totalPayablePrice: total_payable_price,
          totalPayablePriceUnit: total_payable_price_unit,
          nonce,
          signature,
          deadline,
          trustPercentage: trust_percentage,
        };
        return client.scheduleContract(params as ContractParams, approval);
      }),
  );

  server.registerTool(
    "list_schedules",
    {
      title: "List scheduled contracts",
      description:
        "List the scheduled contracts for the configured client via the real " +
        "endpoint GET /api/contract/client/{clientId} (returns {success, data}). " +
        "Testnet; read-only.",
      inputSchema: {},
    },
    async () => run("list_schedules", () => client.listScheduled()),
  );

  // ===== AUDIT MCP =====
  // Derivative: composes Time + Logging + Identity data and exports it in
  // regulator PRESETS. Mints no new primitive; formats are parameters, never
  // bespoke per-client tools. Testnet; designed-for court-grade, not certified.

  server.registerTool(
    "generate_audit_trail",
    {
      title: "Assemble an attested audit trail",
      description:
        "Assemble the attested history for an asset into an ordered trail " +
        "(events with hashes + block times). Derivative — composes existing " +
        "Logging + Time data, mints nothing. Testnet.",
      inputSchema: {
        asset_reference_id: z
          .string()
          .describe("Exact assetReferenceId to assemble a trail for."),
      },
    },
    async ({ asset_reference_id }) =>
      run("generate_audit_trail", () =>
        client.generateAuditTrail(asset_reference_id),
      ),
  );

  server.registerTool(
    "generate_compliance_report",
    {
      title: "Export a trail in a compliance preset",
      description:
        "Render the assembled trail into a regulator PRESET. `format` is a " +
        "parameter — adding a regulator is a preset, never a new tool. " +
        "Deterministic: same asset + format yields the same reportHash. Testnet; " +
        "designed-for court-grade, not certified.",
      inputSchema: {
        asset_reference_id: z
          .string()
          .describe("Exact assetReferenceId to report on."),
        format: z
          .enum(["eu_ai_act_art12", "sec_17a4", "iso_27001"])
          .describe("Compliance preset to render."),
      },
    },
    async ({ asset_reference_id, format }) =>
      run("generate_compliance_report", () =>
        client.generateComplianceReport(
          asset_reference_id,
          format as ComplianceFormat,
        ),
      ),
  );

  server.registerTool(
    "build_evidence_package",
    {
      title: "Build a self-contained evidence package",
      description:
        "Build a self-contained packet for one ledger record: the record + block " +
        "+ validation + a plain-English 'how to verify without trusting " +
        "Clockchain' note. Deterministic pkgHash. Testnet.",
      inputSchema: {
        ledger_id: z.string().describe("The ledgerId to package."),
      },
    },
    async ({ ledger_id }) =>
      run("build_evidence_package", () => client.buildEvidencePackage(ledger_id)),
  );

  server.registerTool(
    "verify_package",
    {
      title: "Verify an evidence package",
      description:
        "Recompute an evidence package's hash and compare its anchored hash " +
        "against the Clockchain ledger (never a local store). Returns a match " +
        "boolean. Pass the full package object from build_evidence_package.",
      inputSchema: {
        package: jsonObjectSchema(
          "The full package object from build_evidence_package, unmodified.",
        ),
      },
    },
    async ({ package: pkg }) =>
      run("verify_package", () => {
        const p = asJsonObject(pkg, "package");
        requireFullObject(p, "package", PACKAGE_KEYS, "build_evidence_package");
        return client.verifyPackage(p as unknown as EvidencePackage);
      }),
  );

  // ===== AGENT IDENTITY MCP (writes) =====
  // Hash-anchored identity writes via the /log convention (did:mint / did:revoke
  // / did:delegate). This is identity VERIFICATION (valid-at-T), NOT
  // authentication. Testnet; metadata is hash-anchored (additionalInfo strips
  // structure, so the document stays client-side); cross-agent verification and
  // enumeration are backend-gated.

  server.registerTool(
    "mint_identity",
    {
      title: "Mint an agent identity",
      description:
        "Anchor SHA-256 of the canonical identity document under did:mint:{did}. " +
        "The document stays client-side; only its hash is anchored. This is " +
        "identity VERIFICATION (valid-at-T), not authentication. Testnet; " +
        "metadata is hash-anchored (additionalInfo strips structure). " +
        "Cross-agent verification / enumeration are backend-gated. Write.",
      inputSchema: {
        did: z.string().describe("The DID to mint (e.g. did:clockchain:…)."),
        document: jsonObjectSchema("The identity document (kept client-side; only hashed)."),
        allow_degraded: allowDegradedSchema,
      },
    },
    async ({ did, document, allow_degraded }) =>
      run("mint_identity", async () => {
        const doc = asJsonObject(document, "document");
        await ensurePoolHealthy(client, allow_degraded);
        budget.check();
        const result = await client.mintIdentity(did, doc);
        budget.record();
        return okWrite(result);
      }),
  );

  server.registerTool(
    "revoke_identity",
    {
      title: "Revoke an agent identity",
      description:
        "Anchor a revocation under did:revoke:{did}. The revoke-T is attested " +
        "(load-bearing for valid-at-T). Identity VERIFICATION (valid-at-T), not " +
        "authentication. Testnet; hash-anchored; cross-agent/enumerate are " +
        "backend-gated. Write.",
      inputSchema: {
        did: z.string().describe("The DID to revoke."),
        allow_degraded: allowDegradedSchema,
      },
    },
    async ({ did, allow_degraded }) =>
      run("revoke_identity", async () => {
        await ensurePoolHealthy(client, allow_degraded);
        budget.check();
        const result = await client.revokeIdentity(did);
        budget.record();
        return okWrite(result);
      }),
  );

  server.registerTool(
    "delegate_authority",
    {
      title: "Delegate scoped, time-boxed authority",
      description:
        "Anchor a scoped, time-boxed delegation under " +
        "did:delegate:{parent}:{child}. The scope SHOULD be a subset of the " +
        "parent's capabilities. Identity VERIFICATION (valid-at-T), not " +
        "authentication. Testnet; hash-anchored (document stays client-side); " +
        "cross-agent/enumerate are backend-gated. Write.",
      inputSchema: {
        parent_did: z.string().describe("The delegating parent DID."),
        child_did: z.string().describe("The delegate (child) DID."),
        scope: z
          .array(z.string())
          .describe("The delegated capabilities (a subset of the parent's)."),
        until: z
          .string()
          .describe("Delegation expiry (RFC 3339). Time-boxed; expiry is a valid-at-T fact."),
        allow_degraded: allowDegradedSchema,
      },
    },
    async ({ parent_did, child_did, scope, until, allow_degraded }) =>
      run("delegate_authority", async () => {
        await ensurePoolHealthy(client, allow_degraded);
        budget.check();
        const result = await client.delegateAuthority({
          parentDid: parent_did,
          childDid: child_did,
          scope,
          until,
        });
        budget.record();
        return okWrite(result);
      }),
  );

  server.registerTool(
    "get_identity_history",
    {
      title: "Get a DID's attested activity history",
      description:
        "Assemble a DID's mint / revoke / delegate history (ordered) by " +
        "exact-match search over the identity references. Identity VERIFICATION " +
        "(valid-at-T), not authentication. Testnet; cross-agent enumeration is " +
        "backend-gated (searchAsset is exact-match + client-scoped). Read-only.",
      inputSchema: {
        did: z.string().describe("The DID to assemble history for."),
      },
    },
    async ({ did }) =>
      run("get_identity_history", () => client.getIdentityHistory(did)),
  );

  server.registerTool(
    "verify_identity_at",
    {
      title: "Verify a DID's authorization VALID-AT-T",
      description:
        "VALID-AT-T, the dispute-winning query: was this DID's identity " +
        "authorized at the instant T? Authorized iff an attested mint exists at " +
        "or before T and no revoke does (acted-at-T1 vs revoked-at-T2 with " +
        "T1 > T2 ⟹ provably unauthorized). This is identity VERIFICATION (was " +
        "the binding valid at T?), not authentication. Both timestamps are " +
        "independently attested on-chain; a counterparty can re-verify them " +
        "keylessly via /ledger/{id}. Testnet; own-client history (cross-client " +
        "discovery is backend-gated). Read-only.",
      inputSchema: {
        did: z.string().describe("The DID to check authorization for."),
        at: z
          .string()
          .describe("The instant T to check (RFC 3339, e.g. 2026-06-11T14:00:00Z)."),
      },
    },
    async ({ did, at }) =>
      run("verify_identity_at", () => client.verifyIdentityAt(did, at)),
  );

  // ===== CROSS-PARTY (keyless) VERIFICATION MCP =====
  // VERIFIED live: GET /ledger/{id} and POST /verifyAsset need NO api key. This
  // is what an outside counterparty runs with no Clockchain account — present-
  // and-verify works cross-party today. (Only discovery/searchAsset is scoped.)

  server.registerTool(
    "verify_cross_party",
    {
      title: "Cross-party (keyless) verification",
      description:
        "KEYLESS verification — what an outside counterparty runs with NO " +
        "Clockchain account. Verifies against the IMMUTABLE on-chain block (GET " +
        "/searchAssetFromChain, keyed by block_height) — the AUTHORITATIVE record " +
        "a tampered cache (PUT /ledger/{id}) cannot redirect. Pass a ledger_id " +
        "(and block_height when known — e.g. from a receipt's anchor) to read the " +
        "on-chain record; if block_height is omitted it is discovered via the " +
        "record cache (advisory) then still checked against the chain. Optionally " +
        "pass a hash for an ADVISORY POST /verifyAsset cache lookup. No call sends " +
        "an api key. Testnet; read-only. Provide at least one of ledger_id or hash.",
      inputSchema: {
        ledger_id: z
          .string()
          .optional()
          .describe(
            "A receipt's ledgerId to verify on-chain (GET /searchAssetFromChain).",
          ),
        block_height: z
          .union([z.string(), z.number()])
          .optional()
          .describe(
            "The receipt's anchor blockHeight. Lets verification resolve directly " +
              "to the immutable block instead of discovering the height via the " +
              "rewritable cache.",
          ),
        hash: z
          .string()
          .optional()
          .describe(
            "An asset hash for an ADVISORY keyless cache lookup (POST /verifyAsset).",
          ),
      },
    },
    async ({ ledger_id, block_height, hash }) =>
      run("verify_cross_party", async () => {
        if (!ledger_id && !hash) {
          throw new ApiError(
            "Provide at least one of ledger_id or hash.",
            400,
          );
        }
        // Authoritative: resolve to the immutable on-chain block.
        const onChain = ledger_id
          ? await client.verifyOnChain(ledger_id, block_height)
          : null;
        // Advisory only (reads the mutable cache an api-key holder can rewrite). It must
        // never sink the authoritative answer: the owned anchoring gateway has no
        // /verifyAsset, so an agent that passes ledger_id + hash together would otherwise
        // get a 404 for a record that verifies on-chain (found by the Clark agent eval).
        let advisoryHashCheck: unknown = null;
        if (hash) {
          try {
            advisoryHashCheck = await client.publicVerifyHash(hash);
          } catch (err) {
            advisoryHashCheck = {
              unavailable: true,
              note: "Advisory hash lookup is not available on this substrate; the on-chain result above is the authoritative check.",
              error: err instanceof Error ? err.message : String(err),
            };
          }
        }
        if (!onChain && hash && (advisoryHashCheck as { unavailable?: boolean })?.unavailable) {
          throw new ApiError("Advisory hash lookup is unavailable here; pass ledger_id (and block_height) for the authoritative on-chain check.", 404);
        }
        return { onChain, advisoryHashCheck };
      }),
  );

  // ===== COMMITMENTS (TSA) MCP =====
  // A commitment lifecycle layered on the anchor primitives: issue -> checkpoint
  // -> attest (kept/broken) -> settle, plus status. Each write anchors a SHA-256
  // of a canonical event payload under a shared reference tsa:{commitmentId}; the
  // payload stays client-side (additionalInfo is plain-text-only). MVP boundary:
  // attest reconciles the on-chain anchor time vs the deadline into a kept/broken
  // verdict; the consequence is RECORDED, not enforced. Testnet.

  server.registerTool(
    "tsa_issue",
    {
      title: "Issue a time-stamped commitment",
      description:
        "Issue a commitment: anchor a SHA-256 of the agreement under " +
        "tsa:{commitmentId} and return a receipt the caller holds. The " +
        "commitmentId is deterministic (agent_id + commitment + deadline). The " +
        "payload stays client-side; only its hash + neutral time go on-chain. " +
        "Testnet. Write — spends a log credit.",
      inputSchema: {
        agent_id: z.string().describe("Who is committing (agentId or an agent label)."),
        commitment: z.string().describe("What is being committed to (plain text)."),
        deadline: z
          .string()
          .describe(
            "The deadline the verdict is judged against (gateway DD-MM-YYYY or ISO 8601).",
          ),
        consequence: z
          .string()
          .optional()
          .describe("Optional recorded (NOT enforced) consequence of breaking the commitment."),
        idempotency_key: idempotencyKeySchema,
        allow_degraded: allowDegradedSchema,
      },
    },
    async ({ agent_id, commitment, deadline, consequence, idempotency_key, allow_degraded }) =>
      run("tsa_issue", () => idempotent(idempotency_key, async () => {
        await ensurePoolHealthy(client, allow_degraded);
        budget.check();
        const receipt = await tsaIssue(client, {
          agentId: agent_id,
          commitment,
          deadline,
          consequence,
        });
        budget.record();
        // Truthful anchoring: lift anchor.status to a top-level status + PENDING warning so
        // a still-pending commitment is never read as confirmed.
        return okWrite(receipt);
      })),
  );

  server.registerTool(
    "tsa_checkpoint",
    {
      title: "Checkpoint progress against a commitment",
      description:
        "Anchor a progress checkpoint (a note + optional evidence hash) under the " +
        "commitment's tsa:{commitmentId} trail. The note stays client-side; only " +
        "its hash + neutral time go on-chain. Testnet. Write — spends a log credit.",
      inputSchema: {
        commitment_id: z.string().describe("The commitmentId from tsa_issue."),
        note: z.string().describe("Progress note (plain text; kept client-side, only hashed)."),
        evidence_hash: z
          .string()
          .optional()
          .describe("Optional hash of supporting evidence to anchor alongside the note."),
        idempotency_key: idempotencyKeySchema,
        allow_degraded: allowDegradedSchema,
      },
    },
    async ({ commitment_id, note, evidence_hash, idempotency_key, allow_degraded }) =>
      run("tsa_checkpoint", () => idempotent(idempotency_key, async () => {
        await ensurePoolHealthy(client, allow_degraded);
        budget.check();
        const receipt = await tsaCheckpoint(client, {
          commitmentId: commitment_id,
          note,
          evidenceHash: evidence_hash,
        });
        budget.record();
        return okWrite(receipt);
      })),
  );

  server.registerTool(
    "tsa_attest",
    {
      title: "Attest a commitment as kept/broken (with verdict)",
      description:
        "Attest a commitment kept/broken and reconcile it with on-chain time. The " +
        "neutral anchor time is judged against the deadline: onTime = attestTime <= " +
        "deadline (both parsed gateway DD-MM-YYYY first). Verdict: kept+onTime -> " +
        "'kept'; kept+late -> 'broken-late'; broken -> 'broken'. Returns the " +
        "outcome, onTime, verdict, attestedAt, deadline, anchor, and eventHash. " +
        "MVP: the verdict is RECORDED, not enforced. Testnet. Write — spends a log credit.",
      inputSchema: {
        commitment_id: z.string().describe("The commitmentId from tsa_issue."),
        outcome: z
          .enum(["kept", "broken"])
          .describe("The agent's self-reported outcome (reconciled with on-chain time)."),
        deadline: z
          .string()
          .describe("The deadline to judge onTime against (gateway DD-MM-YYYY or ISO 8601)."),
        evidence: z
          .string()
          .optional()
          .describe("Optional evidence reference (plain text; kept client-side, only hashed)."),
        idempotency_key: idempotencyKeySchema,
        allow_degraded: allowDegradedSchema,
      },
    },
    async ({ commitment_id, outcome, deadline, evidence, idempotency_key, allow_degraded }) =>
      run("tsa_attest", () => idempotent(idempotency_key, async () => {
        await ensurePoolHealthy(client, allow_degraded);
        budget.check();
        const receipt = await tsaAttest(client, {
          commitmentId: commitment_id,
          outcome,
          deadline,
          evidence,
        });
        budget.record();
        // Truthful anchoring critical case: a "kept"/onTime verdict on a still-pending anchor
        // must NOT read as a silent greenlight — surface top-level pending + warning.
        return okWrite(receipt);
      })),
  );

  server.registerTool(
    "tsa_settle",
    {
      title: "Settle a commitment (record outcome + consequence)",
      description:
        "Settle a commitment: RECORD (not enforce) the final outcome + consequence " +
        "as a terminal anchor in the tsa:{commitmentId} trail. Testnet. Write — " +
        "spends a log credit.",
      inputSchema: {
        commitment_id: z.string().describe("The commitmentId from tsa_issue."),
        outcome: z
          .enum(["kept", "broken"])
          .describe("The final settled outcome."),
        consequence: z
          .string()
          .describe("The recorded (NOT enforced) consequence of this outcome."),
        idempotency_key: idempotencyKeySchema,
        allow_degraded: allowDegradedSchema,
      },
    },
    async ({ commitment_id, outcome, consequence, idempotency_key, allow_degraded }) =>
      run("tsa_settle", () => idempotent(idempotency_key, async () => {
        await ensurePoolHealthy(client, allow_degraded);
        budget.check();
        const receipt = await tsaSettle(client, {
          commitmentId: commitment_id,
          outcome,
          consequence,
        });
        budget.record();
        return okWrite(receipt);
      })),
  );

  server.registerTool(
    "tsa_status",
    {
      title: "Read a commitment's on-chain trail",
      description:
        "Read the on-chain trail for a commitment via exact-match " +
        "searchAsset('tsa:{commitmentId}'). Reports the anchored SEQUENCE (count, " +
        "ledgerIds, block heights, times, hashes) — payloads live in the caller's " +
        "receipts, never on-chain. Testnet. Read-only.",
      inputSchema: {
        commitment_id: z.string().describe("The commitmentId to read the trail for."),
      },
    },
    async ({ commitment_id }) =>
      run("tsa_status", () => tsaStatus(client, commitment_id)),
  );

  // ===== BILATERAL HANDSHAKE MCP =====
  // Non-custodial orchestration only: these tools return signing work to the
  // caller and accept public signatures, never private material.

  server.registerTool(
    "handshake_status",
    {
      title: "Read bilateral handshake status",
      description:
        "List handshake progress for the current principal, optionally filtered by sessionId.",
      inputSchema: {
        sessionId: z.string().optional().describe("Optional handshake session id to filter."),
      },
    },
    async ({ sessionId }) =>
      run("handshake_status", () => handshakeCoordinator().status(sessionId)),
  );

  server.registerTool(
    "handshake_join",
    {
      title: "Join a bilateral handshake",
      description:
        "Join the exact invitation as payer or requestor. Payer must supply the exact mandate terms " +
        "before signing; Requestor must independently supply the terms it expects so a different " +
        "signed mandate fails closed. Reuse the returned sessionId for every later handshake call.",
      inputSchema: {
        role: handshakeRoleSchema,
        invitationId: handshakeInvitationIdSchema,
        terms: handshakeBusinessTermsSchema,
      },
    },
    async ({ role, invitationId, terms }) =>
      run("handshake_join", () =>
        handshakeCoordinator().join(
          handshakeRoleSchema.parse(role),
          handshakeInvitationIdSchema.parse(invitationId),
          handshakeBusinessTermsSchema.parse(terms),
        ),
      ),
  );

  server.registerTool(
    "handshake_next",
    {
      title: "Get next handshake action",
      description:
        "Advance local handshake state and return the next public action or signature request.",
      inputSchema: {
        sessionId: z.string().describe("Handshake session id."),
        role: handshakeRoleSchema,
        signingEncoding: signingEncodingSchema,
        waitMs: handshakeWaitMsSchema,
      },
    },
    async ({ sessionId, role, signingEncoding, waitMs }) =>
      run("handshake_next", () =>
        handshakeCoordinator().next(
          sessionId,
          handshakeRoleSchema.parse(role),
          signingEncodingSchema.parse(signingEncoding),
          handshakeWaitMsSchema.parse(waitMs),
        ),
      ),
  );

  server.registerTool(
    "handshake_submit",
    {
      title: "Submit a handshake signature",
      description:
        "Submit a caller-produced public signature for the pending handshake signing request.",
      inputSchema: {
        sessionId: z.string().describe("Handshake session id."),
        role: handshakeRoleSchema,
        signatureHex: z.string().describe("Caller-produced EIP-191 signature hex."),
      },
    },
    async ({ sessionId, role, signatureHex }) =>
      run("handshake_submit", () =>
        handshakeCoordinator().submit(
          sessionId,
          handshakeRoleSchema.parse(role),
          signatureHex,
        ),
      ),
  );

  server.registerTool(
    "handshake_get_certificate",
    {
      title: "Get verified handshake certificate",
      description:
        "Fetch the verified handshake certificate after evidence upload completes.",
      inputSchema: {
        sessionId: z.string().describe("Handshake session id."),
      },
    },
    async ({ sessionId }) =>
      run("handshake_get_certificate", () =>
        handshakeCoordinator().getCertificate(sessionId),
      ),
  );

  // ===== GENERIC TWO-STAKEHOLDER HANDSHAKE MCP =====
  // Additive to the bilateral authorization namespace. These tools bind a
  // shared statement and never translate it into invoice or transfer terms.
  // Keep the v1 wire contract while preserving its behavior of stripping extra
  // arguments at parse time. Zod 4 omits this keyword for input by default.
  const v1Input = <T extends z.ZodRawShape>(shape: T) =>
    z.object(shape).meta({ additionalProperties: false });
  server.registerTool(
    "agent_handshake_invite",
    {
      title: "Invite a responder to a stakeholder handshake",
      description:
        "Create one single-use Responder invitation bound to the current session and the exact shared statement.",
      inputSchema: v1Input({
        terms: agentHandshakeTermsSchema,
      }),
    },
    async ({ terms }) =>
      run("agent_handshake_invite", () =>
        agentHandshakeInvitationService().invite(agentHandshakeTermsSchema.parse(terms)),
      ),
  );

  server.registerTool(
    "agent_handshake_status",
    {
      title: "Read stakeholder handshake status",
      description: "Read generic two-stakeholder handshake progress for this independently authenticated agent.",
      inputSchema: v1Input({
        sessionId: z.string().optional().describe("Optional generic handshake session id."),
      }),
    },
    async ({ sessionId }) =>
      run("agent_handshake_status", () => agentHandshakeCoordinator().status(sessionId)),
  );

  server.registerTool(
    "agent_handshake_join",
    {
      title: "Join a stakeholder handshake",
      description:
        "Join as Initiator or Responder and independently pin the exact shared statement, reference, and validity window.",
      inputSchema: v1Input({
        role: agentHandshakeRoleSchema,
        invitationId: handshakeInvitationIdSchema,
        terms: agentHandshakeTermsSchema,
      }),
    },
    async ({ role, invitationId, terms }) =>
      run("agent_handshake_join", () =>
        agentHandshakeCoordinator().join(
          agentHandshakeRoleSchema.parse(role),
          handshakeInvitationIdSchema.parse(invitationId),
          agentHandshakeTermsSchema.parse(terms),
        ),
      ),
  );

  server.registerTool(
    "agent_handshake_next",
    {
      title: "Get next stakeholder handshake action",
      description: "Return the next generic handshake action or exact public bytes that this local stakeholder must sign.",
      inputSchema: v1Input({
        sessionId: z.string().describe("Generic handshake session id."),
        role: agentHandshakeRoleSchema,
        signingEncoding: signingEncodingSchema,
      }),
    },
    async ({ sessionId, role, signingEncoding }) =>
      run("agent_handshake_next", () =>
        agentHandshakeCoordinator().next(
          sessionId,
          agentHandshakeRoleSchema.parse(role),
          signingEncodingSchema.parse(signingEncoding),
        ),
      ),
  );

  server.registerTool(
    "agent_handshake_submit",
    {
      title: "Submit a stakeholder handshake signature",
      description: "Submit only the caller-produced public EIP-191 signature for the pending generic handshake action.",
      inputSchema: v1Input({
        sessionId: z.string().describe("Generic handshake session id."),
        role: agentHandshakeRoleSchema,
        signatureHex: z.string().regex(/^0x[0-9a-f]{130}$/).describe("Caller-produced EIP-191 signature hex."),
      }),
    },
    async ({ sessionId, role, signatureHex }) =>
      run("agent_handshake_submit", () =>
        agentHandshakeCoordinator().submit(
          sessionId,
          agentHandshakeRoleSchema.parse(role),
          signatureHex,
        ),
      ),
  );

  server.registerTool(
    "agent_handshake_get_certificate",
    {
      title: "Get verified stakeholder handshake certificate",
      description: "Fetch the generic signed result after both independent stakeholder evidence packages verify.",
      inputSchema: v1Input({
        sessionId: z.string().describe("Generic handshake session id."),
      }),
    },
    async ({ sessionId }) =>
      run("agent_handshake_get_certificate", () =>
        agentHandshakeCoordinator().getCertificate(sessionId),
      ),
  );
}
