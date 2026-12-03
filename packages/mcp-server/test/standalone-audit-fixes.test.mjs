// Regressions from the 2026-12-01 Standalone Handshake audit.
import { test } from "node:test";
import assert from "node:assert/strict";

import { getAddress } from "viem";

import { addressFor } from "../dist/standalone-handshake/address.js";
import { standaloneCanonicalRecord } from "../dist/standalone-handshake/protocol.js";
import { StandaloneAdmissionError } from "../dist/standalone-handshake/session-store.js";
import { ReservedReferenceError, guardReservedReferences, registerTools } from "../dist/tools.js";
import { validTerms } from "./helpers/standalone-fixtures.mjs";
import { harness, openedSession } from "./helpers/standalone-harness.mjs";

async function refusal(promise) {
  try {
    await promise;
  } catch (error) {
    return error instanceof StandaloneAdmissionError ? error.reason : error;
  }
  return null;
}

for (const tool of ["channel_close", "channel_revoke"]) {
  test(`${tool} before the channel opens is refused before any ledger write and leaves no pin`, async () => {
    const h = harness();
    const invite = await h.invite();
    const accept = await h.accept(invite.invitation);
    const reference = `standalone-handshake-v1:${invite.sessionId}:closure`;

    assert.equal(await refusal(h.instance.invoke(tool, { access: invite.initiatorAccess })), "NOT_OPEN");
    assert.equal((await h.ledger.searchAsset(reference)).length, 0);

    // The counterparty can still end the channel once it opens.
    await h.consent("initiator", invite.initiatorAccess);
    await h.consent("responder", accept.responderAccess);
    await h.instance.invoke("channel_open", { access: invite.initiatorAccess });
    const closed = await h.instance.invoke("channel_close", { access: accept.responderAccess });
    assert.equal(closed.outcome, "closed");
    assert.equal((await h.ledger.searchAsset(reference)).length, 1);
  });
}

test("an invite to an address is refused when the readiness is not signed by the key it claims", async () => {
  const h = harness();
  // Claims the responder's key, but the authority signature is the initiator's.
  const forged = await h.readiness("initiator", { sessionKeyAddress: getAddress(h.keys.responder.address) });
  const to = addressFor("bob", h.keys.responder.address);
  assert.equal(await refusal(h.instance.invoke("handshake_invite", { ...validTerms(), readiness: forged, to })), "AUTHORITY_INVALID");
});

test("an invite to an address with a correctly signed readiness is still delivered", async () => {
  const h = harness();
  const to = addressFor("bob", h.keys.responder.address);
  const invite = await h.instance.invoke("handshake_invite", { ...validTerms(), readiness: await h.readiness("initiator"), to });
  assert.ok(invite.sessionId);
});

test("/mcp tools refuse references under standalone-handshake-v1: before any ledger call, and Standalone still anchors there", async () => {
  // The real /mcp handlers from registerTools(), with every gateway request recorded (no network).
  const requests = [];
  const savedFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    requests.push(String(url));
    throw new Error("no gateway in this test");
  };
  try {
    const tools = {};
    registerTools({ registerTool: (name, _config, handler) => { tools[name] = handler; } }, { apiKey: "k", clientId: "c", walletId: "w", endpoint: "http://test.local" });
    const sessionId = "0e2c8a34-9c1b-4f8e-9d0a-5f6a7b8c9d01";
    const hash = "ab".repeat(32);
    // Every /mcp tool that lets the caller choose the start of a ledger reference: log_action
    // (asset_reference_id, or did folded in front of it) and attest_action (agent_id).
    const attempts = [
      ["log_action", { asset_reference_id: `standalone-handshake-v1:${sessionId}:closure`, asset_hash: hash }],
      ["log_action", { asset_reference_id: `STANDALONE-HANDSHAKE-V1:${sessionId}:open`, content: "x" }],
      ["log_action", { asset_reference_id: `  standalone-handshake-v1:${sessionId}:consent`, content: "x" }],
      ["log_action", { did: "standalone-handshake-v1", asset_reference_id: `${sessionId}:terms-readiness`, asset_hash: hash }],
      ["attest_action", { agent_id: "standalone-handshake-v1", action: sessionId }],
      ["attest_action", { agent_id: `Standalone-Handshake-V1:${sessionId}`, action: "closure-stalled" }],
    ];
    for (const [name, args] of attempts) {
      const result = await tools[name](args);
      assert.equal(result.isError, true, `${name} ${JSON.stringify(args)}`);
      assert.match(result.content[0].text, /reserved/, `${name} ${JSON.stringify(args)}`);
    }
    assert.deepEqual(requests, [], "no gateway request (pool health, log) was made for a reserved reference");
    // An ordinary reference that merely contains the prefix is not refused for that reason.
    const plain = await tools.log_action({ asset_reference_id: `my-app:standalone-handshake-v1:${sessionId}`, asset_hash: hash });
    assert.doesNotMatch(plain.content[0].text, /reserved/);
  } finally {
    globalThis.fetch = savedFetch;
  }
  // The /mcp client's log guard (the backstop for every write through it) refuses the prefix too.
  const writes = [];
  const guarded = guardReservedReferences({ log: async (entry) => { writes.push(entry.assetReferenceId); return { ledgerId: "l" }; } });
  await assert.rejects(guarded.log({ assetHash: "a".repeat(64), assetReferenceId: "standalone-handshake-v1:x:open" }), ReservedReferenceError);
  assert.deepEqual(writes, []);

  // Standalone's own ledger client is not the /mcp client: its anchors still land under the prefix.
  const h = harness();
  const { a } = await openedSession(h);
  await h.instance.invoke("channel_close", { access: a });
  const references = [...h.ledger.entries.values()].map((entry) => entry.assetReferenceId);
  for (const kind of ["terms-readiness", "consent", "open", "closure"]) {
    assert.equal(references.filter((reference) => /^standalone-handshake-v1:[0-9a-f-]{36}:/.test(reference) && reference.endsWith(`:${kind}`)).length, 1, kind);
  }
});

// ---- expiry is anchored (closure/v1 outcome "expired") ------------------------------------------

const MIN = 60_000;

// An open channel kept alive past every turn deadline (a message every 5 minutes, alternating),
// so it is its duration, not a stall, that ends it.
async function keptAliveToExpiry(h) {
  const { a, b } = await openedSession(h);
  const status = await h.instance.invoke("handshake_status", { access: a });
  const expiresAtMs = Number(status.expiresAtMs);
  let turn = 0;
  for (let at = Number(status.openedAtMs) + 5 * MIN; at < expiresAtMs; at += 5 * MIN, turn += 1) {
    h.setNow(at);
    await h.instance.invoke("channel_send", { access: turn % 2 === 0 ? a : b, kind: "question", body: `message ${turn}` });
  }
  return { a, b, sessionId: status.sessionId, expiresAtMs };
}

const underReference = (h, reference) => [...h.ledger.entries.values()].filter((entry) => entry.assetReferenceId === reference);

test("an expired channel anchors one closure-expired record, and a retry adds none", async () => {
  const h = harness();
  const { a, b, sessionId, expiresAtMs } = await keptAliveToExpiry(h);
  h.setNow(expiresAtMs);
  const ended = await h.next(a);
  assert.equal(ended.action, "expired");
  assert.equal(ended.terminal.reason, "DURATION_ELAPSED");
  const expected = standaloneCanonicalRecord({
    schema: "clockchain.standalone-handshake-closure/v1",
    protocol: "clockchain.standalone-handshake/v1",
    sessionId,
    outcome: "expired",
    byRole: null,
    closedAtMs: String(expiresAtMs),
    externalBusinessActionPerformed: false,
  }).digest;
  const reference = `standalone-handshake-v1:${sessionId}:closure-expired`;
  assert.deepEqual(underReference(h, reference).map((entry) => entry.assetHash), [expected]);
  assert.deepEqual(ended.terminal.anchors.map((anchor) => anchor.kind), ["terms-readiness", "consent", "open", "expiry-closure"]);
  assert.equal(ended.terminal.anchors.find((anchor) => anchor.kind === "expiry-closure").digest, expected);
  // Either party, again and later: the same single record.
  h.setNow(expiresAtMs + 5 * MIN);
  for (const access of [b, a, b]) {
    const again = await h.next(access);
    assert.equal(again.action, "expired");
    assert.equal(again.terminal.anchors.filter((anchor) => anchor.kind === "expiry-closure").length, 1);
  }
  assert.equal(underReference(h, reference).length, 1);
  assert.equal(underReference(h, `standalone-handshake-v1:${sessionId}:closure`).length, 0);
});

test("a close still being anchored when the channel expires wins: the ledger and the store both say closed", async () => {
  const h = harness();
  const { a, b, sessionId, expiresAtMs } = await keptAliveToExpiry(h);
  const log = h.ledger.log;
  let started;
  const logging = new Promise((resolve) => { started = resolve; });
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  h.ledger.log = async (entry) => {
    if (entry.assetReferenceId.endsWith(":closure")) { started(); await gate; }
    return log(entry);
  };
  h.setNow(expiresAtMs - 1);
  const closing = h.instance.invoke("channel_close", { access: a });
  await logging;
  h.setNow(expiresAtMs);
  const waiting = h.next(b);
  release();
  assert.equal((await closing).outcome, "closed");
  assert.equal((await waiting).action, "closed");
  assert.equal(underReference(h, `standalone-handshake-v1:${sessionId}:closure`).length, 1);
  assert.equal(underReference(h, `standalone-handshake-v1:${sessionId}:closure-expired`).length, 0);
  assert.equal((await h.instance.invoke("handshake_status", { access: a })).stage, "closed");
});

test("a close that never reached the ledger before expiry gives way to expiry, and is not written later", async () => {
  const h = harness();
  const { a, b, sessionId, expiresAtMs } = await keptAliveToExpiry(h);
  const log = h.ledger.log;
  let broken = true;
  h.ledger.log = async (entry) => {
    if (broken && entry.assetReferenceId.endsWith(":closure")) throw new Error("ledger down");
    return log(entry);
  };
  h.setNow(expiresAtMs - 1);
  await assert.rejects(h.instance.invoke("channel_close", { access: a }), /ledger down/);
  broken = false;
  h.setNow(expiresAtMs);
  const ended = await h.next(b);
  assert.equal(ended.action, "expired");
  assert.ok(ended.terminal.anchors.some((anchor) => anchor.kind === "expiry-closure"));
  assert.equal(await refusal(h.instance.invoke("channel_close", { access: a })), "EXPIRED");
  assert.equal(underReference(h, `standalone-handshake-v1:${sessionId}:closure`).length, 0);
  assert.equal(underReference(h, `standalone-handshake-v1:${sessionId}:closure-expired`).length, 1);
});

test("a close whose record reached the ledger though the call failed wins over expiry", async () => {
  const h = harness();
  const { a, b, sessionId, expiresAtMs } = await keptAliveToExpiry(h);
  const getLedgerEntry = h.ledger.getLedgerEntry;
  let failOnce = true;
  h.ledger.getLedgerEntry = async (ledgerId) => {
    if (failOnce && h.ledger.entries.get(ledgerId)?.assetReferenceId.endsWith(":closure")) {
      failOnce = false;
      throw new Error("read timed out");
    }
    return getLedgerEntry(ledgerId);
  };
  h.setNow(expiresAtMs - 1);
  await assert.rejects(h.instance.invoke("channel_close", { access: a }), /read timed out/);
  assert.equal(underReference(h, `standalone-handshake-v1:${sessionId}:closure`).length, 1, "the record landed");
  h.setNow(expiresAtMs);
  const ended = await h.next(b);
  assert.equal(ended.action, "closed");
  assert.equal(underReference(h, `standalone-handshake-v1:${sessionId}:closure`).length, 1);
  assert.equal(underReference(h, `standalone-handshake-v1:${sessionId}:closure-expired`).length, 0);
});
