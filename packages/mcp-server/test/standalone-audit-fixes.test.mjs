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
import { recoverLocally } from "./helpers/standalone-signer.mjs";
import { createStandaloneCoordinator } from "../dist/standalone-handshake/coordinator.js";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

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

test("a close that failed before expiry is retried after it and wins: the clock never ends a session with a pending closure", async () => {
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
  h.setNow(expiresAtMs + 5 * MIN);
  assert.equal((await h.next(b)).reason, "CLOSURE_PENDING", "still pending while the ledger is down");
  broken = false;
  const ended = await h.next(b);
  assert.equal(ended.action, "closed");
  const [closure] = underReference(h, `standalone-handshake-v1:${sessionId}:closure`);
  assert.equal(closure.assetHash, ended.terminal.anchors.find((anchor) => anchor.kind === "closure").digest);
  assert.equal(underReference(h, `standalone-handshake-v1:${sessionId}:closure-expired`).length, 0);
  assert.equal((await h.instance.invoke("handshake_status", { access: a })).stage, "closed");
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

// ---- revocation is immediate and cannot be blocked by a pending close --------------------------

// The harness ledger, made to fail every write under :closure while `down` is set.
function closureOutage(h) {
  const log = h.ledger.log;
  const outage = { down: true };
  h.ledger.log = async (entry) => {
    if (outage.down && entry.assetReferenceId.endsWith(":closure")) throw new Error("ledger down");
    return log(entry);
  };
  return outage;
}

const send = (h, access, body = "still here") => refusal(h.instance.invoke("channel_send", { access, kind: "question", body }));

test("a pending close stops admission at once, and the other party's revoke replaces it while its write was never attempted", async () => {
  const h = harness();
  const { a, b } = await openedSession(h);
  const sessionId = (await h.instance.invoke("handshake_status", { access: a })).sessionId;
  // The ledger fails before any :closure write is sent (the reference lookup).
  const searchAsset = h.ledger.searchAsset;
  const outage = { down: true };
  h.ledger.searchAsset = async (reference) => {
    if (outage.down && reference.endsWith(":closure")) throw new Error("ledger down");
    return searchAsset(reference);
  };

  await assert.rejects(h.instance.invoke("channel_close", { access: a }), /ledger down/);
  assert.equal(await send(h, a), "NOT_OPEN", "the closer cannot send once its close is pending");
  assert.equal(await send(h, b), "NOT_OPEN");

  // The revoke is not blocked by the close (no CLOSURE_PENDING); while the ledger is down it
  // fails like any write, and admission is already the revocation's.
  await assert.rejects(h.instance.invoke("channel_revoke", { access: b }), /ledger down/);
  assert.equal(await send(h, a), "REVOKED");
  assert.equal(await send(h, b), "REVOKED");
  // The closer cannot take it back to a close.
  assert.equal(await refusal(h.instance.invoke("channel_close", { access: a })), "CLOSURE_PENDING");

  outage.down = false;
  const revoked = await h.instance.invoke("channel_revoke", { access: b });
  assert.equal(revoked.outcome, "revoked");
  assert.equal(revoked.byRole, "responder");
  assert.equal((await h.instance.invoke("handshake_status", { access: a })).stage, "revoked");
  const closures = [...h.ledger.entries.values()].filter((entry) => entry.assetReferenceId === `standalone-handshake-v1:${sessionId}:closure`);
  assert.deepEqual(closures.map((entry) => entry.assetHash), [revoked.closureAnchor.digest]);
  assert.equal(await send(h, a), "REVOKED");
  assert.equal((await h.next(a)).terminal.reason, "REVOKED_BY_RESPONDER");
});

test("a pending revoke stops admission at once for both parties", async () => {
  const h = harness();
  const { a, b } = await openedSession(h);
  const outage = closureOutage(h);
  await assert.rejects(h.instance.invoke("channel_revoke", { access: a }), /ledger down/);
  assert.equal(await send(h, a), "REVOKED");
  assert.equal(await send(h, b), "REVOKED");
  outage.down = false;
  assert.equal((await h.instance.invoke("channel_revoke", { access: a })).outcome, "revoked");
});

test("a revoke over a failed close whose record did reach the ledger completes that close instead", async () => {
  const h = harness();
  const { a, b } = await openedSession(h);
  const sessionId = (await h.instance.invoke("handshake_status", { access: a })).sessionId;
  const getLedgerEntry = h.ledger.getLedgerEntry;
  let failOnce = true;
  h.ledger.getLedgerEntry = async (ledgerId) => {
    if (failOnce && h.ledger.entries.get(ledgerId)?.assetReferenceId.endsWith(":closure")) {
      failOnce = false;
      throw new Error("read timed out");
    }
    return getLedgerEntry(ledgerId);
  };
  await assert.rejects(h.instance.invoke("channel_close", { access: a }), /read timed out/);
  // The close is on the ledger: it stands, and the revoker gets its terminal state.
  const result = await h.instance.invoke("channel_revoke", { access: b });
  assert.equal(result.outcome, "closed");
  assert.equal(result.byRole, "initiator");
  assert.equal((await h.instance.invoke("handshake_status", { access: a })).stage, "closed");
  assert.equal([...h.ledger.entries.values()].filter((entry) => entry.assetReferenceId === `standalone-handshake-v1:${sessionId}:closure`).length, 1);
});

test("while a closure is pending, handshake_next tells neither party to send, then reports the terminal state", async () => {
  // A close by the Initiator after its first message: the Responder has an unread message.
  const h = harness();
  const { a, b } = await openedSession(h);
  await h.instance.invoke("channel_send", { access: a, kind: "question", body: "Tuesday?" });
  const outage = closureOutage(h);
  await assert.rejects(h.instance.invoke("channel_close", { access: a }), /ledger down/);
  for (const [access, tellYourUser] of [[a, /^I asked to close the channel/], [b, /^The other agent closed the channel/]]) {
    const step = await h.next(access);
    assert.equal(step.action, "wait");
    assert.equal(step.stage, "open");
    assert.equal(step.reason, "CLOSURE_PENDING");
    assert.equal(step.reply, undefined);
    assert.equal(step.messages, undefined);
    assert.doesNotMatch(step.guidance, /channel_send/);
    assert.match(step.tellYourUser, tellYourUser);
  }
  outage.down = false;
  await h.instance.invoke("channel_close", { access: a });
  const ended = await h.next(b);
  assert.equal(ended.action, "closed");
  assert.deepEqual(ended.messages.map((message) => message.body), ["Tuesday?"], "unread messages still arrive with the terminal state");

  // A revoke before anything was sent: the Initiator is not told to send the first message.
  const r = harness();
  const opened = await openedSession(r);
  const revokeOutage = closureOutage(r);
  await assert.rejects(r.instance.invoke("channel_revoke", { access: opened.b }), /ledger down/);
  for (const [access, tellYourUser] of [[opened.a, /^The other agent revoked the channel/], [opened.b, /^I asked to revoke the channel/]]) {
    const step = await r.next(access);
    assert.equal(step.action, "wait");
    assert.equal(step.reason, "CLOSURE_PENDING");
    assert.match(step.tellYourUser, tellYourUser);
  }
  revokeOutage.down = false;
  await r.instance.invoke("channel_revoke", { access: opened.b });
  assert.equal((await r.next(opened.a)).action, "revoked");
});

test("a ledger read failure while a pending closure is due is a CLOSURE_PENDING wait, not an error", async () => {
  const h = harness();
  const { a, b } = await openedSession(h);
  const openedAtMs = Number((await h.instance.invoke("handshake_status", { access: a })).openedAtMs);
  const outage = closureOutage(h);
  await assert.rejects(h.instance.invoke("channel_close", { access: a }), /ledger down/);
  const searchAsset = h.ledger.searchAsset;
  h.ledger.searchAsset = async (reference) => {
    if (outage.down && reference.endsWith(":closure")) throw new Error("search down");
    return searchAsset(reference);
  };
  h.setNow(openedAtMs + 15 * MIN); // past the first turn's deadline: the pending close is due
  for (const access of [a, b]) {
    const step = await h.next(access);
    assert.equal(step.action, "wait");
    assert.equal(step.reason, "CLOSURE_PENDING");
    assert.equal(typeof step.retryAfterMs, "number");
  }
});

// ---- a pending closure never gives way to the clock ----------------------------------------------

test("a pending close is retried past the reply deadline, never turned into a stall of the barred party", async () => {
  const h = harness();
  const { a, b } = await openedSession(h);
  const status = await h.instance.invoke("handshake_status", { access: a });
  const openedAtMs = Number(status.openedAtMs);
  h.setNow(openedAtMs + MIN);
  await h.instance.invoke("channel_send", { access: a, kind: "question", body: "Tuesday?" }); // the responder owes a reply
  const outage = closureOutage(h);
  await assert.rejects(h.instance.invoke("channel_close", { access: a }), /ledger down/);
  assert.equal(await send(h, b, "Yes"), "NOT_OPEN", "the responder is barred from replying");
  // The reply deadline passes while the ledger is still down: no stall, the close stays pending.
  h.setNow(openedAtMs + 30 * MIN);
  const waiting = await h.next(b);
  assert.equal(waiting.action, "wait");
  assert.equal(waiting.reason, "CLOSURE_PENDING");
  assert.equal(underReference(h, `standalone-handshake-v1:${status.sessionId}:closure-stalled`).length, 0);
  // Once the ledger works, the pinned close (dated before the deadline) lands and ends it.
  outage.down = false;
  const ended = await h.next(b);
  assert.equal(ended.action, "closed");
  assert.equal(ended.terminal.reason !== undefined, true);
  const [closure] = underReference(h, `standalone-handshake-v1:${status.sessionId}:closure`);
  assert.equal(closure.assetHash, ended.terminal.anchors.find((anchor) => anchor.kind === "closure").digest);
  assert.equal(underReference(h, `standalone-handshake-v1:${status.sessionId}:closure-stalled`).length, 0);
});

// ---- a closure whose write was attempted is finished, never replaced ------------------------------

test("a revoke over a close whose write committed late finishes the close: one outcome under :closure", async () => {
  const h = harness();
  const { a, b } = await openedSession(h);
  const sessionId = (await h.instance.invoke("handshake_status", { access: a })).sessionId;
  // The first :closure write commits on the ledger but only becomes visible later, and the
  // call itself fails (a /log POST that timed out client-side).
  const log = h.ledger.log;
  const late = [];
  let firstClosureWrite = true;
  h.ledger.log = async (entry) => {
    if (firstClosureWrite && entry.assetReferenceId.endsWith(":closure")) {
      firstClosureWrite = false;
      late.push(entry);
      throw new Error("log timed out");
    }
    return log(entry);
  };
  await assert.rejects(h.instance.invoke("channel_close", { access: a }), /log timed out/);
  const revoked = await h.instance.invoke("channel_revoke", { access: b });
  assert.equal(revoked.outcome, "closed", "the revoker gets the closure's terminal state");
  assert.equal(revoked.byRole, "initiator");
  for (const entry of late) await log(entry); // the late write now commits
  const digests = new Set(underReference(h, `standalone-handshake-v1:${sessionId}:closure`).map((entry) => entry.assetHash));
  assert.deepEqual([...digests], [revoked.closureAnchor.digest], "every record under :closure is the same close");
  assert.equal((await h.next(b)).action, "closed");
});

test("a revoke over a close whose write committed but whose call failed finishes that close", async () => {
  const h = harness();
  const { a, b } = await openedSession(h);
  const sessionId = (await h.instance.invoke("handshake_status", { access: a })).sessionId;
  const log = h.ledger.log;
  let failOnce = true;
  h.ledger.log = async (entry) => {
    const record = await log(entry);
    if (failOnce && entry.assetReferenceId.endsWith(":closure")) {
      failOnce = false;
      throw new Error("connection reset after commit");
    }
    return record;
  };
  await assert.rejects(h.instance.invoke("channel_close", { access: a }), /connection reset/);
  const result = await h.instance.invoke("channel_revoke", { access: b });
  assert.equal(result.outcome, "closed");
  assert.equal(underReference(h, `standalone-handshake-v1:${sessionId}:closure`).length, 1);
  assert.equal((await h.instance.invoke("handshake_status", { access: a })).stage, "closed");
});

test("a revoke replaces a pending close whose write was never attempted", async () => {
  const h = harness();
  const { a, b } = await openedSession(h);
  const sessionId = (await h.instance.invoke("handshake_status", { access: a })).sessionId;
  const searchAsset = h.ledger.searchAsset;
  let down = true;
  h.ledger.searchAsset = async (reference) => {
    if (down && reference.endsWith(":closure")) throw new Error("search down");
    return searchAsset(reference);
  };
  await assert.rejects(h.instance.invoke("channel_close", { access: a }), /search down/); // failed before any write
  down = false;
  const revoked = await h.instance.invoke("channel_revoke", { access: b });
  assert.equal(revoked.outcome, "revoked");
  assert.deepEqual(underReference(h, `standalone-handshake-v1:${sessionId}:closure`).map((entry) => entry.assetHash), [revoked.closureAnchor.digest]);
});

// ---- the clock's closure is anchored wherever the session is inspected ---------------------------

test("expiry is anchored from handshake_status, channel_status and handshake_timeline too, best-effort", async () => {
  for (const tool of ["handshake_status", "channel_status", "handshake_timeline"]) {
    let wall = 0;
    const h = harness({ coordinator: { waitClock: () => wall } });
    const { a, sessionId, expiresAtMs } = await keptAliveToExpiry(h);
    const reference = `standalone-handshake-v1:${sessionId}:closure-expired`;
    const log = h.ledger.log;
    let down = true;
    h.ledger.log = async (entry) => {
      if (down && entry.assetReferenceId === reference) throw new Error("ledger down");
      return log(entry);
    };
    h.setNow(expiresAtMs + MIN);
    // The ledger is down: the read still answers, with the terminal stage.
    assert.equal((await h.instance.invoke(tool, { access: a })).stage, "expired", tool);
    assert.equal(underReference(h, reference).length, 0);
    down = false;
    wall += 31_000; // past the read paths' backoff after a failed attempt
    const read = await h.instance.invoke(tool, { access: a });
    assert.equal(read.stage, "expired", tool);
    assert.equal(underReference(h, reference).length, 1, `${tool} anchors the expiry`);
    if (tool === "handshake_timeline") assert.ok(read.events.some((event) => event.type === "close" && event.outcome === "expired"));
    await h.instance.invoke(tool, { access: a });
    assert.equal(underReference(h, reference).length, 1, "once only");
  }
});

test("a stall on an open channel is anchored from handshake_status too", async () => {
  const h = harness();
  const { a } = await openedSession(h);
  const status = await h.instance.invoke("handshake_status", { access: a });
  h.setNow(Number(status.openedAtMs) + MIN);
  await h.instance.invoke("channel_send", { access: a, kind: "question", body: "Tuesday?" });
  h.setNow(Number(status.openedAtMs) + 30 * MIN);
  assert.equal((await h.instance.invoke("handshake_status", { access: a })).stage, "stalled");
  assert.equal(underReference(h, `standalone-handshake-v1:${status.sessionId}:closure-stalled`).length, 1);
});

// ---- pins restored from files that carry no write-attempted marker ---------------------------------

// A close whose first :closure write times out client-side (and commits later), on a coordinator
// that persists to `dir`; then the process stops without flushing anything else.
async function closeTimedOutThenCrash(dir) {
  const h = harness({ coordinator: { stateDir: dir, coalesceMs: 5 } });
  const { a, b } = await openedSession(h);
  const sessionId = (await h.instance.invoke("handshake_status", { access: a })).sessionId;
  const log = h.ledger.log;
  const late = [];
  h.ledger.log = async (entry) => {
    if (entry.assetReferenceId.endsWith(":closure") && late.length === 0) {
      late.push(entry);
      throw new Error("log timed out");
    }
    return log(entry);
  };
  await assert.rejects(h.instance.invoke("channel_close", { access: a }), /log timed out/);
  h.instance.discard();
  h.ledger.log = log;
  const file = join(dir, "sessions", `${sessionId}.json`);
  const restart = () => createStandaloneCoordinator({ client: h.ledger, now: () => 1_750_000_000_000, recoverEip191Address: recoverLocally, resolveIdentity: async () => true, nextPollMs: 5, stateDir: dir });
  return { h, a, b, sessionId, file, late, log, restart };
}

for (const variant of ["a session file from a build without the marker", "a pin restored from the .bak copy"]) {
  test(`${variant} counts the pending close as write-attempted: a revoke finishes it`, async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "standalone-legacy-pin-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const { h, b, sessionId, file, late, log, restart } = await closeTimedOutThenCrash(dir);
    const doc = JSON.parse(readFileSync(file, "utf8"));
    assert.equal(doc.value.pendingClosureWriteAttempted, true);
    if (variant.includes(".bak")) {
      // The main file is unreadable; the previous snapshot (pin set, marker not yet) is used.
      doc.value.pendingClosureWriteAttempted = false;
      writeFileSync(`${file}.bak`, JSON.stringify(doc) + "\n", { mode: 0o600 });
      writeFileSync(file, "{ torn", { mode: 0o600 });
    } else {
      delete doc.value.pendingClosureWriteAttempted;
      writeFileSync(file, JSON.stringify(doc) + "\n", { mode: 0o600 });
    }
    const restarted = restart();
    t.after(() => restarted.discard());
    const result = await restarted.invoke("channel_revoke", { access: b });
    assert.equal(result.outcome, "closed", "the attempted close is finished, not replaced");
    for (const entry of late) await log(entry); // the first write commits late
    const digests = new Set([...h.ledger.entries.values()].filter((entry) => entry.assetReferenceId === `standalone-handshake-v1:${sessionId}:closure`).map((entry) => entry.assetHash));
    assert.deepEqual([...digests], [result.closureAnchor.digest]);
  });
}

// ---- one digest per reference, and a closure that can never be recorded is said so ---------------

test("two timed-out writes of the same closure that both commit are one closure, not a wedge", async () => {
  const h = harness();
  const { a, b } = await openedSession(h);
  const sessionId = (await h.instance.invoke("handshake_status", { access: a })).sessionId;
  const log = h.ledger.log;
  const late = [];
  h.ledger.log = async (entry) => {
    if (entry.assetReferenceId.endsWith(":closure") && late.length < 2) {
      late.push(entry);
      throw new Error("log timed out");
    }
    return log(entry);
  };
  await assert.rejects(h.instance.invoke("channel_close", { access: a }), /log timed out/);
  await assert.rejects(h.instance.invoke("channel_close", { access: a }), /log timed out/);
  for (const entry of late) await log(entry);
  const records = underReference(h, `standalone-handshake-v1:${sessionId}:closure`);
  assert.equal(records.length, 2);
  assert.equal(new Set(records.map((entry) => entry.assetHash)).size, 1);
  const closed = await h.instance.invoke("channel_close", { access: a });
  assert.equal(closed.outcome, "closed");
  assert.equal(closed.closureAnchor.blockHeight, records.map((entry) => entry.blockHeight).sort((x, y) => Number(x) - Number(y))[0], "the earliest record");
  assert.equal((await h.next(b)).action, "closed");
});

test("a pending closure that fails deterministically is refused truthfully and logged on every retry, never a silent wait", async (t) => {
  const h = harness();
  const { a, b } = await openedSession(h);
  const status = await h.instance.invoke("handshake_status", { access: a });
  const sessionId = status.sessionId;
  // A different record already sits under this session's :closure reference.
  await h.ledger.log({ assetHash: "f".repeat(64), assetReferenceId: `standalone-handshake-v1:${sessionId}:closure` });
  const errors = t.mock.method(console, "error", () => undefined);
  const logged = () => errors.mock.calls.map((call) => JSON.parse(call.arguments[0])).filter((line) => line.event === "handshake_closure_unrecordable" && line.sessionId === sessionId);

  assert.equal(await refusal(h.instance.invoke("channel_close", { access: a })), "CLOSURE_UNRECORDABLE");
  assert.equal(logged().length, 1);
  for (const access of [a, b]) assert.equal(await refusal(h.next(access)), "CLOSURE_UNRECORDABLE", "not a CLOSURE_PENDING wait");
  h.setNow(Number(status.expiresAtMs) + 10 * MIN);
  assert.equal(await refusal(h.next(b)), "CLOSURE_UNRECORDABLE");
  const lines = logged();
  assert.equal(lines.length, 4, "logged every time it is retried");
  assert.equal(lines.at(-1).pastExpiry, true);
  assert.equal((await h.instance.invoke("handshake_status", { access: a })).stage, "open", "no conflicting record is written to end it");
});

test("the read paths never wait long on the ledger, and back off after a failure", async () => {
  let wall = 0;
  const h = harness({ coordinator: { waitClock: () => wall } });
  const { a, expiresAtMs } = await keptAliveToExpiry(h);
  h.setNow(expiresAtMs + MIN);
  let searches = 0;
  const searchAsset = h.ledger.searchAsset;
  h.ledger.searchAsset = async () => {
    searches += 1;
    throw new Error("ledger down");
  };
  for (let i = 0; i < 20; i += 1) {
    for (const tool of ["handshake_status", "channel_status", "handshake_timeline"]) assert.equal((await h.instance.invoke(tool, { access: a })).stage, "expired");
  }
  assert.equal(searches, 1, "one ledger attempt, then a backoff");
  wall += 31_000;
  // A hung ledger: the read answers within about a second, with the terminal stage.
  h.ledger.searchAsset = () => new Promise(() => {});
  const started = Date.now();
  assert.equal((await h.instance.invoke("handshake_status", { access: a })).stage, "expired");
  assert.ok(Date.now() - started < 1_500, `answered in ${Date.now() - started} ms`);
  h.ledger.searchAsset = searchAsset;
});

test("a revoke over an attempted close gets the close's terminal state whether or not the close is due", async () => {
  for (const due of [false, true]) {
    const h = harness();
    const { a, b } = await openedSession(h);
    const openedAtMs = Number((await h.instance.invoke("handshake_status", { access: a })).openedAtMs);
    const outage = closureOutage(h); // the write is sent and fails: attempted
    await assert.rejects(h.instance.invoke("channel_close", { access: a }), /ledger down/);
    if (due) h.setNow(openedAtMs + 15 * MIN); // past the first turn's deadline
    outage.down = false;
    const result = await h.instance.invoke("channel_revoke", { access: b });
    assert.equal(result.outcome, "closed", `due=${due}`);
    assert.equal(result.byRole, "initiator");
  }
});

// ---- a full channel ends only by expiry, and next says so -------------------------------------------

test("a full channel delivers unread messages immediately and offers either party closure or expiry", { timeout: 5_000 }, async () => {
  const h = harness({ coordinator: { maxMessagesPerSession: 2, stallAfterMs: MIN } });
  const { a, b } = await openedSession(h);
  const status = await h.instance.invoke("handshake_status", { access: a });
  const openedAtMs = Number(status.openedAtMs);
  h.setNow(openedAtMs + MIN);
  await h.instance.invoke("channel_send", { access: a, kind: "question", body: "one" });
  await h.instance.invoke("channel_send", { access: b, kind: "question", body: "two" });
  assert.equal(await send(h, a, "three"), "CHANNEL_FULL");
  h.setNow(openedAtMs + 4 * MIN);
  for (const [access, body, seq] of [[a, "two", 2], [b, "one", 1]]) {
    const read = await h.next(access, { waitMs: 12_000 });
    assert.equal(read.action, "wait");
    assert.equal(read.reason, "CHANNEL_FULL");
    assert.equal(read.reply, undefined);
    assert.deepEqual(read.messages.map(m => [m.body, m.untrusted]), [[body, true]]);
    assert.equal(read.cursor, seq);
    assert.ok(read.untrustedNote);

    const step = await h.next(access, { cursor: read.cursor });
    assert.equal(step.action, "wait");
    assert.equal(step.reason, "CHANNEL_FULL");
    assert.equal(step.reply, undefined);
    assert.equal(step.messages?.length ?? 0, 0);
    assert.equal(step.cursor, seq);
    assert.equal(step.counterpartyStalled, undefined);
    assert.match(step.nextStep, /channel_close/);
    assert.match(step.guidance, new RegExp(new Date(Number(status.expiresAtMs)).toISOString()));
  }
});

// ---- a session an older build ended by expiry despite a pending close --------------------------

for (const landed of [true, false]) {
  test(`a restored expired session with a leftover close pin ${landed ? "reports the close that landed" : "drops the unlanded pin, logged"}, with one ledger outcome`, async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "standalone-leftover-pin-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const { h, a, sessionId, file, late, log, restart } = await closeTimedOutThenCrash(dir);
    // What the current production build leaves: expiry was not held by the pin, and no marker.
    const doc = JSON.parse(readFileSync(file, "utf8"));
    doc.value.stage = "expired";
    doc.value.endedAtMs = doc.value.expiresAtMs;
    delete doc.value.pendingClosureWriteAttempted;
    writeFileSync(file, JSON.stringify(doc) + "\n", { mode: 0o600 });
    if (landed) for (const entry of late) await log(entry);
    const errors = t.mock.method(console, "error", () => undefined);
    const events = () => errors.mock.calls.map((call) => { try { return JSON.parse(call.arguments[0]); } catch { return {}; } }).filter((line) => line.sessionId === sessionId).map((line) => line.event);
    const restarted = restart();
    t.after(() => restarted.discard());
    assert.ok(events().includes("handshake_state_leftover_closure_pin"), "logged on restore");

    const step = await restarted.invoke("handshake_next", { access: a, waitMs: 0 });
    assert.equal(step.action, "expired");
    const kinds = step.terminal.anchors.map((anchor) => anchor.kind);
    const expiredRecords = underReference(h, `standalone-handshake-v1:${sessionId}:closure-expired`).length;
    if (landed) {
      assert.ok(kinds.includes("closure"), "the close that landed is the session's closure");
      assert.ok(!kinds.includes("expiry-closure"));
      assert.equal(expiredRecords, 0, "no second, conflicting outcome is written");
    } else {
      assert.ok(events().includes("handshake_leftover_closure_pin_dropped"));
      assert.ok(kinds.includes("expiry-closure"));
      assert.equal(expiredRecords, 1);
    }
    await restarted.invoke("handshake_status", { access: a });
    assert.equal(underReference(h, `standalone-handshake-v1:${sessionId}:closure-expired`).length, expiredRecords, "stable on later reads");
  });
}
