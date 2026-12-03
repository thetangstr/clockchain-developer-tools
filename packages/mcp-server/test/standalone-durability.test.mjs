// Spec B2 for Standalone: sessions and csha_ handles survive a restart. Every "restart" here
// is a CRASH: the old coordinator and public server are dropped without close(), with their
// pending coalesced writes and timers discarded (never flushed), and new ones are built from
// the same state directory, sharing only the ledger (external) and the clock. After boot the
// consensus clock can stay unsynced for a while, as in production.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { appendFileSync, chmodSync, copyFileSync, mkdirSync, mkdtempSync, rmSync, readdirSync, readFileSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { getAddress } from "viem";

import { createStandaloneCoordinator, StandaloneTransientCoordinatorError } from "../dist/standalone-handshake/coordinator.js";
import { createStandaloneHttpHandler } from "../dist/standalone-handshake/public-server.js";
import { BODY_RETENTION_MS, createStandaloneSessionStore } from "../dist/standalone-handshake/session-store.js";
import { validTerms } from "./helpers/standalone-fixtures.mjs";
import { fakeLedger, newSessionKey, recoverLocally, verifyAndSign } from "./helpers/standalone-signer.mjs";

const T = Date.parse("2026-09-14T00:00:00.000Z");
const MIN = 60_000;
const ACCEPT = "application/json, text/event-stream";

const worlds = [];
test.afterEach(async () => {
  while (worlds.length > 0) await worlds.pop().stop();
});

function world() {
  const dir = mkdtempSync(join(tmpdir(), "standalone-durable-"));
  const ledger = fakeLedger();
  const keys = { initiator: newSessionKey(), responder: newSessionKey() };
  const clock = { now: T };
  let live;

  async function boot(overrides = {}) {
    if (live) await live.stop();
    live = undefined;
    // Until "synced", the protocol clock throws like an unsynced ClockchainClock.
    let synced = !(overrides.unsyncedMs > 0);
    if (!synced) setTimeout(() => { synced = true; }, overrides.unsyncedMs).unref();
    const coordinator = createStandaloneCoordinator({
      client: overrides.client ?? ledger,
      now: () => {
        if (!synced) throw new StandaloneTransientCoordinatorError();
        return clock.now;
      },
      recoverEip191Address: overrides.recover ?? recoverLocally,
      nextPollMs: 5,
      stateDir: dir,
      coalesceMs: 20,
    });
    const handler = createStandaloneHttpHandler({ invoke: (name, args) => coordinator.invoke(name, args), stateDir: dir, env: {}, callsPerMinute: 100_000 });
    const server = createServer((req, res) => { void handler(req, res); });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const url = `http://127.0.0.1:${server.address().port}/connect/mcp`;
    const call = async (name, args) => {
      const response = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json", accept: ACCEPT },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
      });
      const text = await response.text();
      const data = text.split("\n").find((line) => line.startsWith("data:"));
      return JSON.parse(JSON.parse(data ? data.slice(5) : text).result.content[0].text);
    };
    live = {
      coordinator,
      handler,
      call,
      // A crash: in-flight requests die, and nothing pending is flushed.
      async stop() {
        coordinator.discard();
        handler.discard();
        const closed = new Promise((resolve) => server.close(resolve));
        server.closeAllConnections();
        await closed;
      },
    };
    return live;
  }

  async function readiness(call, role, overrides = {}) {
    const account = keys[role];
    const prepared = await call("readiness_prepare", { sessionKeyAddress: getAddress(account.address), accountableParty: "Acme", statement: "Authorized for Acme." });
    return {
      sessionKeyAddress: getAddress(account.address),
      identity: null,
      authorityStatement: { accountableParty: "Acme", statement: "Authorized for Acme." },
      authoritySignatureHex: await verifyAndSign(account, prepared),
      capabilityManifest: { dataHandlingClass: "confidential", purpose: validTerms().purpose },
      ...overrides,
    };
  }

  async function consent(call, role, access) {
    const step = await call("handshake_next", { access, waitMs: 0, playbookVersion: 99 });
    assert.equal(step.action, "sign", JSON.stringify(step));
    const signed = await call("consent_sign", { access, signatureHex: await verifyAndSign(keys[role], step.sign) });
    assert.equal(signed.error, undefined, JSON.stringify(signed));
  }

  const handle = { dir, ledger, clock, keys, boot, readiness, consent, stop: async () => { if (live) await live.stop(); live = undefined; } };
  worlds.push(handle);
  return handle;
}

const entries = (ledger, suffix) => [...ledger.entries.values()].filter((entry) => entry.assetReferenceId.endsWith(suffix));

test("restart before acceptance: the invitation and the initiator's handle survive; a mid-accept restart is simply retryable", async () => {
  const w = world();
  let { call, coordinator } = await w.boot();
  const invite = await call("handshake_invite", { ...validTerms(), readiness: await w.readiness(call, "initiator") });
  const a = invite.roleAccess;

  // Restart with a Responder whose accept dies mid-evaluation (the checklist never completes).
  ({ call, coordinator } = await w.boot({ recover: () => new Promise(() => {}) }));
  const responderReadiness = await w.readiness(call, "responder");
  void coordinator.invoke("handshake_accept_invitation", { invitation: invite.invitation, readiness: responderReadiness });
  await new Promise((resolve) => setTimeout(resolve, 20));

  ({ call } = await w.boot());
  // The interrupted attempt was rolled back: the invitation is claimable and the retry works.
  assert.equal((await call("handshake_preview_invitation", { invitation: invite.invitation })).sessionId, invite.sessionId);
  const accept = await call("handshake_accept_invitation", { invitation: invite.invitation, readiness: responderReadiness });
  assert.equal(accept.stage, "ready");
  assert.equal((await call("handshake_next", { access: a, waitMs: 0 })).action, "sign", "the pre-restart csha_ handle still works");
  const timeline = await call("handshake_timeline", { access: a });
  assert.ok(timeline.events.some((event) => event.type === "attempt_interrupted"));
});

test("restart mid-signing: both sides resume with their existing csha_ handles and complete", async () => {
  const w = world();
  let { call } = await w.boot();
  const invite = await call("handshake_invite", { ...validTerms(), readiness: await w.readiness(call, "initiator") });
  const accept = await call("handshake_accept_invitation", { invitation: invite.invitation, readiness: await w.readiness(call, "responder") });
  const [a, b] = [invite.roleAccess, accept.roleAccess];
  await w.consent(call, "initiator", a);

  ({ call } = await w.boot());
  const waiting = await call("handshake_next", { access: a, waitMs: 0 });
  assert.equal(waiting.action, "wait");
  assert.equal(waiting.roleAccess, a);
  await w.consent(call, "responder", b);
  const opened = await call("channel_open", { access: b });
  assert.deepEqual(opened.anchors.map((anchor) => anchor.kind), ["terms-readiness", "consent", "open"]);
  assert.equal((await call("handshake_next", { access: a, waitMs: 0 })).action, "respond");
});

test("restart with an open channel: messages, cursors and anchors carry over, and nothing is anchored twice", async () => {
  const w = world();
  let { call } = await w.boot();
  const invite = await call("handshake_invite", { ...validTerms(), readiness: await w.readiness(call, "initiator") });
  const accept = await call("handshake_accept_invitation", { invitation: invite.invitation, readiness: await w.readiness(call, "responder") });
  const [a, b] = [invite.roleAccess, accept.roleAccess];
  await w.consent(call, "initiator", a);
  await w.consent(call, "responder", b);
  await call("channel_open", { access: a });
  await call("channel_send", { access: a, kind: "question", body: "Tuesday?" });
  const first = await call("handshake_next", { access: b, waitMs: 0 });
  assert.equal(first.cursor, 1);
  await call("channel_send", { access: b, kind: "proposal", body: "Tuesday 10:00." });
  await call("channel_send", { access: a, kind: "question", body: "Confirmed?" });

  ({ call } = await w.boot());
  const resumed = await call("handshake_next", { access: b, waitMs: 0, cursor: first.cursor });
  assert.deepEqual(resumed.messages.map((message) => [message.seq, message.body]), [[3, "Confirmed?"]]);
  assert.equal(resumed.cursor, 3);
  assert.equal((await call("handshake_next", { access: b, waitMs: 0, cursor: resumed.cursor })).action, "wait");
  // A second open is refused as already open; the opening anchors exist once.
  assert.equal((await call("channel_open", { access: b })).error, "ALREADY_OPEN");
  assert.equal(w.ledger.entries.size, 3);
  await call("channel_close", { access: b });
  assert.equal(entries(w.ledger, ":closure").length, 1);
});

test("a closure pinned before a restart is re-anchored byte-identically after it: one closure anchor", async () => {
  const w = world();
  let failClosure = true;
  const flaky = {
    ...w.ledger,
    async log(input) {
      if (failClosure && input.assetReferenceId.endsWith(":closure")) {
        const error = new Error("ledger unavailable");
        error.name = "TimeoutError";
        throw error;
      }
      return w.ledger.log(input);
    },
  };
  let { call } = await w.boot({ client: flaky });
  const invite = await call("handshake_invite", { ...validTerms(), readiness: await w.readiness(call, "initiator") });
  const accept = await call("handshake_accept_invitation", { invitation: invite.invitation, readiness: await w.readiness(call, "responder") });
  const [a, b] = [invite.roleAccess, accept.roleAccess];
  await w.consent(call, "initiator", a);
  await w.consent(call, "responder", b);
  await call("channel_open", { access: a });
  assert.equal((await call("channel_close", { access: a })).retryable, true);

  w.clock.now += 2 * MIN;
  failClosure = false;
  ({ call } = await w.boot({ client: flaky }));
  const closed = await call("channel_close", { access: a });
  assert.equal(closed.outcome, "closed");
  assert.equal(entries(w.ledger, ":closure").length, 1);
  const pinnedFile = readFileSync(join(w.dir, "sessions", `${invite.sessionId}.json`), "utf8");
  assert.equal(JSON.parse(pinnedFile).value.pendingClosure, undefined, "the pin is cleared once the close completes");
  assert.equal((await call("handshake_next", { access: b, waitMs: 0 })).action, "closed");
});

test("a close whose ledger write was attempted before a restart is finished after it, never replaced by a revoke", async () => {
  const w = world();
  let failClosure = true;
  const flaky = {
    ...w.ledger,
    async log(input) {
      if (failClosure && input.assetReferenceId.endsWith(":closure")) {
        const error = new Error("ledger unavailable");
        error.name = "TimeoutError";
        throw error;
      }
      return w.ledger.log(input);
    },
  };
  let { call } = await w.boot({ client: flaky });
  const invite = await call("handshake_invite", { ...validTerms(), readiness: await w.readiness(call, "initiator") });
  const accept = await call("handshake_accept_invitation", { invitation: invite.invitation, readiness: await w.readiness(call, "responder") });
  const [a, b] = [invite.roleAccess, accept.roleAccess];
  await w.consent(call, "initiator", a);
  await w.consent(call, "responder", b);
  await call("channel_open", { access: a });
  assert.equal((await call("channel_close", { access: a })).retryable, true);

  failClosure = false;
  ({ call } = await w.boot({ client: flaky }));
  const result = await call("channel_revoke", { access: b });
  assert.equal(result.outcome, "closed");
  assert.equal(result.byRole, "initiator");
  assert.equal(entries(w.ledger, ":closure").length, 1);
});

test("a reply deadline that passed while the server was down ends the session as stalled once, with one anchor", async () => {
  const w = world();
  let { call } = await w.boot();
  const invite = await call("handshake_invite", { ...validTerms(), readiness: await w.readiness(call, "initiator") });
  const accept = await call("handshake_accept_invitation", { invitation: invite.invitation, readiness: await w.readiness(call, "responder") });
  const [a, b] = [invite.roleAccess, accept.roleAccess];
  await w.consent(call, "initiator", a);
  await w.consent(call, "responder", b);
  await call("channel_open", { access: a });
  await call("channel_send", { access: a, kind: "question", body: "Tuesday?" });

  w.clock.now = T + 30 * MIN; // down for half an hour
  ({ call } = await w.boot());
  for (const access of [a, b]) {
    const ended = await call("handshake_next", { access, waitMs: 0, cursor: access === a ? 0 : 1 });
    assert.equal(ended.action, "stalled");
    assert.equal(ended.reason, "STALLED_REPLY_BY_RESPONDER");
  }
  ({ call } = await w.boot());
  assert.equal((await call("handshake_next", { access: a, waitMs: 0 })).action, "stalled");
  assert.equal(entries(w.ledger, ":closure-stalled").length, 1);
  const timeline = await call("handshake_timeline", { access: a });
  assert.equal(timeline.events.filter((event) => event.type === "turn_timeout").length, 1);
});

test("at rest: no access tokens, invitation secrets, handles or webhook secrets are stored in the clear", async () => {
  const w = world();
  const { call } = await w.boot();
  const invite = await call("handshake_invite", { ...validTerms(), readiness: await w.readiness(call, "initiator") });
  const accept = await call("handshake_accept_invitation", { invitation: invite.invitation, readiness: await w.readiness(call, "responder") });
  const secret = JSON.parse(Buffer.from(invite.invitation.slice(5), "base64url").toString("utf8")).secret;
  const sessionFile = readFileSync(join(w.dir, "sessions", `${invite.sessionId}.json`), "utf8");
  const everything = [sessionFile, readFileSync(join(w.dir, "role-handles.json"), "utf8")].join("\n");
  assert.equal(everything.includes(secret), false, "invitation secret");
  assert.equal(everything.includes(invite.roleAccess), false, "initiator handle");
  assert.equal(everything.includes(accept.roleAccess), false, "responder handle");
  assert.equal(/sat_[A-Za-z0-9_-]{20,}/.test(sessionFile), false, "raw access tokens");
});

test("message bodies are deleted 24 hours after the session ends; digests and seqs stay", async () => {
  const w = world();
  let { call } = await w.boot();
  const invite = await call("handshake_invite", { ...validTerms(), readiness: await w.readiness(call, "initiator") });
  const accept = await call("handshake_accept_invitation", { invitation: invite.invitation, readiness: await w.readiness(call, "responder") });
  const [a, b] = [invite.roleAccess, accept.roleAccess];
  await w.consent(call, "initiator", a);
  await w.consent(call, "responder", b);
  await call("channel_open", { access: a });
  await call("channel_send", { access: a, kind: "question", body: "The PELICAN plan?" });
  await call("channel_close", { access: a });
  const file = join(w.dir, "sessions", `${invite.sessionId}.messages.jsonl`);
  assert.ok(readFileSync(file, "utf8").includes("PELICAN"), "kept while the session is fresh");

  w.clock.now += BODY_RETENTION_MS - 1;
  ({ call } = await w.boot());
  assert.ok(readFileSync(file, "utf8").includes("PELICAN"), "kept until 24h after it ended");
  w.clock.now += 1;
  ({ call } = await w.boot());
  const stored = readFileSync(file, "utf8");
  assert.equal(stored.includes("PELICAN"), false);
  const message = JSON.parse(stored.trim().split("\n")[0]);
  assert.equal(message.body, null);
  assert.match(message.bodyDigest, /^[0-9a-f]{64}$/);
  assert.equal(message.seq, 1);
});

test("one unreadable session file is logged and skipped; the others still load", async (t) => {
  const errors = t.mock.method(console, "error", () => {});
  const w = world();
  let { call } = await w.boot();
  const good = await call("handshake_invite", { ...validTerms(), readiness: await w.readiness(call, "initiator") });
  const bad = await call("handshake_invite", { ...validTerms(), readiness: await w.readiness(call, "initiator") });
  // Both the file and its last-good backup are garbage (with a valid .bak it would recover).
  writeFileSync(join(w.dir, "sessions", `${bad.sessionId}.json`), "garbage", { mode: 0o600 });
  writeFileSync(join(w.dir, "sessions", `${bad.sessionId}.json.bak`), "garbage", { mode: 0o600 });
  ({ call } = await w.boot());
  assert.equal((await call("handshake_next", { access: good.roleAccess, waitMs: 0 })).action, "wait");
  const events = errors.mock.calls.map((c) => { try { return JSON.parse(c.arguments[0]).event; } catch { return ""; } });
  assert.ok(events.includes("handshake_state_session_unreadable"));
  assert.ok(readdirSync(join(w.dir, "sessions")).includes(`${bad.sessionId}.json`), "left in place for an operator");
});


test("crash after both consents, before open (the live staging failure): both sides open and continue, anchored once", async () => {
  const w = world();
  let { call } = await w.boot();
  const pairs = [];
  for (let i = 0; i < 3; i += 1) {
    const invite = await call("handshake_invite", { ...validTerms(), readiness: await w.readiness(call, "initiator") });
    const accept = await call("handshake_accept_invitation", { invitation: invite.invitation, readiness: await w.readiness(call, "responder") });
    await w.consent(call, "initiator", invite.roleAccess);
    await w.consent(call, "responder", accept.roleAccess);
    pairs.push({ sessionId: invite.sessionId, a: invite.roleAccess, b: accept.roleAccess });
  }
  // Crash, and come back with the consensus clock unsynced for a moment.
  ({ call } = await w.boot({ unsyncedMs: 150 }));
  // Both roles of every pair loop on handshake_next and do what it says, concurrently.
  async function drive(access) {
    for (let step = 0; step < 40; step += 1) {
      const next = await call("handshake_next", { access, waitMs: 0 });
      if (next.retryable) { await new Promise((resolve) => setTimeout(resolve, 20)); continue; }
      if (next.action === "open") {
        const opened = await call("channel_open", { access });
        assert.ok(opened.error === undefined || opened.error === "ALREADY_OPEN" || opened.retryable === true, JSON.stringify(opened));
        continue;
      }
      return next.action;
    }
    throw new Error(`${access} looped without progress`);
  }
  const outcomes = await Promise.all(pairs.flatMap(({ a, b }) => [drive(a), drive(b)]));
  for (const action of outcomes) assert.ok(action === "respond" || action === "wait", action);
  for (const { sessionId } of pairs) {
    const opening = [...w.ledger.entries.values()].filter((entry) => entry.assetReferenceId.startsWith(`standalone-handshake-v1:${sessionId}:`));
    assert.equal(opening.length, 3, "terms-readiness, consent, open: each once");
  }
});

test("crash after a nudge: the nudged party is still told, and a second nudge in the turn is still refused", async () => {
  const w = world();
  let { call } = await w.boot();
  const invite = await call("handshake_invite", { ...validTerms(), readiness: await w.readiness(call, "initiator") });
  const accept = await call("handshake_accept_invitation", { invitation: invite.invitation, readiness: await w.readiness(call, "responder") });
  await w.consent(call, "initiator", invite.roleAccess);
  assert.equal((await call("handshake_nudge", { access: invite.roleAccess })).nudged, true);
  ({ call } = await w.boot());
  assert.equal((await call("handshake_nudge", { access: invite.roleAccess })).error, "NUDGE_RATE_LIMITED");
  assert.equal((await call("handshake_next", { access: accept.roleAccess, waitMs: 0 })).nudged.byRole, "initiator");
});

test("message volume: each message is one appended log line; the session snapshot never carries the transcript", async () => {
  const w = world();
  const { call } = await w.boot();
  const invite = await call("handshake_invite", { ...validTerms(), readiness: await w.readiness(call, "initiator") });
  const accept = await call("handshake_accept_invitation", { invitation: invite.invitation, readiness: await w.readiness(call, "responder") });
  await w.consent(call, "initiator", invite.roleAccess);
  await w.consent(call, "responder", accept.roleAccess);
  await call("channel_open", { access: invite.roleAccess });
  const snapshot = join(w.dir, "sessions", `${invite.sessionId}.json`);
  const log = join(w.dir, "sessions", `${invite.sessionId}.messages.jsonl`);
  const body = (i) => `${i}:${"x".repeat(4000)}`;
  const sizes = [];
  for (let i = 0; i < 300; i += 1) {
    await call("channel_send", { access: i % 2 ? accept.roleAccess : invite.roleAccess, kind: "question", body: body(i) });
    if (i === 9 || i === 299) sizes.push({ snapshot: statSync(snapshot).size, log: statSync(log).size });
  }
  // The log grows linearly with what was sent; the snapshot stays small (no bodies).
  assert.ok(sizes[1].log > 300 * 4000, "every body is in the log");
  assert.ok(sizes[1].snapshot < 256 * 1024, `snapshot stayed small: ${sizes[1].snapshot}`);
  assert.equal(readFileSync(snapshot, "utf8").includes("x".repeat(4000)), false);
  assert.equal(readFileSync(log, "utf8").trim().split("\n").length, 300);
  // And the transcript is whole after a crash.
  const { call: after } = await w.boot();
  const read = await after("handshake_next", { access: accept.roleAccess, waitMs: 0, cursor: 296 });
  assert.deepEqual(read.messages.map((message) => message.seq), [297, 299]);
  assert.equal(read.messages[0].body, body(296));
});

test("boot restores sessions in creation order, removes stale temp files, and rejects a world-readable backup", async (t) => {
  t.mock.method(console, "error", () => {});
  const w = world();
  let { call, coordinator } = await w.boot();
  const ids = [];
  for (let i = 0; i < 4; i += 1) {
    w.clock.now += 1_000;
    ids.push((await call("handshake_invite", { ...validTerms(), readiness: await w.readiness(call, "initiator") })).sessionId);
  }
  writeFileSync(join(w.dir, "sessions", "leftover.json.123.abc.tmp"), "partial", { mode: 0o600 });
  ({ call, coordinator } = await w.boot());
  assert.deepEqual(coordinator.store.sessionIds(), ids);
  assert.equal(readdirSync(join(w.dir, "sessions")).some((name) => name.endsWith(".tmp")), false);

  // A corrupt main file whose (otherwise valid) .bak is readable by others is not trusted.
  const main = join(w.dir, "sessions", `${ids[0]}.json`);
  copyFileSync(main, `${main}.bak`);
  chmodSync(`${main}.bak`, 0o644);
  writeFileSync(main, "garbage", { mode: 0o600 });
  ({ coordinator } = await w.boot());
  assert.equal(coordinator.store.sessionIds().includes(ids[0]), false);
});

test("while the clock syncs after a crash, handshake_next answers an ordinary wait (other tools keep their retryable error)", async () => {
  const w = world();
  let { call } = await w.boot();
  const invite = await call("handshake_invite", { ...validTerms(), readiness: await w.readiness(call, "initiator") });
  const accept = await call("handshake_accept_invitation", { invitation: invite.invitation, readiness: await w.readiness(call, "responder") });
  await w.consent(call, "initiator", invite.roleAccess);
  await w.consent(call, "responder", accept.roleAccess);
  await call("channel_open", { access: invite.roleAccess });
  ({ call } = await w.boot({ unsyncedMs: 60_000 }));
  const next = await call("handshake_next", { access: accept.roleAccess, waitMs: 0 });
  assert.equal(next.action, "wait");
  assert.equal(next.reason, "HANDSHAKE_TEMPORARILY_UNAVAILABLE");
  assert.equal(next.retryAfterMs, 5000);
  assert.equal(next.status, "server restarting; retry shortly");
  assert.equal(next.nextStep, "Call handshake_next again after retryAfterMs.");
  assert.equal(typeof next.tellYourUser, "string");
  assert.equal(next.error, undefined);
  const send = await call("channel_send", { access: invite.roleAccess, kind: "question", body: "hello?" });
  assert.deepEqual([send.error, send.retryable], ["HANDSHAKE_TEMPORARILY_UNAVAILABLE", true]);
});

async function openChannel(w, call) {
  const invite = await call("handshake_invite", { ...validTerms(), readiness: await w.readiness(call, "initiator") });
  const accept = await call("handshake_accept_invitation", { invitation: invite.invitation, readiness: await w.readiness(call, "responder") });
  await w.consent(call, "initiator", invite.roleAccess);
  await w.consent(call, "responder", accept.roleAccess);
  await call("channel_open", { access: invite.roleAccess });
  return { sessionId: invite.sessionId, a: invite.roleAccess, b: accept.roleAccess };
}

test("a torn final log line is cut at restore, so later appends and reboots keep every good message", async (t) => {
  const errors = t.mock.method(console, "error", () => {});
  const w = world();
  let { call } = await w.boot();
  const { sessionId, a, b } = await openChannel(w, call);
  await call("channel_send", { access: a, kind: "question", body: "one" });
  await call("channel_send", { access: b, kind: "proposal", body: "two" });
  const log = join(w.dir, "sessions", `${sessionId}.messages.jsonl`);
  appendFileSync(log, '{"sessionId":"torn","seq":3,"kin'); // a crash mid-append
  ({ call } = await w.boot());
  assert.ok(errors.mock.calls.some((c) => { try { return JSON.parse(c.arguments[0]).event === "handshake_state_log_truncated"; } catch { return false; } }));
  assert.ok(readFileSync(log, "utf8").endsWith("\n"));
  assert.equal((await call("channel_send", { access: a, kind: "question", body: "three" })).seq, 3);
  ({ call } = await w.boot());
  const read = await call("handshake_next", { access: b, waitMs: 0 });
  assert.deepEqual(read.messages.map((message) => [message.seq, message.body]), [[1, "one"], [3, "three"]]);
});

test("a snapshot failure after the log append still commits the send: success, no duplicate, correct after reboot", async (t) => {
  const errors = t.mock.method(console, "error", () => {});
  const w = world();
  let { call } = await w.boot();
  const { sessionId, a, b } = await openChannel(w, call);
  await call("channel_send", { access: a, kind: "question", body: "one" });
  // Make the next snapshot write fail: its backup path is occupied by a directory.
  const blocker = join(w.dir, "sessions", `${sessionId}.json.bak`);
  rmSync(blocker, { force: true });
  mkdirSync(join(blocker, "x"), { recursive: true });
  const sent = await call("channel_send", { access: b, kind: "proposal", body: "two" });
  assert.equal(sent.error, undefined, JSON.stringify(sent));
  assert.equal(sent.seq, 2);
  assert.ok(errors.mock.calls.some((c) => { try { return JSON.parse(c.arguments[0]).event === "handshake_state_snapshot_deferred"; } catch { return false; } }), "the snapshot write really failed");
  rmSync(blocker, { recursive: true, force: true });
  const log = join(w.dir, "sessions", `${sessionId}.messages.jsonl`);
  assert.equal(readFileSync(log, "utf8").trim().split("\n").length, 2, "committed once");
  ({ call } = await w.boot()); // crash before any snapshot retry
  const read = await call("handshake_next", { access: a, waitMs: 0 });
  assert.deepEqual(read.messages.map((message) => [message.seq, message.body]), [[2, "two"]]);
  assert.equal((await call("channel_send", { access: a, kind: "question", body: "three" })).seq, 3);
  assert.equal(readFileSync(log, "utf8").trim().split("\n").length, 3);
});

for (const outcome of ["closed", "revoked", "expired", "stalled"]) {
  test(`late channel operations identify the ${outcome} session and return its recorded anchors`, async () => {
    const w = world();
    const { call } = await w.boot();
    const terms = validTerms();
    if (outcome === "expired") terms.channelLimits.durationSeconds = "60";
    const invite = await call("handshake_invite", { ...terms, readiness: await w.readiness(call, "initiator") });
    const accept = await call("handshake_accept_invitation", { invitation: invite.invitation, readiness: await w.readiness(call, "responder") });
    await w.consent(call, "initiator", invite.roleAccess);
    await w.consent(call, "responder", accept.roleAccess);
    await call("channel_open", { access: invite.roleAccess });
    if (outcome === "expired") w.clock.now += 61 * MIN;
    else if (outcome === "stalled") w.clock.now += 30 * MIN;
    else await call(outcome === "closed" ? "channel_close" : "channel_revoke", { access: invite.roleAccess });
    const access = accept.roleAccess;
    const ended = await call("handshake_next", { access, waitMs: 0 });
    assert.equal(ended.action, outcome);
    const recorded = w.ledger.entries.size;
    for (const [tool, args] of [["channel_close", {}], ["channel_revoke", {}], ["channel_send", { kind: "question", body: "Late?" }], ["channel_open", {}], ["consent_sign", { signatureHex: "0x" + "11".repeat(65) }]]) {
      const refusal = await call(tool, {access, ...args});
      assert.equal(refusal.error, outcome === "closed" ? "ALREADY_CLOSED" : outcome.toUpperCase(), tool);
      assert.equal(refusal.retryable, false);
      assert.deepEqual(refusal.terminal, ended.terminal, tool);
    }
    assert.equal(w.ledger.entries.size, recorded);
  });
}

test("boot selects recent state within the count and byte budgets before reading session data", async (t) => {
  t.mock.method(console, "error", () => {});
  const w = world();
  const { call } = await w.boot();
  const ids = [];
  for (let i = 0; i < 3; i++) {
    const invite = await call("handshake_invite", { ...validTerms(), readiness: await w.readiness(call, "initiator") });
    ids.push(invite.sessionId);
  }
  await w.stop();
  const dir = join(w.dir, "sessions");
  const snapshot = id => join(dir, id + ".json");
  // Make the oldest session unreadable. A parse would quarantine it.
  writeFileSync(snapshot(ids[0]), "invalid snapshot");
  const log = join(dir, ids[2] + ".messages.jsonl");
  writeFileSync(log, '\n'.repeat(16_384), { mode: 0o600 });
  ids.forEach((id, n) => utimesSync(snapshot(id), 100 + n, 100 + n));
  const byCount = createStandaloneSessionStore({ stateDir: w.dir, maxRestoreSessions: 2 });
  try {
    assert.deepEqual(new Set(byCount.sessionIds()), new Set(ids.slice(1)));
    assert.equal(readdirSync(dir).some(name => name.includes(".corrupt-")), false);
  } finally { byCount.discard(); }

  // The newest transcript exceeds this boot's total budget even though the snapshot fits.
  const bytes = statSync(snapshot(ids[1])).size + (readdirSync(dir).includes(ids[1] + ".json.bak") ? statSync(snapshot(ids[1]) + ".bak").size : 0);
  const byBytes = createStandaloneSessionStore({ stateDir: w.dir, maxRestoreBytes: bytes });
  try {
    assert.deepEqual(byBytes.sessionIds(), [ids[1]]);
    const skipped = readFileSync(snapshot(ids[2]));
    assert.throws(() => byBytes.createSession({ sessionId: ids[2], terms: validTerms(), termsDigest: "0".repeat(64), initiatorReadiness: {} }), /already exists/);
    assert.deepEqual(readFileSync(snapshot(ids[2])), skipped);
    assert.equal(statSync(log).size, 16_384);
    assert.equal(readdirSync(dir).some(name => name.includes(".corrupt-")), false);
  } finally { byBytes.discard(); }
  const recovered = createStandaloneSessionStore({ stateDir: w.dir });
  try {
    assert.ok(recovered.sessionIds().includes(ids[2]), "a later boot can restore the skipped session");
  } finally { recovered.discard(); }
});
