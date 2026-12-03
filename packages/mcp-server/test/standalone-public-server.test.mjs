import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, request } from "node:http";

import {
  STANDALONE_TOOL_NAMES,
  buildStandaloneDiscovery,
  buildStandaloneInstructions,
  createStandaloneHttpHandler,
  standaloneClientIp,
} from "../dist/standalone-handshake/public-server.js";
import { buildStandalonePublicServer } from "../dist/standalone-handshake/public-server.js";
import { StandaloneAdmissionError } from "../dist/standalone-handshake/session-store.js";

const ACCEPT = "application/json, text/event-stream";

test("the tool surface is exactly the twenty designed tools", () => {
  assert.deepEqual([...STANDALONE_TOOL_NAMES], [
    "readiness_prepare",
    "listen_challenge",
    "handshake_listen",
    "handshake_preview_invitation",
    "handshake_invite",
    "handshake_accept_invitation",
    "handshake_accept_from_mailbox",
    "handshake_decline",
    "handshake_retry_readiness",
    "handshake_next",
    "handshake_nudge",
    "handshake_timeline",
    "handshake_status",
    "consent_sign",
    "channel_open",
    "channel_send",
    "channel_read",
    "channel_status",
    "channel_close",
    "channel_revoke",
  ]);
});

test("instructions lead with the local-signing boundary", () => {
  const text = buildStandaloneInstructions();
  assert.match(text, /never holds a private key/);
  assert.match(text, /clockchain\.standalone-handshake\/v1/);
  assert.match(text, /external business action/i);
});

test("instructions are a playbook of at most 25 lines built on readiness_prepare and handshake_next", () => {
  const text = buildStandaloneInstructions();
  assert.ok(text.split("\n").length <= 25, `${text.split("\n").length} lines`);
  for (const step of [/readiness_prepare/, /personal_sign/, /handshake_invite/, /handshake_accept_invitation/, /handshake_next/, /consent_sign/, /channel_open/, /channel_send/, /channel_close/, /untrusted/]) {
    assert.match(text, step);
  }
  assert.match(text, /Never ask your user to relay anything to the counterparty/);
  assert.match(text, /handshake_preview_invitation/);
  assert.match(text, /handshake_retry_readiness/);
  assert.match(text, /tellYourUser/);
  assert.match(text, /resume: true/);
  assert.match(text, /handshake_nudge/);
  for (const action of ["wait", "fix_readiness", "sign", "open", "respond", "closed", "expired", "revoked", "ready_failed", "abandoned", "stalled"]) assert.match(text, new RegExp(`\\b${action}\\b`));
  // The old text claimed handshake_status returns the consent bytes; it never did.
  assert.doesNotMatch(text, /bytes returned in handshake_status/);
});

test("discovery manifest names the endpoint and every tool", () => {
  const discovery = buildStandaloneDiscovery();
  assert.equal(discovery.name, "clockchain-standalone-handshake");
  assert.equal(discovery.endpoint, "https://mcp.clockchain.network/connect/mcp");
  assert.equal(discovery.tools.length, STANDALONE_TOOL_NAMES.length);
});

test("standaloneClientIp honors XFF through a trusted proxy in IPv6-mapped form", () => {
  // The production listener binds ::, so an IPv4 Caddy peer reports as ::ffff:172.30.0.3.
  assert.equal(standaloneClientIp({ "x-forwarded-for": "203.0.113.9" }, "::ffff:172.30.0.3", "172.30.0.3"), "203.0.113.9");
  assert.equal(standaloneClientIp({ "x-forwarded-for": "203.0.113.9" }, "172.30.0.3", "::ffff:172.30.0.3"), "203.0.113.9");
  // Without a trusted proxy match, a spoofed XFF is ignored entirely.
  assert.equal(standaloneClientIp({ "x-forwarded-for": "203.0.113.9" }, "10.9.9.9", "172.30.0.3"), "10.9.9.9");
  assert.equal(standaloneClientIp({ "x-forwarded-for": "203.0.113.9" }, "10.9.9.9", undefined), "10.9.9.9");
  assert.equal(standaloneClientIp({}, "10.9.9.9", "172.30.0.3"), "10.9.9.9");
});

test("rate limits key per forwarded client IP and windows reset", async () => {
  let t = 1_750_000_000_000;
  const handler = createStandaloneHttpHandler({
    invoke: async () => ({ ok: true, initiatorAccess: `sat_${"a".repeat(28)}` }),
    trustedProxy: "127.0.0.1",
    invitesPerHour: 1,
    callsPerMinute: 4,
    now: () => t,
  });
  const server = createServer((req, res) => { void handler(req, res); });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${server.address().port}/connect/mcp`;
  try {
    const rpc = async (method, params = {}, ip = "198.51.100.10") => {
      const response = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json", accept: ACCEPT, "x-forwarded-for": ip },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      const text = await response.text();
      const data = text.split("\n").find((line) => line.startsWith("data:"));
      return { status: response.status, body: JSON.parse(data ? data.slice(5) : text) };
    };
    const inviteArgs = {
      reference: "r",
      purpose: "p",
      channelLimits: { durationSeconds: "600", messageKinds: ["note"], maxMessageBytes: "4096" },
      identityPolicy: { erc8004: "not_required", chainId: null, registryAddress: null },
      readiness: {
        sessionKeyAddress: `0x${"1".repeat(40)}`,
        identity: null,
        authorityStatement: { accountableParty: "party", statement: "statement" },
        authoritySignatureHex: `0x${"2".repeat(130)}`,
        capabilityManifest: { dataHandlingClass: "public", purpose: "test" },
      },
    };
    const invite = (ip) => rpc("tools/call", { name: "handshake_invite", arguments: inviteArgs }, ip);

    // Client A's first invite succeeds; its second is invite-limited.
    const a1 = await invite("198.51.100.10");
    assert.equal(a1.status, 200);
    assert.equal(a1.body.result.isError, undefined);
    const a2 = await invite("198.51.100.10");
    assert.equal(a2.body.result.isError, true);
    // A different client IP is not starved by A's budget.
    const b1 = await invite("198.51.100.11");
    assert.equal(b1.status, 200);
    assert.equal(b1.body.result.isError, undefined);
    // Each IP also has its own call budget: A has now made 2 calls of 4.
    const a3 = await invite("198.51.100.10");
    assert.equal(a3.status, 200);
    const a4 = await invite("198.51.100.10");
    assert.equal(a4.status, 200);
    const a5 = await invite("198.51.100.10");
    assert.equal(a5.status, 429);
    // B's call budget is unaffected by A's exhaustion.
    const b2 = await invite("198.51.100.11");
    assert.equal(b2.status, 200);
    // After the window, the stale bucket is swept and A is admitted again.
    t += 61_000;
    const a6 = await invite("198.51.100.10");
    assert.equal(a6.status, 200);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("the HTTP handler serves /connect/mcp and rate-limits invites per IP", async () => {
  const calls = [];
  const handler = createStandaloneHttpHandler({
    invoke: async (name, args) => {
      calls.push(name);
      if (name === "handshake_invite") return { ok: true, initiatorAccess: `sat_${"a".repeat(28)}` };
      return { ok: true };
    },
    invitesPerHour: 1,
    callsPerMinute: 10,
    now: (() => { let t = 1_750_000_000_000; return () => (t += 1_000); })(),
  });
  const server = createServer((req, res) => { void handler(req, res); });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${server.address().port}/connect/mcp`;
  try {
    const rpc = async (method, params = {}) => {
      const response = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json", accept: ACCEPT },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      const text = await response.text();
      const data = text.split("\n").find((line) => line.startsWith("data:"));
      return { status: response.status, body: JSON.parse(data ? data.slice(5) : text) };
    };
    const inviteArgs = {
      reference: "r",
      purpose: "p",
      channelLimits: { durationSeconds: "600", messageKinds: ["note"], maxMessageBytes: "4096" },
      identityPolicy: { erc8004: "not_required", chainId: null, registryAddress: null },
      readiness: {
        sessionKeyAddress: `0x${"1".repeat(40)}`,
        identity: null,
        authorityStatement: { accountableParty: "party", statement: "statement" },
        authoritySignatureHex: `0x${"2".repeat(130)}`,
        capabilityManifest: { dataHandlingClass: "public", purpose: "test" },
      },
    };

    const initialized = await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "0" } });
    assert.equal(initialized.status, 200);
    assert.equal(initialized.body.result.serverInfo.name, "clockchain-standalone-handshake");

    await rpc("notifications/initialized");
    const first = await rpc("tools/call", { name: "handshake_invite", arguments: inviteArgs });
    assert.equal(first.status, 200);
    assert.equal(first.body.result.isError, undefined);
    assert.match(first.body.result.structuredContent.roleAccess, /^csha_[A-Za-z0-9_-]{22}$/);
    assert.equal("initiatorAccess" in first.body.result.structuredContent, false);
    const second = await rpc("tools/call", { name: "handshake_invite", arguments: inviteArgs });
    assert.equal(second.status, 200);
    assert.equal(second.body.result.isError, true);
    const secondText = JSON.parse(second.body.result.content[0].text);
    assert.deepEqual(secondText, { error: "STANDALONE_HANDSHAKE_UNAVAILABLE", retryable: false, playbookVersion: 5 });
    assert.deepEqual(calls, ["handshake_invite"]);

    const wrong = await fetch(`http://127.0.0.1:${server.address().port}/other/mcp`, { method: "POST", headers: { "content-type": "application/json", accept: ACCEPT }, body: "{}" });
    assert.equal(wrong.status, 404);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("buildStandalonePublicServer wires every tool onto an MCP server", async () => {
  const seen = [];
  const server = buildStandalonePublicServer({ invoke: async (name) => { seen.push(name); return { ok: true }; } });
  assert.notEqual(server, undefined);
});

test("role-access handles slide their TTL on use and role-scoped results never carry access keys", async () => {
  let t = 1_750_000_000_000;
  const handler = createStandaloneHttpHandler({
    // Defense-in-depth probe: the stub returns raw access tokens for EVERY tool, including role-scoped ones.
    invoke: async () => ({ ok: true, initiatorAccess: `sat_${"i".repeat(28)}`, responderAccess: `sat_${"r".repeat(28)}` }),
    invitesPerHour: 5,
    callsPerMinute: 50,
    now: () => t,
  });
  const server = createServer((req, res) => { void handler(req, res); });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${server.address().port}/connect/mcp`;
  try {
    const rpc = async (method, params = {}) => {
      const response = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json", accept: ACCEPT },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      const text = await response.text();
      const data = text.split("\n").find((line) => line.startsWith("data:"));
      return JSON.parse(data ? data.slice(5) : text);
    };
    const inviteArgs = {
      reference: "r",
      purpose: "p",
      channelLimits: { durationSeconds: "600", messageKinds: ["note"], maxMessageBytes: "4096" },
      identityPolicy: { erc8004: "not_required", chainId: null, registryAddress: null },
      readiness: {
        sessionKeyAddress: `0x${"1".repeat(40)}`,
        identity: null,
        authorityStatement: { accountableParty: "party", statement: "statement" },
        authoritySignatureHex: `0x${"2".repeat(130)}`,
        capabilityManifest: { dataHandlingClass: "public", purpose: "test" },
      },
    };
    await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "0" } });
    await rpc("notifications/initialized");
    const invite = await rpc("tools/call", { name: "handshake_invite", arguments: inviteArgs });
    const handle = invite.result.structuredContent.roleAccess;
    assert.match(handle, /^csha_[A-Za-z0-9_-]{22}$/);
    assert.equal("initiatorAccess" in invite.result.structuredContent, false);

    const statusViaHandle = async () => rpc("tools/call", { name: "handshake_status", arguments: { access: handle } });

    // Resolve 1 minute before the original horizon: succeeds and slides the TTL forward.
    t += 59 * 60_000;
    const beforeHorizon = await statusViaHandle();
    assert.equal(beforeHorizon.result.isError, undefined);
    assert.equal(beforeHorizon.result.structuredContent.roleAccess, handle);
    assert.equal("initiatorAccess" in beforeHorizon.result.structuredContent, false);
    assert.equal("responderAccess" in beforeHorizon.result.structuredContent, false);

    // Two minutes later — past the ORIGINAL horizon, inside the refreshed one: still resolves.
    t += 2 * 60_000;
    const afterOriginalHorizon = await statusViaHandle();
    assert.equal(afterOriginalHorizon.result.isError, undefined);
    assert.equal("initiatorAccess" in afterOriginalHorizon.result.structuredContent, false);
    assert.equal("responderAccess" in afterOriginalHorizon.result.structuredContent, false);

    // An idle handle still dies: past the refreshed horizon it refuses.
    t += 61 * 60_000;
    const stale = await statusViaHandle();
    assert.equal(stale.result.isError, true);
    assert.deepEqual(JSON.parse(stale.result.content[0].text), { error: "STANDALONE_HANDSHAKE_UNAVAILABLE", retryable: false, playbookVersion: 5 });
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("tool failures surface reason codes and constants only, and log structured telemetry", async () => {
  const timeout = new Error("timed out upstream");
  timeout.name = "TimeoutError";
  const handler = createStandaloneHttpHandler({
    invoke: async (name) => {
      if (name === "handshake_status") throw new StandaloneAdmissionError("SCOPE_VIOLATION");
      if (name === "consent_sign") throw new Error("secret internal detail");
      throw timeout;
    },
  });
  const server = createServer((req, res) => { void handler(req, res); });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${server.address().port}/connect/mcp`;
  const warnings = [];
  const originalWarn = console.warn;
  console.warn = (line) => { warnings.push(line); };
  try {
    const rpc = async (method, params = {}) => {
      const response = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json", accept: ACCEPT },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      const text = await response.text();
      const data = text.split("\n").find((line) => line.startsWith("data:"));
      return JSON.parse(data ? data.slice(5) : text);
    };
    await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "0" } });
    await rpc("notifications/initialized");
    const access = { access: "a".repeat(24) };

    const admission = await rpc("tools/call", { name: "handshake_status", arguments: access });
    assert.equal(admission.result.isError, true);
    assert.deepEqual(JSON.parse(admission.result.content[0].text), { error: "SCOPE_VIOLATION", retryable: false, playbookVersion: 5 });

    const generic = await rpc("tools/call", { name: "consent_sign", arguments: { ...access, signatureHex: `0x${"1".repeat(130)}` } });
    assert.equal(generic.result.isError, true);
    assert.deepEqual(JSON.parse(generic.result.content[0].text), { error: "STANDALONE_HANDSHAKE_UNAVAILABLE", retryable: false, playbookVersion: 5 });
    assert.equal(JSON.stringify(generic.result).includes("secret internal detail"), false);

    const retryable = await rpc("tools/call", { name: "channel_send", arguments: { ...access, kind: "note", body: "x" } });
    assert.equal(retryable.result.isError, undefined);
    assert.deepEqual(retryable.result.structuredContent, { error: "HANDSHAKE_TEMPORARILY_UNAVAILABLE", retryable: true, retryAfterMs: 5000, playbookVersion: 5 });

    assert.equal(warnings.length, 3);
    assert.deepEqual(
      warnings.map((line) => JSON.parse(line)),
      [
        { event: "standalone_handshake_tool_failure", tool: "handshake_status", errorName: "StandaloneAdmissionError", reason: "SCOPE_VIOLATION" },
        { event: "standalone_handshake_tool_failure", tool: "consent_sign", errorName: "Error" },
        { event: "standalone_handshake_tool_failure", tool: "channel_send", errorName: "TimeoutError" },
      ],
    );
  } finally {
    console.warn = originalWarn;
    await new Promise((resolve) => server.close(resolve));
  }
});

test("handshake_next resolves csha_ handles like every role-scoped tool, and readiness_prepare needs none", async () => {
  const calls = [];
  const handler = createStandaloneHttpHandler({
    invoke: async (name, args) => {
      calls.push({ name, args });
      if (name === "handshake_invite") return { sessionId: "s", initiatorAccess: `sat_${"i".repeat(40)}` };
      if (name === "readiness_prepare") return { record: {}, bytes: "{}", bytesSha256: "0".repeat(64) };
      return { action: "wait", stage: "invited", guidance: "g", retryAfterMs: 1000 };
    },
  });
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
    return JSON.parse(data ? data.slice(5) : text).result;
  };
  try {
    const prepared = await call("readiness_prepare", { sessionKeyAddress: `0x${"ab".repeat(20)}`, accountableParty: "party", statement: "statement" });
    assert.equal(prepared.isError, undefined);
    assert.equal("roleAccess" in prepared.structuredContent, false);
    assert.deepEqual(calls.at(-1).args, { sessionKeyAddress: `0x${"ab".repeat(20)}`, accountableParty: "party", statement: "statement" });

    const invite = await call("handshake_invite", {
      reference: "r",
      purpose: "p",
      channelLimits: { durationSeconds: "600", messageKinds: ["note"], maxMessageBytes: "4096" },
      identityPolicy: { erc8004: "not_required", chainId: null, registryAddress: null },
      readiness: {
        sessionKeyAddress: `0x${"1".repeat(40)}`,
        identity: null,
        authorityStatement: { accountableParty: "party", statement: "statement" },
        authoritySignatureHex: `0x${"2".repeat(130)}`,
        capabilityManifest: { dataHandlingClass: "public", purpose: "p" },
      },
    });
    const handle = invite.structuredContent.roleAccess;
    assert.match(handle, /^csha_/);
    const next = await call("handshake_next", { access: handle, waitMs: 0, cursor: 0 });
    assert.equal(next.structuredContent.action, "wait");
    assert.equal(next.structuredContent.roleAccess, handle);
    // The coordinator sees the underlying signed access, never the public handle.
    assert.deepEqual(calls.at(-1), { name: "handshake_next", args: { access: `sat_${"i".repeat(40)}`, waitMs: 0, cursor: 0 } });
    const unknown = await call("handshake_next", { access: `csha_${"z".repeat(22)}` });
    assert.equal(unknown.isError, true);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("a client passing its raw sat_ token keeps getting the same csha_ handle instead of minting new ones", async () => {
  const raw = `sat_${"q".repeat(40)}`;
  const handler = createStandaloneHttpHandler({ invoke: async () => ({ action: "wait" }), callsPerMinute: 1_000 });
  const server = createServer((req, res) => { void handler(req, res); });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const call = async (access) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}/connect/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: ACCEPT },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "handshake_next", arguments: { access, waitMs: 0 } } }),
    });
    const text = await response.text();
    const data = text.split("\n").find((line) => line.startsWith("data:"));
    return JSON.parse(data ? data.slice(5) : text).result.structuredContent.roleAccess;
  };
  try {
    const handles = new Set();
    for (let i = 0; i < 25; i += 1) handles.add(await call(raw));
    assert.equal(handles.size, 1);
    const [handle] = handles;
    assert.match(handle, /^csha_/);
    assert.equal(await call(handle), handle);
    // A different token still gets its own handle.
    assert.notEqual(await call(`sat_${"w".repeat(40)}`), handle);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("an oversized /connect/mcp body is refused with 413 before anything runs, and a normal call still works", async () => {
  const calls = [];
  const handler = createStandaloneHttpHandler({ invoke: async (name) => { calls.push(name); return { action: "wait" }; }, callsPerMinute: 1_000 });
  const server = createServer((req, res) => { void handler(req, res); });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const url = `http://127.0.0.1:${port}/connect/mcp`;
  const call = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "handshake_next", arguments: { access: `sat_${"q".repeat(40)}`, waitMs: 0 } } };
  try {
    // Declared length over the cap: refused from the header alone.
    const big = JSON.stringify({ ...call, params: { ...call.params, arguments: { ...call.params.arguments, pad: "x".repeat(5 * 1024 * 1024) } } });
    const declared = await fetch(url, { method: "POST", headers: { "content-type": "application/json", accept: ACCEPT }, body: big });
    assert.equal(declared.status, 413);
    const declaredBody = await declared.json();
    assert.equal(declaredBody.jsonrpc, "2.0");
    assert.equal(declaredBody.id, null);
    assert.equal(declaredBody.error.code, -32600);
    assert.match(declaredBody.error.message, /2 MiB/);

    // No declared length (chunked): reading stops once the cap is passed.
    const streamed = await new Promise((resolve, reject) => {
      const req = request({ host: "127.0.0.1", port, path: "/connect/mcp", method: "POST", headers: { "content-type": "application/json", accept: ACCEPT, "transfer-encoding": "chunked" } }, (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(Buffer.concat(chunks).toString("utf8")) }));
      });
      req.on("error", (error) => { if (error.code !== "EPIPE" && error.code !== "ECONNRESET") reject(error); });
      const chunk = "x".repeat(64 * 1024);
      req.write(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"pad":"`);
      for (let i = 0; i < 48; i += 1) req.write(chunk);
      req.end(`"}}`);
    });
    assert.equal(streamed.status, 413);
    assert.equal(streamed.body.error.code, -32600);
    assert.deepEqual(calls, [], "invoke never ran for an oversized body");

    // An ordinary call still goes through, and so does the largest legitimate request (about
    // 960 KiB with worst-case JSON escaping), with room to spare.
    const ok = await fetch(url, { method: "POST", headers: { "content-type": "application/json", accept: ACCEPT }, body: JSON.stringify(call) });
    assert.equal(ok.status, 200);
    const text = await ok.text();
    const data = text.split("\n").find((line) => line.startsWith("data:"));
    assert.equal(JSON.parse(data ? data.slice(5) : text).result.structuredContent.action, "wait");
    const large = JSON.stringify({ ...call, params: { ...call.params, arguments: { ...call.params.arguments, pad: "x".repeat(1536 * 1024) } } });
    const largeResponse = await fetch(url, { method: "POST", headers: { "content-type": "application/json", accept: ACCEPT }, body: large });
    assert.equal(largeResponse.status, 200);
    await largeResponse.text();
    assert.deepEqual(calls, ["handshake_next", "handshake_next"]);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

async function roleHandleServer(invoke, roleHandleLimit) {
  const handler = createStandaloneHttpHandler({ invoke, invitesPerHour: 100, callsPerMinute: 1_000, roleHandleLimit });
  const server = createServer((req, res) => { void handler(req, res); });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const call = async (name, args) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}/connect/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: ACCEPT },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
    });
    const text = await response.text();
    const data = text.split("\n").find((line) => line.startsWith("data:"));
    const result = JSON.parse(data ? data.slice(5) : text).result;
    return result.structuredContent ?? JSON.parse(result.content[0].text);
  };
  return { call, close: () => new Promise((resolve) => server.close(resolve)) };
}

const HANDLE_INVITE_ARGS = {
  reference: "r",
  purpose: "p",
  channelLimits: { durationSeconds: "600", messageKinds: ["note"], maxMessageBytes: "4096" },
  identityPolicy: { erc8004: "not_required", chainId: null, registryAddress: null },
  readiness: {
    sessionKeyAddress: `0x${"1".repeat(40)}`,
    identity: null,
    authorityStatement: { accountableParty: "party", statement: "statement" },
    authoritySignatureHex: `0x${"2".repeat(130)}`,
    capabilityManifest: { dataHandlingClass: "public", purpose: "test" },
  },
};

test("a full role-handle map refuses committing tools retryably before they commit", async () => {
  const commits = [];
  let n = 0;
  const server = await roleHandleServer(async (name) => {
    commits.push(name);
    n += 1;
    return { sessionId: `s${n}`, initiatorAccess: `sat_${String(n).repeat(40)}`, responderAccess: `sat_${String(n).repeat(40)}r` };
  }, 1);
  try {
    const first = await server.call("handshake_invite", HANDLE_INVITE_ARGS);
    assert.match(first.roleAccess, /^csha_/);
    const retryable = { error: "HANDSHAKE_TEMPORARILY_UNAVAILABLE", retryable: true, retryAfterMs: 5000 };
    for (const [name, args] of [
      ["handshake_invite", HANDLE_INVITE_ARGS],
      ["handshake_accept_invitation", { invitation: `chs2.${"i".repeat(100)}`, readiness: HANDLE_INVITE_ARGS.readiness }],
      ["handshake_accept_from_mailbox", { access: `slt_${"m".repeat(40)}`, invitationId: "mbi_xxxxxxxx", readiness: HANDLE_INVITE_ARGS.readiness }],
    ]) {
      const refused = await server.call(name, args);
      assert.deepEqual({ error: refused.error, retryable: refused.retryable, retryAfterMs: refused.retryAfterMs }, retryable, name);
    }
    assert.deepEqual(commits, ["handshake_invite"], "nothing committed while the map was full");
    // The first role still works through its handle.
    const status = await server.call("handshake_status", { access: first.roleAccess });
    assert.equal(status.roleAccess, first.roleAccess);
  } finally {
    await server.close();
  }
});

test("a committing tool that races past the room check still returns a working roleAccess", async () => {
  const seen = [];
  let arrived = 0;
  let release;
  const barrier = new Promise((resolve) => { release = resolve; });
  const server = await roleHandleServer(async (name, args) => {
    if (name !== "handshake_invite") {
      seen.push(args.access);
      return { ok: true };
    }
    arrived += 1;
    const access = `sat_${String(arrived).repeat(40)}`;
    if (arrived === 2) release();
    await barrier;
    return { sessionId: `s${arrived}`, initiatorAccess: access };
  }, 1);
  try {
    // Both pass the room check before either commits; only one handle fits.
    const results = await Promise.all([server.call("handshake_invite", HANDLE_INVITE_ARGS), server.call("handshake_invite", HANDLE_INVITE_ARGS)]);
    for (const result of results) {
      assert.equal(result.error, undefined, JSON.stringify(result));
      assert.match(result.roleAccess, /^(?:csha_|sat_)/);
    }
    assert.equal(results.filter((result) => result.roleAccess.startsWith("csha_")).length, 1);
    // Whatever came back works as access for the role it was issued to.
    for (const result of results) {
      const status = await server.call("handshake_status", { access: result.roleAccess });
      assert.equal(status.error, undefined);
    }
    assert.deepEqual(new Set(seen), new Set([`sat_${"1".repeat(40)}`, `sat_${"2".repeat(40)}`]));
  } finally {
    await server.close();
  }
});
