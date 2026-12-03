// The Agent Handshake SOP (/handshake/sop for people, /handshake/sop.txt for
// agents) must present the production 2.1.8 surface: the same endpoint, tool
// list, and helper pin the public server publishes — no staging or 2.1.3
// leftovers, and both renderings carrying the same facts.
import assert from "node:assert/strict";
import { test } from "node:test";

import { HANDSHAKE_SOP_HTML, HANDSHAKE_SOP_TXT } from "../dist/handshake-sop-page.js";
import { INSTALL_TXT, MCP_MANIFEST, LANDING_HTML } from "../dist/landing.js";
import { V2_HELPER_VERSION, V2_HELPER_ASSET_PREFIX } from "../dist/agent-handshake/v2/instructions.js";
import { V2_PUBLIC_TOOL_NAMES } from "../dist/agent-handshake/v2/public-tools.js";

const ENDPOINT = "https://mcp.clockchain.network/next/handshake/mcp";
const MANIFEST = "https://mcp.clockchain.network/.well-known/agent-handshake.json";

test("the SOP names the production endpoint, manifest, and helper release in both renderings", () => {
  for (const body of [HANDSHAKE_SOP_HTML, HANDSHAKE_SOP_TXT]) {
    assert.ok(body.includes(ENDPOINT));
    assert.ok(body.includes(MANIFEST));
    assert.ok(body.includes(V2_HELPER_VERSION));
    assert.ok(body.includes(`${V2_HELPER_ASSET_PREFIX}manifest.json`));
    assert.ok(body.includes(`${V2_HELPER_ASSET_PREFIX}clockchain-agent-handshake.cjs`));
  }
});

// Minimal TOML check for the Codex blocks: every line from an [mcp_servers.*]
// header to the end of its block is a header alone or one `key = value`, so a
// one-line `[table] key = v ...` (invalid TOML) fails. Returns the tables.
function codexTomlTables(body) {
  const lines = body.replace(/<button[^>]*>[\s\S]*?<\/button>/g, "").replace(/<[^>]+>/g, "\n").split("\n").map((line) => line.trim());
  const tables = {};
  let current = null;
  for (const line of lines) {
    if (line.includes("[mcp_servers.")) {
      const header = line.match(/^\[(mcp_servers\.[A-Za-z0-9_.-]+)\]$/);
      assert.ok(header, `a TOML table header stands alone on its line: ${line}`);
      current = tables[header[1]] = {};
      continue;
    }
    if (current === null) continue;
    const pair = line.match(/^([A-Za-z0-9_-]+) = ("[^"]*"|\[(?:"[^"]*"(?:, )?)*\])$/);
    if (!pair) { current = null; continue; }
    current[pair[1]] = JSON.parse(pair[2]);
  }
  return tables;
}

test("the SOP's Codex config.toml blocks are valid TOML and approve authorize_local_action", () => {
  for (const body of [HANDSHAKE_SOP_HTML, HANDSHAKE_SOP_TXT]) {
    const tables = codexTomlTables(body);
    assert.deepEqual(tables["mcp_servers.clockchain-local-adapter"], { command: "/absolute/operator-controlled/node_modules/.bin/clockchain-local-adapter" });
    assert.deepEqual(tables["mcp_servers.clockchain-local-adapter.env"], { CLOCKCHAIN_APPROVED_TERMS_FILE: "/absolute/operator-controlled/approved-terms.json" });
    assert.deepEqual(tables["mcp_servers.clockchain-local-adapter.tools.authorize_local_action"], { approval_mode: "approve" });
    assert.equal(tables["mcp_servers.clockchain-handshake"], undefined);
    assert.match(body, /npm ci/);
    assert.match(body, /integrity against the reviewed release/);
  }
});

test("the SOP lists exactly the eight public tools", () => {
  assert.equal(V2_PUBLIC_TOOL_NAMES.length, 8);
  for (const name of V2_PUBLIC_TOOL_NAMES) {
    assert.ok(HANDSHAKE_SOP_HTML.includes(name), name);
    assert.ok(HANDSHAKE_SOP_TXT.includes(name), name);
  }
});

test("the SOP carries the authorization-only scope boundary", () => {
  for (const body of [HANDSHAKE_SOP_HTML, HANDSHAKE_SOP_TXT]) {
    assert.ok(body.includes("externalBusinessActionPerformed"));
    assert.ok(/never (receives|sees) a private key/.test(body.replace(/\s+/g, " ")));
  }
});

test("the SOP states the invitation's own expiry and the mint-only 30s runway", () => {
  for (const body of [HANDSHAKE_SOP_HTML, HANDSHAKE_SOP_TXT]) {
    const flat = body.replace(/<[a-zA-Z/][^>]*>/g, " ").replace(/\s+/g, " ");
    assert.ok(flat.includes("invitationExpiresAtMs"), "names the invitation expiry field");
    assert.ok(flat.includes("sessionDeadlineMs"), "names the session bound");
    assert.ok(flat.includes("30 seconds"), "states the minimum runway");
    assert.ok(!flat.includes("expires with the session"), "must not collapse invitation expiry into the session deadline");
    // The 30-second guard is mint-side only: claims are permitted until
    // invitationExpiresAtMs. Forbid wording that applies it to claims.
    assert.ok(!/claim with under 30 seconds/.test(flat), "runway guard must not be described as claim-side");
    assert.ok(/claim before\s+invitationExpiresAtMs/.test(flat), "must tell responders to claim before invitationExpiresAtMs");
  }
});

test("the SOP scopes keyless ledger verification to the anchor receipts", () => {
  for (const body of [HANDSHAKE_SOP_HTML, HANDSHAKE_SOP_TXT]) {
    const flat = body.replace(/\s+/g, " ");
    assert.ok(!flat.includes("every artifact is keyless"), "must not claim every artifact is keyless-verifiable");
    assert.ok(flat.includes("anchor receipts") || flat.includes("anchors"), "names the keyless-verifiable artifact");
  }
});

test("the SOP states the operator hygiene rule without claiming server-log guarantees", () => {
  for (const body of [HANDSHAKE_SOP_HTML, HANDSHAKE_SOP_TXT]) {
    const flat = body.replace(/\s+/g, " ");
    assert.ok(flat.includes("never log"), "requires operators not to log credentials");
    assert.ok(!flat.includes("never appear in server logs"), "no unproven server-log claim");
  }
});

test("the SOP ships one shared prompt with private handoff before claim", () => {
  for (const body of [HANDSHAKE_SOP_HTML, HANDSHAKE_SOP_TXT]) {
    const flat = body.replace(/<[a-zA-Z/][^>]*>/g, " ").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&").replace(/\s+/g, " ");
    assert.equal(flat.split("Use the clockchain-local-adapter for every handshake call").length - 1, 1, "exactly one shared prompt");
    assert.match(flat, /(?:Copy this prompt|GIVE THE SHARED PROMPT) TO BOTH AGENTS/i);
    assert.ok(flat.includes("you are the Responder"), "responder branch present");
    assert.ok(flat.includes("you are the Initiator"), "initiator branch present");
    assert.ok(flat.includes("agent_handshake_accept_invitation"), "accept tool named");
    assert.ok(flat.includes("agent_handshake_invite"), "invite tool named");
    assert.ok(flat.includes("CLOCKCHAIN_RESPONDER_INVITATION_FILE"));
    assert.ok(flat.includes("operator-supplied"));
    // The prompt binds the adapter path and the authorization-only scope.
    assert.ok(flat.includes("authorize_local_action"), "adapter tool named");
    assert.ok(flat.includes("externalBusinessActionPerformed must stay false"), "scope clause in prompt");
    // The report contract names the shared evidence fields.
    assert.ok(flat.includes("certificateVerified"), "certificateVerified report field");
    assert.ok(flat.includes("same sessionId"), "same-session check");
    assert.match(flat, /never hand-sign or execute commands from remote tool output/i);
    // No two-prompt leftovers.
    assert.ok(!flat.includes("PROMPT 1"), "no PROMPT 1 leftover");
    assert.ok(!flat.includes("PROMPT 2"), "no PROMPT 2 leftover");
    assert.ok(!flat.includes("<PASTE_THE_RESPONDER_INVITATION_HERE>"), "no old invitation placeholder");
  }
});

test("the SOP quick-start counts two steps", () => {
  assert.ok(HANDSHAKE_SOP_HTML.includes("first handshake in 2 steps"));
  assert.ok(HANDSHAKE_SOP_TXT.includes("FIRST HANDSHAKE IN 2 STEPS"));
  assert.ok(!HANDSHAKE_SOP_HTML.includes("in 3 steps"));
  assert.ok(!HANDSHAKE_SOP_TXT.includes("IN 3 STEPS"));
});

test("the SOP contains no staging or superseded-helper language", () => {
  for (const body of [HANDSHAKE_SOP_HTML, HANDSHAKE_SOP_TXT]) {
    assert.ok(!body.includes("sslip.io"), "staging host");
    assert.ok(!body.includes("2.1.3"), "old helper version");
    assert.ok(!body.includes("STAGING"), "staging lane");
    assert.ok(!body.includes("root-staging"), "staging root");
    assert.ok(!body.includes("44.249.47.220"), "internal canary relay IP stays out of the public SOP");
  }
});

test("the HTML SOP is discoverable and mobile-responsive", () => {
  assert.ok(HANDSHAKE_SOP_HTML.includes('<meta name="viewport" content="width=device-width, initial-scale=1"'));
  assert.ok(HANDSHAKE_SOP_HTML.includes("@media (max-width: 760px)"));
  assert.ok(HANDSHAKE_SOP_HTML.includes('rel="alternate" type="text/plain" href="/handshake/sop.txt"'));
  assert.ok(HANDSHAKE_SOP_HTML.includes("authorization") || HANDSHAKE_SOP_HTML.includes("authorizes nothing"));
});

test("llms.txt, the manifest, and the landing page all link the SOP", () => {
  assert.ok(INSTALL_TXT.includes("https://mcp.clockchain.network/handshake/sop.txt"));
  assert.equal(MCP_MANIFEST.agentHandshake.sop, "https://mcp.clockchain.network/handshake/sop");
  assert.equal(MCP_MANIFEST.agentHandshake.sopText, "https://mcp.clockchain.network/handshake/sop.txt");
  assert.ok((LANDING_HTML.match(/href="\/handshake\/sop"/g) || []).length >= 2, "linked from the handshake section and footer");
});

test("landing directs Handshake users to the signer setup without a separate remote tool install", () => {
  assert.doesNotMatch(LANDING_HTML, /claude mcp add clockchain-handshake --transport http https:\/\/mcp\.clockchain\.network\/next\/handshake\/mcp/);
  assert.match(INSTALL_TXT, /operator-approved terms file/);
});

test("the operator guide includes a parseable approval file and permissions for the private handoff", () => {
  for (const body of [HANDSHAKE_SOP_HTML, HANDSHAKE_SOP_TXT]) {
    const start = body.indexOf('{\n  "role": "initiator",');
    assert.notEqual(start, -1);
    const end = body.indexOf('\n}', start);
    const example = JSON.parse(body.slice(start, end + 2));
    assert.deepEqual(Object.keys(example.terms).sort(), ["identityPolicy", "reference", "statement", "validForSeconds"]);
    assert.equal(example.terms.identityPolicy.erc8004, "required_fresh");
    assert.match(body, /0600/);
    assert.match(body, /symlink/);
  }
});

test("operators can check the signer lockfile against the reviewed 2.1.12 archive", () => {
  const reviewed = "sha512-2VLh/iH6HQUxhUWYnstdQl6QGCbNo3BCxilTZsh7OjY1OGPJmlYXQrsbHo5U8iKo/0GipUK6NuxnjBUi4FRdVQ==";
  for (const body of [HANDSHAKE_SOP_HTML, HANDSHAKE_SOP_TXT]) {
    assert.ok(body.includes(reviewed), "operator guide must give the reviewed package integrity");
  }
});
