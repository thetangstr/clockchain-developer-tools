// How an agent finds hosted Shadow: /llms.txt, /install.txt and /.well-known/mcp.json name it only when a person can
// use it, and are byte-identical to the plain files otherwise. Also runs scripts/e2e-shadow-public.mjs against a local
// server on a fake ledger: read-only mode writes nothing, and --write refuses production.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { once } from "node:events";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { runHttp } from "../dist/http.js";
import { INSTALL_TXT, MCP_MANIFEST } from "../dist/landing.js";
import { SITE_NAV, SITE_THEME_LINKS } from "../dist/site-chrome.js";
import { __setShadowLedgerForTests } from "../dist/shadow/ledger.js";
import { connectInstructions, installTxtWithShadow, manifestWithShadow, shadowInstallSection } from "../dist/shadow/discovery.js";
import { baseKind, parseArgs } from "../../../scripts/e2e-shadow-public.mjs";
import { FakeLedger } from "./helpers/shadow-fake-ledger.mjs";

const SCRIPT = fileURLToPath(new URL("../../../scripts/e2e-shadow-public.mjs", import.meta.url));
const CHAT = "/shadow/chat/mcp";
const ENV_KEYS = [
  "PORT", "MCP_PORT", "MCP_OAUTH", "MCP_PUBLIC_URL", "MCP_OAUTH_TRUSTED_PROXY", "MCP_TOKEN_SIGNING_SECRET", "MCP_AUTH_TOKENS", "MCP_REQUIRE_AUTH",
  "MCP_RATE_PER_MIN", "MCP_TOKEN_MINT_PER_HOUR", "MCP_STATE_DIR", "SHADOW_ENABLED", "SHADOW_STATE_DIR", "SHADOW_LAZY_AUTH", "SHADOW_MAX_BYTES",
  "CLOCKCHAIN_ENDPOINT", "CLOCKCHAIN_API_KEY", "CLOCKCHAIN_CLIENT_ID", "CLOCKCHAIN_WALLET_ID",
];
const tempDir = (label) => mkdtempSync(path.join(tmpdir(), `shadow-discovery-${label}-`));
const SHADOW_ON = () => ({ SHADOW_ENABLED: "1", SHADOW_STATE_DIR: tempDir("shadow") });

async function freeLoopbackPort() {
  const probe = createServer().listen(0, "127.0.0.1");
  await once(probe, "listening");
  const { port } = probe.address();
  await new Promise((r) => probe.close(r));
  return port;
}

/** A stand-in for the Clockchain gateway, so get_time works here and nothing reaches the real network. */
let gatewayUrl;
test.before(async () => {
  const gateway = createServer((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ success: true, data: { blockHeight: "136", madMarzulloTime: "2026-09-10T22:59:34.197Z", totalNodes: 1, nodeParticipationPct: 100 } }));
  }).listen(0, "127.0.0.1");
  await once(gateway, "listening");
  gateway.unref();
  gatewayUrl = `http://127.0.0.1:${gateway.address().port}`;
});

/** The real runHttp wiring. MCP_PUBLIC_URL is this server's own URL, as it is in production. */
async function boot(env = {}) {
  const saved = {};
  for (const k of ENV_KEYS) { saved[k] = process.env[k]; delete process.env[k]; }
  const stateDir = tempDir("state");
  let server;
  let url;
  for (let attempt = 1; ; attempt++) {
    const port = await freeLoopbackPort();
    url = `http://127.0.0.1:${port}`;
    Object.assign(process.env, { MCP_PORT: String(port), MCP_AUTH_TOKENS: "static-token", MCP_TOKEN_SIGNING_SECRET: "discovery-test-secret", MCP_STATE_DIR: stateDir, MCP_PUBLIC_URL: url, CLOCKCHAIN_ENDPOINT: gatewayUrl, CLOCKCHAIN_API_KEY: "test-key", CLOCKCHAIN_CLIENT_ID: "test@example.com", CLOCKCHAIN_WALLET_ID: "test@example.com" }, env);
    server = await runHttp();
    if (!server.listening) await once(server, "listening");
    let reached = false;
    const mark = () => { reached = true; };
    server.prependListener("request", mark);
    await fetch(`${url}/health`).then((r) => r.arrayBuffer()).catch(() => {});
    server.removeListener("request", mark);
    if (reached) break;
    server.closeAllConnections?.();
    await new Promise((r) => server.close(r));
    assert.ok(attempt < 5, "no 127.0.0.1 port reached this server in 5 tries");
  }
  return {
    url,
    stateDir,
    async close() {
      server.closeAllConnections?.();
      await new Promise((r) => server.close(r));
      for (const k of ENV_KEYS) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
    },
  };
}

/** The raw bytes and the headers that matter, so "byte-identical" means exactly that. */
async function fetchRaw(url) {
  const res = await fetch(url);
  return { status: res.status, type: res.headers.get("content-type"), cache: res.headers.get("cache-control"), body: Buffer.from(await res.arrayBuffer()) };
}

async function assertPlainFiles(url) {
  for (const p of ["/llms.txt", "/install.txt"]) {
    const r = await fetchRaw(`${url}${p}`);
    assert.equal(r.status, 200, p);
    assert.equal(r.type, "text/plain; charset=utf-8", p);
    assert.equal(r.cache, "public, max-age=300", p);
    assert.ok(r.body.equals(Buffer.from(INSTALL_TXT, "utf8")), `${p} is INSTALL_TXT, byte for byte`);
    assert.doesNotMatch(r.body.toString(), /shadow/i, p);
  }
  const m = await fetchRaw(`${url}/.well-known/mcp.json`);
  assert.equal(m.status, 200);
  assert.equal(m.type, "application/json; charset=utf-8");
  assert.equal(m.cache, "public, max-age=300");
  assert.ok(m.body.equals(Buffer.from(JSON.stringify(MCP_MANIFEST, null, 2), "utf8")), "the manifest is MCP_MANIFEST, byte for byte");
  assert.doesNotMatch(m.body.toString(), /shadow/i);
}

test("flag off: the discovery files are byte-identical to the plain files", async () => {
  const app = await boot();
  try {
    await assertPlainFiles(app.url);
  } finally {
    await app.close();
  }
});

test("flag off with sign-in on: still byte-identical, and the unrelated chat flag adds nothing", async () => {
  const app = await boot({ MCP_OAUTH: "1", SHADOW_LAZY_AUTH: "1" });
  try {
    await assertPlainFiles(app.url);
  } finally {
    await app.close();
  }
});

test("SHADOW_ENABLED=1 without sign-in: not advertised, because nobody could use it", async () => {
  const app = await boot(SHADOW_ON());
  try {
    await assertPlainFiles(app.url);
  } finally {
    await app.close();
  }
});

test("SHADOW_ENABLED=1 that failed to start: not advertised, because every /shadow path answers 503", async () => {
  const app = await boot({ ...SHADOW_ON(), MCP_OAUTH: "1", SHADOW_MAX_BYTES: "not-a-number" });
  try {
    assert.equal((await fetch(`${app.url}/shadow/connect`)).status, 503);
    await assertPlainFiles(app.url);
  } finally {
    await app.close();
  }
});

test("flag on: /llms.txt and /install.txt add one Shadow section and change nothing else", async () => {
  const app = await boot({ ...SHADOW_ON(), MCP_OAUTH: "1", SHADOW_LAZY_AUTH: "1" });
  try {
    const llms = await fetchRaw(`${app.url}/llms.txt`);
    const install = await fetchRaw(`${app.url}/install.txt`);
    assert.equal(llms.status, 200);
    assert.equal(llms.type, "text/plain; charset=utf-8");
    assert.equal(llms.cache, "public, max-age=300");
    assert.ok(install.body.equals(llms.body), "the same bytes on both paths");
    const text = llms.body.toString();

    const section = shadowInstallSection(app.url, CHAT);
    assert.equal(text.replace(section, ""), INSTALL_TXT, "taking the section out gives back the plain file");
    assert.ok(text.indexOf("SHADOW —") < text.indexOf("TWO-PERSON STAKEHOLDER HANDSHAKE"), "it comes before the handshake section");

    // What it is, and the two endpoints.
    assert.match(text, /flight recorder for AI agents/);
    assert.ok(text.includes(`${app.url}/shadow/mcp\n      for ChatGPT, Claude Code and Codex`));
    assert.ok(text.includes(`${app.url}${CHAT}\n      for claude.ai`));
    // claude.ai, with the two settings to pick by hand.
    assert.match(text, /"Sign in when needed" \(it\s+guesses "No sign-in"\)/);
    assert.match(text, /"Register automatically" \(it defaults to "Use\s+Claude's published identity"\)/);
    assert.match(text, /The key never enters the chat/);
    // claude.ai signs in as soon as the connector is added, not on a first tool call.
    assert.match(text, /Click Add: the sign-in opens\s+right away/);
    assert.doesNotMatch(text, /Connect card|first tool call/);
    // Claude Code, ChatGPT and Codex, as tested on 21 Nov 2026.
    assert.ok(text.includes(`claude mcp add --transport http shadow ${app.url}/shadow/mcp`));
    assert.doesNotMatch(text, /Not yet confirmed|Developer Mode/);
    assert.match(text, /Plugins, then Browse directory, then Add, then "Add\s+custom MCP server"/);
    assert.match(text, /Tested 21 Nov 2026\. ChatGPT asks once before it starts a\s+session/);
    assert.match(text, /verify can still say indeterminate for about a minute/);
    assert.ok(text.includes(`codex mcp add shadow --url ${app.url}/shadow/mcp`));
    assert.match(text, /codex mcp login shadow/);
    assert.ok(text.includes(`-c 'mcp_servers.shadow.default_tools_approval_mode="approve"'`));
    // The free key, and that an account is required.
    assert.ok(text.includes(`curl -X POST ${app.url}/token`));
    assert.match(text, /An account is required/);
    assert.match(text, /403\s+account_required/);
    // What is kept where.
    assert.match(text, /deleted 30 days after the session starts/);
    assert.match(text, /revokes\s+the\s+link/);
    assert.match(text, /Hashes only/);
    assert.match(text, /not that what it says is true or compliant/);
    assert.doesNotMatch(text, /audited|@(?!example)[a-z]+\.[a-z]+/i);
  } finally {
    await app.close();
  }
});

test("flag on: /.well-known/mcp.json adds one shadow block and changes nothing else", async () => {
  const app = await boot({ ...SHADOW_ON(), MCP_OAUTH: "1", SHADOW_LAZY_AUTH: "1" });
  try {
    const raw = await fetchRaw(`${app.url}/.well-known/mcp.json`);
    assert.equal(raw.type, "application/json; charset=utf-8");
    assert.equal(raw.cache, "public, max-age=300");
    const { shadow, ...rest } = JSON.parse(raw.body.toString());
    assert.equal(JSON.stringify(rest, null, 2), JSON.stringify(MCP_MANIFEST, null, 2), "the rest is the plain manifest, in the same order");
    assert.deepEqual(shadow.endpoints, { signIn: `${app.url}/shadow/mcp`, chat: `${app.url}${CHAT}` });
    assert.equal(shadow.instructions, `${app.url}/shadow/connect`);
    assert.equal(shadow.authentication.type, "oauth");
    assert.equal(shadow.authentication.accountRequired, true);
    assert.equal(shadow.authentication.freeKey.obtain, `POST ${app.url}/token`);
    assert.equal(shadow.clients.claudeAi.endpoint, `${app.url}${CHAT}`);
    assert.deepEqual(shadow.clients.claudeAi.settings, ["Sign in when needed", "Register automatically"]);
    assert.equal(shadow.clients.claudeCode.endpoint, `${app.url}/shadow/mcp`);
    assert.equal(shadow.clients.chatgpt.endpoint, `${app.url}/shadow/mcp`);
    assert.deepEqual(shadow.clients.chatgpt.settings, ["Settings → Plugins → Browse directory → Add → Add custom MCP server", "Authentication: OAuth"]);
    assert.match(shadow.clients.chatgpt.note, /Tested 21 Nov 2026/);
    assert.match(shadow.clients.claudeCode.note, /Tested 21 Nov 2026/);
    assert.match(shadow.clients.claudeAi.note, /sign-in opens as soon as you add it/);
    assert.equal(shadow.clients.codex.endpoint, `${app.url}/shadow/mcp`);
    assert.equal(shadow.clients.codex.command, `codex mcp add shadow --url ${app.url}/shadow/mcp`);
    assert.equal(shadow.clients.codex.note, "Tested 21 Nov 2026.");
    assert.match(shadow.clients.codex.then, /codex mcp login shadow/);
    assert.equal(shadow.clients.codex.unattended, `-c 'mcp_servers.shadow.default_tools_approval_mode="approve"'`);
    assert.match(shadow.keptWhere.record, /30 days/);
    assert.match(shadow.keptWhere.ledger, /Hashes only/);
  } finally {
    await app.close();
  }
});

test("flag on, no chat endpoint: only /shadow/mcp is named, in all three places", async () => {
  const app = await boot({ ...SHADOW_ON(), MCP_OAUTH: "1" });
  try {
    assert.equal((await fetch(`${app.url}${CHAT}`, { method: "POST" })).status, 404, "the chat endpoint really is off");
    const llms = await (await fetch(`${app.url}/llms.txt`)).text();
    const connect = await (await fetch(`${app.url}/shadow/connect`)).text();
    const manifest = await (await fetch(`${app.url}/.well-known/mcp.json`)).json();
    for (const text of [llms, connect, JSON.stringify(manifest)]) {
      assert.ok(text.includes(`${app.url}/shadow/mcp`));
      assert.ok(!text.includes(CHAT), "no chat endpoint");
      assert.ok(!text.includes("Sign in when needed"), "no setting that needs the chat endpoint");
    }
    assert.deepEqual(manifest.shadow.endpoints, { signIn: `${app.url}/shadow/mcp` });
    assert.equal(manifest.shadow.clients.claudeAi.endpoint, `${app.url}/shadow/mcp`);
  } finally {
    await app.close();
  }
});

test("flag on: the discovery files' URLs follow MCP_PUBLIC_URL, not a forged Host header", async () => {
  const app = await boot({ ...SHADOW_ON(), MCP_OAUTH: "1", SHADOW_LAZY_AUTH: "1" });
  try {
    const res = await fetch(`${app.url}/llms.txt`, { headers: { "x-forwarded-host": "evil.example", "x-forwarded-prefix": "/evil" } });
    const text = await res.text();
    assert.ok(!text.includes("evil"));
    assert.ok(text.includes(`${app.url}/shadow/mcp`));
  } finally {
    await app.close();
  }
});

test("how an agent signs in with its own key is shown only with agent keys on, in eight lines, under this base", () => {
  const base = "https://mcp.clockchain.network/staging";
  for (const [off, on] of [[connectInstructions(base, CHAT), connectInstructions(base, CHAT, false, base)], [installTxtWithShadow(base, CHAT), installTxtWithShadow(base, CHAT, false, base)]]) {
    assert.ok(!off.includes("Agents that run code") && !off.includes("/oauth/token") && !off.includes("shadow_sign_checkpoint"));
    const lines = on.split("\n");
    const at = lines.findIndex((l) => /^ *Agents that run code /.test(l));
    const block = lines.slice(at, lines.indexOf("", at));
    assert.ok(at > 0 && block.length <= 8, `${block.length} lines`);
    for (const u of block.join(" ").match(/https?:\/\/[^\s"{}]+/g)) assert.ok(u.startsWith(`${base}/`), u);
    const joined = block.join("\n");
    // Exact enough to follow with no person: the signature's encoding, the fingerprint's bytes, the change URLs' base,
    // the jti's length, the order to sign in, what count and head are (the server's own steps included, so an agent
    // comparing them with only its own steps refuses to sign), and how to get back a hash it lost.
    for (const fact of ["standard base64, 88 characters ending ==", "including its final newline", "under the issuer from the OAuth metadata",
      "8 to 128 characters", "sign.count", "sign.head",
      "record your steps, shadow_checkpoint, shadow_sign_checkpoint, shadow_close_session, shadow_sign_checkpoint",
      "count is the seq of your last step and head is its hash", "don't sign if they differ",
      "shadow_checkpoint returns the hash still waiting, even after the close"]) {
      assert.ok(joined.includes(fact), `names ${fact}`);
    }
    // The signature is standard base64: base64url is named only for the DPoP proof's ath.
    assert.doesNotMatch(joined.replace("ath the base64url SHA-256", ""), /base64url/);
    // A period right after a URL reads as part of it.
    assert.doesNotMatch(joined, /https?:\/\/\S*\.(?=\s|$)/m);
    lines.splice(at, block.length + 1);
    assert.equal(lines.join("\n"), off, "the rest is unchanged");
  }
});

test("a prefixed public URL (staging) carries its prefix on every Shadow URL", () => {
  const base = "https://mcp.clockchain.network/staging";
  for (const text of [shadowInstallSection(base, CHAT), connectInstructions(base, CHAT), JSON.stringify(manifestWithShadow(base, CHAT).shadow)]) {
    const urls = text.match(/https:\/\/[^\s"]+/g);
    assert.ok(urls.length >= 4);
    for (const u of urls) assert.ok(u.startsWith(`${base}/`), u);
  }
  assert.ok(installTxtWithShadow(base, CHAT).includes(`${base}/shadow/connect`));
});

test("/shadow/connect names the chat endpoint, the settings, the account and what is kept where", async () => {
  const app = await boot({ ...SHADOW_ON(), MCP_OAUTH: "1", SHADOW_LAZY_AUTH: "1" });
  try {
    const res = await fetch(`${app.url}/shadow/connect`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("content-type"), "text/plain; charset=utf-8");
    const text = await res.text();
    assert.equal(text, connectInstructions(app.url, CHAT));
    assert.match(text, /^Hosted Shadow: connect with sign-in\n/);
    for (const fact of [`${app.url}/shadow/mcp`, `${app.url}${CHAT}`, "Sign in when needed", "Register automatically", `curl -X POST ${app.url}/token`, "An account is required", "30 days"]) {
      assert.ok(text.includes(fact), fact);
    }
  } finally {
    await app.close();
  }
});

// ---- scripts/e2e-shadow-public.mjs ------------------------------------------------

/** Runs the script without blocking this process, which is the server it talks to. */
function runScript(args, env = {}) {
  return new Promise((resolve) => {
    execFile(process.execPath, [SCRIPT, ...args], { env: { ...process.env, ...env }, timeout: 120_000 }, (error, stdout, stderr) => {
      resolve({ code: error ? error.code : 0, stdout, stderr });
    });
  });
}

const NO_SECRETS = /cck_[A-Za-z0-9_-]{8}|cc_[A-Za-z0-9_-]{8}|\/shadow\/[sp]\/[A-Za-z0-9_-]{22}/;

test("script: --write decides what counts as production without trusting the spelling", () => {
  for (const base of [
    "https://mcp.clockchain.network",
    "https://mcp.clockchain.network/",
    "https://MCP.clockchain.network",
    "https://mcp.clockchain.network/staging/..",
    "https://mcp.clockchain.network/stagingish",
    "https://mcp-aws.clockchain.network",
    "https://localhost.evil.example",
    "http://127.0.0.1@evil.example",
    "https://example.com",
  ]) assert.equal(baseKind(base), "production", base);
  for (const base of ["http://127.0.0.1:3000", "http://localhost:3000", "http://[::1]:3000"]) assert.equal(baseKind(base), "local", base);
  assert.equal(baseKind("https://mcp.clockchain.network/staging"), "staging");
  assert.equal(baseKind("https://mcp.clockchain.network/staging/"), "staging");
});

test("script: argument parsing", () => {
  assert.equal(parseArgs([]).base, "https://mcp.clockchain.network");
  assert.equal(parseArgs(["--base", "http://127.0.0.1:1/"]).base, "http://127.0.0.1:1");
  assert.equal(parseArgs(["--base=https://mcp.clockchain.network/staging/"]).base, "https://mcp.clockchain.network/staging");
  assert.equal(parseArgs(["--write"]).write, true);
  for (const bad of [["--base"], ["--base", "nope"], ["--base", "ftp://x"], ["--base", "http://a/?x=1"], ["--nope"]]) assert.ok(parseArgs(bad).error, bad.join(" "));
});

test("script: --write refuses a production base before sending anything, unless told otherwise", async () => {
  // The base would hang or fail if it were ever contacted; a refusal is immediate, with exit code 2.
  for (const args of [["--write"], ["--write", "--base", "https://mcp.clockchain.network"], ["--write", "--base", "https://mcp.clockchain.network/staging/.."], ["--base", "https://example.invalid", "--write"]]) {
    const r = await runScript(args);
    assert.equal(r.code, 2, args.join(" "));
    assert.match(r.stderr, /Refusing --write/);
    assert.equal(r.stdout, "", "no check ran");
  }
});

test("script: read-only against a local server passes, creates no account and writes nothing to the ledger", async () => {
  const ledger = new FakeLedger();
  __setShadowLedgerForTests(ledger);
  const app = await boot({ ...SHADOW_ON(), MCP_OAUTH: "1", SHADOW_LAZY_AUTH: "1" });
  try {
    const r = await runScript(["--base", app.url]);
    assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /read-only/);
    assert.match(r.stdout, /0 failed, 0 skipped/);
    assert.doesNotMatch(r.stdout, /FAIL|SKIP/);
    assert.doesNotMatch(r.stdout + r.stderr, NO_SECRETS);
    assert.equal(ledger.writes.length, 0, "no ledger write");
    const accounts = path.join(app.stateDir, "accounts");
    assert.deepEqual(existsSync(accounts) ? readdirSync(accounts).filter((f) => f.startsWith("acct_")) : [], [], "no account");
  } finally {
    await app.close();
    __setShadowLedgerForTests(undefined);
  }
});

test("script: read-only fails, with exit code 1, against a server that does not advertise Shadow", async () => {
  const app = await boot();
  try {
    const r = await runScript(["--base", app.url]);
    assert.equal(r.code, 1, r.stdout);
    assert.match(r.stdout, /FAIL {2}\/llms\.txt names Shadow/);
    assert.match(r.stdout, /FAIL {2}\/\.well-known\/mcp\.json has a shadow block/);
  } finally {
    await app.close();
  }
});

test("script: --write against a local server signs up and takes one record through to a pass", async () => {
  const ledger = new FakeLedger();
  __setShadowLedgerForTests(ledger);
  const app = await boot({ ...SHADOW_ON(), MCP_OAUTH: "1", SHADOW_LAZY_AUTH: "1" });
  try {
    const r = await runScript(["--write", "--base", app.url]);
    assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /WRITE/);
    for (const step of ["Create an account", "shadow_record message", "shadow_checkpoint anchors", "shadow_verify passes", "The viewer link opens", "The packet link opens", "The same account works on /shadow/mcp"]) {
      assert.ok(r.stdout.includes(`PASS  ${step}`), step);
    }
    assert.doesNotMatch(r.stdout + r.stderr, NO_SECRETS);
    assert.ok(ledger.writes.length > 0, "the ledger was written");
  } finally {
    await app.close();
    __setShadowLedgerForTests(undefined);
  }
});

const KIT_DIR = fileURLToPath(new URL("../assets/shadow-kit/", import.meta.url));

test("public browser pages load the same first-party Clockchain theme", async () => {
  const app = await boot(SHADOW_ON());
  const theme = "/assets/clockchain-theme-v1.css";
  try {
    const style = await fetch(app.url + theme);
    assert.equal(style.status, 200);
    assert.match(style.headers.get("content-type") ?? "", /^text\/css/);
    assert.match(await style.text(), /--accent:\s*#00cc00/);
    for (const route of ["/", "/mcp", "/clock-tools", "/handshake/sop", "/status", "/shadow/kit/", "/shadow/kit/quickstart.html"]) {
      const page = await fetch(app.url + route, { headers: { accept: "text/html" } });
      assert.equal(page.status, 200, route);
      const html = await page.text();
      assert.ok(html.includes(`href="${theme}"`), `theme is linked from ${route}`);
      assert.match(html, /data-clockchain-theme/, route);
    }
  } finally {
    await app.close();
  }
});

test("the design-partner kit keeps its documents and assets intact around the shared browser chrome", async () => {
  const app = await boot(SHADOW_ON());
  const kit = `${app.url}/shadow/kit/`;
  try {
    const bare = await fetch(`${app.url}/shadow/kit`, { redirect: "manual" });
    assert.equal(bare.status, 301);
    assert.equal(bare.headers.get("location"), "/shadow/kit/");

    const { readFileSync } = await import("node:fs");
    const pages = { "": "index.html", "index.html": "index.html", "quickstart.html": "quickstart.html", "index.md": "index.md", "quickstart.md": "quickstart.md", "llms.txt": "llms.txt", "assets/kit.css": "assets/kit.css", "assets/shadow-promo-poster.jpg": "assets/shadow-promo-poster.jpg" };
    const types = { html: "text/html; charset=utf-8", md: "text/markdown; charset=utf-8", txt: "text/plain; charset=utf-8", css: "text/css; charset=utf-8", jpg: "image/jpeg" };
    for (const [served, file] of Object.entries(pages)) {
      const r = await fetch(`${kit}${served}`);
      assert.equal(r.status, 200, served);
      assert.equal(r.headers.get("content-type"), types[file.split(".").pop()], served);
      assert.equal(r.headers.get("x-content-type-options"), "nosniff", served);
      const expected = readFileSync(path.join(KIT_DIR, file));
      if (file.endsWith(".html")) {
        assert.match(r.headers.get("content-security-policy") ?? "", /font-src 'self'.*frame-ancestors 'none'/, served);
        assert.equal(await r.text(), expected.toString("utf8")
          .replace("<!-- CLOCKCHAIN_THEME -->", SITE_THEME_LINKS)
          .replace("<!-- CLOCKCHAIN_NAV -->", SITE_NAV));
      } else {
        assert.ok(Buffer.from(await r.arrayBuffer()).equals(expected), `${served} is ${file}, byte for byte`);
      }
    }

    // Every relative link and asset in both pages resolves here.
    for (const page of ["index.html", "quickstart.html"]) {
      const html = await fetch(kit + page).then((response) => response.text());
      const refs = [...html.matchAll(/(?:href|src)="([^"#:]+)(?:#[^"]*)?"/g)].map((m) => m[1]).filter((u) => u !== "CALENDLY_URL");
      assert.ok(refs.length >= 5, page);
      for (const ref of new Set(refs)) {
        const target = new URL(ref, `${kit}${page}`);
        const r = await fetch(target, target.pathname === "/" ? { headers: { accept: "text/html" } } : { method: "HEAD" });
        assert.equal(r.status, 200, `${page} -> ${ref}`);
        await r.arrayBuffer();
      }
    }

    const video = `${kit}assets/shadow-promo.mp4`;
    const head = await fetch(video, { method: "HEAD" });
    assert.equal(head.status, 200);
    assert.equal(head.headers.get("content-type"), "video/mp4");
    assert.equal(head.headers.get("accept-ranges"), "bytes");
    const size = Number(head.headers.get("content-length"));
    assert.equal(size, readFileSync(path.join(KIT_DIR, "assets/shadow-promo.mp4")).length);
    const part = await fetch(video, { headers: { range: "bytes=0-1" } });
    assert.equal(part.status, 206);
    assert.equal(part.headers.get("content-range"), `bytes 0-1/${size}`);
    assert.equal((await part.arrayBuffer()).byteLength, 2);
    const past = await fetch(video, { headers: { range: `bytes=${size}-` } });
    assert.equal(past.status, 416);
    await past.arrayBuffer();

    // Only the listed files: not the folder's README, not anything outside it, not a POST.
    for (const p of ["README.md", "assets/", "../mcp-demo.mp4", "%2e%2e/mcp-demo.mp4", "nope.html"]) {
      const r = await fetch(`${kit}${p}`);
      assert.equal(r.status, 404, p);
      await r.arrayBuffer();
    }
    const post = await fetch(kit, { method: "POST" });
    assert.notEqual(post.status, 200);
    await post.arrayBuffer();
  } finally {
    await app.close();
  }
});

test("with Shadow off, /shadow/kit/ is not served", async () => {
  const app = await boot();
  try {
    const r = await fetch(`${app.url}/shadow/kit/`);
    assert.notEqual(r.status, 200);
    await r.arrayBuffer();
  } finally {
    await app.close();
  }
});
