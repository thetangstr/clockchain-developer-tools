// ERC-8004 lessons from Agent Contract applied to the handshakes:
// 1. The registry sits at the same address on many chains, so an RPC on the wrong chain
//    would read a valid-looking registry: reads that decide identity or funding check the
//    RPC's chain id first.
// 2. "Could not check" is not "failed": an RPC outage during signature recovery must not
//    be recorded against a party as AUTHORITY_INVALID.
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  EvmRpcUnavailableError,
  EvmWrongChainError,
  readEvmBalance,
  recoverEip191Address,
  resolveOwnedAgentRegistration,
} from "../dist/handshake/evm.js";
import { evaluateStandaloneReadiness } from "../dist/standalone-handshake/checklist.js";
import { normalizeStandaloneTerms, normalizeStandaloneReadiness, standaloneCanonicalRecord } from "../dist/standalone-handshake/protocol.js";
import { validTerms, validReadiness } from "./helpers/standalone-fixtures.mjs";

const RPC_URL = "https://rpc.example.test";
const ADDRESS = "0x1111111111111111111111111111111111111111";
const REGISTRY = "0x8004a818bfb912233c491871b3d84c89a494bd9e";
const SEPOLIA = 11155111n;
const SEPOLIA_HEX = "0xaa36a7";
const BASE_SEPOLIA_HEX = "0x14a34";

function rpcFetch(handler) {
  const calls = [];
  const fetchImpl = async (_url, init) => {
    const body = JSON.parse(init.body);
    calls.push(body.method);
    return { ok: true, status: 200, text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: handler(body) }) };
  };
  return { calls, fetchImpl };
}

test("identity reads refuse an RPC on another chain before touching the registry", async () => {
  const { calls, fetchImpl } = rpcFetch((body) => (body.method === "eth_chainId" ? BASE_SEPOLIA_HEX : "0x0"));
  await assert.rejects(
    resolveOwnedAgentRegistration({ rpcUrl: RPC_URL, registryAddress: REGISTRY, address: ADDRESS, fetchImpl, expectedChainId: SEPOLIA }),
    (error) => error instanceof EvmWrongChainError && /84532/.test(error.message) && /11155111/.test(error.message),
  );
  assert.deepEqual(calls, ["eth_chainId"]);
});

test("funding reads refuse an RPC on another chain", async () => {
  const { calls, fetchImpl } = rpcFetch((body) => (body.method === "eth_chainId" ? BASE_SEPOLIA_HEX : "0x1"));
  await assert.rejects(readEvmBalance({ rpcUrl: RPC_URL, address: ADDRESS, fetchImpl, expectedChainId: SEPOLIA }), EvmWrongChainError);
  assert.deepEqual(calls, ["eth_chainId"]);
});

test("a confirmed chain id is checked once per RPC, then reads go ahead", async () => {
  const { calls, fetchImpl } = rpcFetch((body) => (body.method === "eth_chainId" ? SEPOLIA_HEX : "0x1"));
  assert.equal(await readEvmBalance({ rpcUrl: RPC_URL, address: ADDRESS, fetchImpl, expectedChainId: SEPOLIA }), 1n);
  assert.equal(await readEvmBalance({ rpcUrl: RPC_URL, address: ADDRESS, fetchImpl, expectedChainId: SEPOLIA }), 1n);
  assert.deepEqual(calls, ["eth_chainId", "eth_getBalance", "eth_getBalance"]);
});

test("a failed chain-id read is not cached and is reported as the RPC being unavailable", async () => {
  let down = true;
  const calls = [];
  const fetchImpl = async (_url, init) => {
    const body = JSON.parse(init.body);
    calls.push(body.method);
    if (down) throw new Error("connect ECONNREFUSED");
    return { ok: true, status: 200, text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: body.method === "eth_chainId" ? SEPOLIA_HEX : "0x2" }) };
  };
  await assert.rejects(readEvmBalance({ rpcUrl: RPC_URL, address: ADDRESS, fetchImpl, expectedChainId: SEPOLIA }), EvmRpcUnavailableError);
  down = false;
  assert.equal(await readEvmBalance({ rpcUrl: RPC_URL, address: ADDRESS, fetchImpl, expectedChainId: SEPOLIA }), 2n);
  assert.deepEqual(calls, ["eth_chainId", "eth_chainId", "eth_getBalance"]);
});

test("RPC transport, HTTP and JSON-RPC errors are EvmRpcUnavailableError; a bad signature is not", async () => {
  const sig = "0x" + "11".repeat(64) + "1b";
  const refused = async () => { throw new Error("connect ECONNREFUSED"); };
  await assert.rejects(recoverEip191Address({ rpcUrl: RPC_URL, bytes: "x", signatureHex: sig, fetchImpl: refused }), EvmRpcUnavailableError);
  const http502 = async () => ({ ok: false, status: 502, text: async () => "bad gateway" });
  await assert.rejects(recoverEip191Address({ rpcUrl: RPC_URL, bytes: "x", signatureHex: sig, fetchImpl: http502 }), EvmRpcUnavailableError);
  const rpcError = async (_url, init) => ({ ok: true, status: 200, text: async () => JSON.stringify({ jsonrpc: "2.0", id: JSON.parse(init.body).id, error: { code: -32000, message: "upstream" } }) });
  await assert.rejects(recoverEip191Address({ rpcUrl: RPC_URL, bytes: "x", signatureHex: sig, fetchImpl: rpcError }), EvmRpcUnavailableError);
  await assert.rejects(
    recoverEip191Address({ rpcUrl: RPC_URL, bytes: "x", signatureHex: "0x1234", fetchImpl: refused }),
    (error) => !(error instanceof EvmRpcUnavailableError),
  );
});

const ADDR_I = "0x" + "11".repeat(20);
const ADDR_R = "0x" + "22".repeat(20);
const SIG_I = "0x" + "11".repeat(64) + "1b";
const SIG_R = "0x" + "22".repeat(64) + "1c";

async function checklist(recoverAddress) {
  const terms = normalizeStandaloneTerms(validTerms());
  return evaluateStandaloneReadiness({
    sessionId: "0e2c8a34-9c1b-4f8e-9d0a-5f6a7b8c9d01",
    terms,
    termsDigest: standaloneCanonicalRecord(terms).digest,
    initiator: normalizeStandaloneReadiness(validReadiness({ sessionKeyAddress: ADDR_I, authoritySignatureHex: SIG_I }), terms.identityPolicy.erc8004),
    responder: normalizeStandaloneReadiness(validReadiness({ sessionKeyAddress: ADDR_R, authoritySignatureHex: SIG_R }), terms.identityPolicy.erc8004),
    resolveIdentity: async () => true,
    recoverAddress,
  });
}

test("Standalone checklist: an RPC outage during recovery propagates instead of failing a party", async () => {
  await assert.rejects(
    checklist(async () => { throw new EvmRpcUnavailableError("eth_call", "recover", "connect ECONNREFUSED"); }),
    EvmRpcUnavailableError,
  );
});

test("Standalone checklist: a signature that does not recover still fails with AUTHORITY_INVALID", async () => {
  const result = await checklist(async () => { throw new Error("EIP-191 signature recovery failed: ecrecover returned the zero address"); });
  assert.equal(result.passed, false);
  assert.deepEqual(result.failures.map((f) => f.code), ["AUTHORITY_INVALID", "AUTHORITY_INVALID"]);
});

test("Standalone accept: an RPC outage during signature recovery is retryable, not ready_failed", async () => {
  const { harness } = await import("./helpers/standalone-harness.mjs");
  const { recoverLocally } = await import("./helpers/standalone-signer.mjs");
  let rpcDown = true;
  const h = harness({
    coordinator: {
      recoverEip191Address: async (input) => {
        if (rpcDown) throw new EvmRpcUnavailableError("eth_call", "recover EIP-191 signer through ecrecover", "connect ECONNREFUSED");
        return recoverLocally(input);
      },
    },
  });
  const invite = await h.invite();
  await assert.rejects(() => h.accept(invite.invitation), (error) => error?.name === "StandaloneTransientCoordinatorError");
  assert.equal(h.instance.store.getSession(invite.sessionId).stage, "invited");
  rpcDown = false;
  const accept = await h.accept(invite.invitation);
  assert.equal(accept.stage, "ready");
  assert.equal(accept.checklist.passed, true);
});

test("a connection dropped while reading the RPC body is the RPC being unavailable", async () => {
  const sig = "0x" + "11".repeat(64) + "1b";
  const dropped = async () => ({ ok: true, status: 200, text: async () => { throw new TypeError("terminated"); } });
  await assert.rejects(recoverEip191Address({ rpcUrl: RPC_URL, bytes: "x", signatureHex: sig, fetchImpl: dropped }), EvmRpcUnavailableError);
});

test("a malformed digest from the RPC is the RPC's fault, not the signer's", async () => {
  const sig = "0x" + "11".repeat(64) + "1b";
  const { fetchImpl } = rpcFetch(() => "0x1234");
  await assert.rejects(recoverEip191Address({ rpcUrl: RPC_URL, bytes: "x", signatureHex: sig, fetchImpl }), EvmRpcUnavailableError);
});

test("a contract revert is deterministic: not reported as the RPC being unavailable", async () => {
  const reverting = async (_url, init) => {
    const body = JSON.parse(init.body);
    if (body.method === "eth_chainId") return { ok: true, status: 200, text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: SEPOLIA_HEX }) };
    if (body.method === "eth_blockNumber") return { ok: true, status: 200, text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: "0x989fa0" }) };
    if (body.method === "eth_getLogs") {
      const tokenWord = "0x" + "00".repeat(31) + "07";
      return { ok: true, status: 200, text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: [{ address: REGISTRY, blockNumber: "0x989f00", logIndex: "0x0", transactionHash: "0x" + "ab".repeat(32), topics: ["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", "0x" + "00".repeat(32), "0x" + "00".repeat(12) + ADDRESS.slice(2), tokenWord] }] }) };
    }
    return { ok: true, status: 200, text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, error: { code: 3, message: "execution reverted: ERC721NonexistentToken(7)" } }) };
  };
  await assert.rejects(
    resolveOwnedAgentRegistration({ rpcUrl: RPC_URL, registryAddress: REGISTRY, address: ADDRESS, fetchImpl: reverting, expectedChainId: SEPOLIA }),
    (error) => /reverted/.test(error.message) && !(error instanceof EvmRpcUnavailableError),
  );
});

test("v2 tools: an RPC outage is retryable; a wrong-chain RPC is not (it needs an operator)", async () => {
  const { isV2RetryableToolError } = await import("../dist/agent-handshake/v2/public-tools.js");
  assert.equal(isV2RetryableToolError(new EvmRpcUnavailableError("eth_getLogs", "load logs", "connect ECONNREFUSED")), true);
  assert.equal(isV2RetryableToolError(new EvmWrongChainError(SEPOLIA, 84532n)), false);
});

test("Standalone consent: an RPC outage during recovery is retryable and changes nothing", async () => {
  const { harness } = await import("./helpers/standalone-harness.mjs");
  const { recoverLocally, verifyAndSign } = await import("./helpers/standalone-signer.mjs");
  let rpcDown = false;
  const h = harness({
    coordinator: {
      recoverEip191Address: async (input) => {
        if (rpcDown) throw new EvmRpcUnavailableError("eth_call", "recover EIP-191 signer through ecrecover", "connect ECONNREFUSED");
        return recoverLocally(input);
      },
    },
  });
  const invite = await h.invite();
  const accept = await h.accept(invite.invitation);
  assert.equal(accept.stage, "ready");
  const step = await h.next(invite.initiatorAccess);
  assert.equal(step.action, "sign");
  const signatureHex = await verifyAndSign(h.keys.initiator, step.sign);
  rpcDown = true;
  await assert.rejects(
    () => h.instance.invoke("consent_sign", { access: invite.initiatorAccess, signatureHex }),
    (error) => error?.name === "StandaloneTransientCoordinatorError",
  );
  assert.equal(h.instance.store.getSession(invite.sessionId).stage, "ready");
  rpcDown = false;
  const consent = await h.instance.invoke("consent_sign", { access: invite.initiatorAccess, signatureHex });
  assert.equal(consent.stage, "consent_pending");
});

// Standalone cannot enforce "fresh": the Initiator's identity is fixed when it invites, so
// v2's rule (registered after the session opened) cannot hold for it. A policy that reads
// as enforced but is not is worse than one that is refused, so new invites refuse it.
const FRESH_POLICY = { erc8004: "required_fresh", chainId: "eip155:11155111", registryAddress: REGISTRY };

test("Standalone invite refuses required_fresh with a clear reason", async () => {
  const { harness } = await import("./helpers/standalone-harness.mjs");
  const h = harness();
  await assert.rejects(
    () => h.invite({ identityPolicy: FRESH_POLICY }),
    (error) => error?.name === "StandaloneAdmissionError" && error.reason === "IDENTITY_FRESH_UNSUPPORTED",
  );
});

test("Standalone handshake_invite no longer advertises required_fresh", async () => {
  const { STANDALONE_TOOL_DEFINITIONS } = await import("../dist/standalone-handshake/tools.js");
  const { z } = await import("zod");
  const invite = STANDALONE_TOOL_DEFINITIONS.find((tool) => tool.name === "handshake_invite");
  const policy = z.object({ identityPolicy: invite.schema.identityPolicy });
  assert.equal(policy.safeParse({ identityPolicy: FRESH_POLICY }).success, false);
  assert.equal(policy.safeParse({ identityPolicy: { ...FRESH_POLICY, erc8004: "required_existing_or_fresh" } }).success, true);
});
