// Regressions from the 2026-12-01 Standalone Handshake audit.
import { test } from "node:test";
import assert from "node:assert/strict";

import { getAddress } from "viem";

import { addressFor } from "../dist/standalone-handshake/address.js";
import { StandaloneAdmissionError } from "../dist/standalone-handshake/session-store.js";
import { validTerms } from "./helpers/standalone-fixtures.mjs";
import { harness } from "./helpers/standalone-harness.mjs";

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
