import assert from "node:assert/strict";
import test from "node:test";
import { createOpaqueToken, hashPassword, hashToken, verifyPassword } from "./auth.js";

test("passwords are salted and can be verified", async () => {
  const password = "a-long-enough-real-password";
  const firstHash = await hashPassword(password);
  const secondHash = await hashPassword(password);

  assert.notEqual(firstHash, secondHash);
  assert.equal(await verifyPassword(password, firstHash), true);
  assert.equal(await verifyPassword("incorrect-password", firstHash), false);
});

test("opaque tokens are random and only stored as digests", () => {
  const firstToken = createOpaqueToken();
  const secondToken = createOpaqueToken();

  assert.notEqual(firstToken, secondToken);
  assert.notEqual(hashToken(firstToken), firstToken);
  assert.equal(hashToken(firstToken), hashToken(firstToken));
});

test("malformed password hashes are rejected", async () => {
  assert.equal(await verifyPassword("password", "not-a-hash"), false);
});
