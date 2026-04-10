const test = require("node:test");
const assert = require("node:assert/strict");

const {
  hashPassword,
  signJwt,
  verifyJwt,
  verifyPassword,
} = require("../src/lib/auth");

test("password hashing verifies the original password only", () => {
  const hash = hashPassword("StrongPass1");

  assert.equal(verifyPassword("StrongPass1", hash), true);
  assert.equal(verifyPassword("WrongPass1", hash), false);
});

test("JWT signing and verification round-trip payloads", () => {
  const token = signJwt(
    { sub: "user-1", email: "analyst@example.com" },
    { secret: "test-secret", expiresInSeconds: 60 }
  );

  const payload = verifyJwt(token, "test-secret");

  assert.equal(payload.sub, "user-1");
  assert.equal(payload.email, "analyst@example.com");
});
