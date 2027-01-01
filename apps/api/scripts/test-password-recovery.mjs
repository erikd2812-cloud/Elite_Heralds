import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import argon2 from "argon2";
import Fastify from "fastify";
import jwt from "@fastify/jwt";

process.env.JWT_SECRET ??= "ci-only-registration-route-secret-32-bytes-minimum";
process.env.OUTBOX_ENCRYPTION_KEY = Buffer.alloc(32, 11).toString("base64");
const { registerAuthActionRoutes } = await import("../src/auth-action-routes.ts");
const { decryptOutboxPayload } = await import("../src/auth-actions.ts");
const { pool } = await import("../src/db.ts");
const app = Fastify();
const suffix = randomUUID().replaceAll("-", "");
let userId;

try {
  await app.register(jwt, { secret: process.env.JWT_SECRET });
  app.decorate("authenticate", async () => undefined);
  await registerAuthActionRoutes(app);
  await app.ready();

  const user = await pool.query(
    "INSERT INTO users (full_name,username,birth_date,phone,email,sex,category,account_status,email_verified_at) " +
    "VALUES ($1,$2,'1990-01-01',$3,$4,'M','GUIA_MAYOR','ACTIVE',now()) RETURNING id",
    ["Password Recovery Test", "recover-" + suffix.slice(0, 20), "+1889" + suffix.slice(0, 12), "recover-" + suffix + "@example.invalid"],
  );
  userId = user.rows[0].id;
  await pool.query(
    "INSERT INTO user_credentials (user_id,password_hash) VALUES ($1,$2)",
    [userId, await argon2.hash("OriginalPass1!", { type: argon2.argon2id })],
  );

  const recovery = await app.inject({
    method: "POST", url: "/v1/auth/password/recovery",
    payload: { contact: "recover-" + suffix + "@example.invalid" },
  });
  assert.equal(recovery.statusCode, 202);

  const emailOutbox = await pool.query(
    "SELECT id,payload_ciphertext,payload_nonce,payload_auth_tag FROM notification_outbox " +
    "WHERE template_key='PASSWORD_RESET_EMAIL' ORDER BY created_at DESC LIMIT 1",
  );
  assert.equal(emailOutbox.rowCount, 1);
  const emailMessage = decryptOutboxPayload({
    ciphertext: emailOutbox.rows[0].payload_ciphertext,
    nonce: emailOutbox.rows[0].payload_nonce,
    authTag: emailOutbox.rows[0].payload_auth_tag,
  });
  assert.equal(emailMessage.recipient, "recover-" + suffix + "@example.invalid");
  assert.match(emailMessage.token, /^[0-9a-f]{64}$/);

  const invalidPassword = await app.inject({
    method: "POST", url: "/v1/auth/password/reset",
    payload: { token: emailMessage.token, password: "weak" },
  });
  assert.equal(invalidPassword.statusCode, 400);

  const reset = await app.inject({
    method: "POST", url: "/v1/auth/password/reset",
    payload: { token: emailMessage.token, password: "ChangedPass1!" },
  });
  assert.equal(reset.statusCode, 200);
  const credential = await pool.query("SELECT password_hash FROM user_credentials WHERE user_id=$1", [userId]);
  assert.equal(await argon2.verify(credential.rows[0].password_hash, "ChangedPass1!"), true);
  assert.equal(await argon2.verify(credential.rows[0].password_hash, "OriginalPass1!"), false);

  const reused = await app.inject({
    method: "POST", url: "/v1/auth/password/reset",
    payload: { token: emailMessage.token, password: "AnotherPass1!" },
  });
  assert.equal(reused.statusCode, 404);

  const phoneRecovery = await app.inject({
    method: "POST", url: "/v1/auth/password/recovery",
    payload: { contact: "+1889" + suffix.slice(0, 12) },
  });
  assert.equal(phoneRecovery.statusCode, 202);
  const smsOutbox = await pool.query(
    "SELECT payload_ciphertext,payload_nonce,payload_auth_tag FROM notification_outbox " +
    "WHERE template_key='PASSWORD_RESET_SMS' ORDER BY created_at DESC LIMIT 1",
  );
  assert.equal(smsOutbox.rowCount, 1);
  const smsMessage = decryptOutboxPayload({
    ciphertext: smsOutbox.rows[0].payload_ciphertext,
    nonce: smsOutbox.rows[0].payload_nonce,
    authTag: smsOutbox.rows[0].payload_auth_tag,
  });
  assert.equal(smsMessage.recipient, "+1889" + suffix.slice(0, 12));
  console.log("Password recovery tests passed: generic response, encrypted email/SMS delivery, policy validation, one-time token use, and password replacement.");
} finally {
  if (userId) {
    await pool.query("DELETE FROM users WHERE id=$1", [userId]).catch(() => undefined);
    await pool.query("DELETE FROM notification_outbox WHERE template_key IN ('PASSWORD_RESET_EMAIL','PASSWORD_RESET_SMS')").catch(() => undefined);
  }
  await app.close();
  await pool.end();
}
