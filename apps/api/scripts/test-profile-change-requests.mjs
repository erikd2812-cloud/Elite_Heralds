import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import argon2 from "argon2";
import Fastify from "fastify";
import jwt from "@fastify/jwt";

process.env.JWT_SECRET ??= "ci-only-registration-route-secret-32-bytes-minimum";
process.env.OUTBOX_ENCRYPTION_KEY = Buffer.alloc(32, 17).toString("base64");
const { registerProfileChangeRoutes } = await import("../src/profile-change-routes.ts");
const { registerAuthActionRoutes } = await import("../src/auth-action-routes.ts");
const { decryptOutboxPayload } = await import("../src/auth-actions.ts");
const { pool } = await import("../src/db.ts");
const app = Fastify();
const suffix = randomUUID().replaceAll("-", "");
let userId;
let firstRequestId;
let requestId;

try {
  await app.register(jwt, { secret: process.env.JWT_SECRET });
  app.decorate("authenticate", async (request, reply) => {
    try {
      await request.jwtVerify();
      const active = await pool.query("SELECT id FROM users WHERE id=$1 AND account_status=$2", [request.user.sub, "ACTIVE"]);
      if (!active.rowCount) await reply.code(401).send({ message: "Autenticación requerida." });
    } catch {
      await reply.code(401).send({ message: "Autenticación requerida." });
    }
  });
  await registerProfileChangeRoutes(app);
  await registerAuthActionRoutes(app);
  await app.ready();

  const authority = await pool.query("SELECT user_id FROM platform_authority WHERE singleton=1");
  assert.equal(authority.rowCount, 1, "Platform authority fixture must be created by the preceding decision integration test.");
  const adminToken = app.jwt.sign({ sub: authority.rows[0].user_id }, { expiresIn: "15m" });

  const user = await pool.query(
    "INSERT INTO users (full_name,username,birth_date,phone,email,sex,category,account_status,email_verified_at) " +
    "VALUES ($1,$2,'1990-01-01',$3,$4,'M','GUIA_MAYOR','ACTIVE',now()) RETURNING id",
    ["Profile Change Test", "profile-" + suffix.slice(0, 20), "+1878" + suffix.slice(0, 12), "profile-" + suffix + "@example.invalid"],
  );
  userId = user.rows[0].id;
  await pool.query(
    "INSERT INTO user_profiles (user_id,country,city,region) VALUES ($1,'Puerto Rico','San Juan','San Juan')",
    [userId],
  );
  await pool.query(
    "INSERT INTO user_credentials (user_id,password_hash) VALUES ($1,$2)",
    [userId, await argon2.hash("StrongPass1!", { type: argon2.argon2id })],
  );
  const userToken = app.jwt.sign({ sub: userId }, { expiresIn: "15m" });

  const first = await app.inject({
    method: "POST", url: "/v1/auth/profile-change-requests",
    headers: { authorization: "Bearer " + userToken },
    payload: { changes: [{ field: "FULL_NAME", value: "Superseded Name" }] },
  });
  assert.equal(first.statusCode, 201);
  firstRequestId = first.json().requestId;

  const created = await app.inject({
    method: "POST", url: "/v1/auth/profile-change-requests",
    headers: { authorization: "Bearer " + userToken },
    payload: { changes: [
      { field: "FULL_NAME", value: "Approved Name" },
      { field: "PHONE", value: "+18770001122" },
      { field: "EMAIL", value: "new-" + suffix + "@example.invalid" },
      { field: "COUNTRY", value: "Dominican Republic" },
    ] },
  });
  assert.equal(created.statusCode, 201);
  requestId = created.json().requestId;
  const oldRequest = await pool.query("SELECT id FROM user_profile_change_requests WHERE id=$1", [firstRequestId]);
  assert.equal(oldRequest.rowCount, 0, "A superseded request with no remaining pending fields must not remain as history.");

  const items = await pool.query(
    "SELECT id,field_key FROM user_profile_change_items WHERE request_id=$1 ORDER BY field_key",
    [requestId],
  );
  const byField = new Map(items.rows.map(row => [row.field_key, row.id]));
  const selfApproval = await app.inject({
    method: "POST",
    url: "/v1/admin/profile-change-requests/" + requestId + "/decision",
    headers: { authorization: "Bearer " + userToken },
    payload: { decisions: [{ itemId: byField.get("FULL_NAME"), decision: "APPROVED" }] },
  });
  assert.equal(selfApproval.statusCode, 403);

  const decision = await app.inject({
    method: "POST",
    url: "/v1/admin/profile-change-requests/" + requestId + "/decision",
    headers: { authorization: "Bearer " + adminToken },
    payload: { decisions: [
      { itemId: byField.get("FULL_NAME"), decision: "APPROVED" },
      { itemId: byField.get("PHONE"), decision: "APPROVED" },
      { itemId: byField.get("EMAIL"), decision: "APPROVED" },
      { itemId: byField.get("COUNTRY"), decision: "REJECTED", reason: "El país solicitado no coincide con la información validada." },
    ] },
  });
  assert.equal(decision.statusCode, 200, decision.body);
  assert.equal(decision.json().status, "PARTIALLY_RESOLVED");

  const beforeEmailVerification = await pool.query(
    "SELECT full_name,phone,email,pending_email FROM users WHERE id=$1",
    [userId],
  );
  assert.equal(beforeEmailVerification.rows[0].full_name, "Approved Name");
  assert.equal(beforeEmailVerification.rows[0].phone, "+18770001122");
  assert.equal(beforeEmailVerification.rows[0].email, "profile-" + suffix + "@example.invalid");
  assert.equal(beforeEmailVerification.rows[0].pending_email, "new-" + suffix + "@example.invalid");

  const profile = await pool.query("SELECT country FROM user_profiles WHERE user_id=$1", [userId]);
  assert.equal(profile.rows[0].country, "Puerto Rico");

  const emailOutbox = await pool.query(
    "SELECT payload_ciphertext,payload_nonce,payload_auth_tag FROM notification_outbox " +
    "WHERE user_id=$1 AND template_key='EMAIL_CHANGE_VERIFICATION' ORDER BY created_at DESC LIMIT 1",
    [userId],
  );
  assert.equal(emailOutbox.rowCount, 1);
  const message = decryptOutboxPayload({
    ciphertext: emailOutbox.rows[0].payload_ciphertext,
    nonce: emailOutbox.rows[0].payload_nonce,
    authTag: emailOutbox.rows[0].payload_auth_tag,
  });
  const verified = await app.inject({
    method: "POST", url: "/v1/auth/email/verify",
    payload: { token: message.token },
  });
  assert.equal(verified.statusCode, 200);
  assert.equal(verified.json().status, "EMAIL_UPDATED");

  const afterEmailVerification = await pool.query(
    "SELECT email,pending_email FROM users WHERE id=$1",
    [userId],
  );
  assert.equal(afterEmailVerification.rows[0].email, "new-" + suffix + "@example.invalid");
  assert.equal(afterEmailVerification.rows[0].pending_email, null);
  const noRequestHistory = await pool.query("SELECT id FROM user_profile_change_requests WHERE id=$1", [requestId]);
  assert.equal(noRequestHistory.rowCount, 0);
  const auditBeforeDeletion = await pool.query("SELECT id FROM administrative_audit_events WHERE target_user_id=$1", [userId]);
  assert.ok(auditBeforeDeletion.rowCount >= 4, "Profile decisions must be audited field by field.");
  console.log("Profile change tests passed: superseding requests, no self-approval, partial decisions, phone/profile updates, delayed email replacement, and no retained request history.");
} finally {
  if (userId) await pool.query("DELETE FROM users WHERE id=$1", [userId]).catch(() => undefined);
  await app.close();
  await pool.end();
}
