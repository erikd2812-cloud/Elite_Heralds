import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import argon2 from "argon2";
import Fastify from "fastify";
import jwt from "@fastify/jwt";

process.env.JWT_SECRET ??= "ci-only-registration-route-secret-32-bytes-minimum";
process.env.OUTBOX_ENCRYPTION_KEY = Buffer.alloc(32, 13).toString("base64");
const { registerAuthRoutes } = await import("../src/auth.ts");
const { pool } = await import("../src/db.ts");
const { queueNotification } = await import("../src/auth-actions.ts");
const app = Fastify();
const suffix = randomUUID().replaceAll("-", "");
let userId;
let adminUserId;
let approverId;
let organizationId;
let outboxId;

try {
  await app.register(jwt, { secret: process.env.JWT_SECRET });
  app.decorate("authenticate", async (request, reply) => {
    try { await request.jwtVerify(); }
    catch { await reply.code(401).send({ message: "Autenticación requerida." }); }
  });
  await registerAuthRoutes(app);
  await app.ready();

  const created = await pool.query(
    "INSERT INTO users (full_name,username,birth_date,phone,email,sex,category,account_status,email_verified_at) " +
    "VALUES ($1,$2,'1990-01-01',$3,$4,'M','GUIA_MAYOR','ACTIVE',now()) RETURNING id",
    ["Deletion Test", "delete-" + suffix.slice(0, 20), "+1885" + suffix.slice(0, 12), "delete-" + suffix + "@example.invalid"],
  );
  userId = created.rows[0].id;
  await pool.query(
    "INSERT INTO user_credentials (user_id,password_hash) VALUES ($1,$2)",
    [userId, await argon2.hash("StrongPass1!", { type: argon2.argon2id })],
  );
  const token = app.jwt.sign({ sub: userId }, { expiresIn: "15m" });
  const outboxClient = await pool.connect();
  try {
    await outboxClient.query("BEGIN");
    outboxId = await queueNotification(outboxClient, {
      userId,
      channel: "EMAIL",
      templateKey: "ACCOUNT_DELETION_RETENTION_TEST",
      payload: { recipient: "delete-" + suffix + "@example.invalid" },
    });
    await outboxClient.query("COMMIT");
  } catch (error) {
    await outboxClient.query("ROLLBACK");
    throw error;
  } finally {
    outboxClient.release();
  }

  const denied = await app.inject({
    method: "DELETE",
    url: "/v1/auth/me",
    headers: { authorization: "Bearer " + token },
    payload: { confirmation: "ELIMINAR MI CUENTA", password: "WrongPass1!" },
  });
  assert.equal(denied.statusCode, 401);
  const stillThere = await pool.query("SELECT id FROM users WHERE id=$1", [userId]);
  assert.equal(stillThere.rowCount, 1);

  const deleted = await app.inject({
    method: "DELETE",
    url: "/v1/auth/me",
    headers: { authorization: "Bearer " + token },
    payload: { confirmation: "ELIMINAR MI CUENTA", password: "StrongPass1!" },
  });
  assert.equal(deleted.statusCode, 204);
  const gone = await pool.query("SELECT id FROM users WHERE id=$1", [userId]);
  assert.equal(gone.rowCount, 0);
  const erasedDelivery = await pool.query("SELECT id FROM notification_outbox WHERE id=$1", [outboxId]);
  assert.equal(erasedDelivery.rowCount, 0, "Account deletion must cascade its encrypted delivery payloads");

  const admin = await pool.query(
    "INSERT INTO users (full_name,username,birth_date,phone,email,sex,category,account_status,email_verified_at) " +
    "VALUES ($1,$2,'1990-01-01',$3,$4,'M','GUIA_MAYOR','ACTIVE',now()) RETURNING id",
    ["Admin Deletion Test", "admin-delete-" + suffix.slice(0, 12), "+1882" + suffix.slice(0, 12), "admin-delete-" + suffix + "@example.invalid"],
  );
  adminUserId = admin.rows[0].id;
  const approver = await pool.query(
    "INSERT INTO users (full_name,username,birth_date,phone,email,sex,category,account_status,email_verified_at) " +
    "VALUES ($1,$2,'1990-01-01',$3,$4,'M','GUIA_MAYOR','ACTIVE',now()) RETURNING id",
    ["Appointment Approver", "approver-" + suffix.slice(0, 12), "+1881" + suffix.slice(0, 12), "approver-" + suffix + "@example.invalid"],
  );
  approverId = approver.rows[0].id;
  const organization = await pool.query(
    "INSERT INTO organizations (organization_type,name,country,status) VALUES ('CLUB',$1,'Puerto Rico','PROVISIONAL') RETURNING id",
    ["Deletion Guard Club " + suffix.slice(0, 8)],
  );
  organizationId = organization.rows[0].id;
  await pool.query(
    "INSERT INTO administrative_appointments (user_id,organization_id,administrative_role,status,approved_by_user_id,approved_at) " +
    "VALUES ($1,$2,'CLUB_ADMIN','ACTIVE',$3,now())",
    [adminUserId, organizationId, approverId],
  );
  await pool.query(
    "INSERT INTO user_credentials (user_id,password_hash) VALUES ($1,$2)",
    [adminUserId, await argon2.hash("StrongPass1!", { type: argon2.argon2id })],
  );
  const adminToken = app.jwt.sign({ sub: adminUserId }, { expiresIn: "15m" });
  const blocked = await app.inject({
    method: "DELETE",
    url: "/v1/auth/me",
    headers: { authorization: "Bearer " + adminToken },
    payload: { confirmation: "ELIMINAR MI CUENTA", password: "StrongPass1!" },
  });
  assert.equal(blocked.statusCode, 409);
  const adminStillThere = await pool.query("SELECT id FROM users WHERE id=$1", [adminUserId]);
  assert.equal(adminStillThere.rowCount, 1);

  console.log("Account deletion tests passed: identity confirmation, wrong-password denial, full cascade deletion, and active-admin protection.");
} finally {
  if (userId) await pool.query("DELETE FROM users WHERE id=$1", [userId]).catch(() => undefined);
  if (adminUserId) await pool.query("DELETE FROM administrative_appointments WHERE user_id=$1", [adminUserId]).catch(() => undefined);
  if (adminUserId) await pool.query("DELETE FROM users WHERE id=$1", [adminUserId]).catch(() => undefined);
  if (approverId) await pool.query("DELETE FROM users WHERE id=$1", [approverId]).catch(() => undefined);
  if (organizationId) await pool.query("DELETE FROM organizations WHERE id=$1", [organizationId]).catch(() => undefined);
  await app.close();
  await pool.end();
}
