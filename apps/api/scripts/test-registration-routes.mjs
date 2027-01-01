import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import Fastify from "fastify";

process.env.JWT_SECRET ??= "ci-only-registration-route-secret-32-bytes-minimum";
const { registerRegistrationRoutes } = await import("../src/registration-routes.ts");
const { pool } = await import("../src/db.ts");
const app = Fastify();
const suffix = randomUUID().replaceAll("-", "");
let userId;
let applicationId;

try {
  await registerRegistrationRoutes(app);
  await app.ready();
  const user = await pool.query(
    "INSERT INTO users (full_name,username,birth_date,phone,email,sex,category) " +
    "VALUES ($1,$2,'1990-01-01',$3,$4,'M','GUIA_MAYOR') RETURNING id",
    ["Route Test", "route-" + suffix.slice(0, 20), "+1887" + suffix.slice(0, 12), "route-" + suffix + "@example.invalid"],
  );
  userId = user.rows[0].id;
  const application = await pool.query(
    "INSERT INTO registration_applications (user_id,country,status) VALUES ($1,'Puerto Rico','PENDING') RETURNING id",
    [userId],
  );
  applicationId = application.rows[0].id;
  const token = randomUUID().replaceAll("-", "") + randomUUID().replaceAll("-", "");
  const tokenHash = createHash("sha256").update(token, "utf8").digest("hex");
  await pool.query(
    "INSERT INTO registration_status_tokens (application_id,token_hash,expires_at) VALUES ($1,$2,now()+interval '30 days')",
    [applicationId, tokenHash],
  );

  const status = await app.inject({
    method: "POST",
    url: "/v1/auth/registration-status",
    payload: { applicationReference: applicationId, statusToken: token },
  });
  assert.equal(status.statusCode, 200);
  assert.equal(status.json().status, "PENDING");
  assert.equal(status.json().decisionReason, null);

  const invalid = await app.inject({
    method: "POST",
    url: "/v1/auth/registration-status",
    payload: { applicationReference: applicationId, statusToken: "0".repeat(64) },
  });
  assert.equal(invalid.statusCode, 404);

  const cancelled = await app.inject({
    method: "POST",
    url: "/v1/auth/registration/cancel",
    payload: { applicationReference: applicationId, statusToken: token },
  });
  assert.equal(cancelled.statusCode, 204);
  const removed = await pool.query("SELECT id FROM users WHERE id=$1", [userId]);
  assert.equal(removed.rowCount, 0);
  console.log("Registration route tests passed: private status token, invalid-token rejection, and pending self-cancellation.");
} finally {
  await app.close();
  if (applicationId) await pool.query("DELETE FROM registration_applications WHERE id=$1", [applicationId]).catch(() => undefined);
  if (userId) await pool.query("DELETE FROM users WHERE id=$1", [userId]).catch(() => undefined);
  await pool.end();
}
