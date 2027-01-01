import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import pg from "pg";
import { purgeRejectedAccounts } from "../src/registration-lifecycle.ts";

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 3 });
const suffix = randomUUID().replaceAll("-", "");
const userIds = [];
const applicationIds = [];

async function createUser(index, category = "GUIA_MAYOR") {
  const result = await pool.query(
    "INSERT INTO users (full_name, username, birth_date, phone, email, sex, category) " +
    "VALUES ($1,$2,'1990-01-01',$3,$4,'M',$5) RETURNING id",
    ["Lifecycle Test " + index, "life-" + index + "-" + suffix.slice(0, 10),
     "+1889" + index + suffix.slice(0, 8), "life-" + index + "-" + suffix + "@example.invalid", category],
  );
  userIds.push(result.rows[0].id);
  return result.rows[0].id;
}

try {
  const rejectedUser = await createUser(1, "CONQUISTADOR");
  const pendingUser = await createUser(2);
  const recentRejectedUser = await createUser(3);
  const rejected = await pool.query(
    "INSERT INTO registration_applications (user_id,country,status,rejected_at,purge_after) " +
    "VALUES ($1,'Puerto Rico','REJECTED',now()-interval '73 hours',now()-interval '1 hour') RETURNING id",
    [rejectedUser],
  );
  const rejectedId = rejected.rows[0].id;
  applicationIds.push(rejectedId);
  const pending = await pool.query(
    "INSERT INTO registration_applications (user_id,country,status) VALUES ($1,'Puerto Rico','PENDING') RETURNING id",
    [pendingUser],
  );
  applicationIds.push(pending.rows[0].id);
  const recentRejected = await pool.query(
    "INSERT INTO registration_applications (user_id,country,status,rejected_at,purge_after) VALUES ($1,$2,$3,now()-make_interval(hours => 71),now()+make_interval(hours => 1)) RETURNING id",
    [recentRejectedUser, "Puerto Rico", "REJECTED"],
  );
  applicationIds.push(recentRejected.rows[0].id);
  await pool.query(
    "INSERT INTO registration_application_decisions (application_id,decision,decided_by_user_id,reason) " +
    "VALUES ($1,'REJECTED',$2,'La solicitud no cumple los requisitos de validación.')",
    [rejectedId, rejectedUser],
  );
  await pool.query(
    "INSERT INTO registration_status_tokens (application_id,token_hash,expires_at) VALUES ($1,$2,now()+interval '30 days')",
    [rejectedId, "a".repeat(64)],
  );

  await pool.query(
    "INSERT INTO registration_application_decisions (application_id,decision,decided_by_user_id,reason) VALUES ($1,$2,$3,$4)",
    [recentRejected.rows[0].id, "REJECTED", recentRejectedUser, "La revisión sigue dentro del plazo de retención."],
  );

  const purged = await purgeRejectedAccounts(pool, 10);
  assert.equal(purged, 1);
  const removed = await pool.query("SELECT id FROM users WHERE id=$1", [rejectedUser]);
  assert.equal(removed.rowCount, 0);
  const preserved = await pool.query("SELECT id FROM users WHERE id=$1", [pendingUser]);
  assert.equal(preserved.rowCount, 1);
  const recentPreserved = await pool.query("SELECT id FROM users WHERE id=$1", [recentRejectedUser]);
  assert.equal(recentPreserved.rowCount, 1, "A rejected account must remain during its 72-hour retention window");
  const archived = await pool.query(
    "SELECT category,reason FROM registration_rejection_archive WHERE reason=$1",
    ["La solicitud no cumple los requisitos de validación."],
  );
  assert.equal(archived.rowCount, 1);
  assert.equal(archived.rows[0].category, "CONQUISTADOR");
  const token = await pool.query("SELECT id FROM registration_status_tokens WHERE application_id=$1", [rejectedId]);
  assert.equal(token.rowCount, 0);
  console.log("Registration lifecycle tests passed: expired rejected account purged, minimal rejection record archived, pending account preserved.");
} finally {
  if (applicationIds.length) await pool.query("DELETE FROM registration_applications WHERE id=ANY($1::uuid[])", [applicationIds]);
  if (userIds.length) await pool.query("DELETE FROM users WHERE id=ANY($1::uuid[])", [userIds]);
  await pool.end();
}
