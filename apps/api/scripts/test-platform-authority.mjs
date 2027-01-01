import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import pg from "pg";

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 1 });
const client = await pool.connect();
const suffix = randomUUID().replaceAll("-", "");
try {
  await client.query("BEGIN");
  const users = await client.query(
    "INSERT INTO users (full_name,username,birth_date,phone,email,sex,category,account_status,email_verified_at) " +
    "VALUES ($1,$2,'1990-01-01',$3,$4,'M','GUIA_MAYOR','ACTIVE',now())," +
    "($5,$6,'1990-01-01',$7,$8,'F','GUIA_MAYOR','ACTIVE',now()) RETURNING id",
    ["Platform Admin One", "platform-one-" + suffix.slice(0, 8), "+1880" + suffix.slice(0, 8), "platform-one-" + suffix + "@example.invalid",
     "Platform Admin Two", "platform-two-" + suffix.slice(0, 8), "+1879" + suffix.slice(0, 8), "platform-two-" + suffix + "@example.invalid"],
  );
  const first = users.rows[0].id;
  const second = users.rows[1].id;
  await client.query("INSERT INTO platform_authority (singleton,user_id) VALUES (1,$1)", [first]);

  await client.query("SAVEPOINT duplicate_authority");
  await assert.rejects(
    client.query("INSERT INTO platform_authority (singleton,user_id) VALUES (1,$1)", [second]),
  );
  await client.query("ROLLBACK TO SAVEPOINT duplicate_authority");

  await client.query("SAVEPOINT remove_authority");
  await assert.rejects(client.query("DELETE FROM platform_authority WHERE singleton=1"));
  await client.query("ROLLBACK TO SAVEPOINT remove_authority");

  await client.query("SAVEPOINT deactivate_authority");
  await assert.rejects(client.query("UPDATE users SET account_status='SUSPENDED' WHERE id=$1", [first]));
  await client.query("ROLLBACK TO SAVEPOINT deactivate_authority");

  await client.query("SAVEPOINT delete_authority");
  await assert.rejects(client.query("DELETE FROM users WHERE id=$1", [first]));
  await client.query("ROLLBACK TO SAVEPOINT delete_authority");

  await client.query("UPDATE platform_authority SET user_id=$1, appointed_at=now() WHERE singleton=1", [second]);
  await client.query("DELETE FROM users WHERE id=$1", [first]);
  const authority = await client.query("SELECT user_id FROM platform_authority WHERE singleton=1");
  assert.equal(authority.rows[0].user_id, second);

  await client.query("SAVEPOINT delete_new_authority");
  await assert.rejects(client.query("DELETE FROM users WHERE id=$1", [second]));
  await client.query("ROLLBACK TO SAVEPOINT delete_new_authority");
  await client.query("ROLLBACK");
  console.log("Platform authority tests passed: singleton enforcement, active-account guard, deletion protection, and transfer.");
} catch (error) {
  await client.query("ROLLBACK").catch(() => undefined);
  throw error;
} finally {
  client.release();
  await pool.end();
}
