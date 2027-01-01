import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import pg from "pg";

process.env.OUTBOX_ENCRYPTION_KEY = Buffer.alloc(32, 7).toString("base64");
const { queueAuthAction, decryptOutboxPayload } = await import("../src/auth-actions.ts");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 1 });
const client = await pool.connect();
const suffix = randomUUID().replaceAll("-", "");
try {
  await client.query("BEGIN");
  const user = await client.query(
    "INSERT INTO users (full_name,username,birth_date,phone,email,sex,category,account_status) " +
    "VALUES ($1,$2,'1990-01-01',$3,$4,'M','GUIA_MAYOR','PENDING_VERIFICATION') RETURNING id",
    ["Auth Action Test", "action-" + suffix.slice(0, 20), "+1888" + suffix.slice(0, 12), "action-" + suffix + "@example.invalid"],
  );
  const userId = user.rows[0].id;
  await queueAuthAction(client, {
    userId,
    purpose: "EMAIL_VERIFICATION",
    channel: "EMAIL",
    templateKey: "EMAIL_VERIFICATION",
    recipient: "action-" + suffix + "@example.invalid",
    expiresInMinutes: 60,
    context: { product: "ELITE HERALDS" },
  });
  const first = await client.query(
    "SELECT t.token_hash,t.consumed_at,o.payload_ciphertext,o.payload_nonce,o.payload_auth_tag " +
    "FROM auth_action_tokens t JOIN notification_outbox o ON o.template_key='EMAIL_VERIFICATION' " +
    "WHERE t.user_id=$1 ORDER BY t.created_at LIMIT 1",
    [userId],
  );
  assert.equal(first.rowCount, 1);
  assert.equal(first.rows[0].consumed_at, null);
  const payload = decryptOutboxPayload({
    ciphertext: first.rows[0].payload_ciphertext,
    nonce: first.rows[0].payload_nonce,
    authTag: first.rows[0].payload_auth_tag,
  });
  assert.equal(payload.recipient, "action-" + suffix + "@example.invalid");
  assert.match(payload.token, /^[0-9a-f]{64}$/);
  assert.notEqual(first.rows[0].token_hash, payload.token);

  await queueAuthAction(client, {
    userId,
    purpose: "EMAIL_VERIFICATION",
    channel: "EMAIL",
    templateKey: "EMAIL_VERIFICATION",
    recipient: "action-" + suffix + "@example.invalid",
    expiresInMinutes: 60,
  });
  const tokens = await client.query(
    "SELECT consumed_at FROM auth_action_tokens WHERE user_id=$1 ORDER BY created_at",
    [userId],
  );
  assert.equal(tokens.rowCount, 2);
  assert.ok(tokens.rows[0].consumed_at);
  assert.equal(tokens.rows[1].consumed_at, null);
  await client.query("ROLLBACK");
  console.log("Auth action tests passed: hashed one-time tokens, AES-256-GCM outbox encryption, and previous-token invalidation.");
} catch (error) {
  await client.query("ROLLBACK").catch(() => undefined);
  throw error;
} finally {
  client.release();
  await pool.end();
}
