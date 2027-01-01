import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import argon2 from "argon2";
import Fastify from "fastify";
import jwt from "@fastify/jwt";

process.env.JWT_SECRET ??= "ci-only-registration-route-secret-32-bytes-minimum";
const { registerAuthRoutes } = await import("../src/auth.ts");
const { pool } = await import("../src/db.ts");
const app = Fastify();
const suffix = randomUUID().replaceAll("-", "");
const userIds = [];

async function createUser(index, status = "ACTIVE", fullName = "Login Test " + index, username = "login-" + index + "-" + suffix.slice(0, 8)) {
  const result = await pool.query(
    "INSERT INTO users (full_name,username,birth_date,phone,email,sex,category,account_status,email_verified_at) " +
    "VALUES ($1,$2,'1990-01-01',$3,$4,'M','GUIA_MAYOR',$5,CASE WHEN $5::varchar='ACTIVE' THEN now() ELSE NULL::timestamptz END) RETURNING id",
    [fullName, username, "+1883" + index + suffix.slice(0, 8), "login-" + index + "-" + suffix + "@example.invalid", status],
  );
  const id = result.rows[0].id;
  userIds.push(id);
  await pool.query(
    "INSERT INTO user_credentials (user_id,password_hash) VALUES ($1,$2)",
    [id, await argon2.hash("StrongPass1!", { type: argon2.argon2id })],
  );
  return id;
}

try {
  await app.register(jwt, { secret: process.env.JWT_SECRET });
  app.decorate("authenticate", async () => undefined);
  await registerAuthRoutes(app);
  await app.ready();

  const activeId = await createUser(1);
  const pendingId = await createUser(2, "PENDING");
  const collisionA = await createUser(3, "ACTIVE", "Collision Owner", "collision-" + suffix.slice(0, 8));
  await createUser(4, "ACTIVE", "collision-" + suffix.slice(0, 8), "other-" + suffix.slice(0, 8));

  const byEmail = await app.inject({
    method: "POST", url: "/v1/auth/login",
    payload: { identifier: "login-1-" + suffix + "@example.invalid", password: "StrongPass1!" },
  });
  assert.equal(byEmail.statusCode, 200);
  assert.equal(byEmail.json().tokenType, "Bearer");

  const byPhone = await app.inject({
    method: "POST", url: "/v1/auth/login",
    payload: { identifier: "+18831" + suffix.slice(0, 8), password: "StrongPass1!" },
  });
  assert.equal(byPhone.statusCode, 200);

  const byUsername = await app.inject({
    method: "POST", url: "/v1/auth/login",
    payload: { identifier: "login-1-" + suffix.slice(0, 8), password: "StrongPass1!" },
  });
  assert.equal(byUsername.statusCode, 200);

  const byFullName = await app.inject({
    method: "POST", url: "/v1/auth/login",
    payload: { identifier: "Login Test 1", password: "StrongPass1!" },
  });
  assert.equal(byFullName.statusCode, 200);

  const wrongPassword = await app.inject({
    method: "POST", url: "/v1/auth/login",
    payload: { identifier: "login-1-" + suffix + "@example.invalid", password: "WrongPass1!" },
  });
  assert.equal(wrongPassword.statusCode, 401);

  const pendingLogin = await app.inject({
    method: "POST", url: "/v1/auth/login",
    payload: { identifier: "login-2-" + suffix + "@example.invalid", password: "StrongPass1!" },
  });
  assert.equal(pendingLogin.statusCode, 403);

  const ambiguousLogin = await app.inject({
    method: "POST", url: "/v1/auth/login",
    payload: { identifier: "collision-" + suffix.slice(0, 8), password: "StrongPass1!" },
  });
  assert.equal(ambiguousLogin.statusCode, 401);
  assert.ok(activeId && pendingId && collisionA);
  console.log("Authentication tests passed: email, phone, username, full-name login; wrong-password, pending-account, and ambiguous-identifier denial.");
} finally {
  if (userIds.length) await pool.query("DELETE FROM users WHERE id=ANY($1::uuid[])", [userIds]).catch(() => undefined);
  await app.close();
  await pool.end();
}
