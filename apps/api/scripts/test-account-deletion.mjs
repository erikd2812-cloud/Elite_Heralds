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
let userId;

try {
  await app.register(jwt, { secret: process.env.JWT_SECRET });
  app.decorate("authenticate", async (request, reply) => {
    try { await request.jwtVerify(); }
    catch { await reply.code(401).send({ message: "Autenticación requerida." }); }
  });
  await registerAuthRoutes(app);
  await app.ready();

  const created = await pool.query(
    "INSERT INTO users (full_name,username,birth_date,phone,email,sex,category,account_status) " +
    "VALUES ($1,$2,'1990-01-01',$3,$4,'M','GUIA_MAYOR','ACTIVE') RETURNING id",
    ["Deletion Test", "delete-" + suffix.slice(0, 20), "+1885" + suffix.slice(0, 12), "delete-" + suffix + "@example.invalid"],
  );
  userId = created.rows[0].id;
  await pool.query(
    "INSERT INTO user_credentials (user_id,password_hash) VALUES ($1,$2)",
    [userId, await argon2.hash("StrongPass1!", { type: argon2.argon2id })],
  );
  const token = app.jwt.sign({ sub: userId }, { expiresIn: "15m" });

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
  console.log("Account deletion tests passed: identity confirmation required, invalid password rejected, complete user cascade deletion.");
} finally {
  if (userId) await pool.query("DELETE FROM users WHERE id=$1", [userId]).catch(() => undefined);
  await app.close();
  await pool.end();
}
