import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import Fastify from "fastify";
import jwt from "@fastify/jwt";

process.env.JWT_SECRET ??= "ci-only-registration-route-secret-32-bytes-minimum";
const { registerAuthRoutes } = await import("../src/auth.ts");
const { registerRegistrationRoutes } = await import("../src/registration-routes.ts");
const { pool } = await import("../src/db.ts");
const app = Fastify();
const suffix = randomUUID().replaceAll("-", "");
let userId;
let applicationId;
let organizationIds = [];

try {
  await app.register(jwt, { secret: process.env.JWT_SECRET });
  app.decorate("authenticate", async () => undefined);
  await registerAuthRoutes(app);
  await registerRegistrationRoutes(app);
  await app.ready();

  const payload = {
    fullName: "End-to-End Registration Test",
    username: "e2e-" + suffix.slice(0, 20),
    birthDate: "2000-01-01",
    phone: "+1886" + suffix.slice(0, 12),
    email: "e2e-" + suffix + "@example.invalid",
    sex: "M",
    password: "StrongPass1!",
    clubsServed: ["E2E Registration Club " + suffix.slice(0, 8)],
    residenceCity: "San Juan",
    residenceRegion: "San Juan",
    country: "Puerto Rico",
  };

  const registered = await app.inject({ method: "POST", url: "/v1/auth/register", payload });
  assert.equal(registered.statusCode, 201, registered.body);
  const registration = registered.json();
  assert.equal(registration.status, "PENDING");
  assert.match(registration.statusToken, /^[0-9a-f]{64}$/);
  assert.ok(registration.applicationReference);

  const status = await app.inject({
    method: "POST",
    url: "/v1/auth/registration-status",
    payload: { applicationReference: registration.applicationReference, statusToken: registration.statusToken },
  });
  assert.equal(status.statusCode, 200);
  assert.equal(status.json().status, "PENDING");

  const duplicate = await app.inject({ method: "POST", url: "/v1/auth/register", payload });
  assert.equal(duplicate.statusCode, 409);

  const appRow = await pool.query(
    "SELECT a.user_id, d.organization_id FROM registration_applications a " +
    "LEFT JOIN registration_club_declarations d ON d.application_id=a.id WHERE a.id=$1",
    [registration.applicationReference],
  );
  userId = appRow.rows[0].user_id;
  applicationId = registration.applicationReference;
  organizationIds = appRow.rows.map(row => row.organization_id).filter(Boolean);
  const profile = await pool.query("SELECT country,city,region FROM user_profiles WHERE user_id=$1", [userId]);
  assert.equal(profile.rows[0].country, "Puerto Rico");
  assert.equal(profile.rows[0].city, "San Juan");
  assert.equal(profile.rows[0].region, "San Juan");
  const membership = await pool.query("SELECT id FROM organization_memberships WHERE user_id=$1", [userId]);
  assert.equal(membership.rowCount, 0);
  console.log("Registration API tests passed: full signup, secure status token, status lookup, duplicate rejection, and no automatic membership.");
} finally {
  if (userId) await pool.query("DELETE FROM users WHERE id=$1", [userId]).catch(() => undefined);
  if (applicationId) await pool.query("DELETE FROM registration_applications WHERE id=$1", [applicationId]).catch(() => undefined);
  if (organizationIds.length) {
    await pool.query(
      "DELETE FROM organizations o WHERE o.id=ANY($1::uuid[]) AND o.status=$2 " +
      "AND NOT EXISTS (SELECT 1 FROM registration_club_declarations d WHERE d.organization_id=o.id) " +
      "AND NOT EXISTS (SELECT 1 FROM organization_memberships m WHERE m.organization_id=o.id)",
      [organizationIds, "PROVISIONAL"],
    ).catch(() => undefined);
  }
  await app.close();
  await pool.end();
}
