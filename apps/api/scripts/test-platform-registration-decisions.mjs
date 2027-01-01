import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import argon2 from "argon2";
import Fastify from "fastify";
import jwt from "@fastify/jwt";

process.env.JWT_SECRET ??= "ci-only-registration-route-secret-32-bytes-minimum";
process.env.OUTBOX_ENCRYPTION_KEY = Buffer.alloc(32, 9).toString("base64");
const { registerPlatformAdminRoutes } = await import("../src/platform-admin-routes.ts");
const { registerAuthActionRoutes } = await import("../src/auth-action-routes.ts");
const { registerAuthRoutes } = await import("../src/auth.ts");
const { registerRegistrationRoutes } = await import("../src/registration-routes.ts");
const { decryptOutboxPayload } = await import("../src/auth-actions.ts");
const { pool } = await import("../src/db.ts");
const app = Fastify();
const suffix = randomUUID().replaceAll("-", "");
const userIds = [];
const applicationIds = [];
const organizationIds = [];
const outboxIds = [];
let successorId;

async function createUser(index, status = "PENDING", category = "GUIA_MAYOR", fullName = "Decision Test " + index) {
  const result = await pool.query(
    "INSERT INTO users (full_name,username,birth_date,phone,email,sex,category,account_status,email_verified_at) " +
    "VALUES ($1,$2,'1990-01-01',$3,$4,'M',$5,$6,CASE WHEN $6::varchar='ACTIVE' THEN now() ELSE NULL::timestamptz END) RETURNING id,email",
    [fullName, "decision-" + index + "-" + suffix.slice(0, 8),
     "+1881" + index + suffix.slice(0, 8), "decision-" + index + "-" + suffix + "@example.invalid", category, status],
  );
  userIds.push(result.rows[0].id);
  await pool.query(
    "INSERT INTO user_credentials (user_id,password_hash) VALUES ($1,$2)",
    [result.rows[0].id, await argon2.hash("StrongPass1!", { type: argon2.argon2id })],
  );
  return result.rows[0];
}

try {
  await app.register(jwt, { secret: process.env.JWT_SECRET });
  app.decorate("authenticate", async (request, reply) => {
    try {
      await request.jwtVerify();
      const active = await pool.query("SELECT id FROM users WHERE id=$1 AND account_status='ACTIVE'", [request.user.sub]);
      if (!active.rowCount) await reply.code(401).send({ message: "Autenticación requerida." });
    } catch {
      await reply.code(401).send({ message: "Autenticación requerida." });
    }
  });
  await registerPlatformAdminRoutes(app);
  await registerAuthActionRoutes(app);
  await registerAuthRoutes(app);
  await registerRegistrationRoutes(app);
  await app.ready();

  const admin = await createUser(1, "ACTIVE");
  await pool.query("INSERT INTO platform_authority (singleton,user_id) VALUES (1,$1)", [admin.id]);
  const token = app.jwt.sign({ sub: admin.id }, { expiresIn: "15m" });

  const division = await pool.query("INSERT INTO organizations (organization_type,name,status) VALUES ('DIVISION',$1,'ACTIVE') RETURNING id", ["Decision Division " + suffix.slice(0, 6)]);
  const union = await pool.query("INSERT INTO organizations (parent_organization_id,organization_type,name,status) VALUES ($1,'UNION',$2,'ACTIVE') RETURNING id", [division.rows[0].id, "Decision Union " + suffix.slice(0, 6)]);
  const association = await pool.query("INSERT INTO organizations (parent_organization_id,organization_type,name,status) VALUES ($1,'ASSOCIATION',$2,'ACTIVE') RETURNING id", [union.rows[0].id, "Decision Association " + suffix.slice(0, 6)]);
  const zone = await pool.query("INSERT INTO organizations (parent_organization_id,organization_type,name,status,city,region) VALUES ($1,'DISTRICT_ZONE',$2,'ACTIVE','San Juan','San Juan') RETURNING id", [association.rows[0].id, "Decision Zone " + suffix.slice(0, 6)]);
  const club = await pool.query("INSERT INTO organizations (parent_organization_id,organization_type,name,status,country,city) VALUES ($1,'CLUB',$2,'ACTIVE','Puerto Rico','San Juan') RETURNING id", [zone.rows[0].id, "Decision Club " + suffix.slice(0, 6)]);
  organizationIds.push(division.rows[0].id, union.rows[0].id, association.rows[0].id, zone.rows[0].id, club.rows[0].id);

  const applicant = await createUser(2);
  const application = await pool.query(
    "INSERT INTO registration_applications (user_id,country,residence_city,residence_region,status) VALUES ($1,'Puerto Rico','San Juan','San Juan','PENDING') RETURNING id",
    [applicant.id],
  );
  applicationIds.push(application.rows[0].id);
  const declaration = await pool.query(
    "INSERT INTO registration_club_declarations (application_id,declared_club_name,organization_id,resolution_status) VALUES ($1,$2,$3,'CANDIDATE_EXISTING') RETURNING id",
    [application.rows[0].id, "Decision Club " + suffix.slice(0, 6), club.rows[0].id],
  );
  const statusToken = randomUUID().replaceAll("-", "") + randomUUID().replaceAll("-", "");
  await pool.query(
    "INSERT INTO registration_status_tokens (application_id,token_hash,expires_at) VALUES ($1,$2,NULL)",
    [application.rows[0].id, createHash("sha256").update(statusToken).digest("hex")],
  );

  const approved = await app.inject({
    method: "POST",
    url: "/v1/admin/registration-applications/" + application.rows[0].id + "/decision",
    headers: { authorization: "Bearer " + token },
    payload: { decision: "APPROVED" },
  });
  assert.equal(approved.statusCode, 200, approved.body);
  assert.equal(approved.json().status, "APPROVED_PENDING_EMAIL_VERIFICATION");
  outboxIds.push(approved.json().deliveryReference);

  const membership = await pool.query(
    "SELECT membership_type,status FROM organization_memberships WHERE user_id=$1 AND organization_id=$2",
    [applicant.id, club.rows[0].id],
  );
  assert.equal(membership.rowCount, 1);
  assert.equal(membership.rows[0].membership_type, "SERVES");
  assert.equal(membership.rows[0].status, "ACTIVE");

  const outbox = await pool.query(
    "SELECT payload_ciphertext,payload_nonce,payload_auth_tag FROM notification_outbox WHERE id=$1",
    [approved.json().deliveryReference],
  );
  const message = decryptOutboxPayload({
    ciphertext: outbox.rows[0].payload_ciphertext,
    nonce: outbox.rows[0].payload_nonce,
    authTag: outbox.rows[0].payload_auth_tag,
  });
  assert.equal(message.recipient, applicant.email);
  assert.match(message.token, /^[0-9a-f]{64}$/);

  const verified = await app.inject({
    method: "POST",
    url: "/v1/auth/email/verify",
    payload: { token: message.token },
  });
  assert.equal(verified.statusCode, 200);
  const activated = await pool.query("SELECT account_status,email_verified_at FROM users WHERE id=$1", [applicant.id]);
  assert.equal(activated.rows[0].account_status, "ACTIVE");
  assert.ok(activated.rows[0].email_verified_at);

  const rejectedUser = await createUser(3);
  const rejectedApplication = await pool.query(
    "INSERT INTO registration_applications (user_id,country,status) VALUES ($1,'Puerto Rico','PENDING') RETURNING id",
    [rejectedUser.id],
  );
  applicationIds.push(rejectedApplication.rows[0].id);
  const rejected = await app.inject({
    method: "POST",
    url: "/v1/admin/registration-applications/" + rejectedApplication.rows[0].id + "/decision",
    headers: { authorization: "Bearer " + token },
    payload: { decision: "REJECTED", reason: "La solicitud no cumple los requisitos de validación." },
  });
  assert.equal(rejected.statusCode, 200);
  outboxIds.push(rejected.json().deliveryReference);
  const rejectedState = await pool.query(
    "SELECT status,rejected_at,purge_after FROM registration_applications WHERE id=$1",
    [rejectedApplication.rows[0].id],
  );
  assert.equal(rejectedState.rows[0].status, "REJECTED");
  assert.equal(Math.round((rejectedState.rows[0].purge_after - rejectedState.rows[0].rejected_at) / 3_600_000), 72);

  const provisionalClub = await pool.query(
    "INSERT INTO organizations (organization_type,name,country,city,status) VALUES ('CLUB',$1,'Puerto Rico','San Juan','PROVISIONAL') RETURNING id",
    ["Validated Provisional Club " + suffix.slice(0, 6)],
  );
  organizationIds.push(provisionalClub.rows[0].id);
  const provisionalApplicant = await createUser(10);
  const provisionalApplication = await pool.query(
    "INSERT INTO registration_applications (user_id,country,residence_city,residence_region,status) VALUES ($1,'Puerto Rico','San Juan','San Juan','PENDING') RETURNING id",
    [provisionalApplicant.id],
  );
  applicationIds.push(provisionalApplication.rows[0].id);
  await pool.query(
    "INSERT INTO registration_club_declarations (application_id,declared_club_name,organization_id,resolution_status) VALUES ($1,$2,$3,'PROVISIONAL_CREATED')",
    [provisionalApplication.rows[0].id, "Validated Provisional Club " + suffix.slice(0, 6), provisionalClub.rows[0].id],
  );
  const validatedClub = await app.inject({
    method: "POST",
    url: "/v1/admin/organizations/" + provisionalClub.rows[0].id + "/validate-club",
    headers: { authorization: "Bearer " + token },
    payload: { parentDistrictZoneId: zone.rows[0].id, city: "San Juan", region: "San Juan" },
  });
  assert.equal(validatedClub.statusCode, 200, validatedClub.body);
  const activeProvisional = await pool.query("SELECT status,parent_organization_id FROM organizations WHERE id=$1", [provisionalClub.rows[0].id]);
  assert.equal(activeProvisional.rows[0].status, "ACTIVE");
  assert.equal(activeProvisional.rows[0].parent_organization_id, zone.rows[0].id);
  const provisionalApproved = await app.inject({
    method: "POST",
    url: "/v1/admin/registration-applications/" + provisionalApplication.rows[0].id + "/decision",
    headers: { authorization: "Bearer " + token },
    payload: { decision: "APPROVED" },
  });
  assert.equal(provisionalApproved.statusCode, 200, provisionalApproved.body);
  outboxIds.push(provisionalApproved.json().deliveryReference);

  const zoneAdmin = await createUser(4, "ACTIVE");
  await pool.query(
    "INSERT INTO administrative_appointments (user_id,organization_id,administrative_role,status,approved_by_user_id,approved_at) " +
    "VALUES ($1,$2,'DISTRICT_ZONE_ADMIN','ACTIVE',$3,now())",
    [zoneAdmin.id, zone.rows[0].id, admin.id],
  );
  await pool.query(
    "INSERT INTO administrative_permission_grants(administrator_user_id,organization_id,permission_domain,permission_mode,category_scope,granted_by_user_id) VALUES($1,$2,'ADMINISTRATION','WRITE','GUIA_MAYOR',$3),($1,$2,'ADMINISTRATION','WRITE','CONQUISTADOR',$3)",
    [zoneAdmin.id,zone.rows[0].id,admin.id],
  );
  const zoneToken = app.jwt.sign({ sub: zoneAdmin.id }, { expiresIn: "15m" });
  const zoneApplicant = await createUser(5);
  const zoneApplication = await pool.query(
    "INSERT INTO registration_applications (user_id,country,residence_city,residence_region,status) VALUES ($1,'Puerto Rico','San Juan','San Juan','PENDING') RETURNING id",
    [zoneApplicant.id],
  );
  applicationIds.push(zoneApplication.rows[0].id);
  await pool.query(
    "INSERT INTO registration_club_declarations (application_id,declared_club_name,organization_id,resolution_status) VALUES ($1,$2,$3,'CANDIDATE_EXISTING')",
    [zoneApplication.rows[0].id, "Decision Club " + suffix.slice(0, 6), club.rows[0].id],
  );
  const zoneApproved = await app.inject({
    method: "POST",
    url: "/v1/admin/registration-applications/" + zoneApplication.rows[0].id + "/decision",
    headers: { authorization: "Bearer " + zoneToken },
    payload: { decision: "APPROVED" },
  });
  assert.equal(zoneApproved.statusCode, 200, zoneApproved.body);
  outboxIds.push(zoneApproved.json().deliveryReference);

  const clubAdmin = await createUser(6, "ACTIVE");
  await pool.query(
    "INSERT INTO administrative_appointments (user_id,organization_id,administrative_role,status,approved_by_user_id,approved_at) " +
    "VALUES ($1,$2,'CLUB_ADMIN','ACTIVE',$3,now())",
    [clubAdmin.id, club.rows[0].id, admin.id],
  );
  await pool.query(
    "INSERT INTO administrative_permission_grants(administrator_user_id,organization_id,permission_domain,permission_mode,category_scope,granted_by_user_id) VALUES($1,$2,'ADMINISTRATION','WRITE','CONQUISTADOR',$3)",
    [clubAdmin.id,club.rows[0].id,admin.id],
  );
  const clubAdminToken = app.jwt.sign({ sub: clubAdmin.id }, { expiresIn: "15m" });
  const conquistador = await createUser(7, "PENDING", "CONQUISTADOR", "Conquistador Decision Test");
  await pool.query("UPDATE users SET birth_date=(CURRENT_DATE-INTERVAL '12 years')::date WHERE id=$1", [conquistador.id]);
  const conquistadorApplication = await pool.query(
    "INSERT INTO registration_applications (user_id,declared_club_name,declared_club_location,country,status) " +
    "VALUES ($1,$2,'San Juan','Puerto Rico','PENDING') RETURNING id",
    [conquistador.id, "Decision Club " + suffix.slice(0, 6)],
  );
  applicationIds.push(conquistadorApplication.rows[0].id);
  await pool.query(
    "INSERT INTO registration_club_declarations (application_id,declared_club_name,declared_club_location,organization_id,resolution_status) " +
    "VALUES ($1,$2,'San Juan',$3,'CANDIDATE_EXISTING')",
    [conquistadorApplication.rows[0].id, "Decision Club " + suffix.slice(0, 6), club.rows[0].id],
  );
  const clubApproved = await app.inject({
    method: "POST",
    url: "/v1/admin/registration-applications/" + conquistadorApplication.rows[0].id + "/decision",
    headers: { authorization: "Bearer " + clubAdminToken },
    payload: { decision: "APPROVED" },
  });
  assert.equal(clubApproved.statusCode, 200, clubApproved.body);
  outboxIds.push(clubApproved.json().deliveryReference);
  const member = await pool.query(
    "SELECT membership_type FROM organization_memberships WHERE user_id=$1 AND organization_id=$2",
    [conquistador.id, club.rows[0].id],
  );
  assert.equal(member.rows[0].membership_type, "MEMBER");

  const fallbackClub = await pool.query(
    "INSERT INTO organizations (parent_organization_id,organization_type,name,status,country,city) " +
    "VALUES ($1,'CLUB',$2,'ACTIVE','Puerto Rico','San Juan') RETURNING id",
    [zone.rows[0].id, "Fallback Club " + suffix.slice(0, 6)],
  );
  organizationIds.push(fallbackClub.rows[0].id);
  const fallbackConquistador = await createUser(8, "PENDING", "CONQUISTADOR", "Fallback Conquistador");
  await pool.query("UPDATE users SET birth_date=(CURRENT_DATE-INTERVAL '13 years')::date WHERE id=$1", [fallbackConquistador.id]);
  const fallbackApplication = await pool.query(
    "INSERT INTO registration_applications (user_id,declared_club_name,declared_club_location,country,status) " +
    "VALUES ($1,$2,'San Juan','Puerto Rico','PENDING') RETURNING id",
    [fallbackConquistador.id, "Fallback Club " + suffix.slice(0, 6)],
  );
  applicationIds.push(fallbackApplication.rows[0].id);
  await pool.query(
    "INSERT INTO registration_club_declarations (application_id,declared_club_name,declared_club_location,organization_id,resolution_status) " +
    "VALUES ($1,$2,'San Juan',$3,'CANDIDATE_EXISTING')",
    [fallbackApplication.rows[0].id, "Fallback Club " + suffix.slice(0, 6), fallbackClub.rows[0].id],
  );
  const fallbackApproved = await app.inject({
    method: "POST",
    url: "/v1/admin/registration-applications/" + fallbackApplication.rows[0].id + "/decision",
    headers: { authorization: "Bearer " + zoneToken },
    payload: { decision: "APPROVED" },
  });
  assert.equal(fallbackApproved.statusCode, 200, fallbackApproved.body);
  outboxIds.push(fallbackApproved.json().deliveryReference);


  const blockedAdminDeletion = await app.inject({
    method: "DELETE",
    url: "/v1/auth/me",
    headers: { authorization: "Bearer " + token },
    payload: { confirmation: "ELIMINAR MI CUENTA", password: "StrongPass1!" },
  });
  assert.equal(blockedAdminDeletion.statusCode, 409);

  const successor = await createUser(9, "ACTIVE");
  successorId = successor.id;
  const transferred = await app.inject({
    method: "POST",
    url: "/v1/admin/platform-authority/transfer",
    headers: { authorization: "Bearer " + token },
    payload: { newAdministratorUserId: successor.id, reason: "Transferencia de responsabilidad institucional aprobada." },
  });
  assert.equal(transferred.statusCode, 200, transferred.body);
  outboxIds.push(transferred.json().deliveryReference);
  const currentAuthority = await pool.query("SELECT user_id FROM platform_authority WHERE singleton=1");
  assert.equal(currentAuthority.rows[0].user_id, successor.id);
  const history = await pool.query(
    "SELECT previous_user_id,new_user_id,reason FROM platform_authority_history WHERE previous_user_id=$1 AND new_user_id=$2",
    [admin.id, successor.id],
  );
  assert.equal(history.rowCount, 1);

  const oldAdminDeleted = await app.inject({
    method: "DELETE",
    url: "/v1/auth/me",
    headers: { authorization: "Bearer " + token },
    payload: { confirmation: "ELIMINAR MI CUENTA", password: "StrongPass1!" },
  });
  assert.equal(oldAdminDeleted.statusCode, 204, oldAdminDeleted.body);
  const oldAdmin = await pool.query("SELECT id FROM users WHERE id=$1", [admin.id]);
  assert.equal(oldAdmin.rowCount, 0);

  console.log("Platform decision tests passed: AP, Zone and Club authority paths, fallback approval, membership assignment, email verification, rejection, and AP transfer.");
} finally {
  if (outboxIds.length) await pool.query("DELETE FROM notification_outbox WHERE id=ANY($1::uuid[])", [outboxIds]).catch(() => undefined);
  if (userIds.length) await pool.query("DELETE FROM platform_authority_history WHERE previous_user_id=ANY($1::uuid[]) OR new_user_id=ANY($1::uuid[]) OR transferred_by_user_id=ANY($1::uuid[])", [userIds]).catch(() => undefined);
  if (applicationIds.length) await pool.query("DELETE FROM registration_applications WHERE id=ANY($1::uuid[])", [applicationIds]).catch(() => undefined);
  const disposableUserIds = userIds.filter(id => id !== successorId);
  if (disposableUserIds.length) await pool.query("DELETE FROM administrative_appointments WHERE user_id=ANY($1::uuid[])", [disposableUserIds]).catch(() => undefined);
  if (disposableUserIds.length) await pool.query("DELETE FROM users WHERE id=ANY($1::uuid[])", [disposableUserIds]).catch(() => undefined);
  for (const organizationId of [...organizationIds].reverse()) {
    await pool.query("DELETE FROM organizations WHERE id=$1", [organizationId]).catch(() => undefined);
  }
  await app.close();
  await pool.end();
}
