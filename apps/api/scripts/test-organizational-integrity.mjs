import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import pg from "pg";

const client = new pg.Client({ connectionString: process.env.DATABASE_URL });
const suffix = randomUUID();
const email = label => `${label}-${suffix}@example.invalid`;

async function expectRejected(sql, values, label) {
  await client.query("SAVEPOINT expected_constraint_failure");
  try {
    await client.query(sql, values);
  } catch {
    await client.query("ROLLBACK TO SAVEPOINT expected_constraint_failure");
    await client.query("RELEASE SAVEPOINT expected_constraint_failure");
    return;
  }
  await client.query("ROLLBACK TO SAVEPOINT expected_constraint_failure");
  await client.query("RELEASE SAVEPOINT expected_constraint_failure");
  assert.fail(`Expected database to reject: ${label}`);
}

await client.connect();
try {
  await client.query("BEGIN");

  const conq = (await client.query(
    `INSERT INTO users (full_name, username, birth_date, phone, email, sex, category)
     VALUES ('Test Conquistador', $1, '2015-01-01', $2, $3, 'M', 'CONQUISTADOR')
     RETURNING id`,
    [`conq-${suffix}`, `+1999${suffix.replaceAll("-", "").slice(0, 10)}`, email("conq")],
  )).rows[0].id;

  const guide = (await client.query(
    `INSERT INTO users (full_name, username, birth_date, phone, email, sex, category)
     VALUES ('Test Guia Mayor', $1, '2000-01-01', $2, $3, 'F', 'GUIA_MAYOR')
     RETURNING id`,
    [`guide-${suffix}`, `+1888${suffix.replaceAll("-", "").slice(0, 10)}`, email("guide")],
  )).rows[0].id;

  const approver = (await client.query(
    `INSERT INTO users (full_name, username, birth_date, phone, email, sex, category)
     VALUES ('Test Approver', $1, '1980-01-01', $2, $3, 'M', 'GUIA_MAYOR')
     RETURNING id`,
    [`approver-${suffix}`, `+1777${suffix.replaceAll("-", "").slice(0, 10)}`, email("approver")],
  )).rows[0].id;

  const division = (await client.query(
    "INSERT INTO organizations (organization_type, name, status) VALUES ('DIVISION', $1, 'ACTIVE') RETURNING id",
    [`Division ${suffix}`],
  )).rows[0].id;
  const union = (await client.query(
    "INSERT INTO organizations (parent_organization_id, organization_type, name, status) VALUES ($1, 'UNION', $2, 'ACTIVE') RETURNING id",
    [division, `Union ${suffix}`],
  )).rows[0].id;
  const association = (await client.query(
    "INSERT INTO organizations (parent_organization_id, organization_type, name, status) VALUES ($1, 'ASSOCIATION', $2, 'ACTIVE') RETURNING id",
    [union, `Association ${suffix}`],
  )).rows[0].id;
  const zone = (await client.query(
    "INSERT INTO organizations (parent_organization_id, organization_type, name, status) VALUES ($1, 'DISTRICT_ZONE', $2, 'ACTIVE') RETURNING id",
    [association, `Zone ${suffix}`],
  )).rows[0].id;
  const club = (await client.query(
    "INSERT INTO organizations (parent_organization_id, organization_type, name, status) VALUES ($1, 'CLUB', $2, 'ACTIVE') RETURNING id",
    [zone, `Club ${suffix}`],
  )).rows[0].id;

  await expectRejected(
    "INSERT INTO organizations (parent_organization_id, organization_type, name, status) VALUES ($1, 'UNION', $2, 'ACTIVE')",
    [club, `Invalid child ${suffix}`],
    "invalid organization parent type",
  );
  await expectRejected(
    "INSERT INTO organization_memberships (user_id, organization_id, membership_type) VALUES ($1, $2, 'MEMBER')",
    [conq, zone],
    "club membership cannot reference a non-club organization",
  );

  await client.query(
    "INSERT INTO organization_memberships (user_id, organization_id, membership_type, status, started_at) VALUES ($1, $2, 'MEMBER', 'ACTIVE', now())",
    [conq, club],
  );
  await client.query(
    "INSERT INTO organization_memberships (user_id, organization_id, membership_type, status, started_at) VALUES ($1, $2, 'SERVES', 'ACTIVE', now())",
    [guide, club],
  );

  await expectRejected(
    "INSERT INTO administrative_appointments (user_id, organization_id, administrative_role) VALUES ($1, $2, 'UNION_ADMIN')",
    [guide, club],
    "administrative role must match organization level",
  );
  await expectRejected(
    "INSERT INTO administrative_appointments (user_id, organization_id, administrative_role, status) VALUES ($1, $2, 'CLUB_ADMIN', 'ACTIVE')",
    [guide, club],
    "active appointment requires approval timestamp",
  );
  await client.query(
    `INSERT INTO administrative_appointments
      (user_id, organization_id, administrative_role, status, approved_by_user_id, approved_at, effective_at)
     VALUES ($1, $2, 'CLUB_ADMIN', 'ACTIVE', $3, now(), now())`,
    [guide, club, approver],
  );

  const applicationId = (await client.query(
    `INSERT INTO registration_applications (user_id, country, status)
     VALUES ($1, 'Test Country', 'PENDING') RETURNING id`,
    [conq],
  )).rows[0].id;
  await client.query(
    "INSERT INTO registration_application_decisions (application_id, decision, decided_by_user_id, reason) VALUES ($1, 'REJECTED', $2, 'Test-only reason')",
    [applicationId, approver],
  );

  await client.query("DELETE FROM users WHERE id = $1", [approver]);
  const decision = await client.query(
    "SELECT decided_by_user_id FROM registration_application_decisions WHERE application_id = $1",
    [applicationId],
  );
  assert.equal(decision.rows[0].decided_by_user_id, null, "Deleted decision actor must be anonymized");
  const appointment = await client.query(
    "SELECT approved_by_user_id, approved_at, status FROM administrative_appointments WHERE user_id = $1",
    [guide],
  );
  assert.equal(appointment.rows[0].approved_by_user_id, null, "Deleted approver must not block account deletion");
  assert.ok(appointment.rows[0].approved_at, "Approval timestamp must remain for non-identifying audit history");
  assert.equal(appointment.rows[0].status, "ACTIVE");

  await client.query("ROLLBACK");
  console.log("Organizational integrity tests passed: hierarchy, club membership scope, appointment scope, approval metadata, and deletion-safe attribution.");
} catch (error) {
  await client.query("ROLLBACK");
  throw error;
} finally {
  await client.end();
}
