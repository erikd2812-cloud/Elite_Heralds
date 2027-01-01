import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import pg from "pg";
import { resolveClubDeclaration } from "../src/registration-organizations.ts";

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 5 });
const suffix = randomUUID();
const userIds = [];
const applicationIds = [];
const organizationIds = [];

async function createApplication(client, index) {
  const user = await client.query(
    `INSERT INTO users (full_name, username, birth_date, phone, email, sex, category)
     VALUES ($1, $2, '1990-01-01', $3, $4, 'M', 'GUIA_MAYOR')
     RETURNING id`,
    [
      `Registration Test ${index}`,
      `reg-${index}-${suffix.replaceAll("-", "").slice(0, 10)}`,
      `+1888${index}${suffix.replaceAll("-", "").slice(0, 8)}`,
      `reg-${index}-${suffix}@example.invalid`,
    ],
  );
  const userId = user.rows[0].id;
  userIds.push(userId);
  const application = await client.query(
    "INSERT INTO registration_applications (user_id, country, status) VALUES ($1, 'Puerto Rico', 'PENDING') RETURNING id",
    [userId],
  );
  const applicationId = application.rows[0].id;
  applicationIds.push(applicationId);
  return applicationId;
}

async function resolveInTransaction(applicationId, name, country, city) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await resolveClubDeclaration(client, applicationId, name, country, city);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

const setup = await pool.connect();
let setupTransactionOpen = false;
try {
  await setup.query("BEGIN");
  setupTransactionOpen = true;
  const app1 = await createApplication(setup, 1);
  const app2 = await createApplication(setup, 2);
  const app3 = await createApplication(setup, 3);
  const app4 = await createApplication(setup, 4);
  const concurrentApp1 = await createApplication(setup, 5);
  const concurrentApp2 = await createApplication(setup, 6);
  await setup.query("COMMIT");
  setupTransactionOpen = false;

  const first = await resolveInTransaction(app1, "North Star", "Puerto Rico", "Bayamón");
  assert.equal(first.resolutionStatus, "PROVISIONAL_CREATED");
  assert.ok(first.organizationId);
  organizationIds.push(first.organizationId);

  const noLocation = await resolveInTransaction(app2, "north star", "PUERTO RICO", null);
  assert.equal(noLocation.resolutionStatus, "CANDIDATE_PROVISIONAL");
  assert.equal(noLocation.organizationId, first.organizationId);

  const secondLocation = await resolveInTransaction(app3, "North Star", "Puerto Rico", "Ponce");
  assert.equal(secondLocation.resolutionStatus, "PROVISIONAL_CREATED");
  assert.ok(secondLocation.organizationId);
  assert.notEqual(secondLocation.organizationId, first.organizationId);
  organizationIds.push(secondLocation.organizationId);

  const ambiguous = await resolveInTransaction(app4, "North Star", "Puerto Rico", null);
  assert.equal(ambiguous.resolutionStatus, "AMBIGUOUS");
  assert.equal(ambiguous.organizationId, null);

  const [concurrentA, concurrentB] = await Promise.all([
    resolveInTransaction(concurrentApp1, "Harbor Light", "Puerto Rico", "San Juan"),
    resolveInTransaction(concurrentApp2, "Harbor Light", "Puerto Rico", "San Juan"),
  ]);
  assert.ok(concurrentA.organizationId);
  assert.equal(concurrentA.organizationId, concurrentB.organizationId);
  assert.deepEqual(
    [concurrentA.resolutionStatus, concurrentB.resolutionStatus].sort(),
    ["CANDIDATE_PROVISIONAL", "PROVISIONAL_CREATED"].sort(),
  );
  organizationIds.push(concurrentA.organizationId);

  const declarations = await pool.query(
    `SELECT resolution_status, organization_id
       FROM registration_club_declarations
      WHERE application_id = ANY($1::uuid[])
      ORDER BY created_at, id`,
    [applicationIds],
  );
  assert.equal(declarations.rowCount, 6);
  const memberships = await pool.query(
    "SELECT count(*)::int AS count FROM organization_memberships WHERE user_id = ANY($1::uuid[])",
    [userIds],
  );
  assert.equal(memberships.rows[0].count, 0, "A declaration must never grant club membership");

  console.log("Registration organization tests passed: provisional creation, normalized matching, location disambiguation, ambiguity handling, concurrent deduplication, and no automatic membership.");
} finally {
  if (setupTransactionOpen) await setup.query("ROLLBACK").catch(() => undefined);
  setup.release();
  if (applicationIds.length) {
    await pool.query("DELETE FROM registration_applications WHERE id = ANY($1::uuid[])", [applicationIds]);
  }
  if (organizationIds.length) {
    await pool.query("DELETE FROM organizations WHERE id = ANY($1::uuid[])", [organizationIds]);
  }
  if (userIds.length) {
    await pool.query("DELETE FROM users WHERE id = ANY($1::uuid[])", [userIds]);
  }
  await pool.end();
}
