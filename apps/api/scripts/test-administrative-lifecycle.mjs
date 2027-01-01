import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import pg from "pg";
import { hasAdministrativeAccess } from "../src/admin-security.ts";

const client = new pg.Client({ connectionString: process.env.DATABASE_URL });
const suffix = randomUUID().replaceAll("-", "");
const makeUser = async (label, n) => {
  const result = await client.query(
    "INSERT INTO users(full_name,username,birth_date,phone,email,sex,category,account_status,email_verified_at) VALUES($1,$2,'1990-01-01',$3,$4,'M','GUIA_MAYOR','ACTIVE',now()) RETURNING id",
    [label, `${label.toLowerCase()}-${suffix.slice(0,8)}`, `+1${n}${suffix.slice(0,8)}`, `${label.toLowerCase()}-${suffix}@example.invalid`],
  );
  return result.rows[0].id;
};
async function rejected(sql, values, label) {
  await client.query("SAVEPOINT expected_failure");
  try { await client.query(sql, values); }
  catch {
    await client.query("ROLLBACK TO SAVEPOINT expected_failure");
    await client.query("RELEASE SAVEPOINT expected_failure");
    return;
  }
  await client.query("ROLLBACK TO SAVEPOINT expected_failure");
  await client.query("RELEASE SAVEPOINT expected_failure");
  assert.fail(`Expected rejection: ${label}`);
}

await client.connect();
try {
  await client.query("BEGIN");
  const authority = await client.query("SELECT user_id FROM platform_authority WHERE singleton=1");
  assert.equal(authority.rowCount, 1, "Exactly one platform authority must exist");
  const apId = authority.rows[0].user_id;
  const adminId = await makeUser("LifecycleAdmin", "4");
  const superiorId = await makeUser("LifecycleSuperior", "7");
  const candidateId = await makeUser("LifecycleCandidate", "5");

  const division = (await client.query(
    "INSERT INTO organizations(organization_type,name,status) VALUES('DIVISION',$1,'ACTIVE') RETURNING id",
    [`D-${suffix}`],
  )).rows[0].id;
  const union = (await client.query(
    "INSERT INTO organizations(parent_organization_id,organization_type,name,status) VALUES($1,'UNION',$2,'ACTIVE') RETURNING id",
    [division,`U-${suffix}`],
  )).rows[0].id;
  const association = (await client.query(
    "INSERT INTO organizations(parent_organization_id,organization_type,name,status) VALUES($1,'ASSOCIATION',$2,'ACTIVE') RETURNING id",
    [union,`A-${suffix}`],
  )).rows[0].id;
  const zone = (await client.query(
    "INSERT INTO organizations(parent_organization_id,organization_type,name,status) VALUES($1,'DISTRICT_ZONE',$2,'ACTIVE') RETURNING id",
    [association,`Z-${suffix}`],
  )).rows[0].id;

  const superiorAppointment = (await client.query(
    "INSERT INTO administrative_appointments(user_id,organization_id,administrative_role,status,approved_by_user_id,approved_at,effective_at) VALUES($1,$2,'DIVISION_ADMIN','ACTIVE',$3,now(),now()) RETURNING id",
    [superiorId,division,apId],
  )).rows[0].id;
  const appointment = (await client.query(
    "INSERT INTO administrative_appointments(user_id,organization_id,administrative_role,status,approved_by_user_id,approved_at,effective_at) VALUES($1,$2,'UNION_ADMIN','ACTIVE',$3,now(),now()) RETURNING id",
    [adminId,union,apId],
  )).rows[0].id;
  await client.query(
    "INSERT INTO administrative_permission_grants(administrator_user_id,organization_id,permission_domain,permission_mode,granted_by_user_id) VALUES($1,$2,'ADMINISTRATION','READ',$3),($1,$2,'ADMINISTRATION','WRITE',$3)",
    [adminId,union,apId],
  );
  const access = { actorUserId:adminId, organizationId:zone, domain:"ADMINISTRATION", mode:"READ" };
  assert.equal(await hasAdministrativeAccess(client,access),true,"A grant must extend to descendant organizations");
  assert.equal(await hasAdministrativeAccess(client,{...access,mode:"WRITE"}),true,"An explicit write grant must allow mutations");

  const review = (await client.query(
    "INSERT INTO administrative_suspension_reviews(appointment_id,requested_by_user_id,request_reason) VALUES($1,$2,'Lifecycle preventive suspension request') RETURNING id",
    [appointment,apId],
  )).rows[0].id;
  assert.equal(await hasAdministrativeAccess(client,access),true,"Pending suspension preserves read access");
  assert.equal(await hasAdministrativeAccess(client,{...access,mode:"WRITE"}),false,"Pending suspension blocks writes immediately");
  await client.query(
    "UPDATE administrative_suspension_reviews SET status='APPROVED',decided_by_user_id=$2,decision_reason='Approved after administrative review',decided_at=now() WHERE id=$1",
    [review,apId],
  );
  await client.query("UPDATE administrative_appointments SET status='SUSPENDED' WHERE id=$1",[appointment]);
  assert.equal(await hasAdministrativeAccess(client,access),false,"Suspended appointment must lose all administrative access");

  await client.query("UPDATE administrative_appointments SET status='IN_REVIEW' WHERE id=$1",[appointment]);
  assert.equal(await hasAdministrativeAccess(client,access),false,"Appointment under review must not regain permissions");
  await client.query(
    "INSERT INTO administrative_acting_delegations(suspended_appointment_id,acting_user_id,acting_appointment_id,organization_id,reason) VALUES($1,$2,$3,$4,'Superior temporarily assumes reviewed administrative functions')",
    [appointment,superiorId,superiorAppointment,union],
  );
  const actingAccess={actorUserId:superiorId,organizationId:zone,domain:"ADMINISTRATION",mode:"WRITE"};
  assert.equal(await hasAdministrativeAccess(client,actingAccess),true,"Immediate superior must temporarily inherit reviewed functions");
  const removal = (await client.query(
    "INSERT INTO administrative_appointment_removal_requests(appointment_id,requested_by_user_id,request_reason) VALUES($1,$2,'Lifecycle removal request after review') RETURNING id",
    [appointment,apId],
  )).rows[0].id;
  await rejected(
    "INSERT INTO administrative_appointment_removal_requests(appointment_id,requested_by_user_id,request_reason) VALUES($1,$2,'Duplicate pending removal request')",
    [appointment,apId],"duplicate pending appointment removal",
  );
  await client.query(
    "UPDATE administrative_appointment_removal_requests SET status='APPROVED',decided_by_user_id=$2,decision_reason='Removal approved by platform authority',decided_at=now() WHERE id=$1",
    [removal,apId],
  );
  await client.query("UPDATE administrative_appointments SET status='ENDED',ended_at=now() WHERE id=$1",[appointment]);
  await client.query("UPDATE administrative_acting_delegations SET status='ENDED',ended_at=now() WHERE suspended_appointment_id=$1",[appointment]);
  assert.equal(await hasAdministrativeAccess(client,access),false,"Ended appointment must remain unauthorized");
  assert.equal(await hasAdministrativeAccess(client,actingAccess),false,"Acting authority must end with the reviewed appointment");

  const pendingUser = await makeUser("PendingCandidate","6");
  const pending = await client.query(
    "INSERT INTO administrative_appointments(user_id,organization_id,administrative_role,status,proposed_by_user_id) VALUES($1,$2,'DISTRICT_ZONE_ADMIN','PENDING_APPROVAL',$3) RETURNING id",
    [pendingUser,zone,apId],
  );
  assert.ok(pending.rows[0].id);
  await rejected(
    "INSERT INTO administrative_appointments(user_id,organization_id,administrative_role,status,proposed_by_user_id) VALUES($1,$2,'DISTRICT_ZONE_ADMIN','PENDING_APPROVAL',$3)",
    [pendingUser,zone,apId],"duplicate pending appointment for same user",
  );

  await client.query("ROLLBACK");
  console.log("Administrative lifecycle tests passed: hierarchical permissions, immediate suspension lock, suspended/review/ended access denial, removal workflow, and pending appointment uniqueness.");
} catch (error) {
  await client.query("ROLLBACK");
  throw error;
} finally {
  await client.end();
}
