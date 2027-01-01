import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import pg from "pg";

const client = new pg.Client({ connectionString: process.env.DATABASE_URL });
const suffix = randomUUID().replaceAll("-", "");
const user = (label, n) => ({
  fullName: label, username: `${label.toLowerCase()}-${suffix.slice(0,8)}`,
  phone: `+1${n}${suffix.slice(0,8)}`, email: `${label.toLowerCase()}-${suffix}@example.invalid`
});
async function rejected(sql, values, label) {
  await client.query("SAVEPOINT expected_failure");
  try { await client.query(sql, values); }
  catch { await client.query("ROLLBACK TO SAVEPOINT expected_failure"); await client.query("RELEASE SAVEPOINT expected_failure"); return; }
  await client.query("ROLLBACK TO SAVEPOINT expected_failure");
  await client.query("RELEASE SAVEPOINT expected_failure");
  assert.fail(`Expected rejection: ${label}`);
}
await client.connect();
try {
  await client.query("BEGIN");
  // The platform authority is a database-wide singleton established by the
  // preceding authority lifecycle test. Reuse it; never create a second AP.
  const authority = await client.query(
    "SELECT user_id FROM platform_authority WHERE singleton=1"
  );
  assert.equal(authority.rowCount, 1, "Exactly one platform authority must exist");
  const apId = authority.rows[0].user_id;

  const admin = user("security-admin", "2");
  const successor = user("security-successor", "3");
  const ids = [];
  for (const item of [admin, successor]) {
    const r = await client.query(
      "INSERT INTO users (full_name,username,birth_date,phone,email,sex,category,account_status,email_verified_at) VALUES ($1,$2,'1990-01-01',$3,$4,'M','GUIA_MAYOR','ACTIVE',now()) RETURNING id",
      [item.fullName,item.username,item.phone,item.email]
    );
    ids.push(r.rows[0].id);
  }
  const [adminId, successorId] = ids;
  const division=(await client.query("INSERT INTO organizations(organization_type,name,status) VALUES('DIVISION',$1,'ACTIVE') RETURNING id",[`D-${suffix}`])).rows[0].id;
  const union=(await client.query("INSERT INTO organizations(parent_organization_id,organization_type,name,status) VALUES($1,'UNION',$2,'ACTIVE') RETURNING id",[division,`U-${suffix}`])).rows[0].id;
  const appointment=(await client.query(
    "INSERT INTO administrative_appointments(user_id,organization_id,administrative_role,status,approved_by_user_id,approved_at,effective_at) VALUES($1,$2,'UNION_ADMIN','ACTIVE',$3,now(),now()) RETURNING id",
    [adminId,union,apId]
  )).rows[0].id;
  await client.query(
    "INSERT INTO administrative_permission_grants(administrator_user_id,organization_id,permission_domain,permission_mode,category_scope,granted_by_user_id) VALUES($1,$2,'PERSONAL_DATA','READ','CONQUISTADOR',$3)",
    [adminId,union,apId]
  );
  await rejected(
    "INSERT INTO administrative_permission_grants(administrator_user_id,organization_id,permission_domain,permission_mode,granted_by_user_id) VALUES($1,$2,'PERSONAL_DATA','WRITE',$3)",
    [successorId,union,apId],"recipient without active appointment"
  );
  await rejected(
    "INSERT INTO administrative_permission_grants(administrator_user_id,organization_id,permission_domain,permission_mode,granted_by_user_id) VALUES($1,$2,'PERSONAL_DATA','WRITE',$3)",
    [adminId,union,adminId],"non-platform grantor"
  );
  await rejected(
    "UPDATE administrative_permission_grants SET granted_by_user_id=NULL WHERE administrator_user_id=$1",
    [adminId],"direct grantor anonymization"
  );

  const audit=(await client.query(
    "INSERT INTO administrative_audit_events(actor_user_id,event_key,reason) VALUES($1,'TEST_ADMIN_EVENT','Test audit immutability') RETURNING id",
    [apId]
  )).rows[0].id;
  await rejected("UPDATE administrative_audit_events SET reason='tampered' WHERE id=$1",[audit],"audit update");
  await rejected("UPDATE administrative_audit_events SET actor_user_id=NULL WHERE id=$1",[audit],"direct audit identity anonymization");
  await rejected("DELETE FROM administrative_audit_events WHERE id=$1",[audit],"audit delete");

  const review=(await client.query(
    "INSERT INTO administrative_suspension_reviews(appointment_id,requested_by_user_id,request_reason) VALUES($1,$2,'Documented test reason for review') RETURNING id",
    [appointment,apId]
  )).rows[0].id;
  await rejected(
    "INSERT INTO administrative_suspension_reviews(appointment_id,requested_by_user_id,request_reason) VALUES($1,$2,'Duplicate pending test request')",
    [appointment,apId],"duplicate pending suspension review"
  );
  assert.ok(review);
  await client.query("ROLLBACK");
  console.log("Administrative security foundation tests passed: scoped AP grants, recipient validation, append-only audit, and suspension review integrity.");
} catch (error) {
  await client.query("ROLLBACK");
  throw error;
} finally { await client.end(); }
