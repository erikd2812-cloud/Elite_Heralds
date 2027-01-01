import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import pg from "pg";
import { hasAdministrativeAccess } from "../src/admin-security.ts";

const client = new pg.Client({ connectionString: process.env.DATABASE_URL });
const suffix=randomUUID().replaceAll("-","");
const makeUser=async(label,n)=>{
 const r=await client.query(
  "INSERT INTO users(full_name,username,birth_date,phone,email,sex,category,account_status,email_verified_at) VALUES($1,$2,'1990-01-01',$3,$4,'M','GUIA_MAYOR','ACTIVE',now()) RETURNING id",
  [label,`${label.toLowerCase()}-${suffix.slice(0,8)}`,`+1${n}${suffix.slice(0,8)}`,`${label.toLowerCase()}-${suffix}@example.invalid`]
 ); return r.rows[0].id;
};
await client.connect();
try {
 await client.query("BEGIN");
 const authority=await client.query("SELECT user_id FROM platform_authority WHERE singleton=1");
 assert.equal(authority.rowCount,1,"The test database must contain exactly one platform authority");
 const ap=authority.rows[0].user_id, admin=await makeUser("AccessAdmin","2");
 const division=(await client.query("INSERT INTO organizations(organization_type,name,status) VALUES('DIVISION',$1,'ACTIVE') RETURNING id",[`D-${suffix}`])).rows[0].id;
 const union=(await client.query("INSERT INTO organizations(parent_organization_id,organization_type,name,status) VALUES($1,'UNION',$2,'ACTIVE') RETURNING id",[division,`U-${suffix}`])).rows[0].id;
 const association=(await client.query("INSERT INTO organizations(parent_organization_id,organization_type,name,status) VALUES($1,'ASSOCIATION',$2,'ACTIVE') RETURNING id",[union,`A-${suffix}`])).rows[0].id;
 const zone=(await client.query("INSERT INTO organizations(parent_organization_id,organization_type,name,status) VALUES($1,'DISTRICT_ZONE',$2,'ACTIVE') RETURNING id",[association,`Z-${suffix}`])).rows[0].id;
 const appointment=(await client.query(
  "INSERT INTO administrative_appointments(user_id,organization_id,administrative_role,status,approved_by_user_id,approved_at,effective_at) VALUES($1,$2,'UNION_ADMIN','ACTIVE',$3,now(),now()) RETURNING id",
  [admin,union,ap]
 )).rows[0].id;
 await client.query(
  "INSERT INTO administrative_permission_grants(administrator_user_id,organization_id,permission_domain,permission_mode,granted_by_user_id) VALUES($1,$2,'PERSONAL_DATA','READ',$3),($1,$2,'PERSONAL_DATA','WRITE',$3)",
  [admin,union,ap]
 );
 const request={actorUserId:admin,organizationId:zone,domain:"PERSONAL_DATA",mode:"READ",category:"CONQUISTADOR"};
 assert.equal(await hasAdministrativeAccess(client,request),true,"Union scope should include descendant zone");
 assert.equal(await hasAdministrativeAccess(client,{...request,mode:"WRITE"}),true,"Explicit write grant should allow mutation");
 const review=(await client.query(
  "INSERT INTO administrative_suspension_reviews(appointment_id,requested_by_user_id,request_reason) VALUES($1,$2,'Test preventive suspension request') RETURNING id",
  [appointment,ap]
 )).rows[0].id;
 assert.ok(review);
 assert.equal(await hasAdministrativeAccess(client,{...request,mode:"READ"}),true,"Pending review must preserve read access");
 assert.equal(await hasAdministrativeAccess(client,{...request,mode:"WRITE"}),false,"Pending review must block write access");
 await client.query("UPDATE administrative_suspension_reviews SET status='REJECTED',decided_by_user_id=$2,decision_reason='Test review rejected safely',decided_at=now() WHERE id=$1",[review,ap]);
 assert.equal(await hasAdministrativeAccess(client,{...request,mode:"WRITE"}),true,"Rejected review must restore write access");
 await client.query("UPDATE administrative_permission_grants SET revoked_at=now(),revoked_by_user_id=$2,revocation_reason='Test permission revocation reason' WHERE administrator_user_id=$1 AND permission_mode='WRITE'",[admin,ap]);
 assert.equal(await hasAdministrativeAccess(client,{...request,mode:"WRITE"}),false,"Revoked permission must deny mutation");
 await client.query("ROLLBACK");
 console.log("Administrative authorization tests passed: hierarchical scope, explicit read/write grants, preventive write lock, restoration, and revocation.");
} catch(error) { await client.query("ROLLBACK"); throw error; }
finally { await client.end(); }
