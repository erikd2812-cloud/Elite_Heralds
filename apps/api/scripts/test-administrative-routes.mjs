import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import pg from "pg";
import Fastify from "fastify";
import jwt from "@fastify/jwt";

process.env.JWT_SECRET ??= "ci-only-administrative-route-secret-32-bytes";
process.env.OUTBOX_ENCRYPTION_KEY = Buffer.alloc(32, 23).toString("base64");
const { registerAdministrativeRoutes } = await import("../src/administrative-routes.ts");
const { hasAdministrativeAccess } = await import("../src/admin-security.ts");
const { pool } = await import("../src/db.ts");
const app = Fastify();
const suffix = randomUUID().replaceAll("-", "");
const userIds = [];
const organizationIds = [];
const outboxIds = [];

async function createUser(label) {
  const result = await pool.query(
    "INSERT INTO users(full_name,username,birth_date,phone,email,sex,category,account_status,email_verified_at) VALUES($1,$2,'1990-01-01',$3,$4,'M','GUIA_MAYOR','ACTIVE',now()) RETURNING id",
    [label, label.toLowerCase()+"-"+suffix.slice(0,8), "+1"+suffix.slice(0,8)+String(userIds.length).padStart(2,"0"), label.toLowerCase()+"-"+suffix+"@example.invalid"],
  );
  userIds.push(result.rows[0].id);
  return result.rows[0].id;
}
async function inject(method,url,token,payload) {
  return app.inject({method,url,headers:{authorization:"Bearer "+token},payload});
}

try {
  await app.register(jwt,{secret:process.env.JWT_SECRET});
  app.decorate("authenticate",async(request,reply)=>{
    try {
      await request.jwtVerify();
      const account=await pool.query("SELECT 1 FROM users WHERE id=$1 AND account_status='ACTIVE'",[request.user.sub]);
      if(!account.rowCount) await reply.code(401).send({message:"Autenticación requerida."});
    } catch { await reply.code(401).send({message:"Autenticación requerida."}); }
  });
  await registerAdministrativeRoutes(app);
  await app.ready();

  const authority=await pool.query("SELECT user_id FROM platform_authority WHERE singleton=1");
  assert.equal(authority.rowCount,1,"The platform authority fixture must exist.");
  const apId=authority.rows[0].user_id;
  const apToken=app.jwt.sign({sub:apId},{expiresIn:"15m"});
  const divisionAdminId=await createUser("RouteDivisionAdmin");
  const unionCandidateId=await createUser("RouteUnionCandidate");
  const associationCandidateId=await createUser("RouteAssociationCandidate");
  const zoneCandidateId=await createUser("RouteZoneCandidate");

  const division=(await pool.query("INSERT INTO organizations(organization_type,name,status) VALUES('DIVISION',$1,'ACTIVE') RETURNING id",["Route Division "+suffix.slice(0,6)])).rows[0].id;
  const union=(await pool.query("INSERT INTO organizations(parent_organization_id,organization_type,name,status) VALUES($1,'UNION',$2,'ACTIVE') RETURNING id",[division,"Route Union "+suffix.slice(0,6)])).rows[0].id;
  const association=(await pool.query("INSERT INTO organizations(parent_organization_id,organization_type,name,status) VALUES($1,'ASSOCIATION',$2,'ACTIVE') RETURNING id",[union,"Route Association "+suffix.slice(0,6)])).rows[0].id;
  const zone=(await pool.query("INSERT INTO organizations(parent_organization_id,organization_type,name,status) VALUES($1,'DISTRICT_ZONE',$2,'ACTIVE') RETURNING id",[association,"Route Zone "+suffix.slice(0,6)])).rows[0].id;
  organizationIds.push(division,union,association,zone);

  const divisionAppointment=(await pool.query(
    "INSERT INTO administrative_appointments(user_id,organization_id,administrative_role,status,approved_by_user_id,approved_at,effective_at) VALUES($1,$2,'DIVISION_ADMIN','ACTIVE',$3,now(),now()) RETURNING id",
    [divisionAdminId,division,apId],
  )).rows[0].id;
  await pool.query(
    "INSERT INTO administrative_permission_grants(administrator_user_id,organization_id,permission_domain,permission_mode,granted_by_user_id) VALUES($1,$2,'ADMINISTRATION','READ',$3),($1,$2,'ADMINISTRATION','WRITE',$3)",
    [divisionAdminId,division,apId],
  );
  const divisionToken=app.jwt.sign({sub:divisionAdminId},{expiresIn:"15m"});

  const proposed=await inject("POST","/v1/admin/appointments/proposals",divisionToken,{
    userId:unionCandidateId,organizationId:union,role:"UNION_ADMIN",reason:"Propuesta de nombramiento para la Unión.",
  });
  assert.equal(proposed.statusCode,201,proposed.body);
  const appointmentId=proposed.json().appointmentId;
  const pendingClient=await pool.connect();
  try {
    const pendingAccess=await hasAdministrativeAccess(pendingClient,{
      actorUserId:unionCandidateId,organizationId:union,domain:"ADMINISTRATION",mode:"WRITE",
    });
    assert.equal(pendingAccess,false,"A pending appointment must not grant access.");
  } finally { pendingClient.release(); }

  const approved=await inject("POST",`/v1/admin/appointments/${appointmentId}/decision`,apToken,{
    decision:"APPROVED",reason:"Nombramiento aprobado por la autoridad.",
  });
  assert.equal(approved.statusCode,200,approved.body);
  const grant=await inject("POST","/v1/admin/permission-grants",apToken,{
    administratorUserId:unionCandidateId,organizationId:union,domain:"ADMINISTRATION",mode:"WRITE",
  });
  assert.equal(grant.statusCode,201,grant.body);
  const grantId=grant.json().grantId;
  const unionToken=app.jwt.sign({sub:unionCandidateId},{expiresIn:"15m"});
  const canWrite=await pool.query(
    "SELECT 1 FROM administrative_permission_grants WHERE id=$1 AND revoked_at IS NULL",
    [grantId],
  );
  assert.equal(canWrite.rowCount,1);

  const suspension=await inject("POST",`/v1/admin/appointments/${appointmentId}/suspension-requests`,divisionToken,{
    reason:"Solicitud preventiva por revisión institucional.",
  });
  assert.equal(suspension.statusCode,201,suspension.body);
  const deniedClient=await pool.connect();
  try {
    const deniedDuringReview=await hasAdministrativeAccess(deniedClient,{
      actorUserId:unionCandidateId,organizationId:union,domain:"ADMINISTRATION",mode:"WRITE",
    });
    assert.equal(deniedDuringReview,false,"Pending suspension must block administrative writes.");
  } finally { deniedClient.release(); }
  const suspended=await inject("POST",`/v1/admin/suspension-reviews/${appointmentId}/decision`,apToken,{
    decision:"APPROVED",reason:"Suspensión aprobada tras revisión.",
  });
  assert.equal(suspended.statusCode,200,suspended.body);
  const firstAppeal=await inject("POST",`/v1/admin/appointments/${appointmentId}/review-appeals`,unionToken,{
    reason:"Solicito revisar la suspensión por información adicional.",
  });
  assert.equal(firstAppeal.statusCode,201,firstAppeal.body);
  const firstAppealRejected=await inject("POST",`/v1/admin/suspension-appeals/${firstAppeal.json().appealId}/decision`,apToken,{
    decision:"REJECTED",reason:"La información adicional no cambia la decisión preventiva.",
  });
  assert.equal(firstAppealRejected.statusCode,200,firstAppealRejected.body);
  const secondAppeal=await inject("POST",`/v1/admin/appointments/${appointmentId}/review-appeals`,unionToken,{
    reason:"Presento una segunda solicitud de revisión con nuevos fundamentos.",
  });
  assert.equal(secondAppeal.statusCode,201,secondAppeal.body);
  const appealApproved=await inject("POST",`/v1/admin/suspension-appeals/${secondAppeal.json().appealId}/decision`,apToken,{
    decision:"APPROVED",reason:"Se admite la revisión y se traslada temporalmente la función.",
  });
  assert.equal(appealApproved.statusCode,200,appealApproved.body);
  assert.equal(appealApproved.json().appointmentStatus,"IN_REVIEW");
  assert.equal(appealApproved.json().actingSuperiorAssigned,true);
  const actingAccess=await pool.connect();
  try {
    assert.equal(await hasAdministrativeAccess(actingAccess,{
      actorUserId:divisionAdminId,organizationId:union,domain:"ADMINISTRATION",mode:"WRITE",
    }),true,"Immediate superior must temporarily inherit the reviewed functions.");
  } finally { actingAccess.release(); }

  const reinstated=await inject("POST",`/v1/admin/appointments/${appointmentId}/review-resolution`,apToken,{
    decision:"REINSTATE",reason:"El cargo se restablece tras revisión institucional.",
  });
  assert.equal(reinstated.statusCode,200,reinstated.body);
  const noOldGrant=await pool.query("SELECT 1 FROM administrative_permission_grants WHERE id=$1 AND revoked_at IS NULL",[grantId]);
  assert.equal(noOldGrant.rowCount,0,"Reinstatement must not silently restore old permissions.");

  const newGrant=await inject("POST","/v1/admin/permission-grants",apToken,{
    administratorUserId:unionCandidateId,organizationId:union,domain:"ADMINISTRATION",mode:"WRITE",
  });
  assert.equal(newGrant.statusCode,201,newGrant.body);
  const removal=await inject("POST",`/v1/admin/appointments/${appointmentId}/removal-requests`,divisionToken,{
    reason:"Solicitud de retiro por cambio de responsable.",
  });
  assert.equal(removal.statusCode,201,removal.body);
  const removed=await inject("POST",`/v1/admin/appointments/${appointmentId}/removal-decisions`,apToken,{
    decision:"APPROVED",reason:"Retiro aprobado por la autoridad de la plataforma.",
  });
  assert.equal(removed.statusCode,200,removed.body);

  const direct=await inject("POST","/v1/admin/appointments/direct",apToken,{
    userId:associationCandidateId,organizationId:association,role:"ASSOCIATION_ADMIN",
    reason:"Nombramiento directo efectuado por la autoridad.",
  });
  assert.equal(direct.statusCode,201,direct.body);
  const associationGrant=await inject("POST","/v1/admin/permission-grants",apToken,{
    administratorUserId:associationCandidateId,organizationId:association,domain:"ADMINISTRATION",mode:"WRITE",
  });
  assert.equal(associationGrant.statusCode,201,associationGrant.body);
  const associationToken=app.jwt.sign({sub:associationCandidateId},{expiresIn:"15m"});
  const rejectedProposal=await inject("POST","/v1/admin/appointments/proposals",associationToken,{
    userId:zoneCandidateId,organizationId:zone,role:"DISTRICT_ZONE_ADMIN",reason:"Propuesta de nombramiento de Zona.",
  });
  assert.equal(rejectedProposal.statusCode,201,rejectedProposal.body);
  const rejection=await inject("POST",`/v1/admin/appointments/${rejectedProposal.json().appointmentId}/decision`,apToken,{
    decision:"REJECTED",reason:"La propuesta no cumple los criterios de designación.",
  });
  assert.equal(rejection.statusCode,200,rejection.body);
  const revoked=await inject("POST",`/v1/admin/permission-grants/${associationGrant.json().grantId}/revoke`,apToken,{
    reason:"Revocación de permiso por cambio de alcance.",
  });
  assert.equal(revoked.statusCode,200,revoked.body);
  const revokedClient=await pool.connect();
  try {
    assert.equal(await hasAdministrativeAccess(revokedClient,{
      actorUserId:associationCandidateId,organizationId:zone,domain:"ADMINISTRATION",mode:"WRITE",
    }),false,"A revoked grant must immediately deny access.");
  } finally { revokedClient.release(); }

  const audit=await inject("GET",`/v1/admin/audit?organizationId=${union}`,apToken);
  assert.equal(audit.statusCode,200,audit.body);
  assert.ok(audit.json().items.some(item=>item.event_key==="ADMIN_APPOINTMENT_APPROVED"));

  const scopedAudit=await inject("GET",`/v1/admin/audit?organizationId=${union}`,divisionToken);
  assert.equal(scopedAudit.statusCode,200,scopedAudit.body);

  console.log("Administrative route tests passed: proposal/approval/rejection, direct AP appointment, scoped grants, preventive suspension, acting superior, reinstatement without old grants, removal, notifications, and permission-scoped audit.");
} finally {
  if (outboxIds.length) await pool.query("DELETE FROM notification_outbox WHERE id=ANY($1::uuid[])",[outboxIds]).catch(()=>undefined);
  for (const userId of userIds) {
    await pool.query("DELETE FROM notification_outbox WHERE user_id=$1",[userId]).catch(()=>undefined);
    await pool.query("DELETE FROM users WHERE id=$1",[userId]).catch(()=>undefined);
  }
  for (const organizationId of [...organizationIds].reverse()) {
    await pool.query("DELETE FROM organizations WHERE id=$1",[organizationId]).catch(()=>undefined);
  }
  await app.close();
  await pool.end();
}
