import type { FastifyInstance } from "fastify";
import type { PoolClient } from "pg";
import { z } from "zod";
import { pool } from "./db.js";
import { queueNotification } from "./auth-actions.js";
import { hasAdministrativeAccess, recordAdministrativeAudit } from "./admin-security.js";

const appointmentProposalSchema = z.object({
  userId: z.uuid(),
  organizationId: z.uuid(),
  role: z.enum(["DIVISION_ADMIN","UNION_ADMIN","ASSOCIATION_ADMIN","DISTRICT_ZONE_ADMIN","CLUB_ADMIN","CLUB_SECONDARY_AUTHORITY"]),
  reason: z.string().trim().min(10).max(2000),
});
const idParams = z.object({ appointmentId: z.uuid() });
const grantSchema = z.object({
  administratorUserId: z.uuid(),
  organizationId: z.uuid(),
  domain: z.enum(["PERSONAL_DATA","ORGANIZATIONS","ACCREDITATIONS","HISTORY","STATISTICS","ADMINISTRATION"]),
  mode: z.enum(["READ","WRITE"]),
  category: z.enum(["CONQUISTADOR","GUIA_MAYOR"]).nullable().optional(),
});
const revokeSchema = z.object({ reason: z.string().trim().min(10).max(2000) });
const suspensionSchema = z.object({ reason: z.string().trim().min(10).max(2000) });
const suspensionDecisionSchema = z.object({
  decision: z.enum(["APPROVED","REJECTED"]),
  reason: z.string().trim().min(10).max(2000).optional(),
}).superRefine((value, context) => {
  if (value.decision === "REJECTED" && !value.reason) {
    context.addIssue({ code: "custom", path: ["reason"], message: "El rechazo requiere un motivo." });
  }
});

async function isPlatformAuthority(client: PoolClient, userId: string): Promise<boolean> {
  const result = await client.query("SELECT 1 FROM platform_authority WHERE user_id=$1", [userId]);
  return result.rowCount === 1;
}

async function canManageOrganization(client: PoolClient, actorId: string, organizationId: string): Promise<boolean> {
  if (await isPlatformAuthority(client, actorId)) return true;
  const target = await client.query(
    "SELECT organization_type,parent_organization_id FROM organizations WHERE id=$1 AND status='ACTIVE'",
    [organizationId],
  );
  if (!target.rowCount || !target.rows[0].parent_organization_id) return false;
  const superiorRole: Record<string,string> = {
    UNION: "DIVISION_ADMIN",
    ASSOCIATION: "UNION_ADMIN",
    MISSION: "UNION_ADMIN",
    DELEGATION: "UNION_ADMIN",
    DISTRICT_ZONE: "ASSOCIATION_ADMIN",
    CLUB: "DISTRICT_ZONE_ADMIN",
  };
  const role = superiorRole[target.rows[0].organization_type as string];
  if (!role) return false;
  const superior = await client.query(
    "SELECT 1 FROM administrative_appointments WHERE user_id=$1 AND organization_id=$2 AND administrative_role=$3 AND status='ACTIVE'",
    [actorId, target.rows[0].parent_organization_id, role],
  );
  if (superior.rowCount !== 1) return false;
  return hasAdministrativeAccess(client,{
    actorUserId:actorId,
    organizationId:organizationId,
    domain:"ADMINISTRATION",
    mode:"WRITE",
  });
}

async function notifyUser(client: PoolClient, userId: string, templateKey: string, payload: Record<string,unknown>): Promise<void> {
  const result = await client.query("SELECT email FROM users WHERE id=$1", [userId]);
  if (!result.rowCount) return;
  await queueNotification(client, {
    userId,
    channel: "EMAIL",
    templateKey,
    payload: { ...payload, recipient: result.rows[0].email, product: "ELITE HERALDS" },
  });
}

export async function registerAdministrativeRoutes(app: FastifyInstance): Promise<void> {
  // A superior proposes a role in the immediately subordinate organization.
  // The appointment remains powerless until the Platform Administrator approves it.
  app.post("/v1/admin/appointments/proposals", { preHandler: [app.authenticate] }, async (request, reply) => {
    const parsed = appointmentProposalSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ message: "La propuesta de cargo no es válida." });
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      if (!await canManageOrganization(client, request.user.sub, parsed.data.organizationId)) {
        await client.query("ROLLBACK");
        return reply.code(403).send({ message: "Solo la autoridad superior inmediata puede proponer este cargo." });
      }
      const candidate = await client.query(
        "SELECT account_status,category FROM users WHERE id=$1 FOR UPDATE",
        [parsed.data.userId],
      );
      if (!candidate.rowCount || candidate.rows[0].account_status !== "ACTIVE" || candidate.rows[0].category !== "GUIA_MAYOR") {
        await client.query("ROLLBACK");
        return reply.code(409).send({ message: "El candidato debe tener una cuenta activa de Guía Mayor." });
      }
      const existing = await client.query(
        "SELECT 1 FROM administrative_appointments WHERE user_id=$1 AND status IN ('PENDING_APPROVAL','ACTIVE','IN_REVIEW','SUSPENDED')",
        [parsed.data.userId],
      );
      if (existing.rowCount) {
        await client.query("ROLLBACK");
        return reply.code(409).send({ message: "El candidato ya tiene un cargo administrativo pendiente o vigente." });
      }
      const inserted = await client.query(
        "INSERT INTO administrative_appointments(user_id,organization_id,administrative_role,status,proposed_by_user_id) VALUES($1,$2,$3,'PENDING_APPROVAL',$4) RETURNING id",
        [parsed.data.userId,parsed.data.organizationId,parsed.data.role,request.user.sub],
      );
      const appointmentId = inserted.rows[0].id as string;
      await recordAdministrativeAudit(client, {
        actorUserId: request.user.sub, targetUserId: parsed.data.userId,
        organizationId: parsed.data.organizationId, eventKey: "ADMIN_APPOINTMENT_PROPOSED",
        domain: "ADMINISTRATION", reason: parsed.data.reason,
        afterState: { appointmentId, role: parsed.data.role, status: "PENDING_APPROVAL" },
      });
      await notifyUser(client, parsed.data.userId, "ADMIN_APPOINTMENT_PROPOSED", { appointmentId, role: parsed.data.role, reason: parsed.data.reason });
      await client.query("COMMIT");
      return reply.code(201).send({ status: "PENDING_PLATFORM_APPROVAL", appointmentId });
    } catch (error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(409).send({ message: "No fue posible registrar la propuesta de cargo." });
    } finally { client.release(); }
  });

  app.post("/v1/admin/appointments/:appointmentId/approve", { preHandler: [app.authenticate] }, async (request, reply) => {
    const params = idParams.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ message: "Identificador de cargo no válido." });
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      if (!await isPlatformAuthority(client, request.user.sub)) {
        await client.query("ROLLBACK");
        return reply.code(403).send({ message: "La aprobación final de cargos corresponde al Administrador de la Plataforma." });
      }
      const result = await client.query(
        "SELECT a.id,a.user_id,a.organization_id,a.administrative_role,a.status,u.email,u.account_status,u.category FROM administrative_appointments a JOIN users u ON u.id=a.user_id WHERE a.id=$1 FOR UPDATE OF a,u",
        [params.data.appointmentId],
      );
      if (!result.rowCount || result.rows[0].status !== "PENDING_APPROVAL" ||
          result.rows[0].account_status !== "ACTIVE" || result.rows[0].category !== "GUIA_MAYOR") {
        await client.query("ROLLBACK");
        return reply.code(409).send({ message: "La propuesta no existe, ya fue resuelta o el candidato no cumple los requisitos." });
      }
      const before = { status: result.rows[0].status };
      await client.query(
        "UPDATE administrative_appointments SET status='ACTIVE',approved_by_user_id=$2,approved_at=now(),effective_at=now() WHERE id=$1",
        [params.data.appointmentId,request.user.sub],
      );
      await client.query(
        "INSERT INTO administrative_appointment_proposal_decisions(appointment_id,decision,decided_by_user_id,reason) VALUES($1,'APPROVED',$2,'Aprobación final del Administrador de la Plataforma.')",
        [params.data.appointmentId,request.user.sub],
      );
      await recordAdministrativeAudit(client, {
        actorUserId: request.user.sub, targetUserId: result.rows[0].user_id,
        organizationId: result.rows[0].organization_id, eventKey: "ADMIN_APPOINTMENT_APPROVED",
        domain: "ADMINISTRATION", beforeState: before,
        afterState: { status: "ACTIVE", role: result.rows[0].administrative_role },
      });
      await notifyUser(client, result.rows[0].user_id, "ADMIN_APPOINTMENT_APPROVED", { role: result.rows[0].administrative_role });
      await client.query("COMMIT");
      return reply.send({ status: "ACTIVE" });
    } catch (error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(409).send({ message: "No fue posible aprobar el cargo." });
    } finally { client.release(); }
  });

  app.post("/v1/admin/appointments/:appointmentId/removal-requests", { preHandler: [app.authenticate] }, async (request, reply) => {
    const params = idParams.safeParse(request.params);
    const parsed = revokeSchema.safeParse(request.body);
    if (!params.success || !parsed.success) return reply.code(400).send({ message: "La solicitud de retiro requiere un motivo válido." });
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const target = await client.query(
        "SELECT user_id,organization_id,status FROM administrative_appointments WHERE id=$1 FOR UPDATE",
        [params.data.appointmentId],
      );
      if (!target.rowCount || !["ACTIVE","IN_REVIEW","SUSPENDED"].includes(target.rows[0].status)) {
        await client.query("ROLLBACK");
        return reply.code(409).send({ message: "El cargo no está vigente." });
      }
      if (!await canManageOrganization(client, request.user.sub, target.rows[0].organization_id)) {
        await client.query("ROLLBACK");
        return reply.code(403).send({ message: "No tienes autoridad superior sobre este cargo." });
      }
      const inserted = await client.query(
        "INSERT INTO administrative_appointment_removal_requests(appointment_id,requested_by_user_id,request_reason) VALUES($1,$2,$3) RETURNING id",
        [params.data.appointmentId,request.user.sub,parsed.data.reason],
      );
      await recordAdministrativeAudit(client, {
        actorUserId: request.user.sub,targetUserId: target.rows[0].user_id,
        organizationId: target.rows[0].organization_id,eventKey: "ADMIN_APPOINTMENT_REMOVAL_REQUESTED",
        domain: "ADMINISTRATION",reason: parsed.data.reason,
        afterState: { removalRequestId: inserted.rows[0].id,status: "PENDING" },
      });
      await notifyUser(client,target.rows[0].user_id,"ADMIN_APPOINTMENT_REMOVAL_REQUESTED",{reason:parsed.data.reason});
      await client.query("COMMIT");
      return reply.code(201).send({ status: "PENDING_PLATFORM_APPROVAL", removalRequestId: inserted.rows[0].id });
    } catch (error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(409).send({ message: "No fue posible solicitar el retiro del cargo." });
    } finally { client.release(); }
  });

  app.post("/v1/admin/appointments/:appointmentId/suspension-requests", { preHandler: [app.authenticate] }, async (request, reply) => {
    const params = idParams.safeParse(request.params);
    const parsed = suspensionSchema.safeParse(request.body);
    if (!params.success || !parsed.success) return reply.code(400).send({ message: "La suspensión requiere un motivo válido." });
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const target = await client.query(
        "SELECT user_id,organization_id,status FROM administrative_appointments WHERE id=$1 FOR UPDATE",
        [params.data.appointmentId],
      );
      if (!target.rowCount || target.rows[0].status !== "ACTIVE") {
        await client.query("ROLLBACK");
        return reply.code(409).send({ message: "Solo puede solicitarse la suspensión preventiva de un cargo activo." });
      }
      if (!await canManageOrganization(client, request.user.sub, target.rows[0].organization_id)) {
        await client.query("ROLLBACK");
        return reply.code(403).send({ message: "No tienes autoridad superior sobre este cargo." });
      }
      const inserted = await client.query(
        "INSERT INTO administrative_suspension_reviews(appointment_id,requested_by_user_id,request_reason) VALUES($1,$2,$3) RETURNING id",
        [params.data.appointmentId,request.user.sub,parsed.data.reason],
      );
      await recordAdministrativeAudit(client, {
        actorUserId: request.user.sub,targetUserId: target.rows[0].user_id,
        organizationId: target.rows[0].organization_id,eventKey: "ADMIN_SUSPENSION_REQUESTED",
        domain: "ADMINISTRATION",reason: parsed.data.reason,
        afterState: { reviewId: inserted.rows[0].id,status: "PENDING" },
      });
      await notifyUser(client,target.rows[0].user_id,"ADMIN_SUSPENSION_REQUESTED",{reason:parsed.data.reason});
      await client.query("COMMIT");
      return reply.code(201).send({ status: "PREVENTIVELY_RESTRICTED", reviewId: inserted.rows[0].id });
    } catch (error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(409).send({ message: "No fue posible solicitar la suspensión preventiva." });
    } finally { client.release(); }
  });

  app.post("/v1/admin/suspension-reviews/:appointmentId/decision", { preHandler: [app.authenticate] }, async (request, reply) => {
    const params = idParams.safeParse(request.params);
    const parsed = suspensionDecisionSchema.safeParse(request.body);
    if (!params.success || !parsed.success) return reply.code(400).send({ message: "La decisión de suspensión no es válida." });
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      if (!await isPlatformAuthority(client,request.user.sub)) {
        await client.query("ROLLBACK");
        return reply.code(403).send({ message: "Solo el Administrador de la Plataforma puede resolver suspensiones." });
      }
      const review = await client.query(
        "SELECT r.id,r.status,r.request_reason,a.id AS appointment_id,a.user_id,a.organization_id,a.status AS appointment_status FROM administrative_suspension_reviews r JOIN administrative_appointments a ON a.id=r.appointment_id WHERE r.appointment_id=$1 AND r.status='PENDING' FOR UPDATE OF r,a",
        [params.data.appointmentId],
      );
      if (!review.rowCount) {
        await client.query("ROLLBACK");
        return reply.code(404).send({ message: "No existe una revisión de suspensión pendiente para ese cargo." });
      }
      const item = review.rows[0];
      if (parsed.data.decision === "APPROVED") {
        await client.query("UPDATE administrative_appointments SET status='SUSPENDED' WHERE id=$1",[item.appointment_id]);
      }
      await client.query(
        "UPDATE administrative_suspension_reviews SET status=$2,decided_by_user_id=$3,decision_reason=$4,decided_at=now() WHERE id=$1",
        [item.id,parsed.data.decision,request.user.sub,parsed.data.reason ?? "Suspensión preventiva aprobada por la autoridad de la plataforma."],
      );
      await recordAdministrativeAudit(client, {
        actorUserId: request.user.sub,targetUserId: item.user_id,organizationId: item.organization_id,
        eventKey: parsed.data.decision === "APPROVED" ? "ADMIN_SUSPENSION_APPROVED" : "ADMIN_SUSPENSION_REJECTED",
        domain: "ADMINISTRATION",reason: parsed.data.reason ?? item.request_reason,
        beforeState: { appointmentStatus: item.appointment_status, reviewStatus: "PENDING" },
        afterState: { appointmentStatus: parsed.data.decision === "APPROVED" ? "SUSPENDED" : item.appointment_status, reviewStatus: parsed.data.decision },
      });
      await notifyUser(client,item.user_id,"ADMIN_SUSPENSION_RESOLVED",{decision:parsed.data.decision,reason:parsed.data.reason ?? item.request_reason});
      await client.query("COMMIT");
      return reply.send({ status: parsed.data.decision });
    } catch (error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(409).send({ message: "No fue posible resolver la suspensión." });
    } finally { client.release(); }
  });

  app.post("/v1/admin/permission-grants", { preHandler: [app.authenticate] }, async (request, reply) => {
    const parsed = grantSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ message: "La autorización no es válida." });
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      if (!await isPlatformAuthority(client,request.user.sub)) {
        await client.query("ROLLBACK");
        return reply.code(403).send({ message: "Solo el Administrador de la Plataforma puede conceder permisos administrativos." });
      }
      const result = await client.query(
        "INSERT INTO administrative_permission_grants(administrator_user_id,organization_id,permission_domain,permission_mode,category_scope,granted_by_user_id) VALUES($1,$2,$3,$4,$5,$6) RETURNING id",
        [parsed.data.administratorUserId,parsed.data.organizationId,parsed.data.domain,parsed.data.mode,parsed.data.category ?? null,request.user.sub],
      );
      await recordAdministrativeAudit(client,{
        actorUserId:request.user.sub,targetUserId:parsed.data.administratorUserId,organizationId:parsed.data.organizationId,
        eventKey:"ADMIN_PERMISSION_GRANTED",domain:"ADMINISTRATION",
        afterState:{grantId:result.rows[0].id,domain:parsed.data.domain,mode:parsed.data.mode,category:parsed.data.category ?? null},
      });
      await notifyUser(client,parsed.data.administratorUserId,"ADMIN_PERMISSION_GRANTED",{domain:parsed.data.domain,mode:parsed.data.mode,organizationId:parsed.data.organizationId});
      await client.query("COMMIT");
      return reply.code(201).send({ status:"GRANTED",grantId:result.rows[0].id });
    } catch (error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(409).send({ message:"No fue posible conceder el permiso; verifica que el cargo y el ámbito estén activos." });
    } finally { client.release(); }
  });

  app.post("/v1/admin/permission-grants/:grantId/revoke", { preHandler: [app.authenticate] }, async (request, reply) => {
    const params = z.object({ grantId:z.uuid() }).safeParse(request.params);
    const parsed = revokeSchema.safeParse(request.body);
    if (!params.success || !parsed.success) return reply.code(400).send({ message:"La revocación requiere un motivo válido." });
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      if (!await isPlatformAuthority(client,request.user.sub)) {
        await client.query("ROLLBACK");
        return reply.code(403).send({ message:"Solo el Administrador de la Plataforma puede revocar permisos." });
      }
      const result = await client.query(
        "UPDATE administrative_permission_grants SET revoked_at=now(),revoked_by_user_id=$2,revocation_reason=$3 WHERE id=$1 AND revoked_at IS NULL RETURNING administrator_user_id,organization_id,permission_domain,permission_mode",
        [params.data.grantId,request.user.sub,parsed.data.reason],
      );
      if (!result.rowCount) {
        await client.query("ROLLBACK");
        return reply.code(404).send({ message:"Permiso activo no encontrado." });
      }
      const grant = result.rows[0];
      await recordAdministrativeAudit(client,{
        actorUserId:request.user.sub,targetUserId:grant.administrator_user_id,organizationId:grant.organization_id,
        eventKey:"ADMIN_PERMISSION_REVOKED",domain:"ADMINISTRATION",reason:parsed.data.reason,
        beforeState:{domain:grant.permission_domain,mode:grant.permission_mode,revoked:false},
        afterState:{revoked:true},
      });
      await notifyUser(client,grant.administrator_user_id,"ADMIN_PERMISSION_REVOKED",{domain:grant.permission_domain,mode:grant.permission_mode,reason:parsed.data.reason});
      await client.query("COMMIT");
      return reply.send({status:"REVOKED"});
    } catch (error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(409).send({message:"No fue posible revocar el permiso."});
    } finally { client.release(); }
  });

  app.post("/v1/admin/appointments/:appointmentId/removal-decisions", { preHandler: [app.authenticate] }, async (request, reply) => {
    const params=idParams.safeParse(request.params);
    const parsed=suspensionDecisionSchema.safeParse(request.body);
    if (!params.success || !parsed.success) return reply.code(400).send({message:"La decisión de retiro no es válida."});
    const client=await pool.connect();
    try {
      await client.query("BEGIN");
      if (!await isPlatformAuthority(client,request.user.sub)) {
        await client.query("ROLLBACK");
        return reply.code(403).send({message:"La aprobación final del retiro corresponde al Administrador de la Plataforma."});
      }
      const row=await client.query(
        "SELECT r.id,r.status,a.user_id,a.organization_id,a.status AS appointment_status FROM administrative_appointment_removal_requests r JOIN administrative_appointments a ON a.id=r.appointment_id WHERE r.appointment_id=$1 AND r.status='PENDING' FOR UPDATE OF r,a",
        [params.data.appointmentId],
      );
      if (!row.rowCount) {
        await client.query("ROLLBACK");
        return reply.code(404).send({message:"No existe una solicitud de retiro pendiente."});
      }
      const item=row.rows[0];
      if (parsed.data.decision==="APPROVED") {
        await client.query("UPDATE administrative_appointments SET status='ENDED',ended_at=now() WHERE id=$1",[params.data.appointmentId]);
        await client.query(
          "UPDATE administrative_acting_delegations SET status='ENDED',ended_at=now() WHERE suspended_appointment_id=$1 AND status='ACTIVE'",
          [params.data.appointmentId],
        );
      }
      await client.query(
        "UPDATE administrative_appointment_removal_requests SET status=$2,decided_by_user_id=$3,decision_reason=$4,decided_at=now() WHERE id=$1",
        [item.id,parsed.data.decision,request.user.sub,parsed.data.reason ?? "Retiro aprobado por la autoridad de la plataforma."],
      );
      await recordAdministrativeAudit(client,{
        actorUserId:request.user.sub,targetUserId:item.user_id,organizationId:item.organization_id,
        eventKey:parsed.data.decision==="APPROVED"?"ADMIN_APPOINTMENT_REMOVAL_APPROVED":"ADMIN_APPOINTMENT_REMOVAL_REJECTED",
        domain:"ADMINISTRATION",reason:parsed.data.reason ?? "Resolución de retiro",
        beforeState:{appointmentStatus:item.appointment_status,requestStatus:"PENDING"},
        afterState:{appointmentStatus:parsed.data.decision==="APPROVED"?"ENDED":item.appointment_status,requestStatus:parsed.data.decision},
      });
      await notifyUser(client,item.user_id,"ADMIN_APPOINTMENT_REMOVAL_RESOLVED",{decision:parsed.data.decision,reason:parsed.data.reason ?? "Resolución de retiro"});
      await client.query("COMMIT");
      return reply.send({status:parsed.data.decision});
    } catch(error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(409).send({message:"No fue posible resolver el retiro del cargo."});
    } finally { client.release(); }
  });
  app.post("/v1/admin/suspension-reviews/:appointmentId/lift", { preHandler: [app.authenticate] }, async (request, reply) => {
    const params=idParams.safeParse(request.params);
    const parsed=revokeSchema.safeParse(request.body);
    if (!params.success || !parsed.success) return reply.code(400).send({message:"La revisión requiere un motivo válido."});
    const client=await pool.connect();
    try {
      await client.query("BEGIN");
      if (!await isPlatformAuthority(client,request.user.sub)) {
        await client.query("ROLLBACK");
        return reply.code(403).send({message:"Solo el Administrador de la Plataforma puede levantar una suspensión."});
      }
      const target=await client.query(
        `SELECT a.id,a.user_id,a.organization_id,a.status,o.parent_organization_id,o.organization_type
           FROM administrative_appointments a
           JOIN organizations o ON o.id=a.organization_id
          WHERE a.id=$1 AND a.status='SUSPENDED'
          FOR UPDATE OF a`,
        [params.data.appointmentId],
      );
      if (!target.rowCount) {
        await client.query("ROLLBACK");
        return reply.code(409).send({message:"El cargo no está suspendido o ya fue resuelto."});
      }
      const item=target.rows[0];
      const superiorRole: Record<string,string> = {
        UNION:"DIVISION_ADMIN", ASSOCIATION:"UNION_ADMIN", MISSION:"UNION_ADMIN",
        DELEGATION:"UNION_ADMIN", DISTRICT_ZONE:"ASSOCIATION_ADMIN", CLUB:"DISTRICT_ZONE_ADMIN",
      };
      let actingAppointmentId: string | null = null;
      let actingUserId: string | null = null;
      if (item.parent_organization_id && superiorRole[item.organization_type]) {
        const superior=await client.query(
          "SELECT id,user_id FROM administrative_appointments WHERE organization_id=$1 AND administrative_role=$2 AND status='ACTIVE' FOR UPDATE",
          [item.parent_organization_id,superiorRole[item.organization_type]],
        );
        if (superior.rowCount) {
          actingAppointmentId=superior.rows[0].id;
          actingUserId=superior.rows[0].user_id;
        }
      }
      await client.query("UPDATE administrative_appointments SET status='IN_REVIEW' WHERE id=$1",[item.id]);
      await client.query(
        "UPDATE administrative_permission_grants SET revoked_at=now(),revoked_by_user_id=$2,revocation_reason=$3 WHERE administrator_user_id=$1 AND revoked_at IS NULL",
        [item.user_id,request.user.sub,parsed.data.reason],
      );
      if (actingAppointmentId && actingUserId) {
        await client.query(
          "INSERT INTO administrative_acting_delegations(suspended_appointment_id,acting_user_id,acting_appointment_id,organization_id,reason) VALUES($1,$2,$3,$4,$5)",
          [item.id,actingUserId,actingAppointmentId,item.organization_id,parsed.data.reason],
        );
      }
      await recordAdministrativeAudit(client,{
        actorUserId:request.user.sub,targetUserId:item.user_id,organizationId:item.organization_id,
        eventKey:"ADMIN_SUSPENSION_LIFTED_POSITION_IN_REVIEW",domain:"ADMINISTRATION",reason:parsed.data.reason,
        beforeState:{appointmentStatus:"SUSPENDED"},
        afterState:{appointmentStatus:"IN_REVIEW",actingSuperiorAssigned:Boolean(actingAppointmentId)},
      });
      await notifyUser(client,item.user_id,"ADMIN_SUSPENSION_LIFTED_REVIEW_PENDING",{reason:parsed.data.reason});
      if (actingUserId) {
        await notifyUser(client,actingUserId,"ADMIN_ACTING_DELEGATION_ASSIGNED",{organizationId:item.organization_id,reason:parsed.data.reason});
      }
      await client.query("COMMIT");
      return reply.send({status:"IN_REVIEW",actingSuperiorAssigned:Boolean(actingAppointmentId)});
    } catch(error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(409).send({message:"No fue posible levantar la suspensión y trasladar temporalmente las funciones."});
    } finally { client.release(); }
  });

  app.post("/v1/admin/appointments/:appointmentId/review-resolution", { preHandler: [app.authenticate] }, async (request, reply) => {
    const params=idParams.safeParse(request.params);
    const parsed=z.object({
      decision:z.enum(["REINSTATE","END"]),
      reason:z.string().trim().min(10).max(2000),
    }).safeParse(request.body);
    if (!params.success || !parsed.success) return reply.code(400).send({message:"La resolución de revisión no es válida."});
    const client=await pool.connect();
    try {
      await client.query("BEGIN");
      if (!await isPlatformAuthority(client,request.user.sub)) {
        await client.query("ROLLBACK");
        return reply.code(403).send({message:"Solo el Administrador de la Plataforma puede resolver el cargo en revisión."});
      }
      const target=await client.query(
        "SELECT user_id,organization_id,status,administrative_role FROM administrative_appointments WHERE id=$1 FOR UPDATE",
        [params.data.appointmentId],
      );
      if (!target.rowCount || target.rows[0].status!=="IN_REVIEW") {
        await client.query("ROLLBACK");
        return reply.code(409).send({message:"El cargo no está pendiente de resolución."});
      }
      const item=target.rows[0];
      if (parsed.data.decision==="REINSTATE") {
        await client.query("UPDATE administrative_appointments SET status='ACTIVE',ended_at=NULL WHERE id=$1",[params.data.appointmentId]);
      } else {
        await client.query("UPDATE administrative_appointments SET status='ENDED',ended_at=now() WHERE id=$1",[params.data.appointmentId]);
      }
      await client.query(
        "UPDATE administrative_acting_delegations SET status='ENDED',ended_at=now() WHERE suspended_appointment_id=$1 AND status='ACTIVE'",
        [params.data.appointmentId],
      );
      await recordAdministrativeAudit(client,{
        actorUserId:request.user.sub,targetUserId:item.user_id,organizationId:item.organization_id,
        eventKey:parsed.data.decision==="REINSTATE"?"ADMIN_APPOINTMENT_REINSTATED":"ADMIN_APPOINTMENT_ENDED_AFTER_REVIEW",
        domain:"ADMINISTRATION",reason:parsed.data.reason,
        beforeState:{appointmentStatus:"IN_REVIEW"},
        afterState:{appointmentStatus:parsed.data.decision==="REINSTATE"?"ACTIVE":"ENDED",permissionsNeedFreshGrant:parsed.data.decision==="REINSTATE"},
      });
      await notifyUser(client,item.user_id,"ADMIN_APPOINTMENT_REVIEW_RESOLVED",{decision:parsed.data.decision,reason:parsed.data.reason});
      await client.query("COMMIT");
      return reply.send({status:parsed.data.decision==="REINSTATE"?"ACTIVE":"ENDED",permissionsRequireNewAuthorization:parsed.data.decision==="REINSTATE"});
    } catch(error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(409).send({message:"No fue posible resolver el cargo en revisión."});
    } finally { client.release(); }
  });

  app.get("/v1/admin/audit", { preHandler: [app.authenticate] }, async (request, reply) => {
    const parsed=z.object({
      organizationId:z.uuid().optional(),
      targetUserId:z.uuid().optional(),
      beforeId:z.coerce.number().int().positive().optional(),
      limit:z.coerce.number().int().min(1).max(100).default(50),
    }).safeParse(request.query);
    if (!parsed.success) return reply.code(400).send({message:"Los filtros de auditoría no son válidos."});
    const client=await pool.connect();
    try {
      const platform=await isPlatformAuthority(client,request.user.sub);
      if (!platform) {
        if (!parsed.data.organizationId) {
          return reply.code(403).send({message:"La consulta de auditoría requiere un ámbito organizativo autorizado."});
        }
        const allowed=await hasAdministrativeAccess(client,{
          actorUserId:request.user.sub,
          organizationId:parsed.data.organizationId,
          domain:"ADMINISTRATION",
          mode:"READ",
        });
        if (!allowed) return reply.code(403).send({message:"No tienes permiso de lectura de auditoría en ese ámbito."});
      }
      const result=await client.query(
        `WITH RECURSIVE visible_organizations(id) AS (
           SELECT id FROM organizations WHERE id=$1
           UNION ALL
           SELECT child.id FROM organizations child
           JOIN visible_organizations parent ON child.parent_organization_id=parent.id
         )
         SELECT e.id,e.actor_user_id,actor.full_name AS actor_name,
                e.target_user_id,target.full_name AS target_name,
                e.organization_id,o.name AS organization_name,
                e.event_key,e.permission_domain,e.reason,
                e.before_state,e.after_state,e.occurred_at
           FROM administrative_audit_events e
           LEFT JOIN users actor ON actor.id=e.actor_user_id
           LEFT JOIN users target ON target.id=e.target_user_id
           LEFT JOIN organizations o ON o.id=e.organization_id
          WHERE ($1::uuid IS NULL OR e.organization_id IN (SELECT id FROM visible_organizations))
            AND ($2::uuid IS NULL OR e.target_user_id=$2)
            AND ($3::bigint IS NULL OR e.id<$3)
          ORDER BY e.id DESC
          LIMIT $4`,
        [parsed.data.organizationId ?? null,parsed.data.targetUserId ?? null,parsed.data.beforeId ?? null,parsed.data.limit],
      );
      return reply.send({items:result.rows,nextBeforeId:result.rows.length===parsed.data.limit?result.rows[result.rows.length-1].id:null});
    } catch(error) {
      request.log.error(error);
      return reply.code(503).send({message:"No fue posible consultar la auditoría."});
    } finally { client.release(); }
  });

  app.post("/v1/admin/appointments/:appointmentId/decision", { preHandler: [app.authenticate] }, async (request, reply) => {
    const params=idParams.safeParse(request.params);
    const parsed=z.object({
      decision:z.enum(["APPROVED","REJECTED"]),
      reason:z.string().trim().min(10).max(2000),
    }).safeParse(request.body);
    if (!params.success || !parsed.success) return reply.code(400).send({message:"La decisión de la propuesta requiere un motivo válido."});
    const client=await pool.connect();
    try {
      await client.query("BEGIN");
      if (!await isPlatformAuthority(client,request.user.sub)) {
        await client.query("ROLLBACK");
        return reply.code(403).send({message:"Solo el Administrador de la Plataforma puede resolver propuestas de cargos."});
      }
      const proposal=await client.query(
        "SELECT a.user_id,a.organization_id,a.administrative_role,a.status,u.account_status,u.category FROM administrative_appointments a JOIN users u ON u.id=a.user_id WHERE a.id=$1 FOR UPDATE OF a,u",
        [params.data.appointmentId],
      );
      if (!proposal.rowCount || proposal.rows[0].status!=="PENDING_APPROVAL") {
        await client.query("ROLLBACK");
        return reply.code(409).send({message:"La propuesta no existe o ya fue resuelta."});
      }
      const item=proposal.rows[0];
      if (parsed.data.decision==="APPROVED") {
        if (item.account_status!=="ACTIVE" || item.category!=="GUIA_MAYOR") {
          await client.query("ROLLBACK");
          return reply.code(409).send({message:"El candidato ya no cumple los requisitos de cuenta activa y Guía Mayor."});
        }
        await client.query(
          "UPDATE administrative_appointments SET status='ACTIVE',approved_by_user_id=$2,approved_at=now(),effective_at=now() WHERE id=$1",
          [params.data.appointmentId,request.user.sub],
        );
      } else {
        await client.query(
          "UPDATE administrative_appointments SET status='ENDED',ended_at=now() WHERE id=$1",
          [params.data.appointmentId],
        );
      }
      await client.query(
        "INSERT INTO administrative_appointment_proposal_decisions(appointment_id,decision,decided_by_user_id,reason) VALUES($1,$2,$3,$4)",
        [params.data.appointmentId,parsed.data.decision,request.user.sub,parsed.data.reason],
      );
      await recordAdministrativeAudit(client,{
        actorUserId:request.user.sub,targetUserId:item.user_id,organizationId:item.organization_id,
        eventKey:parsed.data.decision==="APPROVED"?"ADMIN_APPOINTMENT_APPROVED":"ADMIN_APPOINTMENT_REJECTED",
        domain:"ADMINISTRATION",reason:parsed.data.reason,
        beforeState:{status:"PENDING_APPROVAL",role:item.administrative_role},
        afterState:{status:parsed.data.decision==="APPROVED"?"ACTIVE":"REJECTED"},
      });
      await notifyUser(client,item.user_id,"ADMIN_APPOINTMENT_PROPOSAL_RESOLVED",{decision:parsed.data.decision,role:item.administrative_role,reason:parsed.data.reason});
      await client.query("COMMIT");
      return reply.send({status:parsed.data.decision});
    } catch(error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(409).send({message:"No fue posible resolver la propuesta de cargo."});
    } finally { client.release(); }
  });

  app.post("/v1/admin/appointments/direct", { preHandler: [app.authenticate] }, async (request, reply) => {
    const parsed=appointmentProposalSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({message:"Los datos del nombramiento directo no son válidos."});
    const client=await pool.connect();
    try {
      await client.query("BEGIN");
      if (!await isPlatformAuthority(client,request.user.sub)) {
        await client.query("ROLLBACK");
        return reply.code(403).send({message:"Solo el Administrador de la Plataforma puede realizar nombramientos directos."});
      }
      const candidate=await client.query("SELECT account_status,category FROM users WHERE id=$1 FOR UPDATE",[parsed.data.userId]);
      if (!candidate.rowCount || candidate.rows[0].account_status!=="ACTIVE" || candidate.rows[0].category!=="GUIA_MAYOR") {
        await client.query("ROLLBACK");
        return reply.code(409).send({message:"El candidato debe tener una cuenta activa de Guía Mayor."});
      }
      const existing=await client.query(
        "SELECT 1 FROM administrative_appointments WHERE user_id=$1 AND status IN ('PENDING_APPROVAL','ACTIVE','IN_REVIEW','SUSPENDED')",
        [parsed.data.userId],
      );
      if (existing.rowCount) {
        await client.query("ROLLBACK");
        return reply.code(409).send({message:"El candidato ya tiene un cargo administrativo pendiente o vigente."});
      }
      const inserted=await client.query(
        "INSERT INTO administrative_appointments(user_id,organization_id,administrative_role,status,proposed_by_user_id,approved_by_user_id,approved_at,effective_at) VALUES($1,$2,$3,'ACTIVE',$4,$4,now(),now()) RETURNING id",
        [parsed.data.userId,parsed.data.organizationId,parsed.data.role,request.user.sub],
      );
      const appointmentId=inserted.rows[0].id;
      await client.query(
        "INSERT INTO administrative_appointment_proposal_decisions(appointment_id,decision,decided_by_user_id,reason) VALUES($1,'APPROVED',$2,$3)",
        [appointmentId,request.user.sub,parsed.data.reason],
      );
      await recordAdministrativeAudit(client,{
        actorUserId:request.user.sub,targetUserId:parsed.data.userId,organizationId:parsed.data.organizationId,
        eventKey:"ADMIN_APPOINTMENT_DIRECTLY_DESIGNATED",domain:"ADMINISTRATION",reason:parsed.data.reason,
        afterState:{appointmentId,role:parsed.data.role,status:"ACTIVE"},
      });
      await notifyUser(client,parsed.data.userId,"ADMIN_APPOINTMENT_APPROVED",{role:parsed.data.role,reason:parsed.data.reason,directDesignation:true});
      await client.query("COMMIT");
      return reply.code(201).send({status:"ACTIVE",appointmentId,directDesignation:true});
    } catch(error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(409).send({message:"No fue posible realizar el nombramiento directo."});
    } finally { client.release(); }
  });

  app.post("/v1/admin/appointments/:appointmentId/review-appeals", { preHandler: [app.authenticate] }, async (request, reply) => {
    const params=idParams.safeParse(request.params);
    const parsed=suspensionSchema.safeParse(request.body);
    if (!params.success || !parsed.success) return reply.code(400).send({message:"La apelación requiere un motivo válido."});
    const client=await pool.connect();
    try {
      await client.query("BEGIN");
      const appointment=await client.query(
        "SELECT a.user_id,a.organization_id,a.status,u.email FROM administrative_appointments a JOIN users u ON u.id=a.user_id WHERE a.id=$1 FOR UPDATE OF a",
        [params.data.appointmentId],
      );
      if (!appointment.rowCount || appointment.rows[0].user_id!==request.user.sub) {
        await client.query("ROLLBACK");
        return reply.code(404).send({message:"No se encontró un cargo suspendido perteneciente a esta cuenta."});
      }
      if (appointment.rows[0].status!=="SUSPENDED") {
        await client.query("ROLLBACK");
        return reply.code(409).send({message:"Solo un administrador con el cargo suspendido puede solicitar esta revisión."});
      }
      const platform=await client.query(
        "SELECT u.id,u.email FROM platform_authority p JOIN users u ON u.id=p.user_id WHERE p.singleton=1",
      );
      if (!platform.rowCount) {
        await client.query("ROLLBACK");
        return reply.code(503).send({message:"La autoridad de la plataforma no está configurada."});
      }
      const inserted=await client.query(
        "INSERT INTO administrative_suspension_appeals(appointment_id,requested_by_user_id,request_reason) VALUES($1,$2,$3) RETURNING id",
        [params.data.appointmentId,request.user.sub,parsed.data.reason],
      );
      await recordAdministrativeAudit(client,{
        actorUserId:request.user.sub,targetUserId:request.user.sub,organizationId:appointment.rows[0].organization_id,
        eventKey:"ADMIN_SUSPENSION_APPEAL_SUBMITTED",domain:"ADMINISTRATION",reason:parsed.data.reason,
        afterState:{appealId:inserted.rows[0].id,status:"PENDING"},
      });
      await queueNotification(client,{
        userId:platform.rows[0].id,channel:"EMAIL",templateKey:"ADMIN_SUSPENSION_APPEAL_SUBMITTED",
        payload:{recipient:platform.rows[0].email,appointmentId:params.data.appointmentId,reason:parsed.data.reason,product:"ELITE HERALDS"},
      });
      await notifyUser(client,request.user.sub,"ADMIN_SUSPENSION_APPEAL_RECEIVED",{reason:parsed.data.reason,appealId:inserted.rows[0].id});
      await client.query("COMMIT");
      return reply.code(201).send({status:"PENDING_PLATFORM_REVIEW",appealId:inserted.rows[0].id});
    } catch(error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(409).send({message:"No fue posible registrar la apelación."});
    } finally { client.release(); }
  });

  app.post("/v1/admin/suspension-appeals/:appealId/decision", { preHandler: [app.authenticate] }, async (request, reply) => {
    const params=z.object({appealId:z.uuid()}).safeParse(request.params);
    const parsed=suspensionDecisionSchema.safeParse(request.body);
    if (!params.success || !parsed.success) return reply.code(400).send({message:"La decisión de apelación no es válida."});
    const client=await pool.connect();
    try {
      await client.query("BEGIN");
      if (!await isPlatformAuthority(client,request.user.sub)) {
        await client.query("ROLLBACK");
        return reply.code(403).send({message:"Solo el Administrador de la Plataforma puede resolver apelaciones."});
      }
      const appeal=await client.query(
        "SELECT r.id,r.status,r.request_reason,a.id AS appointment_id,a.user_id,a.organization_id,a.status AS appointment_status,o.parent_organization_id,o.organization_type FROM administrative_suspension_appeals r JOIN administrative_appointments a ON a.id=r.appointment_id JOIN organizations o ON o.id=a.organization_id WHERE r.id=$1 FOR UPDATE OF r,a",
        [params.data.appealId],
      );
      if (!appeal.rowCount || appeal.rows[0].status!=="PENDING" || appeal.rows[0].appointment_status!=="SUSPENDED") {
        await client.query("ROLLBACK");
        return reply.code(409).send({message:"La apelación no está pendiente o el cargo ya no está suspendido."});
      }
      const item=appeal.rows[0];
      let actingUserId:string|null=null;
      let actingAppointmentId:string|null=null;
      if (parsed.data.decision==="APPROVED") {
        const superiorRole:Record<string,string>={
          UNION:"DIVISION_ADMIN",ASSOCIATION:"UNION_ADMIN",MISSION:"UNION_ADMIN",
          DELEGATION:"UNION_ADMIN",DISTRICT_ZONE:"ASSOCIATION_ADMIN",CLUB:"DISTRICT_ZONE_ADMIN",
        };
        const role=superiorRole[item.organization_type];
        if (role && item.parent_organization_id) {
          const superior=await client.query(
            "SELECT id,user_id FROM administrative_appointments WHERE organization_id=$1 AND administrative_role=$2 AND status='ACTIVE' FOR UPDATE",
            [item.parent_organization_id,role],
          );
          if (superior.rowCount) {
            actingAppointmentId=superior.rows[0].id;
            actingUserId=superior.rows[0].user_id;
          }
        }
        await client.query("UPDATE administrative_appointments SET status='IN_REVIEW' WHERE id=$1",[item.appointment_id]);
        await client.query(
          "UPDATE administrative_permission_grants SET revoked_at=now(),revoked_by_user_id=$2,revocation_reason=$3 WHERE administrator_user_id=$1 AND revoked_at IS NULL",
          [item.user_id,request.user.sub,parsed.data.reason ?? "Apelación aprobada y permisos retirados para revisión."],
        );
        if (actingUserId && actingAppointmentId) {
          await client.query(
            "INSERT INTO administrative_acting_delegations(suspended_appointment_id,acting_user_id,acting_appointment_id,organization_id,reason) VALUES($1,$2,$3,$4,$5)",
            [item.appointment_id,actingUserId,actingAppointmentId,item.organization_id,parsed.data.reason ?? "Apelación aprobada; superior asume funciones temporalmente."],
          );
        }
      }
      await client.query(
        "UPDATE administrative_suspension_appeals SET status=$2,decided_by_user_id=$3,decision_reason=$4,decided_at=now() WHERE id=$1",
        [item.id,parsed.data.decision,request.user.sub,parsed.data.reason ?? "Apelación aprobada por la autoridad de la plataforma."],
      );
      await recordAdministrativeAudit(client,{
        actorUserId:request.user.sub,targetUserId:item.user_id,organizationId:item.organization_id,
        eventKey:parsed.data.decision==="APPROVED"?"ADMIN_SUSPENSION_APPEAL_APPROVED":"ADMIN_SUSPENSION_APPEAL_REJECTED",
        domain:"ADMINISTRATION",reason:parsed.data.reason ?? item.request_reason,
        beforeState:{appointmentStatus:"SUSPENDED",appealStatus:"PENDING"},
        afterState:{appointmentStatus:parsed.data.decision==="APPROVED"?"IN_REVIEW":"SUSPENDED",appealStatus:parsed.data.decision,actingSuperiorAssigned:Boolean(actingUserId)},
      });
      await notifyUser(client,item.user_id,"ADMIN_SUSPENSION_APPEAL_RESOLVED",{decision:parsed.data.decision,reason:parsed.data.reason ?? item.request_reason});
      if (actingUserId) {
        await notifyUser(client,actingUserId,"ADMIN_ACTING_DELEGATION_ASSIGNED",{organizationId:item.organization_id,reason:parsed.data.reason ?? item.request_reason});
      }
      await client.query("COMMIT");
      return reply.send({status:parsed.data.decision,appointmentStatus:parsed.data.decision==="APPROVED"?"IN_REVIEW":"SUSPENDED",actingSuperiorAssigned:Boolean(actingUserId)});
    } catch(error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(409).send({message:"No fue posible resolver la apelación."});
    } finally { client.release(); }
  });

}
