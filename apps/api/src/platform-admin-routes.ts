import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { pool } from "./db.js";
import { queueAuthAction, queueNotification } from "./auth-actions.js";
import { hasAdministrativeAccess, recordAdministrativeAudit } from "./admin-security.js";

const paramsSchema = z.object({ applicationId: z.uuid() });
const transferSchema = z.object({ newAdministratorUserId: z.uuid(), reason: z.string().trim().min(10).max(2000) });
const validateClubParamsSchema = z.object({ organizationId: z.uuid() });
const validateClubSchema = z.object({ parentDistrictZoneId: z.uuid(), city: z.string().trim().min(2).max(120).optional(), region: z.string().trim().min(2).max(120).optional() });
const decisionSchema = z.object({
  decision: z.enum(["APPROVED", "REJECTED"]),
  reason: z.string().trim().min(10).max(2000).optional(),
  residenceCity: z.string().trim().min(2).max(120).optional(),
  residenceRegion: z.string().trim().min(2).max(120).optional(),
  organizationAssignments: z.array(z.object({
    declarationId: z.uuid(),
    organizationId: z.uuid(),
  })).max(20).optional(),
}).superRefine((value, context) => {
  if (value.decision === "REJECTED" && !value.reason) {
    context.addIssue({ code: "custom", path: ["reason"], message: "El rechazo requiere un motivo." });
  }
});

async function canDecideRegistration(
  client: import("pg").PoolClient,
  actorId: string,
  input: {
    category: "CONQUISTADOR" | "GUIA_MAYOR";
    country: string;
    residenceCity: string | null;
    residenceRegion: string | null;
  },
  declarations: Array<{ organization_id: string | null }>,
): Promise<boolean> {
  const platform = await client.query("SELECT 1 FROM platform_authority WHERE user_id=$1", [actorId]);
  if (platform.rowCount) return true;

  if (input.category === "GUIA_MAYOR") {
    if (!input.residenceCity || !input.residenceRegion) return false;
    const zones = await client.query(
      "SELECT id FROM organizations WHERE organization_type='DISTRICT_ZONE' AND status='ACTIVE' " +
      "AND lower(trim(city))=lower(trim($1)) AND lower(trim(region))=lower(trim($2)) " +
      "AND (country IS NULL OR lower(trim(country))=lower(trim($3)))",
      [input.residenceCity, input.residenceRegion, input.country],
    );
    if (zones.rowCount !== 1) return false;
    const authority = await client.query(
      "SELECT 1 FROM administrative_appointments WHERE user_id=$1 AND organization_id=$2 " +
      "AND administrative_role='DISTRICT_ZONE_ADMIN' AND status='ACTIVE'",
      [actorId, zones.rows[0].id],
    );
    return authority.rowCount === 1 && await hasAdministrativeAccess(client,{
      actorUserId:actorId,organizationId:zones.rows[0].id,domain:"ADMINISTRATION",mode:"WRITE",category:input.category,
    });
  }

  const declaration = declarations[0];
  if (declarations.length !== 1 || !declaration?.organization_id) return false;
  const club = await client.query(
    "SELECT parent_organization_id FROM organizations WHERE id=$1 AND organization_type='CLUB' AND status='ACTIVE'",
    [declaration.organization_id],
  );
  if (!club.rowCount) return false;
  const clubAuthorities = await client.query(
    "SELECT user_id FROM administrative_appointments WHERE organization_id=$1 AND status='ACTIVE' " +
    "AND administrative_role IN ('CLUB_ADMIN','CLUB_SECONDARY_AUTHORITY')",
    [declaration.organization_id],
  );
  if (clubAuthorities.rowCount) {
    const isClubAuthority = clubAuthorities.rows.some(row => row.user_id === actorId);
    return isClubAuthority && await hasAdministrativeAccess(client,{
      actorUserId:actorId,organizationId:declaration.organization_id,domain:"ADMINISTRATION",mode:"WRITE",category:input.category,
    });
  }
  const zoneAuthority = await client.query(
    "SELECT 1 FROM administrative_appointments WHERE user_id=$1 AND organization_id=$2 " +
    "AND administrative_role='DISTRICT_ZONE_ADMIN' AND status='ACTIVE'",
    [actorId, club.rows[0].parent_organization_id],
  );
  return zoneAuthority.rowCount === 1 && await hasAdministrativeAccess(client,{
    actorUserId:actorId,organizationId:declaration.organization_id,domain:"ADMINISTRATION",mode:"WRITE",category:input.category,
  });
}

export async function registerPlatformAdminRoutes(app: FastifyInstance): Promise<void> {
  app.post("/v1/admin/organizations/:organizationId/validate-club", {
    preHandler: [app.authenticate],
  }, async (request, reply) => {
    const params = validateClubParamsSchema.safeParse(request.params);
    const parsed = validateClubSchema.safeParse(request.body);
    if (!params.success || !parsed.success) return reply.code(400).send({ message: "Los datos de validación del Club no son válidos." });
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const authority = await client.query("SELECT 1 FROM platform_authority WHERE user_id=$1", [request.user.sub]);
      if (!authority.rowCount) {
        await client.query("ROLLBACK");
        return reply.code(403).send({ message: "Solo la autoridad de la plataforma puede validar una organización provisional." });
      }
      const club = await client.query(
        "SELECT id,parent_organization_id,city,region,status FROM organizations WHERE id=$1 AND organization_type='CLUB' AND status='PROVISIONAL' FOR UPDATE",
        [params.data.organizationId],
      );
      const zone = await client.query(
        "SELECT id FROM organizations WHERE id=$1 AND organization_type='DISTRICT_ZONE' AND status='ACTIVE'",
        [parsed.data.parentDistrictZoneId],
      );
      if (!club.rowCount || !zone.rowCount) {
        await client.query("ROLLBACK");
        return reply.code(409).send({ message: "El Club debe ser provisional y su Zona Distrital debe estar activa." });
      }
      await client.query(
        "UPDATE organizations SET parent_organization_id=$2,status='ACTIVE',city=COALESCE($3,city),region=COALESCE($4,region),updated_at=now() WHERE id=$1",
        [params.data.organizationId, parsed.data.parentDistrictZoneId, parsed.data.city ?? null, parsed.data.region ?? null],
      );
      await client.query(
        "UPDATE registration_club_declarations SET resolution_status='CANDIDATE_EXISTING',resolution_note=NULL " +
        "WHERE organization_id=$1 AND resolution_status IN ('CANDIDATE_PROVISIONAL','PROVISIONAL_CREATED')",
        [params.data.organizationId],
      );
      await recordAdministrativeAudit(client, {
        actorUserId: request.user.sub,
        organizationId: params.data.organizationId,
        eventKey: "PROVISIONAL_CLUB_VALIDATED",
        domain: "ORGANIZATIONS",
        beforeState: { status: club.rows[0].status, parentOrganizationId: club.rows[0].parent_organization_id },
        afterState: { status: "ACTIVE", parentOrganizationId: parsed.data.parentDistrictZoneId, city: parsed.data.city ?? club.rows[0].city, region: parsed.data.region ?? club.rows[0].region },
      });
      await client.query("COMMIT");
      return reply.send({ status: "ACTIVE", organizationId: params.data.organizationId });
    } catch (error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(409).send({ message: "No fue posible validar el Club provisional." });
    } finally {
      client.release();
    }
  });

  app.post("/v1/admin/platform-authority/transfer", {
    preHandler: [app.authenticate],
  }, async (request, reply) => {
    const parsed = transferSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ message: "La transferencia requiere un nuevo administrador y un motivo." });
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const current = await client.query(
        "SELECT user_id FROM platform_authority WHERE singleton=1 FOR UPDATE",
      );
      if (!current.rowCount || current.rows[0].user_id !== request.user.sub) {
        await client.query("ROLLBACK");
        return reply.code(403).send({ message: "Solo la autoridad vigente de la plataforma puede transferir el cargo." });
      }
      if (parsed.data.newAdministratorUserId === request.user.sub) {
        await client.query("ROLLBACK");
        return reply.code(400).send({ message: "Debes seleccionar otra cuenta para transferir la autoridad." });
      }
      await client.query("SELECT sync_user_category($1)", [parsed.data.newAdministratorUserId]);
      const successor = await client.query(
        "SELECT email,category,account_status,email_verified_at FROM users WHERE id=$1 FOR UPDATE",
        [parsed.data.newAdministratorUserId],
      );
      if (!successor.rowCount || successor.rows[0].account_status !== "ACTIVE" ||
          successor.rows[0].email_verified_at === null || successor.rows[0].category !== "GUIA_MAYOR") {
        await client.query("ROLLBACK");
        return reply.code(409).send({ message: "El sucesor debe ser una cuenta activa, verificada y de Guía Mayor." });
      }
      await client.query(
        "UPDATE platform_authority SET user_id=$1,appointed_at=now(),appointed_by_user_id=$2 WHERE singleton=1",
        [parsed.data.newAdministratorUserId, request.user.sub],
      );
      await client.query(
        "INSERT INTO platform_authority_history (previous_user_id,new_user_id,transferred_by_user_id,reason) VALUES ($1,$2,$3,$4)",
        [request.user.sub, parsed.data.newAdministratorUserId, request.user.sub, parsed.data.reason],
      );
      await recordAdministrativeAudit(client, {
        actorUserId: request.user.sub,
        targetUserId: parsed.data.newAdministratorUserId,
        eventKey: "PLATFORM_AUTHORITY_TRANSFERRED",
        domain: "ADMINISTRATION",
        reason: parsed.data.reason,
        beforeState: { platformAuthorityUserId: request.user.sub },
        afterState: { platformAuthorityUserId: parsed.data.newAdministratorUserId },
      });
      const deliveryReference = await queueNotification(client, {
        userId: parsed.data.newAdministratorUserId,
        channel: "EMAIL",
        templateKey: "PLATFORM_AUTHORITY_TRANSFERRED",
        payload: { recipient: successor.rows[0].email, reason: parsed.data.reason, product: "ELITE HERALDS" },
      });
      await client.query("COMMIT");
      return reply.send({ status: "TRANSFERRED", deliveryQueued: true, deliveryReference });
    } catch (error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(503).send({ message: "No fue posible completar la transferencia de autoridad." });
    } finally {
      client.release();
    }
  });

  app.post("/v1/admin/registration-applications/:applicationId/decision", {
    preHandler: [app.authenticate],
  }, async (request, reply) => {
    const params = paramsSchema.safeParse(request.params);
    const parsed = decisionSchema.safeParse(request.body);
    if (!params.success || !parsed.success) {
      return reply.code(400).send({ message: "La decisión o sus datos no son válidos." });
    }

    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const authority = await client.query("SELECT singleton FROM platform_authority WHERE user_id=$1", [request.user.sub]);
      const isPlatformAdmin = authority.rows.length > 0;

      await client.query("SELECT sync_user_category(user_id) FROM registration_applications WHERE id=$1", [params.data.applicationId]);
      const applicationResult = await client.query(
        "SELECT a.id,a.user_id,a.status,a.country,a.residence_city,a.residence_region,u.category,u.email " +
        "FROM registration_applications a JOIN users u ON u.id=a.user_id " +
        "WHERE a.id=$1 FOR UPDATE OF a,u",
        [params.data.applicationId],
      );
      if (!applicationResult.rowCount) {
        await client.query("ROLLBACK");
        return reply.code(404).send({ message: "Solicitud no encontrada." });
      }
      const application = applicationResult.rows[0] as {
        id: string;
        user_id: string;
        status: string;
        country: string;
        category: "CONQUISTADOR" | "GUIA_MAYOR";
        email: string;
        residence_city: string | null;
        residence_region: string | null;
      };
      if (application.status !== "PENDING") {
        await client.query("ROLLBACK");
        return reply.code(409).send({ message: "La solicitud ya fue resuelta o cancelada." });
      }

      const declarations = await client.query(
        "SELECT id,organization_id FROM registration_club_declarations WHERE application_id=$1 ORDER BY created_at,id FOR UPDATE",
        [application.id],
      );
      const declarationRows = declarations.rows as Array<{ id: string; organization_id: string | null }>;
      const authorized = await canDecideRegistration(client, request.user.sub, {
        category: application.category,
        country: application.country,
        residenceCity: application.residence_city,
        residenceRegion: application.residence_region,
      }, declarationRows);
      if (!authorized) {
        await client.query("ROLLBACK");
        return reply.code(403).send({ message: "No tienes autoridad para resolver esta solicitud dentro de tu jurisdicción." });
      }
      if (!isPlatformAdmin && parsed.data.organizationAssignments?.length) {
        await client.query("ROLLBACK");
        return reply.code(403).send({ message: "La asignación manual de Club está reservada a la autoridad de la plataforma." });
      }

      if (parsed.data.decision === "REJECTED") {
        await client.query(
          "UPDATE registration_applications SET status='REJECTED',resolved_at=now(),rejected_at=now(),purge_after=now()+interval '72 hours' WHERE id=$1",
          [application.id],
        );
        await client.query("UPDATE users SET account_status='REJECTED',updated_at=now() WHERE id=$1", [application.user_id]);
        await client.query(
          "UPDATE registration_status_tokens SET expires_at=now()+interval '30 days' WHERE application_id=$1",
          [application.id],
        );
        await client.query(
          "INSERT INTO registration_application_decisions (application_id,decision,decided_by_user_id,reason) VALUES ($1,'REJECTED',$2,$3)",
          [application.id, request.user.sub, parsed.data.reason],
        );
        await recordAdministrativeAudit(client, {
          actorUserId: request.user.sub, targetUserId: application.user_id,
          eventKey: "REGISTRATION_APPLICATION_REJECTED", domain: "ADMINISTRATION",
          reason: parsed.data.reason,
          afterState: { applicationId: application.id, status: "REJECTED", purgeAfterHours: 72 },
        });
        const queued = await queueNotification(client, {
          userId: application.user_id,
          channel: "EMAIL",
          templateKey: "REGISTRATION_REJECTED",
          payload: { recipient: application.email, reason: parsed.data.reason, applicationReference: application.id, product: "ELITE HERALDS" },
        });
        await client.query("COMMIT");
        return reply.send({ status: "REJECTED", purgeAfterHours: 72, deliveryQueued: true, deliveryReference: queued });
      }

      if (application.category === "GUIA_MAYOR" && (!application.residence_city || !application.residence_region)) {
        if (!isPlatformAdmin || !parsed.data.residenceCity || !parsed.data.residenceRegion) {
          await client.query("ROLLBACK");
          return reply.code(409).send({ message: "La solicitud necesita ciudad y provincia/estado antes de aprobarse; la autoridad de la plataforma puede completarlos." });
        }
        await client.query("UPDATE registration_applications SET residence_city=$2,residence_region=$3 WHERE id=$1", [application.id, parsed.data.residenceCity, parsed.data.residenceRegion]);
        await client.query(
          "INSERT INTO user_profiles (user_id,city,region) VALUES ($1,$2,$3) " +
          "ON CONFLICT (user_id) DO UPDATE SET city=EXCLUDED.city,region=EXCLUDED.region,updated_at=now()",
          [application.user_id, parsed.data.residenceCity, parsed.data.residenceRegion],
        );
        application.residence_city = parsed.data.residenceCity;
        application.residence_region = parsed.data.residenceRegion;
      }

      if (!declarations.rowCount || (application.category === "CONQUISTADOR" && declarations.rowCount !== 1)) {
        await client.query("ROLLBACK");
        return reply.code(409).send({ message: "Las declaraciones de Club no permiten completar la aprobación." });
      }

      const assignments = new Map((parsed.data.organizationAssignments ?? []).map(item => [item.declarationId, item.organizationId]));
      const declarationIds = new Set((declarations.rows as Array<{ id: string }>).map(item => item.id));
      if (assignments.size !== (parsed.data.organizationAssignments?.length ?? 0)) {
        await client.query("ROLLBACK");
        return reply.code(400).send({ message: "No se permiten asignaciones de Club duplicadas." });
      }
      if ([...assignments.keys()].some(id => !declarationIds.has(id)) || (assignments.size > 0 && assignments.size !== declarations.rowCount)) {
        await client.query("ROLLBACK");
        return reply.code(400).send({ message: "Debes resolver todas las declaraciones de Club o no enviar asignaciones manuales." });
      }
      const selectedOrganizationIds: string[] = [];
      for (const declaration of declarations.rows as Array<{ id: string; organization_id: string | null }>) {
        const organizationId = assignments.get(declaration.id) ?? declaration.organization_id;
        if (!organizationId) {
          await client.query("ROLLBACK");
          return reply.code(409).send({ message: "Hay una declaración ambigua que necesita asignación manual." });
        }
        const organization = await client.query(
          "SELECT id FROM organizations WHERE id=$1 AND organization_type='CLUB' AND status='ACTIVE'",
          [organizationId],
        );
        if (!organization.rowCount) {
          await client.query("ROLLBACK");
          return reply.code(409).send({ message: "Cada Club asignado debe existir y estar validado como activo." });
        }
        selectedOrganizationIds.push(organizationId);
        await client.query(
          "UPDATE registration_club_declarations SET organization_id=$1,resolution_status='CANDIDATE_EXISTING',resolution_note=NULL WHERE id=$2 AND application_id=$3",
          [organizationId, declaration.id, application.id],
        );
      }
      if (new Set(selectedOrganizationIds).size !== selectedOrganizationIds.length) {
        await client.query("ROLLBACK");
        return reply.code(409).send({ message: "No se puede asignar dos veces el mismo Club a una solicitud." });
      }

      const membershipType = application.category === "CONQUISTADOR" ? "MEMBER" : "SERVES";
      for (const organizationId of selectedOrganizationIds) {
        await client.query(
          "INSERT INTO organization_memberships (user_id,organization_id,membership_type,status,started_at) VALUES ($1,$2,$3,'ACTIVE',now())",
          [application.user_id, organizationId, membershipType],
        );
      }

      await client.query(
        "UPDATE registration_applications SET status='APPROVED',resolved_at=now() WHERE id=$1",
        [application.id],
      );
      await client.query(
        "UPDATE users SET account_status='PENDING_VERIFICATION',updated_at=now() WHERE id=$1",
        [application.user_id],
      );
      await client.query(
        "UPDATE registration_status_tokens SET expires_at=now()+interval '30 days' WHERE application_id=$1",
        [application.id],
      );
      await client.query(
        "INSERT INTO registration_application_decisions (application_id,decision,decided_by_user_id) VALUES ($1,'APPROVED',$2)",
        [application.id, request.user.sub],
      );
      await recordAdministrativeAudit(client, {
        actorUserId: request.user.sub, targetUserId: application.user_id,
        eventKey: "REGISTRATION_APPLICATION_APPROVED", domain: "ADMINISTRATION",
        afterState: { applicationId: application.id, status: "APPROVED_PENDING_EMAIL_VERIFICATION", organizationIds: selectedOrganizationIds },
      });
      const queued = await queueAuthAction(client, {
        userId: application.user_id,
        purpose: "EMAIL_VERIFICATION",
        channel: "EMAIL",
        templateKey: "EMAIL_VERIFICATION",
        recipient: application.email,
        expiresInMinutes: 1440,
        context: { product: "ELITE HERALDS" },
      });
      await client.query("COMMIT");
      return reply.send({ status: "APPROVED_PENDING_EMAIL_VERIFICATION", deliveryQueued: true, deliveryReference: queued.outboxId });
    } catch (error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(503).send({ message: "No fue posible completar la decisión. Verifica la configuración de entrega y vuelve a intentarlo." });
    } finally {
      client.release();
    }
  });
}
