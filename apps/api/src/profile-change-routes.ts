import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { pool } from "./db.js";
import { queueAuthAction, queueNotification } from "./auth-actions.js";
import { hasAdministrativeAccess, recordAdministrativeAudit } from "./admin-security.js";

const changeItemSchema = z.discriminatedUnion("field", [
  z.object({ field: z.literal("FULL_NAME"), value: z.string().trim().min(3).max(160) }),
  z.object({ field: z.literal("USERNAME"), value: z.string().trim().regex(/^[\p{L}\p{N}_.-]{3,40}$/u) }),
  z.object({ field: z.literal("BIRTH_DATE"), value: z.iso.date() }),
  z.object({ field: z.literal("SEX"), value: z.enum(["M", "F"]) }),
  z.object({ field: z.literal("EMAIL"), value: z.string().trim().email().max(254).transform(value => value.toLowerCase()) }),
  z.object({ field: z.literal("PHONE"), value: z.string().trim().min(5).max(30) }),
  z.object({ field: z.literal("PROFILE_PHOTO"), value: z.string().url().max(2048).refine(value => value.startsWith("https://")).nullable() }),
  z.object({ field: z.literal("COUNTRY"), value: z.string().trim().min(2).max(100) }),
  z.object({ field: z.literal("CITY"), value: z.string().trim().min(2).max(100) }),
  z.object({ field: z.literal("REGION"), value: z.string().trim().min(2).max(100) }),
  z.object({ field: z.literal("CLUBS"), value: z.array(z.uuid()).min(1).max(20) }),
]);
const requestSchema = z.object({ changes: z.array(changeItemSchema).min(1).max(11) }).superRefine((value, context) => {
  const fields = value.changes.map(item => item.field);
  if (new Set(fields).size !== fields.length) {
    context.addIssue({ code: "custom", path: ["changes"], message: "Cada campo solo puede aparecer una vez por solicitud." });
  }
});
const requestParamsSchema = z.object({ requestId: z.uuid() });
const decisionSchema = z.object({
  decisions: z.array(z.object({
    itemId: z.uuid(),
    decision: z.enum(["APPROVED", "REJECTED"]),
    reason: z.string().trim().min(10).max(2000).optional(),
  })).min(1).max(11),
}).superRefine((value, context) => {
  const ids = value.decisions.map(item => item.itemId);
  if (new Set(ids).size !== ids.length) {
    context.addIssue({ code: "custom", path: ["decisions"], message: "No se permiten decisiones duplicadas." });
  }
  value.decisions.forEach((item, index) => {
    if (item.decision === "REJECTED" && !item.reason) {
      context.addIssue({ code: "custom", path: ["decisions", index, "reason"], message: "Cada rechazo requiere un motivo." });
    }
  });
});

function ageAt(date: string): number {
  const [year = 0, month = 0, day = 0] = date.split("-").map(Number);
  const now = new Date();
  let age = now.getUTCFullYear() - year;
  if (now.getUTCMonth() + 1 < month || (now.getUTCMonth() + 1 === month && now.getUTCDate() < day)) age--;
  return age;
}

async function canDecideProfileChange(
  client: import("pg").PoolClient,
  actorId: string,
  user: { id: string; category: "CONQUISTADOR" | "GUIA_MAYOR"; country: string | null; city: string | null; region: string | null },
): Promise<boolean> {
  const platform = await client.query("SELECT 1 FROM platform_authority WHERE user_id=$1", [actorId]);
  if (platform.rowCount) return true;
  if (actorId === user.id) return false;

  if (user.category === "GUIA_MAYOR") {
    if (!user.city || !user.region) return false;
    const zones = await client.query(
      "SELECT id FROM organizations WHERE organization_type='DISTRICT_ZONE' AND status='ACTIVE' " +
      "AND lower(trim(city))=lower(trim($1)) AND lower(trim(region))=lower(trim($2)) " +
      "AND (country IS NULL OR lower(trim(country))=lower(trim($3)))",
      [user.city, user.region, user.country ?? ""],
    );
    if (zones.rowCount !== 1) return false;
    const authority = await client.query(
      "SELECT 1 FROM administrative_appointments WHERE user_id=$1 AND organization_id=$2 " +
      "AND administrative_role='DISTRICT_ZONE_ADMIN' AND status='ACTIVE'",
      [actorId, zones.rows[0].id],
    );
    return authority.rowCount === 1 && await hasAdministrativeAccess(client,{
      actorUserId:actorId,organizationId:zones.rows[0].id,domain:"PERSONAL_DATA",mode:"WRITE",category:user.category,
    });
  }

  const membership = await client.query(
    "SELECT organization_id FROM organization_memberships WHERE user_id=$1 AND membership_type='MEMBER' AND status='ACTIVE'",
    [user.id],
  );
  if (membership.rowCount !== 1) return false;
  const club = await client.query(
    "SELECT parent_organization_id FROM organizations WHERE id=$1 AND organization_type='CLUB' AND status='ACTIVE'",
    [membership.rows[0].organization_id],
  );
  if (!club.rowCount) return false;
  const clubAuthorities = await client.query(
    "SELECT user_id FROM administrative_appointments WHERE organization_id=$1 AND status='ACTIVE' " +
    "AND administrative_role IN ('CLUB_ADMIN','CLUB_SECONDARY_AUTHORITY')",
    [membership.rows[0].organization_id],
  );
  if (clubAuthorities.rowCount) {
    const isClubAuthority = clubAuthorities.rows.some(row => row.user_id === actorId);
    return isClubAuthority && await hasAdministrativeAccess(client,{
      actorUserId:actorId,organizationId:membership.rows[0].organization_id,domain:"PERSONAL_DATA",mode:"WRITE",category:user.category,
    });
  }
  const zoneAuthority = await client.query(
    "SELECT 1 FROM administrative_appointments WHERE user_id=$1 AND organization_id=$2 " +
    "AND administrative_role='DISTRICT_ZONE_ADMIN' AND status='ACTIVE'",
    [actorId, club.rows[0].parent_organization_id],
  );
  return zoneAuthority.rowCount === 1 && await hasAdministrativeAccess(client,{
    actorUserId:actorId,organizationId:membership.rows[0].organization_id,domain:"PERSONAL_DATA",mode:"WRITE",category:user.category,
  });
}


async function currentProfileField(client: import("pg").PoolClient, userId: string, field: string): Promise<unknown> {
  if (field === "CLUBS") {
    const result = await client.query(
      "SELECT COALESCE(array_agg(organization_id ORDER BY organization_id),'{}'::uuid[]) AS value FROM organization_memberships WHERE user_id=$1 AND status='ACTIVE' AND membership_type IN ('MEMBER','SERVES')",
      [userId],
    );
    return result.rows[0].value;
  }
  const userFields: Record<string,string> = {
    FULL_NAME:"full_name", USERNAME:"username", BIRTH_DATE:"birth_date",
    SEX:"sex", EMAIL:"email", PHONE:"phone",
  };
  if (userFields[field]) {
    const result=await client.query("SELECT "+userFields[field]+" AS value FROM users WHERE id=$1",[userId]);
    return result.rows[0]?.value ?? null;
  }
  const profileFields: Record<string,string> = {
    PROFILE_PHOTO:"profile_photo_url", COUNTRY:"country", CITY:"city", REGION:"region",
  };
  if (profileFields[field]) {
    const result=await client.query("SELECT "+profileFields[field]+" AS value FROM user_profiles WHERE user_id=$1",[userId]);
    return result.rows[0]?.value ?? null;
  }
  return null;
}

export async function registerProfileChangeRoutes(app: FastifyInstance): Promise<void> {
  app.post("/v1/auth/profile-change-requests", { preHandler: [app.authenticate] }, async (request, reply) => {
    const parsed = requestSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ message: "Los campos solicitados no son válidos." });
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT sync_user_category($1)", [request.user.sub]);
      const user = await client.query("SELECT category FROM users WHERE id=$1 AND account_status=$2 FOR UPDATE", [request.user.sub, "ACTIVE"]);
      if (!user.rowCount) {
        await client.query("ROLLBACK");
        return reply.code(404).send({ message: "Cuenta no encontrada." });
      }
      const category = user.rows[0].category as "CONQUISTADOR" | "GUIA_MAYOR";
      for (const change of parsed.data.changes) {
        if (change.field === "BIRTH_DATE" && ageAt(change.value) < 10) {
          await client.query("ROLLBACK");
          return reply.code(400).send({ message: "La edad mínima para la cuenta es de 10 años." });
        }
        if (change.field === "CLUBS" && category === "CONQUISTADOR" && change.value.length !== 1) {
          await client.query("ROLLBACK");
          return reply.code(400).send({ message: "Un Conquistador solo puede solicitar un Club." });
        }
        if (change.field === "CLUBS") {
          const clubs = await client.query(
            "SELECT id FROM organizations WHERE id=ANY($1::uuid[]) AND organization_type='CLUB' AND status='ACTIVE'",
            [change.value],
          );
          if (clubs.rowCount !== change.value.length) {
            await client.query("ROLLBACK");
            return reply.code(400).send({ message: "Todos los Clubes solicitados deben estar validados y activos." });
          }
        }
      }

      const created = await client.query(
        "INSERT INTO user_profile_change_requests (user_id) VALUES ($1) RETURNING id",
        [request.user.sub],
      );
      const requestId = created.rows[0].id as string;
      for (const change of parsed.data.changes) {
        await client.query(
          "UPDATE user_profile_change_items SET status='SUPERSEDED',decided_at=now() " +
          "WHERE user_id=$1 AND field_key=$2 AND status='PENDING'",
          [request.user.sub, change.field],
        );
        await client.query(
          "INSERT INTO user_profile_change_items (request_id,user_id,field_key,requested_value) VALUES ($1,$2,$3,$4::jsonb)",
          [requestId, request.user.sub, change.field, JSON.stringify(change.value)],
        );
      }
      await client.query(
        "DELETE FROM user_profile_change_requests r WHERE r.user_id=$1 AND r.id<>$2 " +
        "AND NOT EXISTS (SELECT 1 FROM user_profile_change_items i WHERE i.request_id=r.id AND i.status IN ('PENDING','APPROVED_PENDING_VERIFICATION'))",
        [request.user.sub, requestId],
      );
      await client.query("COMMIT");
      return reply.code(201).send({ requestId, submittedFields: parsed.data.changes.length, status: "PENDING" });
    } catch (error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(409).send({ message: "No fue posible registrar la solicitud de cambios." });
    } finally {
      client.release();
    }
  });

  app.post("/v1/auth/profile-change-requests/:requestId/cancel", {
    preHandler: [app.authenticate],
  }, async (request, reply) => {
    const params = requestParamsSchema.safeParse(request.params);
    if (!params.success) return reply.code(404).send({ message: "Solicitud no encontrada." });
    const result = await pool.query(
      "UPDATE user_profile_change_items SET status='CANCELLED',decided_at=now() " +
      "WHERE request_id=$1 AND user_id=$2 AND status='PENDING' RETURNING id",
      [params.data.requestId, request.user.sub],
    );
    if (!result.rowCount) return reply.code(404).send({ message: "No hay campos pendientes para cancelar." });
    await pool.query(
      "DELETE FROM user_profile_change_requests r WHERE r.id=$1 AND r.user_id=$2 " +
      "AND NOT EXISTS (SELECT 1 FROM user_profile_change_items i WHERE i.request_id=r.id AND i.status IN ('PENDING','APPROVED_PENDING_VERIFICATION'))",
      [params.data.requestId, request.user.sub],
    );
    return reply.code(204).send();
  });

  app.post("/v1/admin/profile-change-requests/:requestId/decision", {
    preHandler: [app.authenticate],
  }, async (request, reply) => {
    const params = requestParamsSchema.safeParse(request.params);
    const parsed = decisionSchema.safeParse(request.body);
    if (!params.success || !parsed.success) return reply.code(400).send({ message: "La decisión no es válida." });
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const changeRequest = await client.query(
        "SELECT r.id,r.user_id,u.category,COALESCE(p.country,a.country) AS country,COALESCE(p.city,a.residence_city) AS city,COALESCE(p.region,a.residence_region) AS region,u.email " +
        "FROM user_profile_change_requests r JOIN users u ON u.id=r.user_id " +
        "LEFT JOIN user_profiles p ON p.user_id=u.id LEFT JOIN LATERAL (SELECT country,residence_city,residence_region FROM registration_applications WHERE user_id=u.id ORDER BY created_at DESC LIMIT 1) a ON true WHERE r.id=$1 FOR UPDATE OF r,u",
        [params.data.requestId],
      );
      if (!changeRequest.rowCount) {
        await client.query("ROLLBACK");
        return reply.code(404).send({ message: "Solicitud no encontrada." });
      }
      const user = changeRequest.rows[0] as {
        id: string; user_id: string; category: "CONQUISTADOR" | "GUIA_MAYOR";
        country: string | null; city: string | null; region: string | null; email: string;
      };
      const platformAuthority = await client.query("SELECT 1 FROM platform_authority WHERE user_id=$1", [request.user.sub]);
      const isPlatformAdmin = platformAuthority.rows.length > 0;
      const authorized = await canDecideProfileChange(client, request.user.sub, {
        id: user.user_id, category: user.category, country: user.country, city: user.city, region: user.region,
      });
      if (!authorized) {
        await client.query("ROLLBACK");
        return reply.code(403).send({ message: "No tienes autoridad sobre esta cuenta." });
      }
      const itemIds = parsed.data.decisions.map(item => item.itemId);
      const items = await client.query(
        "SELECT id,field_key,requested_value FROM user_profile_change_items " +
        "WHERE request_id=$1 AND id=ANY($2::uuid[]) AND status=$3 ORDER BY CASE field_key WHEN $4 THEN 0 WHEN $5 THEN 1 ELSE 2 END FOR UPDATE",
[params.data.requestId, itemIds, "PENDING", "BIRTH_DATE", "CLUBS"],
      );
      if (items.rowCount !== itemIds.length) {
        await client.query("ROLLBACK");
        return reply.code(409).send({ message: "Uno o más campos ya fueron resueltos." });
      }
      if (!isPlatformAdmin && (items.rows as Array<{ field_key: string }>).some(item =>
        !["PHONE", "PROFILE_PHOTO", "COUNTRY", "CITY", "REGION", "CLUBS"].includes(item.field_key)
      )) {
        await client.query("ROLLBACK");
        return reply.code(403).send({ message: "Los cambios de identidad, nacimiento, sexo, usuario y correo requieren intervención de la autoridad de la plataforma." });
      }
      const decisions = new Map(parsed.data.decisions.map(item => [item.itemId, item]));
      const outcomes = [];
      let currentCategory = user.category;
      const hasApprovedClubChange = (items.rows as Array<{ id: string; field_key: string }>).some(item => item.field_key === "CLUBS" && decisions.get(item.id)?.decision === "APPROVED");
      for (const item of items.rows as Array<{ id: string; field_key: string; requested_value: unknown }>) {
        const decision = decisions.get(item.id)!;
        const value = item.requested_value as any;
        const beforeValue = await currentProfileField(client,user.user_id,item.field_key);
        if (decision.decision === "REJECTED") {
          await client.query(
            "UPDATE user_profile_change_items SET status='REJECTED',rejection_reason=$2,decided_by_user_id=$3,decided_at=now() WHERE id=$1",
            [item.id, decision.reason, request.user.sub],
          );
          await recordAdministrativeAudit(client,{
            actorUserId:request.user.sub,targetUserId:user.user_id,
            eventKey:"PROFILE_CHANGE_FIELD_REJECTED",domain:"PERSONAL_DATA",reason:decision.reason,
            beforeState:{field:item.field_key,currentValue:beforeValue,requestedValue:value},
            afterState:{field:item.field_key,status:"REJECTED"},
          });
          outcomes.push({ field: item.field_key, status: "REJECTED", reason: decision.reason });
          continue;
        }

        if (item.field_key === "EMAIL") {
          const nextEmail = String(value);
          if (nextEmail.toLowerCase() === user.email.toLowerCase()) {
            await client.query("ROLLBACK");
            return reply.code(409).send({ message: "El nuevo correo ya es el correo actual." });
          }
          await client.query("UPDATE user_profile_change_items SET status=$2,decided_at=now() WHERE user_id=$1 AND field_key=$3 AND status=$4", [user.user_id, "SUPERSEDED", "EMAIL", "APPROVED_PENDING_VERIFICATION"]);
          await client.query("DELETE FROM user_profile_change_requests r WHERE r.user_id=$1 AND r.id<>$2 AND NOT EXISTS (SELECT 1 FROM user_profile_change_items i WHERE i.request_id=r.id AND i.status IN ($3,$4))", [user.user_id, params.data.requestId, "PENDING", "APPROVED_PENDING_VERIFICATION"]);
          await client.query("UPDATE users SET pending_email=$2,updated_at=now() WHERE id=$1", [user.user_id, nextEmail]);
          await queueAuthAction(client, {
            userId: user.user_id, purpose: "EMAIL_CHANGE", channel: "EMAIL",
            templateKey: "EMAIL_CHANGE_VERIFICATION", recipient: nextEmail, expiresInMinutes: 1440,
            context: { product: "ELITE HERALDS" },
          });
          await client.query(
            "UPDATE user_profile_change_items SET status='APPROVED_PENDING_VERIFICATION',decided_by_user_id=$2,decided_at=now() WHERE id=$1",
            [item.id, request.user.sub],
          );
          await recordAdministrativeAudit(client,{
            actorUserId:request.user.sub,targetUserId:user.user_id,
            eventKey:"PROFILE_EMAIL_CHANGE_APPROVED_PENDING_VERIFICATION",domain:"PERSONAL_DATA",
            beforeState:{field:item.field_key,currentValue:beforeValue},
            afterState:{field:item.field_key,pendingEmail:nextEmail,status:"APPROVED_PENDING_VERIFICATION"},
          });
          outcomes.push({ field: item.field_key, status: "APPROVED_PENDING_VERIFICATION" });
          continue;
        }

        if (item.field_key === "FULL_NAME") await client.query("UPDATE users SET full_name=$2,updated_at=now() WHERE id=$1", [user.user_id, value]);
        else if (item.field_key === "USERNAME") await client.query("UPDATE users SET username=$2,updated_at=now() WHERE id=$1", [user.user_id, value]);
        else if (item.field_key === "BIRTH_DATE") {
          await client.query("UPDATE users SET birth_date=$2,updated_at=now() WHERE id=$1", [user.user_id, value]);
          await client.query("SELECT sync_user_category($1)", [user.user_id]);
          const categoryResult = await client.query("SELECT category FROM users WHERE id=$1", [user.user_id]);
          const nextCategory = categoryResult.rows[0].category as "CONQUISTADOR" | "GUIA_MAYOR";
          if (nextCategory !== currentCategory && !hasApprovedClubChange) {
            if (nextCategory === "GUIA_MAYOR") {
              await client.query("UPDATE organization_memberships SET membership_type=$2 WHERE user_id=$1 AND status=$3 AND membership_type=$4", [user.user_id, "SERVES", "ACTIVE", "MEMBER"]);
            } else {
              const activeServiceClubs = await client.query("SELECT id FROM organization_memberships WHERE user_id=$1 AND status=$2 AND membership_type=$3", [user.user_id, "ACTIVE", "SERVES"]);
              if (activeServiceClubs.rows.length > 1) {
                await client.query("ROLLBACK");
                return reply.code(409).send({ message: "Para cambiar a Conquistador también debes solicitar un único Club." });
              }
              await client.query("UPDATE organization_memberships SET membership_type=$2 WHERE user_id=$1 AND status=$3 AND membership_type=$4", [user.user_id, "MEMBER", "ACTIVE", "SERVES"]);
            }
          }
          currentCategory = nextCategory;
        }
        else if (item.field_key === "SEX") await client.query("UPDATE users SET sex=$2,updated_at=now() WHERE id=$1", [user.user_id, value]);
        else if (item.field_key === "PHONE") await client.query("UPDATE users SET phone=$2,updated_at=now() WHERE id=$1", [user.user_id, value]);
        else if (item.field_key === "PROFILE_PHOTO") {
          await client.query(
            "INSERT INTO user_profiles (user_id,profile_photo_url) VALUES ($1,$2) " +
            "ON CONFLICT (user_id) DO UPDATE SET profile_photo_url=EXCLUDED.profile_photo_url,updated_at=now()",
            [user.user_id, value],
          );
        }
        else if (["COUNTRY","CITY","REGION"].includes(item.field_key)) {
          const column = item.field_key.toLowerCase();
          await client.query(
            "INSERT INTO user_profiles (user_id," + column + ") VALUES ($1,$2) " +
            "ON CONFLICT (user_id) DO UPDATE SET " + column + "=EXCLUDED." + column + ",updated_at=now()",
            [user.user_id, value],
          );
        }
        else if (item.field_key === "CLUBS") {
          const clubIds = value as string[];
          const clubs = await client.query(
            "SELECT id FROM organizations WHERE id=ANY($1::uuid[]) AND organization_type='CLUB' AND status='ACTIVE'",
            [clubIds],
          );
          if (clubs.rowCount !== clubIds.length || (currentCategory === "CONQUISTADOR" && clubIds.length !== 1)) {
            await client.query("ROLLBACK");
            return reply.code(409).send({ message: "La asignación de Club no es válida para la categoría de la cuenta." });
          }
          await client.query(
            "UPDATE organization_memberships SET status='ENDED',ended_at=now() " +
            "WHERE user_id=$1 AND status='ACTIVE' AND membership_type IN ('MEMBER','SERVES')",
            [user.user_id],
          );
          const membershipType = currentCategory === "CONQUISTADOR" ? "MEMBER" : "SERVES";
          for (const clubId of clubIds) {
            await client.query(
              "INSERT INTO organization_memberships (user_id,organization_id,membership_type,status,started_at) VALUES ($1,$2,$3,'ACTIVE',now())",
              [user.user_id, clubId, membershipType],
            );
          }
        }

        await client.query(
          "UPDATE user_profile_change_items SET status='APPROVED',decided_by_user_id=$2,decided_at=now() WHERE id=$1",
          [item.id, request.user.sub],
        );
        await recordAdministrativeAudit(client,{
          actorUserId:request.user.sub,targetUserId:user.user_id,
          eventKey:"PROFILE_CHANGE_FIELD_APPROVED",domain:"PERSONAL_DATA",
          beforeState:{field:item.field_key,value:beforeValue},
          afterState:{field:item.field_key,value},
        });
        outcomes.push({ field: item.field_key, status: "APPROVED" });
      }

      const remaining = await client.query(
        "SELECT count(*)::int AS count FROM user_profile_change_items WHERE request_id=$1 AND status IN ('PENDING','APPROVED_PENDING_VERIFICATION')",
        [params.data.requestId],
      );
      if (remaining.rows[0].count === 0) {
        await client.query("DELETE FROM user_profile_change_requests WHERE id=$1", [params.data.requestId]);
      } else {
        await client.query(
          "UPDATE user_profile_change_requests SET status='PARTIALLY_RESOLVED' WHERE id=$1",
          [params.data.requestId],
        );
      }
      await queueNotification(client, {
        userId: user.user_id,
        channel: "EMAIL",
        templateKey: "PROFILE_CHANGE_RESOLVED",
        payload: { recipient: user.email, outcomes, product: "ELITE HERALDS" },
      });
      await client.query("COMMIT");
      return reply.send({ status: remaining.rows[0].count === 0 ? "RESOLVED" : "PARTIALLY_RESOLVED", outcomes });
    } catch (error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(409).send({ message: "No fue posible resolver los cambios solicitados." });
    } finally {
      client.release();
    }
  });
}
