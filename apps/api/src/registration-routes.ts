import type { FastifyInstance } from "fastify";
import { createHash } from "node:crypto";
import { z } from "zod";
import { pool } from "./db.js";

const statusSchema = z.object({
  applicationReference: z.uuid(),
  statusToken: z.string().regex(/^[0-9a-f]{64}$/),
});

function hashToken(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("hex");
}

export async function registerRegistrationRoutes(app: FastifyInstance): Promise<void> {
  app.post("/v1/auth/registration-status", async (request, reply) => {
    const parsed = statusSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(404).send({ message: "Solicitud no encontrada." });

    const result = await pool.query(
      "SELECT a.status, a.created_at, a.resolved_at, u.account_status, d.reason AS decision_reason, d.decided_at " +
      "FROM registration_status_tokens t JOIN registration_applications a ON a.id=t.application_id " +
      "JOIN users u ON u.id=a.user_id LEFT JOIN LATERAL (SELECT reason, decided_at FROM registration_application_decisions " +
      "WHERE application_id=a.id ORDER BY decided_at DESC, id DESC LIMIT 1) d ON true " +
      "WHERE a.id=$1 AND t.token_hash=$2 AND (t.expires_at IS NULL OR t.expires_at > now())",
      [parsed.data.applicationReference, hashToken(parsed.data.statusToken)],
    );
    if (!result.rowCount) return reply.code(404).send({ message: "Solicitud no encontrada." });

    const row = result.rows[0] as {
      status: string;
      created_at: Date;
      resolved_at: Date | null;
      account_status: string;
      decision_reason: string | null;
      decided_at: Date | null;
    };
    return reply.send({
      status: row.status,
      accountStatus: row.account_status,
      submittedAt: row.created_at,
      resolvedAt: row.resolved_at,
      decisionReason: row.status === "REJECTED" ? row.decision_reason : null,
      decidedAt: row.decided_at,
    });
  });

  app.post("/v1/auth/registration/cancel", async (request, reply) => {
    const parsed = statusSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(404).send({ message: "Solicitud no encontrada." });

    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const result = await client.query(
        "SELECT a.user_id, a.status FROM registration_status_tokens t " +
        "JOIN registration_applications a ON a.id=t.application_id " +
        "WHERE a.id=$1 AND t.token_hash=$2 AND (t.expires_at IS NULL OR t.expires_at > now()) FOR UPDATE OF a",
        [parsed.data.applicationReference, hashToken(parsed.data.statusToken)],
      );
      if (!result.rowCount) {
        await client.query("ROLLBACK");
        return reply.code(404).send({ message: "Solicitud no encontrada." });
      }
      if (result.rows[0].status !== "PENDING") {
        await client.query("ROLLBACK");
        return reply.code(409).send({ message: "Solo se puede cancelar una solicitud pendiente." });
      }
      const declaredOrganizations = await client.query("SELECT organization_id FROM registration_club_declarations WHERE application_id=$1 AND organization_id IS NOT NULL", [parsed.data.applicationReference]);
      await client.query("DELETE FROM users WHERE id=$1", [result.rows[0].user_id]);
      const organizationIds = declaredOrganizations.rows.map(row => row.organization_id);
      if (organizationIds.length) {
        await client.query("DELETE FROM organizations o WHERE o.id=ANY($1::uuid[]) AND o.status=$2 AND NOT EXISTS (SELECT 1 FROM registration_club_declarations d WHERE d.organization_id=o.id) AND NOT EXISTS (SELECT 1 FROM organization_memberships m WHERE m.organization_id=o.id) AND NOT EXISTS (SELECT 1 FROM administrative_appointments a WHERE a.organization_id=o.id)", [organizationIds, "PROVISIONAL"]);
      }
      await client.query("COMMIT");
      return reply.code(204).send();
    } catch (error) {
      await client.query("ROLLBACK");
      request.log.error(error);
      return reply.code(500).send({ message: "No fue posible cancelar la solicitud." });
    } finally {
      client.release();
    }
  });
}
