import type { PoolClient } from "pg";

export type AdministrativePermissionDomain =
  | "PERSONAL_DATA" | "ORGANIZATIONS" | "ACCREDITATIONS"
  | "HISTORY" | "STATISTICS" | "ADMINISTRATION";
export type AdministrativePermissionMode = "READ" | "WRITE";
export type UserCategory = "CONQUISTADOR" | "GUIA_MAYOR";

export interface AdministrativeAccessRequest {
  actorUserId: string;
  organizationId: string;
  domain: AdministrativePermissionDomain;
  mode: AdministrativePermissionMode;
  category?: UserCategory | null;
}

/**
 * Server-side authorization. Platform authority is global; organizational
 * administrators need an active appointment, a descendant resource scope,
 * and an explicit AP-issued read/write grant. Pending suspension review blocks
 * every write immediately while leaving read access intact.
 */
export async function hasAdministrativeAccess(
  client: Pick<PoolClient, "query">,
  request: AdministrativeAccessRequest,
): Promise<boolean> {
  const platform = await client.query(
    "SELECT 1 FROM platform_authority WHERE user_id=$1",
    [request.actorUserId],
  );
  if (platform.rowCount) return true;

  const result = await client.query(
    `WITH RECURSIVE eligible_scopes AS (
       SELECT a.organization_id, false AS acting
         FROM administrative_appointments a
        WHERE a.user_id=$1 AND a.status='ACTIVE'
       UNION ALL
       SELECT d.organization_id, true AS acting
         FROM administrative_acting_delegations d
         JOIN administrative_appointments target
           ON target.id=d.suspended_appointment_id AND target.status='IN_REVIEW'
         JOIN administrative_appointments superior
           ON superior.id=d.acting_appointment_id
          AND superior.user_id=d.acting_user_id AND superior.status='ACTIVE'
        WHERE d.acting_user_id=$1 AND d.status='ACTIVE'
     ), scope_tree AS (
       SELECT o.id, o.parent_organization_id, o.id AS root_id, e.acting
         FROM organizations o
         JOIN eligible_scopes e ON e.organization_id=o.id
        WHERE o.status='ACTIVE'
       UNION ALL
       SELECT child.id, child.parent_organization_id, tree.root_id, tree.acting
         FROM organizations child
         JOIN scope_tree tree ON child.parent_organization_id=tree.id
        WHERE child.status='ACTIVE'
     )
     SELECT 1
       FROM scope_tree tree
      WHERE tree.id=$2
        AND (
          tree.acting OR EXISTS (
            SELECT 1
              FROM administrative_permission_grants g
             WHERE g.administrator_user_id=$1
               AND g.organization_id=tree.root_id
               AND g.permission_domain=$3
               AND g.permission_mode=$4
               AND g.revoked_at IS NULL
               AND (g.category_scope IS NULL OR g.category_scope=$5)
          )
        )
        AND (
          tree.acting OR $4 <> 'WRITE' OR NOT EXISTS (
            SELECT 1 FROM administrative_suspension_reviews review
            JOIN administrative_appointments appointment ON appointment.id=review.appointment_id
            WHERE appointment.user_id=$1 AND review.status='PENDING'
          )
        )
      LIMIT 1`,
    [request.actorUserId, request.organizationId, request.domain, request.mode, request.category ?? null],
  );
  return result.rowCount === 1;
}

export async function requireAdministrativeAccess(
  client: Pick<PoolClient, "query">,
  request: AdministrativeAccessRequest,
): Promise<void> {
  if (!await hasAdministrativeAccess(client, request)) {
    throw new Error("ADMINISTRATIVE_ACCESS_DENIED");
  }
}

export async function recordAdministrativeAudit(
  client: Pick<PoolClient, "query">,
  event: {
    actorUserId?: string | null;
    targetUserId?: string | null;
    organizationId?: string | null;
    eventKey: string;
    domain?: AdministrativePermissionDomain | null;
    reason?: string | null;
    beforeState?: unknown;
    afterState?: unknown;
  },
): Promise<void> {
  await client.query(
    `INSERT INTO administrative_audit_events
      (actor_user_id,target_user_id,organization_id,event_key,permission_domain,reason,before_state,after_state)
     VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb)`,
    [
      event.actorUserId ?? null, event.targetUserId ?? null,
      event.organizationId ?? null, event.eventKey, event.domain ?? null,
      event.reason ?? null,
      event.beforeState === undefined ? null : JSON.stringify(event.beforeState),
      event.afterState === undefined ? null : JSON.stringify(event.afterState),
    ],
  );
}
