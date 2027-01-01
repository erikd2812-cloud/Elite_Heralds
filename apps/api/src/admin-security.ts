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
    `WITH RECURSIVE eligible_appointments AS (
       SELECT a.id, a.organization_id
         FROM administrative_appointments a
        WHERE a.user_id=$1 AND a.status='ACTIVE'
     ), scope_tree AS (
       SELECT o.id, o.parent_organization_id, o.id AS root_id
         FROM organizations o
         JOIN eligible_appointments a ON a.organization_id=o.id
        WHERE o.status='ACTIVE'
       UNION ALL
       SELECT child.id, child.parent_organization_id, tree.root_id
         FROM organizations child
         JOIN scope_tree tree ON child.parent_organization_id=tree.id
        WHERE child.status='ACTIVE'
     )
     SELECT 1
       FROM scope_tree tree
       JOIN administrative_permission_grants grant
         ON grant.administrator_user_id=$1
        AND grant.organization_id=tree.root_id
        AND grant.permission_domain=$3
        AND grant.permission_mode=$4
        AND grant.revoked_at IS NULL
        AND (grant.category_scope IS NULL OR grant.category_scope=$5)
      WHERE tree.id=$2
        AND ($4 <> 'WRITE' OR NOT EXISTS (
          SELECT 1 FROM administrative_suspension_reviews review
          JOIN administrative_appointments appointment ON appointment.id=review.appointment_id
          WHERE appointment.user_id=$1 AND review.status='PENDING'
        ))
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
