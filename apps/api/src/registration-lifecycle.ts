import type { Pool } from "pg";

/**
 * Purges rejected registrations after their mandatory 72-hour retention window.
 * The caller must provide an already configured pool. Each batch is atomic and
 * uses SKIP LOCKED so multiple workers cannot purge the same application.
 */
export async function purgeRejectedAccounts(pool: Pick<Pool, "connect">, batchSize = 100): Promise<number> {
  if (!Number.isInteger(batchSize) || batchSize < 1 || batchSize > 1000) {
    throw new Error("Purge batch size must be an integer between 1 and 1000.");
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const expired = await client.query<{
      application_id: string;
      user_id: string;
      category: "CONQUISTADOR" | "GUIA_MAYOR";
      rejected_at: Date;
      reason: string;
    }>(
      `SELECT a.id AS application_id, a.user_id, u.category, a.rejected_at,
              d.reason
         FROM registration_applications a
         JOIN users u ON u.id = a.user_id
         JOIN LATERAL (
           SELECT reason
             FROM registration_application_decisions
            WHERE application_id = a.id AND decision = 'REJECTED'
            ORDER BY decided_at DESC, id DESC
            LIMIT 1
         ) d ON true
        WHERE a.status = 'REJECTED'
          AND a.purge_after <= now()
        ORDER BY a.purge_after, a.id
        LIMIT $1
        FOR UPDATE OF a SKIP LOCKED`,
      [batchSize],
    );

    for (const row of expired.rows) {
      await client.query(
        `INSERT INTO registration_rejection_archive (category, reason, rejected_at)
         VALUES ($1, $2, $3)`,
        [row.category, row.reason, row.rejected_at],
      );
    }

    if (expired.rows.length) {
      const organizationRows = await client.query(
        "SELECT DISTINCT organization_id FROM registration_club_declarations WHERE application_id=ANY($1::uuid[]) AND organization_id IS NOT NULL",
        [expired.rows.map(row => row.application_id)],
      );
      await client.query(
        "DELETE FROM users WHERE id = ANY($1::uuid[])",
        [expired.rows.map(row => row.user_id)],
      );
      const organizationIds = organizationRows.rows.map(row => row.organization_id);
      if (organizationIds.length) {
        await client.query(
          "DELETE FROM organizations o WHERE o.id=ANY($1::uuid[]) AND o.status=$2 AND NOT EXISTS (SELECT 1 FROM registration_club_declarations d WHERE d.organization_id=o.id) AND NOT EXISTS (SELECT 1 FROM organization_memberships m WHERE m.organization_id=o.id) AND NOT EXISTS (SELECT 1 FROM administrative_appointments a WHERE a.organization_id=o.id)",
          [organizationIds, "PROVISIONAL"],
        );
      }
    }

    await client.query("DELETE FROM registration_status_tokens WHERE expires_at <= now()");
    await client.query("COMMIT");
    return expired.rows.length;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}
