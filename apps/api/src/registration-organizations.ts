import type { PoolClient } from "pg";

export type ClubResolutionStatus =
  | "CANDIDATE_EXISTING"
  | "CANDIDATE_PROVISIONAL"
  | "PROVISIONAL_CREATED"
  | "AMBIGUOUS";

export interface ClubResolution {
  organizationId: string | null;
  resolutionStatus: ClubResolutionStatus;
  resolutionNote: string | null;
}

interface CandidateOrganization {
  id: string;
  status: "PROVISIONAL" | "PENDING_VALIDATION" | "ACTIVE";
  city: string | null;
}

function normalized(value: string): string {
  return value.trim().toLocaleLowerCase("en-US");
}

/**
 * Resolves a declared club to a review candidate or creates a provisional
 * organization. This deliberately does not create an organization membership.
 * The caller must run this inside the registration transaction.
 */
export async function resolveClubDeclaration(
  client: PoolClient,
  applicationId: string,
  declaredClubName: string,
  country: string,
  declaredLocation: string | null,
): Promise<ClubResolution> {
  const name = declaredClubName.trim();
  const normalizedCountry = country.trim();
  const location = declaredLocation?.trim() || null;

  // Serialize resolution for a club name/country pair so concurrent sign-ups
  // cannot create duplicate provisional organizations.
  const lockKey = `eh-registration-club:${normalized(name)}:${normalized(normalizedCountry)}`;
  await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [lockKey]);

  const candidatesResult = await client.query<CandidateOrganization>(
    `SELECT id, status, city
       FROM organizations
      WHERE organization_type = 'CLUB'
        AND status IN ('PROVISIONAL', 'PENDING_VALIDATION', 'ACTIVE')
        AND lower(trim(name)) = lower(trim($1))
        AND lower(trim(coalesce(country, ''))) = lower(trim($2))
      ORDER BY created_at, id
      FOR KEY SHARE`,
    [name, normalizedCountry],
  );

  const candidates = candidatesResult.rows;
  let selected: CandidateOrganization | undefined;

  if (location) {
    const exact = candidates.filter(candidate =>
      candidate.city !== null && normalized(candidate.city) === normalized(location),
    );
    const unspecified = candidates.filter(candidate => candidate.city === null);

    if (exact.length === 1) selected = exact[0];
    else if (exact.length > 1) {
      const result: ClubResolution = {
        organizationId: null,
        resolutionStatus: "AMBIGUOUS",
        resolutionNote: "Hay varias organizaciones con el mismo nombre y ubicación; requiere revisión.",
      };
      await insertDeclaration(client, applicationId, name, location, result);
      return result;
    } else if (unspecified.length === 1) selected = unspecified[0];
    else if (unspecified.length > 1) {
      const result: ClubResolution = {
        organizationId: null,
        resolutionStatus: "AMBIGUOUS",
        resolutionNote: "Hay varias organizaciones sin ubicación confirmada; requiere revisión.",
      };
      await insertDeclaration(client, applicationId, name, location, result);
      return result;
    }
  } else if (candidates.length === 1) {
    selected = candidates[0];
  } else if (candidates.length > 1) {
    const result: ClubResolution = {
      organizationId: null,
      resolutionStatus: "AMBIGUOUS",
      resolutionNote: "Hay varios clubes posibles con el mismo nombre y país; requiere revisión.",
    };
    await insertDeclaration(client, applicationId, name, null, result);
    return result;
  }

  if (selected) {
    const result: ClubResolution = {
      organizationId: selected.id,
      resolutionStatus: selected.status === "PROVISIONAL"
        ? "CANDIDATE_PROVISIONAL"
        : "CANDIDATE_EXISTING",
      resolutionNote: null,
    };
    await insertDeclaration(client, applicationId, name, location, result);
    return result;
  }

  const created = await client.query<{ id: string }>(
    `INSERT INTO organizations
       (organization_type, name, country, city, status)
     VALUES ('CLUB', $1, $2, $3, 'PROVISIONAL')
     RETURNING id`,
    [name, normalizedCountry, location],
  );

  const createdOrganizationId = created.rows[0]?.id;
  if (!createdOrganizationId) throw new Error("Provisional club creation did not return an organization ID.");

  const result: ClubResolution = {
    organizationId: createdOrganizationId,
    resolutionStatus: "PROVISIONAL_CREATED",
    resolutionNote: null,
  };
  await insertDeclaration(client, applicationId, name, location, result);
  return result;
}

async function insertDeclaration(
  client: PoolClient,
  applicationId: string,
  name: string,
  location: string | null,
  result: ClubResolution,
): Promise<void> {
  await client.query(
    `INSERT INTO registration_club_declarations
       (application_id, declared_club_name, declared_club_location,
        organization_id, resolution_status, resolution_note)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [
      applicationId,
      name,
      location,
      result.organizationId,
      result.resolutionStatus,
      result.resolutionNote,
    ],
  );
}
