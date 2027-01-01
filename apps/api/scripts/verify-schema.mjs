import { createHash } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";

const directory = join(dirname(fileURLToPath(import.meta.url)), "../migrations");
const client = new pg.Client({ connectionString: process.env.DATABASE_URL });

function checksum(content) {
  return createHash("sha256").update(content, "utf8").digest("hex");
}

await client.connect();
try {
  const files = (await readdir(directory))
    .filter(name => /^\d+_.+\.sql$/.test(name))
    .sort();

  const migrations = await client.query(
    "SELECT version, checksum FROM schema_migrations ORDER BY version",
  );
  const actual = migrations.rows.map(row => row.version);

  if (JSON.stringify(actual) !== JSON.stringify(files)) {
    throw new Error(
      `Migration history does not match repository files. Applied: ${actual.join(", ")}; files: ${files.join(", ")}`,
    );
  }

  for (const row of migrations.rows) {
    const sql = await readFile(join(directory, row.version), "utf8");
    const expectedChecksum = checksum(sql);
    if (row.checksum !== expectedChecksum) {
      throw new Error(
        `Migration checksum mismatch for ${row.version}. Database: ${row.checksum}; repository: ${expectedChecksum}`,
      );
    }
  }

  const tables = await client.query(`
    SELECT
      to_regclass('public.users') AS users,
      to_regclass('public.user_credentials') AS credentials,
      to_regclass('public.registration_applications') AS applications,
      to_regclass('public.registration_club_declarations') AS club_declarations,
      to_regclass('public.user_category_history') AS category_history,
      to_regclass('public.organizations') AS organizations,
      to_regclass('public.organization_memberships') AS memberships,
      to_regclass('public.administrative_appointments') AS appointments,
      to_regclass('public.registration_application_decisions') AS decisions,
      to_regclass('public.registration_status_tokens') AS registration_status_tokens,
      to_regclass('public.registration_rejection_archive') AS registration_rejection_archive,
      to_regclass('public.platform_authority') AS platform_authority,
      to_regclass('public.auth_action_tokens') AS auth_action_tokens,
      to_regclass('public.notification_outbox') AS notification_outbox,
      to_regclass('public.platform_authority_history') AS platform_authority_history,
      to_regclass('public.user_profiles') AS user_profiles,
      to_regclass('public.user_profile_change_requests') AS user_profile_change_requests,
      to_regclass('public.user_profile_change_items') AS user_profile_change_items
  `);

  if (Object.values(tables.rows[0]).some(value => value === null)) {
    throw new Error("One or more required core tables are missing.");
  }

  const registrationColumns = await client.query(`
    SELECT column_name
      FROM information_schema.columns
     WHERE table_schema = current_schema()
       AND table_name = 'registration_club_declarations'
       AND column_name IN ('organization_id', 'resolution_status', 'resolution_note')
  `);
  const registrationColumnNames = registrationColumns.rows.map(row => row.column_name).sort();
  if (JSON.stringify(registrationColumnNames) !== JSON.stringify(["organization_id", "resolution_note", "resolution_status"])) {
    throw new Error("Registration club declaration resolution columns are missing.");
  }

  const retentionColumns = await client.query("SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=$1 AND column_name = ANY($2::text[])", ["registration_applications", ["rejected_at", "purge_after"]]);
  if (retentionColumns.rowCount !== 2) throw new Error("Registration rejection retention columns are missing.");

  const authColumns = await client.query("SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=$1 AND column_name = ANY($2::text[])", ["users", ["email_verified_at"]]);
  if (authColumns.rowCount !== 1) throw new Error("Verified-email account state column is missing.");
  const outboxColumns = await client.query("SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=$1 AND column_name = ANY($2::text[])", ["notification_outbox", ["user_id"]]);
  if (outboxColumns.rowCount !== 1) throw new Error("Notification outbox account-retention column is missing.");
  const pendingEmail = await client.query("SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=$1 AND column_name=$2", ["users", "pending_email"]);
  if (pendingEmail.rowCount !== 1) throw new Error("Pending email-change column is missing.");

  console.log("Verified migration files and SHA-256 checksums:", actual);
  console.log("Core database tables:", tables.rows[0]);
} finally {
  await client.end();
}
