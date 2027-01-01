import pg from "pg";

const client = new pg.Client({ connectionString: process.env.DATABASE_URL });
await client.connect();
try {
  const migrations = await client.query(
    "SELECT version FROM schema_migrations ORDER BY version",
  );
  const expected = [
    "0001_identity.sql",
    "0002_registration_organization_data.sql",
    "0003_dynamic_category_history.sql",
    "0004_organizations_and_authority.sql",
  ];
  const actual = migrations.rows.map(row => row.version);
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`Unexpected migration history: ${actual.join(", ")}`);
  }
  const tables = await client.query(`
    SELECT
      to_regclass('public.organizations') AS organizations,
      to_regclass('public.organization_memberships') AS memberships,
      to_regclass('public.administrative_appointments') AS appointments,
      to_regclass('public.registration_application_decisions') AS decisions
  `);
  if (Object.values(tables.rows[0]).some(value => value === null)) {
    throw new Error("One or more required core tables are missing.");
  }
  console.log("Applied migrations:", actual);
  console.log("Core database tables:", tables.rows[0]);
} finally {
  await client.end();
}
