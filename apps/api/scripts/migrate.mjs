import { createHash } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";

const directory = join(dirname(fileURLToPath(import.meta.url)), "../migrations");
const client = new pg.Client({ connectionString: process.env.DATABASE_URL });
await client.connect();

function checksum(content) {
  return createHash("sha256").update(content, "utf8").digest("hex");
}

try {
  await client.query("SELECT pg_advisory_lock(741902631)");
  await client.query(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version VARCHAR(255) PRIMARY KEY,
      checksum CHAR(64) NOT NULL,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )
  `);

  const checksumColumn = await client.query(`
    SELECT is_nullable
      FROM information_schema.columns
     WHERE table_schema = current_schema()
       AND table_name = 'schema_migrations'
       AND column_name = 'checksum'
  `);

  if (checksumColumn.rowCount === 0) {
    const existing = await client.query("SELECT count(*)::int AS count FROM schema_migrations");
    if (existing.rows[0].count !== 0) {
      throw new Error(
        "Migration history exists without checksums. Refusing to assign fingerprints retroactively; an explicit, reviewed baseline is required.",
      );
    }
    await client.query("ALTER TABLE schema_migrations ADD COLUMN checksum CHAR(64)");
    await client.query("ALTER TABLE schema_migrations ALTER COLUMN checksum SET NOT NULL");
  }

  const files = (await readdir(directory))
    .filter(name => /^\\d+_.+\\.sql$/.test(name))
    .sort();

  for (const file of files) {
    const sql = await readFile(join(directory, file), "utf8");
    const fileChecksum = checksum(sql);
    const existing = await client.query(
      "SELECT checksum FROM schema_migrations WHERE version = $1",
      [file],
    );

    if (existing.rowCount) {
      if (existing.rows[0].checksum !== fileChecksum) {
        throw new Error(
          `Migration ${file} has changed after being applied. Expected checksum ${existing.rows[0].checksum}; found ${fileChecksum}. Refusing to continue.`,
        );
      }
      continue;
    }

    await client.query("BEGIN");
    try {
      await client.query(sql);
      await client.query(
        "INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)",
        [file, fileChecksum],
      );
      await client.query("COMMIT");
      console.log(`Applied migration: ${file} (sha256 ${fileChecksum})`);
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    }
  }
} finally {
  try {
    await client.query("SELECT pg_advisory_unlock(741902631)");
  } finally {
    await client.end();
  }
}
