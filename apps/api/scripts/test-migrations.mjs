import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import pg from "pg";

const client = new pg.Client({ connectionString: process.env.DATABASE_URL });
const migrationScript = new URL("./migrate.mjs", import.meta.url);
const verificationScript = new URL("./verify-schema.mjs", import.meta.url);

function run(script) {
  return spawnSync(process.execPath, [script.pathname], {
    encoding: "utf8",
    env: process.env,
  });
}

await client.connect();
let version;
let originalChecksum;

try {
  const before = await client.query(
    "SELECT version, checksum FROM schema_migrations ORDER BY version",
  );
  assert.ok(before.rowCount > 0, "Expected applied migrations before idempotency test");
  version = before.rows[0].version;
  originalChecksum = before.rows[0].checksum;

  const rerun = run(migrationScript);
  assert.equal(
    rerun.status,
    0,
    `Re-running migrations must succeed. stdout: ${rerun.stdout}\nstderr: ${rerun.stderr}`,
  );

  const after = await client.query(
    "SELECT version, checksum FROM schema_migrations ORDER BY version",
  );
  assert.deepEqual(
    after.rows,
    before.rows,
    "Re-running migrations must not add or alter migration history",
  );

  const alteredChecksum = originalChecksum[0] === "0"
    ? `f${originalChecksum.slice(1)}`
    : `0${originalChecksum.slice(1)}`;

  await client.query(
    "UPDATE schema_migrations SET checksum = $1 WHERE version = $2",
    [alteredChecksum, version],
  );

  const migrationGuard = run(migrationScript);
  assert.notEqual(
    migrationGuard.status,
    0,
    "Migration runner must reject an already-applied migration with a changed checksum",
  );
  assert.match(
    `${migrationGuard.stdout}\n${migrationGuard.stderr}`,
    /has changed after being applied/i,
    "Migration runner should report the checksum mismatch",
  );

  const verificationGuard = run(verificationScript);
  assert.notEqual(
    verificationGuard.status,
    0,
    "Schema verifier must reject a changed applied-migration checksum",
  );
  assert.match(
    `${verificationGuard.stdout}\n${verificationGuard.stderr}`,
    /checksum mismatch/i,
    "Schema verifier should report the checksum mismatch",
  );

  console.log("Migration safety tests passed: idempotent re-run and tamper detection.");
} finally {
  if (version && originalChecksum) {
    await client.query(
      "UPDATE schema_migrations SET checksum = $1 WHERE version = $2",
      [originalChecksum, version],
    );
  }
  await client.end();
}

const finalVerification = run(verificationScript);
assert.equal(
  finalVerification.status,
  0,
  `Schema verification must pass after checksum restoration. stdout: ${finalVerification.stdout}\nstderr: ${finalVerification.stderr}`,
);
console.log("Schema verification passed after restoring the original checksum.");
