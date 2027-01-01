import pg from "pg";
import { purgeRejectedAccounts } from "../src/registration-lifecycle.ts";

if (!process.argv.includes("--execute")) {
  throw new Error("Refusing to purge accounts without the explicit --execute flag.");
}
if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL is required.");
}

const pool = new pg.Pool({
  connectionString: process.env.DATABASE_URL,
  max: 2,
  connectionTimeoutMillis: 5000,
});

try {
  const purged = await purgeRejectedAccounts(pool, 100);
  console.log(`Purged ${purged} rejected account(s) whose 72-hour retention period had expired.`);
} finally {
  await pool.end();
}
