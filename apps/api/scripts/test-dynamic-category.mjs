import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import pg from "pg";

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
const suffix = randomUUID().replaceAll("-", "");
let userId;

try {
  const created = await pool.query(
    "INSERT INTO users (full_name,username,birth_date,phone,email,sex,category) " +
    "VALUES ($1,$2,(CURRENT_DATE-INTERVAL '15 years')::date,$3,$4,'M','CONQUISTADOR') RETURNING id",
    ["Category Transition Test", "category-" + suffix.slice(0, 20), "+1884" + suffix.slice(0, 12), "category-" + suffix + "@example.invalid"],
  );
  userId = created.rows[0].id;
  await pool.query(
    "INSERT INTO user_category_history (user_id,previous_category,new_category,change_source) VALUES ($1,NULL,'CONQUISTADOR','REGISTRATION')",
    [userId],
  );
  const before = await pool.query("SELECT sync_user_category($1) AS category", [userId]);
  assert.equal(before.rows[0].category, "CONQUISTADOR");

  await pool.query("UPDATE users SET birth_date=(CURRENT_DATE-INTERVAL '16 years')::date WHERE id=$1", [userId]);
  const after = await pool.query("SELECT sync_user_category($1) AS category", [userId]);
  assert.equal(after.rows[0].category, "GUIA_MAYOR");

  const history = await pool.query(
    "SELECT previous_category,new_category,change_source FROM user_category_history WHERE user_id=$1 ORDER BY id",
    [userId],
  );
  assert.equal(history.rowCount, 2);
  assert.equal(history.rows[1].previous_category, "CONQUISTADOR");
  assert.equal(history.rows[1].new_category, "GUIA_MAYOR");
  assert.equal(history.rows[1].change_source, "DATE_OF_BIRTH");
  console.log("Dynamic category tests passed: age-16 transition updates category and preserves its history.");
} finally {
  if (userId) await pool.query("DELETE FROM users WHERE id=$1", [userId]).catch(() => undefined);
  await pool.end();
}
