import argon2 from "argon2";
import pg from "pg";

if (!process.argv.includes("--execute")) {
  throw new Error("Refusing platform-admin bootstrap without the explicit --execute flag.");
}
const required = [
  "DATABASE_URL",
  "PLATFORM_ADMIN_FULL_NAME",
  "PLATFORM_ADMIN_USERNAME",
  "PLATFORM_ADMIN_BIRTH_DATE",
  "PLATFORM_ADMIN_PHONE",
  "PLATFORM_ADMIN_EMAIL",
  "PLATFORM_ADMIN_SEX",
  "PLATFORM_ADMIN_PASSWORD",
];
for (const key of required) {
  if (!process.env[key]) throw new Error("Missing required bootstrap environment variable: " + key);
}

const fullName = process.env.PLATFORM_ADMIN_FULL_NAME.trim();
const username = process.env.PLATFORM_ADMIN_USERNAME.trim();
const birthDate = process.env.PLATFORM_ADMIN_BIRTH_DATE;
const phone = process.env.PLATFORM_ADMIN_PHONE.trim();
const email = process.env.PLATFORM_ADMIN_EMAIL.trim().toLowerCase();
const sex = process.env.PLATFORM_ADMIN_SEX;
const password = process.env.PLATFORM_ADMIN_PASSWORD;
if (fullName.length < 3 || fullName.length > 160) throw new Error("Invalid platform administrator full name.");
if (!/^[\p{L}\p{N}_.-]{3,40}$/u.test(username)) throw new Error("Invalid platform administrator username.");
const parsedBirthDate = new Date(birthDate + "T00:00:00.000Z");
if (!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(birthDate) || Number.isNaN(parsedBirthDate.getTime()) || parsedBirthDate.toISOString().slice(0, 10) !== birthDate) throw new Error("Invalid birth date.");
if (sex !== "M" && sex !== "F") throw new Error("Invalid sex value.");
if (phone.length < 5 || phone.length > 30) throw new Error("Invalid phone.");
if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Error("Invalid email.");
if (password.length < 8 || password.length > 64 || !/[A-Z]/.test(password) || !/[0-9]/.test(password) ||
    !/[^\p{L}\p{N}\s]/u.test(password) || /\p{Extended_Pictographic}/u.test(password)) {
  throw new Error("Password does not meet the platform password policy.");
}
const [year, month, day] = birthDate.split("-").map(Number);
const today = new Date();
let age = today.getUTCFullYear() - year;
if (today.getUTCMonth() + 1 < month || (today.getUTCMonth() + 1 === month && today.getUTCDate() < day)) age--;
if (age < 16) throw new Error("The platform administrator must be at least 16 years old.");

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 1 });
const client = await pool.connect();
try {
  await client.query("BEGIN");
  const existingAuthority = await client.query("SELECT singleton FROM platform_authority WHERE singleton=1 FOR UPDATE");
  if (existingAuthority.rowCount) throw new Error("A platform administrator is already configured.");
  const duplicate = await client.query(
    "SELECT id FROM users WHERE lower(email)=lower($1) OR lower(username)=lower($2) OR phone=$3 LIMIT 1",
    [email, username, phone],
  );
  if (duplicate.rowCount) throw new Error("One of the supplied identity fields is already registered.");

  const user = await client.query(
    "INSERT INTO users (full_name,username,birth_date,phone,email,sex,category,account_status,email_verified_at) " +
    "VALUES ($1,$2,$3,$4,$5,$6,'GUIA_MAYOR','ACTIVE',now()) RETURNING id",
    [fullName, username, birthDate, phone, email, sex],
  );
  const userId = user.rows[0].id;
  const passwordHash = await argon2.hash(password, { type: argon2.argon2id });
  await client.query("INSERT INTO user_credentials (user_id,password_hash) VALUES ($1,$2)", [userId, passwordHash]);
  await client.query(
    "INSERT INTO user_category_history (user_id,previous_category,new_category,change_source) VALUES ($1,NULL,'GUIA_MAYOR','REGISTRATION')",
    [userId],
  );
  await client.query(
    "INSERT INTO platform_authority (singleton,user_id,appointed_by_user_id) VALUES (1,$1,NULL)",
    [userId],
  );
  await client.query("COMMIT");
  console.log("Initial platform administrator created. User ID:", userId);
} catch (error) {
  await client.query("ROLLBACK").catch(() => undefined);
  throw error;
} finally {
  client.release();
  await pool.end();
}
